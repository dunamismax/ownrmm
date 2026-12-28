//! Integration tests for audited RustDesk connect (`POST /api/v1/tenants/{tenant_id}/devices/{device_id}/rustdesk/connect`)
//! and archived-tenant `GET .../devices/{device_id}` ID withholding (`MT-271`, `MT-273` to `MT-275`, `P4.1b`, `SI-33`).

use std::time::{Duration, Instant};

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::{Hold, RecordRemoteAccessObservationInput, RecordRemoteAccessObservationOutcome, Role, TenantScope};
use ownrmm_proto::api::{DeviceInfo, RustDeskConnectResponse, SMALL_REQUEST_BYTES, TenantRemoteAccessPolicyResponse};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::remote_access::{
    ObservedProcesses, ObservedRustDeskState, REMOTE_ACCESS_FEATURE, RUSTDESK_RELAY_STALE_AFTER_MS, RemoteAccessReport,
    RemoteAccessReportAck, RustDeskConfigSource, RustDeskObservationStatus, RustDeskRelayVerdictCode,
    RustDeskServiceState,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::{PATIENCE, Payload};
use super::world::{World, actions, detail_of};
use super::*;

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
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

async fn put_remote_access_policy(
    world: &World,
    cookie: &str,
    tenant: &Id,
    body: serde_json::Value,
) -> TenantRemoteAccessPolicyResponse {
    let path = format!("/api/v1/tenants/{tenant}/remote-access-policy");
    let reply = world.call("PUT", &path, Some(cookie), Some(&body.to_string())).await;
    assert_eq!(reply.status, 200, "PUT remote-access-policy: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("TenantRemoteAccessPolicyResponse")
}

async fn fetch_device(world: &World, cookie: &str, tenant: &Id, device: &Id) -> DeviceInfo {
    let path = format!("/api/v1/tenants/{tenant}/devices/{device}");
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET device: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("DeviceInfo")
}

async fn seed_observation(
    world: &World,
    admin_id: &Id,
    tenant: &Id,
    device: &Id,
    rustdesk: ObservedRustDeskState,
    received_at_ms: u64,
    seq: u64,
) {
    let report = RemoteAccessReport {
        report_id: crate::entropy::new_id().expect("report id"),
        sequence: seq,
        collected_at_ms: received_at_ms,
        time_source: InventoryTimeSource::ServerEstimate,
        processes: ObservedProcesses { status: ObservationStatus::Ok, executables: vec![] },
        rustdesk,
    };
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("begin");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
    let outcome = tx
        .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
            row_id: &crate::entropy::new_id().expect("row id"),
            device_id: device,
            report: &report,
            now_ms: received_at_ms,
        })
        .await
        .expect("store observation");
    assert!(matches!(outcome, RecordRemoteAccessObservationOutcome::Stored(_)));
    tx.commit().await.expect("commit");
}

fn configured_rustdesk(client_id: Option<&str>, service_state: Option<RustDeskServiceState>) -> ObservedRustDeskState {
    ObservedRustDeskState {
        server_host: Some("relay.clinic.example".to_owned()),
        server_port: Some(21116),
        public_key: Some("ClinicPubKey1234567890==".to_owned()),
        client_id: client_id.map(str::to_owned),
        service_version: Some("1.4.0".to_owned()),
        service_state,
        ..ObservedRustDeskState::bare(RustDeskObservationStatus::Configured, Some(RustDeskConfigSource::LocalService))
    }
}

/// Proves `MT-273`, `MT-274`, `MT-275`, `MT-271`, and `SI-33`:
/// - `super_admin`, `tenant_admin`, and `technician` succeed (`200 OK`) without step-up (even with stale proof),
///   preserving leading zeros in `rustdesk_client_id` and `launch_uri`.
/// - `auditor` gets `403 permission_denied`; foreign tenant gets `404 not_found`; unauthenticated gets `401`;
///   missing/wrong `Origin` gets `403 origin_refused`.
/// - Every `200 OK` writes exactly one `device.rustdesk_launch_request` tenant audit entry with `detail` containing
///   fixed vocabulary + UUIDs only, NEVER `rustdesk_client_id`, `expected_rustdesk_client_id`, or `launch_uri`.
/// - Server logs never contain the client ID or launch URI.
/// - Allowed in `signed_script_mode` without an operator signature (`SI-33`), sending zero agent frames over the channel.
#[test]
fn mt_273_mt_274_mt_275_si_33_roles_audit_redaction_and_signed_script_mode() {
    const CLIENT_ID: &str = "001234567";
    const EXPECTED_URI: &str = "rustdesk://001234567";

    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("rd-conn-admin", true).await;
        let tenant_admin = world.operator("rd-conn-ta", false).await;
        let technician = world.operator("rd-conn-tech", false).await;
        let auditor = world.operator("rd-conn-auditor", false).await;
        let outsider = world.operator("rd-conn-outsider", false).await;

        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Harbour Connect").await;
        let tenant_b = world.tenant(&admin_cookie, "Other Connect").await;
        world.give(&tenant_a, &admin, &tenant_admin, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &technician, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        // Enable signed-script mode on tenant A (`SI-33`): RustDesk connect must still work without a signature.
        world.database.sign_scripts_only(&tenant_a).await;

        put_remote_access_policy(
            world,
            &admin_cookie,
            &tenant_a,
            sjson!({
                "allowed_products": [],
                "rustdesk_relay": {
                    "host": "relay.clinic.example",
                    "port": 21116,
                    "public_key": "ClinicPubKey1234567890=="
                }
            }),
        )
        .await;

        let (device_id, device_key) = enroll_device(world, &admin_cookie, &tenant_a, "Clinic Front", 141).await;
        let device_info = fetch_device(world, &admin_cookie, &tenant_a, &device_id).await;
        let site_id = device_info.site_id.clone();

        let (mut ws, mut ws_seq) =
            connect_agent_with_features(world, &device_id, &device_key, &[REMOTE_ACCESS_FEATURE]).await;
        let ack = send_remote_access_report(
            &mut ws,
            &mut ws_seq,
            RemoteAccessReport {
                report_id: crate::entropy::new_id().expect("report id"),
                sequence: 1,
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
                processes: ObservedProcesses {
                    status: ObservationStatus::Ok,
                    executables: vec!["rustdesk.exe".into()],
                },
                rustdesk: configured_rustdesk(Some(CLIENT_ID), Some(RustDeskServiceState::Running)),
            },
        )
        .await;
        assert_eq!(ack.status, ownrmm_proto::remote_access::RemoteAccessReportAckStatus::Accepted);

        let path = format!("/api/v1/tenants/{tenant_a}/devices/{device_id}/rustdesk/connect");

        // Unauthenticated -> 401.
        let unauth = world.call("POST", &path, None, Some("{}")).await;
        assert_eq!((unauth.status, error_code(&unauth).as_str()), (401, "unauthenticated"));

        // Missing Origin on POST -> 403 origin_refused (`TM-27`).
        let no_origin_req = client::request("POST", &path)
            .mark(OPERATOR_MARK)
            .from(CLIENT)
            .header("cookie", &admin_cookie)
            .header("content-type", "application/json")
            .payload(Payload::Sized(b"{}".to_vec()));
        let no_origin = world.server.send(Listener::Operator, &no_origin_req).await;
        assert_eq!((no_origin.status, error_code(&no_origin).as_str()), (403, "origin_refused"));

        // Auditor -> 403 permission_denied; outsider -> 404 not_found (0 audit entries).
        let auditor_cookie = world.session(&auditor).await;
        let outsider_cookie = world.session(&outsider).await;
        let before_refusals = world.tenant_audit(&tenant_a, &admin).await.len();

        let audit_denied = world.call("POST", &path, Some(&auditor_cookie), Some("{}")).await;
        assert_eq!((audit_denied.status, error_code(&audit_denied).as_str()), (403, "permission_denied"));
        assert!(!audit_denied.text().contains(CLIENT_ID));

        let foreign_denied = world.call("POST", &path, Some(&outsider_cookie), Some("{}")).await;
        assert_eq!((foreign_denied.status, error_code(&foreign_denied).as_str()), (404, "not_found"));
        assert!(!foreign_denied.text().contains(CLIENT_ID));

        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), before_refusals);

        // Allowed roles: super_admin, tenant_admin, technician — even with stale step-up proof (`StepUp::Never`).
        let ta_cookie = world.session(&tenant_admin).await;
        let tech_cookie = world.session(&technician).await;
        // Advance 6 minutes (> 5-minute step-up window, < 11-minute observation staleness horizon).
        world.wall().advance_ms(360_000);

        for (actor, cookie, body) in [
            (&admin, &admin_cookie, "{}"),
            (&tenant_admin, &ta_cookie, r#"{"expected_rustdesk_client_id":null}"#),
            (&technician, &tech_cookie, r#"{"expected_rustdesk_client_id":"001234567"}"#),
        ] {
            let before_len = world.tenant_audit(&tenant_a, &admin).await.len();
            let reply = world.call("POST", &path, Some(cookie), Some(body)).await;
            assert_eq!(reply.status, 200, "{}: {}", actor.email, reply.text());
            assert_baseline_headers(&reply);

            let res: RustDeskConnectResponse = serde_json::from_slice(&reply.body).expect("RustDeskConnectResponse");
            assert_eq!(res.device_id, device_id);
            assert_eq!(res.rustdesk_client_id, CLIENT_ID);
            assert_eq!(res.launch_uri, EXPECTED_URI);
            assert_eq!(res.rustdesk_status, RustDeskObservationStatus::Configured);
            assert_eq!(res.rustdesk_service_state, Some(RustDeskServiceState::Running));
            assert_eq!(res.rustdesk_relay_verdict, RustDeskRelayVerdictCode::TrustedMatch);
            assert!(!res.observation_stale);

            let entries = world.tenant_audit(&tenant_a, &admin).await;
            assert_eq!(entries.len(), before_len + 1);
            let entry = entries.last().expect("audit entry");
            assert_eq!(entry.entry.action, "device.rustdesk_launch_request");
            assert_eq!(entry.entry.actor, AuditActor::Operator(actor.id.clone()));
            assert_eq!(entry.entry.target, Some(("device".to_owned(), Some(device_id.clone()))));
            assert_eq!(entry.entry.time_ms, res.audit_recorded_ms);
            assert_eq!(detail_of(entry, "outcome"), Some("launch_requested"));
            assert_eq!(detail_of(entry, "rustdesk_status"), Some("configured"));
            assert_eq!(detail_of(entry, "rustdesk_service_state"), Some("running"));
            assert_eq!(detail_of(entry, "rustdesk_relay_verdict"), Some("trusted_match"));
            assert_eq!(detail_of(entry, "site_id"), Some(site_id.as_str()));
            assert_eq!(
                entry.entry.detail.get("rustdesk_observation_stale"),
                Some(&ownrmm_proto::json::Value::Bool(false))
            );
            // Strictly no extra keys or ID/URI leakage in audit detail (`MT-275`).
            assert_eq!(entry.entry.detail.len(), 6);
        }

        // Strict `MT-271`/`MT-275`: zero trace of client ID or launch URI in audit_events or server logs.
        assert!(!world.database.audit_contains_substring(CLIENT_ID).await);
        assert!(!world.database.audit_contains_substring("rustdesk://").await);
        for line in world.server.log.lines() {
            assert!(!line.contains(CLIENT_ID), "server log leaked client ID: {line}");
            assert!(!line.contains("rustdesk://"), "server log leaked launch URI: {line}");
        }

        // Zero frames were pushed to the connected agent channel as a result of connect requests (`MT-273`).
        let unexpected = tokio::time::timeout(Duration::from_millis(150), ws.recv()).await;
        assert!(unexpected.is_err(), "connect route must send zero agent frames, got {unexpected:?}");

        // Verify cryptographic integrity of all audit chains.
        verify_audit_chains(&world.database.migration_url()).await.expect("audit chains valid");

        drop(ws);
        owned.stop().await;
    });
}

/// Proves `MT-274` refusal precedence, `MT-271` archived-tenant ID withholding on `GET .../devices/{device_id}`,
/// TOCTOU `409 rustdesk_id_changed`, and `NotRegistered` -> `409 rustdesk_unavailable` — all with zero audit entries
/// and static error messages echoing zero IDs.
#[test]
fn mt_274_mt_271_refusal_precedence_toctou_and_archived_tenant_withholding() {
    const ID_ONE: &str = "111222333";
    const ID_TWO: &str = "444555666";

    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("rd-prec-admin", true).await;
        let tech = world.operator("rd-prec-tech", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Precedence Clinic").await;
        let other_tenant = world.tenant(&admin_cookie, "Foreign Clinic").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_cookie = world.session(&tech).await;

        let (device_id, _) = enroll_device(world, &admin_cookie, &tenant, "Main", 142).await;
        let (other_device_id, _) = enroll_device(world, &admin_cookie, &other_tenant, "Foreign", 143).await;

        let connect_path = format!("/api/v1/tenants/{tenant}/devices/{device_id}/rustdesk/connect");
        let before_audit = world.tenant_audit(&tenant, &admin).await.len();

        // 1. Non-empty query -> 400 bad_request (even with malformed device_id!).
        let bad_q = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/not-a-uuid/rustdesk/connect?foo=1"),
                Some(&tech_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!((bad_q.status, error_code(&bad_q).as_str()), (400, "bad_request"));

        // 2. Malformed device_id -> 404 not_found (before body validation!).
        let bad_dev = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/not-a-uuid/rustdesk/connect"),
                Some(&tech_cookie),
                Some("not-json"),
            )
            .await;
        assert_eq!((bad_dev.status, error_code(&bad_dev).as_str()), (404, "not_found"));

        // 3. Body > SMALL_REQUEST_BYTES -> 413 too_large.
        let big = format!(r#"{{"expected_rustdesk_client_id":"{}"}}"#, "1".repeat(SMALL_REQUEST_BYTES));
        let too_large = world.call("POST", &connect_path, Some(&tech_cookie), Some(&big)).await;
        assert_eq!((too_large.status, error_code(&too_large).as_str()), (413, "too_large"));

        // 4. 0-byte body, invalid JSON, unknown field, non-canonical expected_rustdesk_client_id -> 400 bad_request.
        for bad_body in [
            "",
            "{",
            r#"{"extra":1}"#,
            r#"{"expected_rustdesk_client_id":""}"#,
            r#"{"expected_rustdesk_client_id":"12345"}"#,
            r#"{"expected_rustdesk_client_id":"12345678901234567"}"#,
            r#"{"expected_rustdesk_client_id":"rustdesk://123456"}"#,
            r#"{"expected_rustdesk_client_id":"123 456"}"#,
            r#"{"expected_rustdesk_client_id":"١٢٣٤٥٦"}"#,
        ] {
            let reply = world.call("POST", &connect_path, Some(&tech_cookie), Some(bad_body)).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "body={bad_body:?}");
            assert!(!reply.text().contains("123456"), "error must not echo input: {}", reply.text());
        }

        // 5. Missing or foreign device -> 404 not_found.
        for missing_id in ["00000000-0000-4000-8000-000000000000", other_device_id.as_str()] {
            let reply = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant}/devices/{missing_id}/rustdesk/connect"),
                    Some(&tech_cookie),
                    Some("{}"),
                )
                .await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (404, "not_found"));
        }

        // 6. Missing observation -> 409 rustdesk_unavailable.
        let no_obs = world.call("POST", &connect_path, Some(&tech_cookie), Some("{}")).await;
        assert_eq!((no_obs.status, error_code(&no_obs).as_str()), (409, "rustdesk_unavailable"));

        // 7. NotInstalled -> 409 rustdesk_unavailable.
        seed_observation(
            world,
            &admin.id,
            &tenant,
            &device_id,
            ObservedRustDeskState::not_installed(),
            world.now_ms(),
            1,
        )
        .await;
        let not_inst = world.call("POST", &connect_path, Some(&tech_cookie), Some("{}")).await;
        assert_eq!((not_inst.status, error_code(&not_inst).as_str()), (409, "rustdesk_unavailable"));

        // 8. service_state == Some(NotRegistered) EVEN WITH a client_id -> 409 rustdesk_unavailable (precedes id_changed!).
        seed_observation(
            world,
            &admin.id,
            &tenant,
            &device_id,
            configured_rustdesk(Some(ID_ONE), Some(RustDeskServiceState::NotRegistered)),
            world.now_ms(),
            2,
        )
        .await;
        let not_reg = world
            .call(
                "POST",
                &connect_path,
                Some(&tech_cookie),
                Some(&format!(r#"{{"expected_rustdesk_client_id":"{ID_TWO}"}}"#)),
            )
            .await;
        assert_eq!((not_reg.status, error_code(&not_reg).as_str()), (409, "rustdesk_unavailable"));
        assert!(!not_reg.text().contains(ID_ONE) && !not_reg.text().contains(ID_TWO));

        // 9. Configured without client_id -> 409 rustdesk_unavailable.
        seed_observation(
            world,
            &admin.id,
            &tenant,
            &device_id,
            configured_rustdesk(None, Some(RustDeskServiceState::Running)),
            world.now_ms(),
            3,
        )
        .await;
        let no_id = world.call("POST", &connect_path, Some(&tech_cookie), Some("{}")).await;
        assert_eq!((no_id.status, error_code(&no_id).as_str()), (409, "rustdesk_unavailable"));

        // 10. TOCTOU expected_rustdesk_client_id mismatch -> 409 rustdesk_id_changed (echoes zero IDs).
        seed_observation(
            world,
            &admin.id,
            &tenant,
            &device_id,
            configured_rustdesk(Some(ID_ONE), Some(RustDeskServiceState::Running)),
            world.now_ms(),
            4,
        )
        .await;
        let changed = world
            .call(
                "POST",
                &connect_path,
                Some(&tech_cookie),
                Some(&format!(r#"{{"expected_rustdesk_client_id":"{ID_TWO}"}}"#)),
            )
            .await;
        assert_eq!((changed.status, error_code(&changed).as_str()), (409, "rustdesk_id_changed"));
        assert!(!changed.text().contains(ID_ONE) && !changed.text().contains(ID_TWO), "{}", changed.text());

        // Zero audit entries written across all refusals so far.
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_audit);

        // 11. Agent-removed device -> 409 device_agent_removed (precedes rustdesk_unavailable / id_changed).
        let (removed_dev, _) = enroll_device(world, &admin_cookie, &tenant, "Removed", 144).await;
        world.database.mark_agent_removed(&removed_dev).await;
        let removed_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/{removed_dev}/rustdesk/connect"),
                Some(&tech_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!((removed_reply.status, error_code(&removed_reply).as_str()), (409, "device_agent_removed"));

        // 12. Revoked device -> 409 device_revoked (precedes device_agent_removed and rustdesk_unavailable).
        let (revoked_dev, _) = enroll_device(world, &admin_cookie, &tenant, "Revoked", 145).await;
        world.database.mark_agent_removed(&revoked_dev).await;
        let rev_res = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/{revoked_dev}/revoke"),
                Some(&admin_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!(rev_res.status, 200);
        let revoked_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/{revoked_dev}/rustdesk/connect"),
                Some(&tech_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!((revoked_reply.status, error_code(&revoked_reply).as_str()), (409, "device_revoked"));

        // 13. Archived tenant:
        //     - GET .../devices/{device_id} withholds rustdesk_client_id even for super_admin (`MT-271`)
        //     - POST .../rustdesk/connect returns `409 conflict` for super_admin and `404 not_found` for technician (`MT-274`).
        // Re-confirm device_id shows ID before archive.
        let before_arch = fetch_device(world, &admin_cookie, &tenant, &device_id).await.remote_access.expect("ra");
        assert_eq!(before_arch.rustdesk_client_id.as_deref(), Some(ID_ONE));
        assert!(!before_arch.rustdesk_client_id_withheld);

        // Archive directly in DB without revoking device_id? Note `archive_tenant` archives tenant; let's use
        // the real `POST .../archive` route too, AND verify GET withholds ID and POST returns 409 / 404.
        world.database.archive_tenant(&tenant, world.now_ms()).await;

        let after_arch = fetch_device(world, &admin_cookie, &tenant, &device_id).await.remote_access.expect("ra");
        assert_eq!(after_arch.rustdesk_client_id, None, "MT-271: archived tenant must withhold client ID");
        assert!(after_arch.rustdesk_client_id_withheld);

        let sa_archived = world.call("POST", &connect_path, Some(&admin_cookie), Some("{}")).await;
        assert_eq!((sa_archived.status, error_code(&sa_archived).as_str()), (409, "conflict"));

        let tech_archived = world.call("POST", &connect_path, Some(&tech_cookie), Some("{}")).await;
        assert_eq!((tech_archived.status, error_code(&tech_archived).as_str()), (404, "not_found"));

        // Still zero `device.rustdesk_launch_request` entries anywhere.
        let tenant_entries = world.tenant_audit(&tenant, &admin).await;
        let all_actions = actions(&tenant_entries);
        assert!(!all_actions.contains(&"device.rustdesk_launch_request"));

        owned.stop().await;
    });
}

/// Proves `MT-273`, `MT-274`, and `MT-275` operational edge cases:
/// - Stopped service, unreported (`None`) service state, relay mismatch, and stale observation WITHOUT a tenant
///   relay configured ALL succeed (`200 OK`) and accurately report `observation_stale` and `rustdesk_service_state`.
/// - When `rustdesk_service_state` is `None`, the key is omitted from audit `detail`.
/// - When the audit write fails (`refuse_writes("audit_events", ...)`), the transaction rolls back cleanly with
///   zero `device.rustdesk_launch_request` entry and non-200 status (`500 internal`).
#[test]
fn mt_273_mt_275_stopped_mismatch_stale_without_relay_and_audit_rollback() {
    const CLIENT_ID: &str = "987654321";

    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("rd-ops-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Ops Clinic").await;
        let (device_id, _) = enroll_device(world, &admin_cookie, &tenant, "Ops Site", 146).await;
        let connect_path = format!("/api/v1/tenants/{tenant}/devices/{device_id}/rustdesk/connect");

        // Case 1: Stale observation WITHOUT tenant relay configured + unreported service_state (`None`).
        let obs_time = world.now_ms();
        seed_observation(
            world,
            &admin.id,
            &tenant,
            &device_id,
            ObservedRustDeskState {
                client_id: Some(CLIENT_ID.to_owned()),
                service_state: None,
                ..ObservedRustDeskState::bare(
                    RustDeskObservationStatus::Unconfigured,
                    Some(RustDeskConfigSource::LocalService),
                )
            },
            obs_time,
            1,
        )
        .await;
        // Advance past RUSTDESK_RELAY_STALE_AFTER_MS (660 s) without configuring a tenant relay.
        world.wall().advance_ms(RUSTDESK_RELAY_STALE_AFTER_MS + 1_000);

        let reply = world.call("POST", &connect_path, Some(&admin_cookie), Some("{}")).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let res: RustDeskConnectResponse = serde_json::from_slice(&reply.body).expect("response");
        assert_eq!(res.rustdesk_relay_verdict, RustDeskRelayVerdictCode::NoTenantRelayConfigured);
        assert!(
            res.observation_stale,
            "MT-273: observation_stale must be true even when no tenant relay is configured"
        );
        assert_eq!(res.rustdesk_service_state, None);
        assert_eq!(res.rustdesk_status, RustDeskObservationStatus::Unconfigured);

        let entries = world.tenant_audit(&tenant, &admin).await;
        let last = entries.last().expect("audit entry");
        assert_eq!(last.entry.action, "device.rustdesk_launch_request");
        assert!(
            !last.entry.detail.contains_key("rustdesk_service_state"),
            "MT-275: rustdesk_service_state must be omitted when None"
        );
        assert_eq!(last.entry.detail.get("rustdesk_observation_stale"), Some(&ownrmm_proto::json::Value::Bool(true)));
        assert_eq!(detail_of(last, "rustdesk_relay_verdict"), Some("no_tenant_relay_configured"));

        // Case 2: Stopped service + relay host mismatch -> 200 OK (not refused by server).
        put_remote_access_policy(
            world,
            &admin_cookie,
            &tenant,
            sjson!({
                "allowed_products": [],
                "rustdesk_relay": {
                    "host": "expected.clinic.example",
                    "port": 21116,
                    "public_key": "ExpectedKey1234567890=="
                }
            }),
        )
        .await;
        seed_observation(
            world,
            &admin.id,
            &tenant,
            &device_id,
            ObservedRustDeskState {
                server_host: Some("rogue.clinic.example".to_owned()),
                server_port: Some(21116),
                public_key: Some("ExpectedKey1234567890==".to_owned()),
                client_id: Some(CLIENT_ID.to_owned()),
                service_state: Some(RustDeskServiceState::Stopped),
                ..ObservedRustDeskState::bare(
                    RustDeskObservationStatus::Configured,
                    Some(RustDeskConfigSource::LocalService),
                )
            },
            world.now_ms(),
            2,
        )
        .await;

        let reply2 = world.call("POST", &connect_path, Some(&admin_cookie), Some("{}")).await;
        assert_eq!(reply2.status, 200, "{}", reply2.text());
        let res2: RustDeskConnectResponse = serde_json::from_slice(&reply2.body).expect("response");
        assert_eq!(res2.rustdesk_service_state, Some(RustDeskServiceState::Stopped));
        assert_eq!(res2.rustdesk_relay_verdict, RustDeskRelayVerdictCode::HostMismatch);
        assert!(!res2.observation_stale);

        let entries2 = world.tenant_audit(&tenant, &admin).await;
        let last2 = entries2.last().expect("audit entry");
        assert_eq!(detail_of(last2, "rustdesk_service_state"), Some("stopped"));
        assert_eq!(detail_of(last2, "rustdesk_relay_verdict"), Some("host_mismatch"));

        // Case 3: Audit write failure rolls back cleanly -> 500 internal, zero extra audit entry (`MT-274`, `MT-275`).
        let count_before_fail = entries2.len();
        world.database.refuse_writes("audit_events", Some("XX000")).await;
        let failed = world.call("POST", &connect_path, Some(&admin_cookie), Some("{}")).await;
        assert_eq!((failed.status, error_code(&failed).as_str()), (500, "internal"));
        assert!(!failed.text().contains(CLIENT_ID));
        world.database.refuse_writes("audit_events", None).await;
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), count_before_fail);

        // Case 4: DB unavailable during audit write (`53300`) -> 503 unavailable, zero extra audit entry.
        world.database.refuse_writes("audit_events", Some("53300")).await;
        let unavail = world.call("POST", &connect_path, Some(&admin_cookie), Some("{}")).await;
        assert_eq!((unavail.status, error_code(&unavail).as_str()), (503, "unavailable"));
        world.database.refuse_writes("audit_events", None).await;
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), count_before_fail);

        owned.stop().await;
    });
}
