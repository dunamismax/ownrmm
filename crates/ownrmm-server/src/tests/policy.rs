//! Real-socket end-to-end integration tests for `P2.4a`: policy compilation on assignment and update,
//! changed-hash vs unchanged-hash delivery, `policy.set` per-device rate limit + deferred retry timer,
//! incompatible family omission (`PR-108`, `PR-149`), refusal suppression across reconnects until policy
//! or hello fingerprint change (`PR-93`, `PR-95`, `PR-175`), stale `policy.ack` handling (`PR-94`,
//! `PR-175`), reconnect & heartbeat delivery, `policy.report` / `policy.report_ack` ingestion with all 9
//! `DF-56` states (`PR-173`, `PR-174`, `PR-176`), and bidirectional peer compatibility (`PR-120` to
//! `PR-124`, `PR-149`, `PR-177`).

use std::collections::BTreeMap;
use std::time::Duration;

use ownrmm_db::{Hold, PolicyTarget, TenantScope};
use ownrmm_proto::channel::{
    AgentFrame, Auth, Challenge, ErrorFrame, PolicyAck, PolicyRefusal, PolicySet, SUBPROTOCOL_V1, ServerFrame, close,
};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    CompiledFamily, CompiledPolicyDocument, DEFENDER_FAMILY, DefenderPolicyDocument, ProtectionMode, ScalarOverride,
    SchemaVersion, WINDOWS_UPDATE_FAMILY,
};
use ownrmm_proto::policy_report::{
    ComplianceState, DefenderReportObservation, DefenderRunningMode, POLICY_REPORT_FEATURE, PolicyOwner, PolicyReport,
    PolicyReportAck, PolicyReportAckStatus, PolicyReportRejectReason, PolicySettingReport, dependency_code,
};
use ownrmm_proto::sign::{Envelope, Purpose, SigningKey};

use super::authority::until;
use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::world::World;
use super::*;
use crate::entropy::new_id;
use crate::policy::{assign_policy_and_compile, update_policy_and_compile};
use crate::state::Listener;

fn defender_hello(
    features: &[&str],
    schemas: BTreeMap<String, u16>,
    policy_sha256: Option<Sha256Hex>,
) -> ownrmm_proto::channel::Hello {
    let mut h = sample_hello(features);
    h.policy_schemas = schemas;
    h.policy_sha256 = policy_sha256;
    h
}

/// Deterministic barrier: sends a WebSocket Ping and asserts the next frame from the server is the matching
/// Pong (proving no unexpected protocol frame like `policy.set` or `error` was queued before the server
/// processed the Ping in `run_established`).
async fn assert_no_pending_server_frame(ws: &mut TestWsClient) {
    ws.send_ping(b"sync").await;
    match ws.recv().await {
        ClientWsEvent::Pong(payload) => assert_eq!(payload, b"sync"),
        other => panic!("expected Pong(sync) with no pending server frame, got {other:?}"),
    }
}

async fn send_heartbeat_and_read_ack(ws: &mut TestWsClient, seq: &mut u64, hb: ownrmm_proto::channel::Heartbeat) {
    let sent_seq = *seq;
    *seq += 1;
    ws.send_agent_frame(sent_seq, None, AgentFrame::Heartbeat(hb)).await;
    let framed = ws.recv_server_frame().await;
    assert_eq!(framed.re, Some(sent_seq), "heartbeat.ack must carry re == heartbeat seq");
    assert!(matches!(framed.frame, ServerFrame::HeartbeatAck(_)), "expected HeartbeatAck, got {:?}", framed.frame);
}

async fn recv_policy_set(ws: &mut TestWsClient) -> PolicySet {
    let framed = ws.recv_server_frame().await;
    assert_eq!(framed.re, None, "policy.set is unsolicited and must omit re");
    match framed.frame {
        ServerFrame::PolicySet(set) => set,
        other => panic!("expected PolicySet, got {other:?}"),
    }
}

async fn send_report_and_read_ack(ws: &mut TestWsClient, seq: &mut u64, report: PolicyReport) -> PolicyReportAck {
    let sent_seq = *seq;
    *seq += 1;
    ws.send_agent_frame(sent_seq, None, AgentFrame::PolicyReport(Box::new(report))).await;
    let framed = ws.recv_server_frame().await;
    assert_eq!(framed.re, Some(sent_seq), "policy.report_ack must carry re == report seq");
    match framed.frame {
        ServerFrame::PolicyReportAck(ack) => ack,
        other => panic!("expected PolicyReportAck, got {other:?}"),
    }
}

fn sample_defender_observation() -> DefenderReportObservation {
    DefenderReportObservation {
        running_mode: DefenderRunningMode::Active,
        raw_running_mode: Some("Normal".to_owned()),
        disable_antispyware_gpo: Some(false),
        tamper_protected: Some(true),
        tamper_protection_source: Some("ATP".to_owned()),
        signature_age_hours: Some(1),
        signature_never_updated: false,
        signature_version: Some("1.421.100.0".to_owned()),
        product_version: Some("4.18.25010.11".to_owned()),
        engine_version: Some("1.1.25010.7".to_owned()),
        managed_defender_product_type: Some(6),
        controlled_configuration_state: None,
        security_center_available: Some(true),
        registered_antivirus: Vec::new(),
        unmanaged_asr_rules: BTreeMap::new(),
        unlisted_exclusions: BTreeMap::new(),
    }
}

async fn create_tenant_policy(
    world: &World,
    scope: &TenantScope,
    author: &Id,
    name: &str,
    doc: &DefenderPolicyDocument,
) -> Id {
    let policy_id = new_id().expect("policy id");
    let doc_json = String::from_utf8(doc.encode_canonical().expect("encode doc")).expect("utf8");
    let mut tx = scope.begin(&world.db).await.expect("begin create policy");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
    tx.create_policy(&policy_id, DEFENDER_FAMILY, name, &doc_json, author, world.now_ms())
        .await
        .expect("create policy");
    tx.commit().await.expect("commit policy");
    policy_id
}

async fn connect_and_hello(
    world: &World,
    device_id: &Id,
    key: &SigningKey,
    hello: ownrmm_proto::channel::Hello,
    expect_policy_report_feature: bool,
) -> (TestWsClient, u64) {
    let addr = world.server.address(Listener::Agent);
    let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert_eq!(
        welcome.features.contains(&POLICY_REPORT_FEATURE.to_owned()),
        expect_policy_report_feature,
        "welcome.features policy.report.v1 mismatch: {:?}",
        welcome.features
    );
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    until("hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    (ws, 2)
}

/// `MT-62`, `PR-92`, `PR-95`, `PR-175`:
/// - First `hello` compiles the built-in Defender baseline (`v1`) and pushes `policy.set`.
/// - Assigning a tenant policy (`assign_policy_and_compile`) compiles `v2` (`H2 != H1`), respects the
///   per-device `policy_set_min_interval`, and automatically delivers `v2` via the deferred retry timer
///   once the interval expires without needing a heartbeat.
/// - Updating the policy to an identical effective document keeps `version == 2` and pushes nothing.
/// - Updating the policy to a new effective document compiles `v3` (`H3 != H2`) and delivers it live.
#[test]
fn mt_62_pr_92_pr_95_compile_on_assignment_changed_hash_rate_limit_and_deferred_retry() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(350), ..quick_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x11).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("found");

        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        let (mut ws, mut seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;

        // 1. Built-in baseline delivered on initial hello (`v1`).
        let set1 = recv_policy_set(&mut ws).await;
        let compiled1 =
            CompiledPolicyDocument::decode_policy_set(&set1, &device_id, &schemas).expect("decode compiled policy v1");
        assert!(matches!(compiled1.families.get(DEFENDER_FAMILY), Some(CompiledFamily::Defender { .. })));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;
        assert_no_pending_server_frame(&mut ws).await;

        // 2. Assign tenant policy strengthening `pua_protection` -> Block. Immediately inside the 350ms
        // rate-limit window, so `policy.set` must be deferred and then arrive automatically without a heartbeat.
        let doc2 = DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..DefenderPolicyDocument::default()
        };
        let policy_id = create_tenant_policy(&world, &scope, &admin.id, "Clinic Baseline", &doc2).await;

        let assign_start = std::time::Instant::now();
        let summary = assign_policy_and_compile(
            &world.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign and compile");
        assert_eq!(summary.compiled_devices, vec![device_id.clone()]);
        assert_eq!(summary.changed_devices, vec![device_id.clone()]);

        let set2 = recv_policy_set(&mut ws).await;
        assert_ne!(set2.sha256, set1.sha256, "changed effective policy must change sha256");
        assert_eq!(set2.version, set1.version + 1);
        // Deferred retry must not have fired immediately (must wait out the 350ms min interval minus setup time).
        assert!(
            assign_start.elapsed() >= Duration::from_millis(150),
            "expected deferred retry to respect rate limit, elapsed={:?}",
            assign_start.elapsed()
        );
        let compiled2 =
            CompiledPolicyDocument::decode_policy_set(&set2, &device_id, &schemas).expect("decode compiled policy v2");
        let Some(CompiledFamily::Defender { settings, .. }) = compiled2.families.get(DEFENDER_FAMILY) else {
            panic!("expected defender family in compiled v2");
        };
        assert_eq!(settings.pua_protection.value, ownrmm_proto::policy::PolicyValue::Known(ProtectionMode::Block));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;
        assert_no_pending_server_frame(&mut ws).await;

        // 3. Updating an unassigned policy recompiles the tenant's active devices, produces identical canonical
        // bytes and hash for this device, keeps `version`, and pushes no `policy.set`.
        let unassigned_id =
            create_tenant_policy(&world, &scope, &admin.id, "Unassigned", &DefenderPolicyDocument::default()).await;
        let same_summary = update_policy_and_compile(&world.state().0, &scope, &unassigned_id, &doc2, &admin.id)
            .await
            .expect("update unassigned")
            .expect("policy exists");
        assert_eq!(same_summary.compiled_devices, vec![device_id.clone()]);
        assert!(same_summary.changed_devices.is_empty(), "unchanged effective hash must not mark device changed");
        assert_no_pending_server_frame(&mut ws).await;

        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert_eq!(state.compiled.expect("compiled").version, set2.version);
            let _ = tx.rollback().await;
        }

        // 4. Wait past the 350ms rate limit, update policy to change `network_protection` -> Block -> the next version live.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut doc3 = doc2;
        doc3.network_protection = Some(ScalarOverride::unlocked(ProtectionMode::Block));
        let changed_summary = update_policy_and_compile(&world.state().0, &scope, &policy_id, &doc3, &admin.id)
            .await
            .expect("update changed")
            .expect("policy exists");
        assert_eq!(changed_summary.changed_devices, vec![device_id.clone()]);

        let set3 = recv_policy_set(&mut ws).await;
        assert_ne!(set3.sha256, set2.sha256);
        assert_eq!(set3.version, set2.version + 1);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set3.sha256, accepted: true, reason: None }),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;

        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert_eq!(state.compiled.expect("compiled").version, set3.version);
            assert_eq!(state.reported_policy_sha256, Some(set3.sha256.0));
            let _ = tx.rollback().await;
        }

        drop(ws);
        world.stop().await;
    });
}

/// `PR-93`, `PR-95`, `PR-108`, `PR-149`, `PR-175`:
/// - An agent advertising no server-supported policy family gets a compiled row with `unsupported_families =
///   ["defender"]` and receives NO empty `policy.set`.
/// - Reconnecting with `{"defender": 1}` compiles Defender, clears `unsupported_families`, and delivers `policy.set`.
/// - Refusing `H1` suppresses resending across heartbeats, identical reconnects, and reconnects that change only
///   non-fingerprint fields (`hostname`, `timezone`).
/// - Delivery resumes when either `hello` changes `agent.version` (fingerprint change) OR the compiled policy hash
///   changes (`H2 != H1`).
#[test]
fn pr_93_pr_95_incompatible_family_omits_defender_and_refusal_suppresses_until_change() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(50), ..quick_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x22).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("found");

        // 1. Agent announces only an unknown family -> Defender omitted, no empty policy.set pushed.
        let other_schemas = BTreeMap::from([("other_family".to_owned(), 1u16)]);
        let (mut ws, _) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], other_schemas, None),
            true,
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;

        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            let compiled = state.compiled.expect("compiled row recorded for incompatible family");
            assert_eq!(compiled.unsupported_families, [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY]);
            let _ = tx.rollback().await;
        }
        drop(ws);

        // 2. Reconnect advertising defender v1 -> compiles Defender, clears unsupported_families, delivers policy.set.
        let def_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        let (mut ws, mut seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], def_schemas.clone(), None),
            true,
        )
        .await;
        let set1 = recv_policy_set(&mut ws).await;
        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert!(state.compiled.expect("compiled").unsupported_families == [WINDOWS_UPDATE_FAMILY]);
            let _ = tx.rollback().await;
        }

        // 3. Refuse H1 with UnsupportedSchema -> suppressed across heartbeat, identical reconnect, and hostname/tz change.
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck {
                sha256: set1.sha256,
                accepted: false,
                reason: Some(PolicyRefusal::UnsupportedSchema),
            }),
        )
        .await;
        seq += 1;
        assert_no_pending_server_frame(&mut ws).await;

        tokio::time::sleep(Duration::from_millis(80)).await;
        send_heartbeat_and_read_ack(&mut ws, &mut seq, sample_heartbeat(world.now_ms())).await;
        assert_no_pending_server_frame(&mut ws).await;
        drop(ws);

        // Reconnect with identical hello -> still suppressed.
        let (mut ws, _) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], def_schemas.clone(), None),
            true,
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;
        drop(ws);

        // Reconnect changing hostname + timezone (NOT in policy_hello_fingerprint) -> still suppressed!
        let mut cosmetic_hello = defender_hello(&[POLICY_REPORT_FEATURE], def_schemas.clone(), None);
        cosmetic_hello.hostname = "renamed-workstation".to_owned();
        cosmetic_hello.timezone.utc_offset_s = 0;
        let (mut ws, _) = connect_and_hello(&world, &device_id, &key, cosmetic_hello, true).await;
        assert_no_pending_server_frame(&mut ws).await;
        drop(ws);

        // 4. Reconnect with upgraded `agent.version` (changes `policy_hello_fingerprint`) -> resumes delivery of H1!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut upgraded_hello = defender_hello(&[POLICY_REPORT_FEATURE], def_schemas.clone(), None);
        upgraded_hello.agent.version = Version::parse("0.2.0").expect("v");
        let (mut ws, mut seq) = connect_and_hello(&world, &device_id, &key, upgraded_hello, true).await;
        let set1_retry = recv_policy_set(&mut ws).await;
        assert_eq!(set1_retry.sha256, set1.sha256);

        // Refuse H1 again on v0.2.0 -> suppressed again.
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck {
                sha256: set1.sha256,
                accepted: false,
                reason: Some(PolicyRefusal::Invalid),
            }),
        )
        .await;
        seq += 1;
        assert_no_pending_server_frame(&mut ws).await;

        // 5. Assign a new policy (H2 != H1) -> refusal of H1 does not suppress H2; H2 is delivered live!
        tokio::time::sleep(Duration::from_millis(80)).await;
        let doc2 = DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..DefenderPolicyDocument::default()
        };
        let policy_id = create_tenant_policy(&world, &scope, &admin.id, "P2", &doc2).await;
        assign_policy_and_compile(
            &world.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign");

        let set2 = recv_policy_set(&mut ws).await;
        assert_ne!(set2.sha256, set1.sha256);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;

        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert_eq!(state.policy_refused_sha256, None, "accepting H2 clears prior refusal");
            assert_eq!(state.reported_policy_sha256, Some(set2.sha256.0));
            let _ = tx.rollback().await;
        }

        drop(ws);
        world.stop().await;
    });
}

/// `PR-93`, `PR-94`, `PR-175`:
/// - A stale `policy.ack(H1, accepted: false)` arriving after `H2` is compiled writes NO refusal against `H2`
///   and sends no `error` frame.
/// - A stale `policy.ack(H1, accepted: true)` updates `reported_policy_sha256 = H1` without marking `H2`
///   delivered, and triggers delivery of `H2`.
#[test]
fn pr_93_pr_94_pr_175_stale_policy_ack_accepted_and_refused_never_suppress_current() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(50), ..quick_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x33).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("found");

        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        let (mut ws, mut seq) =
            connect_and_hello(&world, &device_id, &key, defender_hello(&[POLICY_REPORT_FEATURE], schemas, None), true)
                .await;
        let set1 = recv_policy_set(&mut ws).await;

        // Compile H2 before agent acknowledges H1.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let doc2 = DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..DefenderPolicyDocument::default()
        };
        let policy_id = create_tenant_policy(&world, &scope, &admin.id, "NetBlock", &doc2).await;
        assign_policy_and_compile(
            &world.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign");
        let set2 = recv_policy_set(&mut ws).await;
        assert_ne!(set2.sha256, set1.sha256);

        // 1. Stale refusal of H1: must write NO refusal against H2 and must not send an error frame.
        tokio::time::sleep(Duration::from_millis(80)).await;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck {
                sha256: set1.sha256,
                accepted: false,
                reason: Some(PolicyRefusal::Invalid),
            }),
        )
        .await;
        seq += 1;
        // Server re-delivers current H2 because H2 is neither acked nor refused.
        let set2_after_stale_refusal = recv_policy_set(&mut ws).await;
        assert_eq!(set2_after_stale_refusal.sha256, set2.sha256);
        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert_eq!(state.policy_refused_sha256, None, "stale refusal must not record refusal against H2");
            let _ = tx.rollback().await;
        }

        // 2. Stale acceptance of H1: records reported_policy_sha256 = H1 and re-delivers current H2.
        tokio::time::sleep(Duration::from_millis(80)).await;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;
        let set2_after_stale_accept = recv_policy_set(&mut ws).await;
        assert_eq!(set2_after_stale_accept.sha256, set2.sha256);
        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert_eq!(state.reported_policy_sha256, Some(set1.sha256.0));
            let _ = tx.rollback().await;
        }

        // 3. Current acceptance of H2 completes delivery cleanly.
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;
        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let state = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("row");
            assert_eq!(state.reported_policy_sha256, Some(set2.sha256.0));
            assert_eq!(state.policy_refused_sha256, None);
            let _ = tx.rollback().await;
        }

        drop(ws);
        world.stop().await;
    });
}

/// `PR-95`, `PR-175`:
/// - Policy assigned while offline is delivered immediately on reconnect when `hello.policy_sha256` is stale.
/// - Reconnecting with matching `hello.policy_sha256` sends no redundant `policy.set`.
/// - A `heartbeat` carrying a mismatched `policy_sha256` triggers `policy.set` redelivery.
#[test]
fn pr_95_pr_175_reconnect_and_heartbeat_policy_delivery() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(50), ..quick_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x44).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("found");
        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);

        // Initial connect + ack H1, then disconnect.
        let (mut ws, seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;
        let set1 = recv_policy_set(&mut ws).await;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;
        drop(ws);

        // Assign policy while device is offline -> compiles H2.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let doc2 = DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..DefenderPolicyDocument::default()
        };
        let policy_id = create_tenant_policy(&world, &scope, &admin.id, "OfflineAssign", &doc2).await;
        assign_policy_and_compile(
            &world.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign offline");

        // Reconnect reporting stale H1 -> receives H2 immediately!
        let (mut ws, seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), Some(set1.sha256)),
            true,
        )
        .await;
        let set2 = recv_policy_set(&mut ws).await;
        assert_ne!(set2.sha256, set1.sha256);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;
        drop(ws);

        // Reconnect reporting current H2 -> no redundant policy.set.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (mut ws, mut seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas, Some(set2.sha256)),
            true,
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;

        // Heartbeat reporting `policy_sha256: None` (e.g. local cache cleared) -> server replies heartbeat.ack
        // and then delivers H2!
        let mut hb = sample_heartbeat(world.now_ms());
        hb.policy_sha256 = None;
        send_heartbeat_and_read_ack(&mut ws, &mut seq, hb).await;
        let set2_redelivered = recv_policy_set(&mut ws).await;
        assert_eq!(set2_redelivered.sha256, set2.sha256);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;

        drop(ws);
        world.stop().await;
    });
}

/// `PR-173`, `PR-174`, `PR-176`, `DF-56`:
/// - Ingests all 9 `DF-56` compliance states over the real WebSocket channel and verifies DB persistence.
/// - Proves `Duplicate` replay, `Stale` (equal sequence with different `report_id` and lower sequence),
///   `Rejected(UnsupportedFamily)`, `Rejected(UnsupportedSchema)` for major `2.0`, `Rejected(InvalidReport)`
///   for unknown keys or bare map names on `1.0`, forward-compatible `Accepted` for unknown keys on `1.1`,
///   and empty-cache report clearing `app.compliance`.
#[test]
fn pr_173_pr_174_df_56_policy_report_ingest_all_nine_states_idempotency_stale_and_rejections() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(quick_bounds()).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x55).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("found");

        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        let (mut ws, mut seq) =
            connect_and_hello(&world, &device_id, &key, defender_hello(&[POLICY_REPORT_FEATURE], schemas, None), true)
                .await;
        let set1 = recv_policy_set(&mut ws).await;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;

        let setting_names = [
            "realtime_protection",
            "behavior_monitoring",
            "ioav_protection",
            "script_scanning",
            "pua_protection",
            "cloud_protection",
            "network_protection",
            "sample_submission",
            "cloud_block_level",
        ];
        let mut settings = BTreeMap::new();
        for (name, state) in setting_names.iter().zip(ComplianceState::ALL.iter()) {
            let owner = (*state == ComplianceState::ManagedElsewhere).then_some(PolicyOwner::GroupPolicy);
            let reason = match state {
                ComplianceState::Compliant | ComplianceState::Repaired | ComplianceState::ManagedElsewhere => None,
                _ => Some(format!("why_{}", state.as_str())),
            };
            let unmet = if *state == ComplianceState::NotEnforced {
                vec![dependency_code::CLOUD_PROTECTION_OFF.to_owned()]
            } else {
                Vec::new()
            };
            settings.insert(
                (*name).to_owned(),
                PolicySettingReport {
                    state: *state,
                    reason,
                    owner,
                    desired: Some(Value::Str("on".to_owned())),
                    actual: Some(Value::Str(state.as_str().to_owned())),
                    unmet_dependencies: unmet,
                },
            );
        }

        let r1_id = new_id().expect("id");
        let report_1 = PolicyReport {
            report_id: r1_id.clone(),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(set1.sha256),
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings,
            defender: Some(sample_defender_observation()),
        };

        // 1. Accept seq 1 with all 9 DF-56 states.
        let ack1 = send_report_and_read_ack(&mut ws, &mut seq, report_1.clone()).await;
        assert_eq!(ack1.status, PolicyReportAckStatus::Accepted);
        assert_eq!(ack1.sequence, 1);
        assert_eq!(ack1.report_id, r1_id);
        assert_eq!(ack1.reason, None);

        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let rows = tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("compliance");
            assert_eq!(rows.len(), 9);
            for (name, expected_state) in setting_names.iter().zip(ComplianceState::ALL.iter()) {
                let row = rows.iter().find(|r| r.setting == *name).expect("setting");
                assert_eq!(row.state, *expected_state);
            }
            let _ = tx.rollback().await;
        }

        // 2. Idempotent replay -> Duplicate.
        let ack_dup = send_report_and_read_ack(&mut ws, &mut seq, report_1.clone()).await;
        assert_eq!(ack_dup.status, PolicyReportAckStatus::Duplicate);
        assert_eq!(ack_dup.sequence, 1);
        assert_eq!(ack_dup.report_id, r1_id);

        // 3. Equal sequence with different report_id -> Stale.
        let mut eq_diff = report_1.clone();
        eq_diff.report_id = new_id().expect("id");
        let ack_stale_eq = send_report_and_read_ack(&mut ws, &mut seq, eq_diff).await;
        assert_eq!(ack_stale_eq.status, PolicyReportAckStatus::Stale);
        assert_eq!(ack_stale_eq.accepted_sequence, Some(1));
        assert_eq!(ack_stale_eq.accepted_report_id, Some(r1_id.clone()));

        // 4. Advance to seq 2, then send seq 1 -> Stale naming seq 2.
        let r2_id = new_id().expect("id");
        let mut report_2 = report_1.clone();
        report_2.sequence = 2;
        report_2.report_id = r2_id.clone();
        let ack2 = send_report_and_read_ack(&mut ws, &mut seq, report_2).await;
        assert_eq!(ack2.status, PolicyReportAckStatus::Accepted);

        let ack_stale_low = send_report_and_read_ack(&mut ws, &mut seq, report_1.clone()).await;
        assert_eq!(ack_stale_low.status, PolicyReportAckStatus::Stale);
        assert_eq!(ack_stale_low.accepted_sequence, Some(2));
        assert_eq!(ack_stale_low.accepted_report_id, Some(r2_id));

        // 5. Semantic rejections (`PR-174`): unsupported family, major 2.0, unknown 1.0 setting, bare map name.
        let bad_family = PolicyReport {
            report_id: new_id().expect("id"),
            sequence: 1,
            family: "firewall".to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: None,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::new(),
            defender: None,
        };
        let ack_fam = send_report_and_read_ack(&mut ws, &mut seq, bad_family).await;
        assert_eq!(ack_fam.status, PolicyReportAckStatus::Rejected);
        assert_eq!(ack_fam.reason, Some(PolicyReportRejectReason::UnsupportedFamily));

        let mut bad_major = report_1.clone();
        bad_major.sequence = 3;
        bad_major.report_id = new_id().expect("id");
        bad_major.schema_version = SchemaVersion::new(2, 0);
        let ack_major = send_report_and_read_ack(&mut ws, &mut seq, bad_major).await;
        assert_eq!(ack_major.status, PolicyReportAckStatus::Rejected);
        assert_eq!(ack_major.reason, Some(PolicyReportRejectReason::UnsupportedSchema));

        let mut bad_setting = report_1.clone();
        bad_setting.sequence = 3;
        bad_setting.report_id = new_id().expect("id");
        bad_setting.settings = BTreeMap::from([(
            "future_knob".to_owned(),
            PolicySettingReport {
                state: ComplianceState::Compliant,
                reason: None,
                owner: None,
                desired: None,
                actual: None,
                unmet_dependencies: Vec::new(),
            },
        )]);
        let ack_unknown_1_0 = send_report_and_read_ack(&mut ws, &mut seq, bad_setting.clone()).await;
        assert_eq!(ack_unknown_1_0.status, PolicyReportAckStatus::Rejected);
        assert_eq!(ack_unknown_1_0.reason, Some(PolicyReportRejectReason::InvalidReport));

        let mut bare_map = bad_setting.clone();
        bare_map.report_id = new_id().expect("id");
        bare_map.settings = BTreeMap::from([(
            "asr_rules".to_owned(),
            PolicySettingReport {
                state: ComplianceState::Compliant,
                reason: None,
                owner: None,
                desired: None,
                actual: None,
                unmet_dependencies: Vec::new(),
            },
        )]);
        let ack_bare = send_report_and_read_ack(&mut ws, &mut seq, bare_map).await;
        assert_eq!(ack_bare.status, PolicyReportAckStatus::Rejected);
        assert_eq!(ack_bare.reason, Some(PolicyReportRejectReason::InvalidReport));

        // 6. Forward-compatible minor version `1.1` accepts unknown setting key (`PR-173`).
        let mut minor_1_1 = bad_setting;
        minor_1_1.sequence = 3;
        minor_1_1.report_id = new_id().expect("id");
        minor_1_1.schema_version = SchemaVersion::new(1, 1);
        let ack_1_1 = send_report_and_read_ack(&mut ws, &mut seq, minor_1_1).await;
        assert_eq!(ack_1_1.status, PolicyReportAckStatus::Accepted);

        // 7. Empty-cache report (`policy_sha256: None`, `settings: {}`) clears prior compliance rows.
        let empty = PolicyReport {
            report_id: new_id().expect("id"),
            sequence: 4,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: None,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::new(),
            defender: Some(sample_defender_observation()),
        };
        let ack_empty = send_report_and_read_ack(&mut ws, &mut seq, empty).await;
        assert_eq!(ack_empty.status, PolicyReportAckStatus::Accepted);
        {
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let rows = tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("compliance");
            assert!(rows.is_empty(), "empty-cache report must clear app.compliance rows");
            let _ = tx.rollback().await;
        }

        drop(ws);
        world.stop().await;
    });
}

/// `PR-120` to `PR-124`, `PR-149`, `PR-177`: bidirectional peer compatibility:
/// 1. Old agent (omits `policy.report.v1`) + new server: `policy.set`/`policy.ack` work; an unnegotiated
///    `policy.report` gets `error { code: "not_allowed" }` and the channel stays open.
/// 2. New agent (announces `policy.report.v1`) + old server (omits `policy.report.v1` from `channel_features`):
///    `welcome.features` omits `policy.report.v1`, `policy.set`/`policy.ack`/heartbeat work, and a
///    `policy.report` gets `error { code: "not_allowed" }` while the channel stays open.
#[test]
fn pr_120_pr_149_pr_177_bidirectional_peer_compatibility() {
    ownrmm_db::testing::run(async {
        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);

        // --- Case 1: Old agent + new server ---
        {
            let Some(world) = World::start(quick_bounds()).await else { return };
            let admin = world.operator("admin", true).await;
            let cookie = world.session(&admin).await;
            let tenant = world.tenant(&cookie, "Clinic").await;
            let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x66).await;

            // Old agent does NOT advertise `policy.report.v1`.
            let (mut ws, mut seq) = connect_and_hello(
                &world,
                &device_id,
                &key,
                defender_hello(&[START_GRANT_FEATURE, INVENTORY_FEATURE], schemas.clone(), None),
                true,
            )
            .await;

            // Core policy delivery still works unchanged (`PR-149`).
            let set1 = recv_policy_set(&mut ws).await;
            ws.send_agent_frame(
                seq,
                None,
                AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
            )
            .await;
            seq += 1;

            // Sending `policy.report` without negotiating `policy.report.v1` -> `error` `not_allowed`, stays open.
            let unnegotiated = PolicyReport {
                report_id: new_id().expect("id"),
                sequence: 1,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: None,
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: BTreeMap::new(),
                defender: Some(sample_defender_observation()),
            };
            let report_seq = seq;
            seq += 1;
            ws.send_agent_frame(report_seq, None, AgentFrame::PolicyReport(Box::new(unnegotiated))).await;
            let reply = ws.recv_server_frame().await;
            assert_eq!(reply.re, Some(report_seq));
            match reply.frame {
                ServerFrame::Error(err) => assert_eq!(err.code, ErrorFrame::NOT_ALLOWED),
                other => panic!("expected Error(not_allowed), got {other:?}"),
            }

            // Channel remains open and functional.
            let mut hb = sample_heartbeat(world.now_ms());
            hb.policy_sha256 = Some(set1.sha256);
            send_heartbeat_and_read_ack(&mut ws, &mut seq, hb).await;
            assert_no_pending_server_frame(&mut ws).await;

            drop(ws);
            world.stop().await;
        }

        // --- Case 2: New agent + old server (no `policy.report.v1` in `channel_features`) ---
        {
            const OLD_SERVER_FEATURES: &[&str] = &[START_GRANT_FEATURE, INVENTORY_FEATURE];
            let bounds = Bounds { channel_features: OLD_SERVER_FEATURES, ..quick_bounds() };
            let Some(world) = World::start(bounds).await else { return };
            let admin = world.operator("admin", true).await;
            let cookie = world.session(&admin).await;
            let tenant = world.tenant(&cookie, "Clinic").await;
            let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x77).await;

            // New agent advertises `policy.report.v1`, but old server does not.
            let (mut ws, mut seq) = connect_and_hello(
                &world,
                &device_id,
                &key,
                defender_hello(&[START_GRANT_FEATURE, INVENTORY_FEATURE, POLICY_REPORT_FEATURE], schemas, None),
                false,
            )
            .await;

            // Core policy delivery still works.
            let set1 = recv_policy_set(&mut ws).await;
            ws.send_agent_frame(
                seq,
                None,
                AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
            )
            .await;
            seq += 1;

            // Sending `policy.report` against an old server returns `error` `not_allowed` and stays open.
            let report = PolicyReport {
                report_id: new_id().expect("id"),
                sequence: 1,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: None,
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: BTreeMap::new(),
                defender: Some(sample_defender_observation()),
            };
            let report_seq = seq;
            seq += 1;
            ws.send_agent_frame(report_seq, None, AgentFrame::PolicyReport(Box::new(report))).await;
            let reply = ws.recv_server_frame().await;
            assert_eq!(reply.re, Some(report_seq));
            match reply.frame {
                ServerFrame::Error(err) => assert_eq!(err.code, ErrorFrame::NOT_ALLOWED),
                other => panic!("expected Error(not_allowed), got {other:?}"),
            }

            let mut hb = sample_heartbeat(world.now_ms());
            hb.policy_sha256 = Some(set1.sha256);
            send_heartbeat_and_read_ack(&mut ws, &mut seq, hb).await;
            assert_no_pending_server_frame(&mut ws).await;

            drop(ws);
            world.stop().await;
        }
    });
}

/// `P2.4`, `PR-47`, `PR-48`, `PR-93`, `PR-168`, `PR-174`, `PR-175`, `TM-4`, `MT-29`:
/// Wrong-device peer isolation across both a second enrolled device in the **same tenant** and an enrolled
/// device in a **foreign tenant**:
/// - Handshake impersonation (Device A2's key signing for Device A1, foreign Device B1's key signing for A1,
///   or `key_id = A2` with mismatched payload `device_id = A1`) closes `4401` and leaves A1 untouched.
/// - Device A1 refuses Device A2's compiled `policy.set` (`PolicyRefusal::Invalid`).
/// - Authenticated A2 (same tenant) and B1 (foreign tenant) sending `policy.ack` naming A1's `policy_sha256`
///   (both accepted and refused) or replaying A1's exact `(report_id, sequence, policy_sha256)` with hostile
///   `defender_off` settings cannot modify or corrupt A1's `reported_policy_sha256`, `policy_refused_*`,
///   `device_policy_reports`, or `app.compliance`.
#[test]
fn p2_4_wrong_device_peer_isolation_same_tenant_and_foreign_tenant() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(50), ..quick_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&cookie, "Clinic A").await;
        let tenant_b = world.tenant(&cookie, "Clinic B").await;

        let (dev_a1, key_a1) = enroll_device(&world, &cookie, &tenant_a, "HQ", 0x91).await;
        let (dev_a2, key_a2) = enroll_device(&world, &cookie, &tenant_a, "Branch", 0x92).await;
        let (dev_b1, key_b1) = enroll_device(&world, &cookie, &tenant_b, "Foreign HQ", 0x93).await;
        let scope_a = TenantScope::for_device(&world.db, &dev_a1).await.expect("scope a").expect("found");
        let scope_b = TenantScope::for_device(&world.db, &dev_b1).await.expect("scope b").expect("found");

        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);

        // 1. Device A1 connects, receives its compiled policy `HA1`, acks it, and submits `seq = 1` (compliant).
        let (mut ws_a1, mut seq_a1) = connect_and_hello(
            &world,
            &dev_a1,
            &key_a1,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;
        let set_a1 = recv_policy_set(&mut ws_a1).await;
        ws_a1
            .send_agent_frame(
                seq_a1,
                None,
                AgentFrame::PolicyAck(PolicyAck { sha256: set_a1.sha256, accepted: true, reason: None }),
            )
            .await;
        seq_a1 += 1;

        let rep_a1_id = new_id().expect("id");
        let rep_a1 = PolicyReport {
            report_id: rep_a1_id.clone(),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(set_a1.sha256),
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "cloud_extended_timeout_s".to_owned(),
                PolicySettingReport {
                    state: ComplianceState::Compliant,
                    reason: None,
                    owner: None,
                    desired: Some(Value::Int(50)),
                    actual: Some(Value::Int(50)),
                    unmet_dependencies: Vec::new(),
                },
            )]),
            defender: Some(sample_defender_observation()),
        };
        let ack_a1 = send_report_and_read_ack(&mut ws_a1, &mut seq_a1, rep_a1.clone()).await;
        assert_eq!(ack_a1.status, PolicyReportAckStatus::Accepted);

        let (a1_delivery_before, a1_report_before, a1_compliance_before) = {
            let mut tx = scope_a.begin_read(&world.db).await.expect("read a1");
            let del = tx.device_policy_delivery_state(&dev_a1).await.expect("del").expect("row");
            let rep = tx.device_policy_report(&dev_a1, DEFENDER_FAMILY).await.expect("rep").expect("row");
            let comp = tx.device_compliance(&dev_a1, DEFENDER_FAMILY).await.expect("comp");
            let _ = tx.rollback().await;
            (del, rep, comp)
        };

        // 2. Wrong-device handshake impersonation attempts (same tenant + foreign tenant + mismatched key_id/payload):
        let agent_addr = world.server.address(Listener::Agent);
        for (label, key_for_sig, key_id_device, payload_device) in [
            ("same-tenant key signing for A1", &key_a2, &dev_a1, &dev_a1),
            ("foreign-tenant key signing for A1", &key_b1, &dev_a1, &dev_a1),
            ("A2 key_id with A1 payload device_id", &key_a2, &dev_a2, &dev_a1),
        ] {
            let mut ws_bad = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
            let challenge = Challenge::decode(&ws_bad.expect_text().await).expect("challenge");
            let auth_bytes = if key_id_device == payload_device {
                Auth::build(
                    key_for_sig,
                    payload_device,
                    &challenge,
                    AGENT_ORIGIN,
                    Version::parse("0.1.0").expect("v"),
                    world.now_ms(),
                )
                .expect("auth")
            } else {
                // Build raw envelope with `key_id = A2` and signed payload naming `device_id = A1` (`PR-47`).
                let payload = ownrmm_proto::json::to_canonical(&Value::Object(BTreeMap::from([
                    ("agent_version".to_owned(), Value::Str("0.1.0".to_owned())),
                    ("audience".to_owned(), Value::Str(AGENT_ORIGIN.to_owned())),
                    ("device_id".to_owned(), Value::Str(payload_device.to_string())),
                    ("nonce".to_owned(), Value::Str(ownrmm_proto::encoding::b64_encode(&challenge.nonce.0))),
                    ("protocol".to_owned(), Value::Int(1)),
                    ("time_ms".to_owned(), Value::Int(i64::try_from(world.now_ms()).expect("i64"))),
                ])));
                let env =
                    Envelope::seal(key_for_sig, Purpose::Handshake, &key_id_device.to_string(), payload).expect("seal");
                let env_bytes = ownrmm_proto::json::encode(&env, 4096).expect("encode env");
                let env_val = ownrmm_proto::json::parse(&env_bytes, 4096).expect("parse env");
                let mut obj = BTreeMap::new();
                obj.insert("t".to_owned(), Value::Str("auth".to_owned()));
                obj.insert("proof".to_owned(), env_val);
                ownrmm_proto::json::to_canonical(&Value::Object(obj))
            };
            ws_bad.send_text(&auth_bytes).await;
            let _ = ws_bad.expect_close(close::NOT_AUTHENTICATED).await;
            let _ = label;
        }

        // 3. Connect Device A2 (same tenant) and Device B1 (foreign tenant). Verify compiled policies are bound
        //    strictly to their own `device_id` (`PR-168`) and rejected by the wrong device (`PR-93`, `PR-171`).
        let (mut ws_a2, mut seq_a2) = connect_and_hello(
            &world,
            &dev_a2,
            &key_a2,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;
        let set_a2 = recv_policy_set(&mut ws_a2).await;
        assert_ne!(set_a2.sha256, set_a1.sha256, "per-device compiled policy hashes must differ by device_id");
        assert!(
            CompiledPolicyDocument::decode_policy_set(&set_a2, &dev_a1, &schemas).is_err(),
            "device A1 must refuse device A2's compiled policy (PR-93, PR-171)"
        );

        let (mut ws_b1, mut seq_b1) = connect_and_hello(
            &world,
            &dev_b1,
            &key_b1,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;
        let set_b1 = recv_policy_set(&mut ws_b1).await;
        assert_ne!(set_b1.sha256, set_a1.sha256);

        // 4. Both A2 (same tenant) and B1 (foreign tenant) try to:
        //    (a) refuse A1's `policy_sha256` (`policy.ack` accepted: false),
        //    (b) accept A1's `policy_sha256` (`policy.ack` accepted: true), and
        //    (c) replay A1's exact `(report_id, sequence, policy_sha256)` with hostile `defender_off` settings!
        let mut hostile_replay = rep_a1.clone();
        hostile_replay.settings.insert(
            "cloud_extended_timeout_s".to_owned(),
            PolicySettingReport {
                state: ComplianceState::DefenderOff,
                reason: Some("spoofed_from_other_device".to_owned()),
                owner: None,
                desired: Some(Value::Int(50)),
                actual: None,
                unmet_dependencies: Vec::new(),
            },
        );
        for (ws_other, seq_other, own_set) in [(&mut ws_a2, &mut seq_a2, &set_a2), (&mut ws_b1, &mut seq_b1, &set_b1)] {
            world.state().0.clock.advance_ms(200);
            ws_other
                .send_agent_frame(
                    *seq_other,
                    None,
                    AgentFrame::PolicyAck(PolicyAck {
                        sha256: set_a1.sha256,
                        accepted: false,
                        reason: Some(PolicyRefusal::Invalid),
                    }),
                )
                .await;
            *seq_other += 1;
            let redeliver1 = recv_policy_set(ws_other).await;
            assert_eq!(redeliver1.sha256, own_set.sha256, "stale refusal of A1's hash must redeliver peer's own hash");

            world.state().0.clock.advance_ms(200);
            ws_other
                .send_agent_frame(
                    *seq_other,
                    None,
                    AgentFrame::PolicyAck(PolicyAck { sha256: set_a1.sha256, accepted: true, reason: None }),
                )
                .await;
            *seq_other += 1;
            let redeliver2 = recv_policy_set(ws_other).await;
            assert_eq!(redeliver2.sha256, own_set.sha256, "stale accept of A1's hash must redeliver peer's own hash");

            // Replay A1's exact `report_id` + `sequence` + `policy_sha256` from the other device:
            let ack_other = send_report_and_read_ack(ws_other, seq_other, hostile_replay.clone()).await;
            assert_eq!(
                ack_other.status,
                PolicyReportAckStatus::Accepted,
                "other device's report is scoped strictly to its own device row without cross-device conflict"
            );
        }

        // 5. Verify Device A1's persisted delivery state, policy report, and compliance are 100% untouched!
        {
            let mut tx = scope_a.begin_read(&world.db).await.expect("re-read a1");
            let del = tx.device_policy_delivery_state(&dev_a1).await.expect("del").expect("row");
            let rep = tx.device_policy_report(&dev_a1, DEFENDER_FAMILY).await.expect("rep").expect("row");
            let comp = tx.device_compliance(&dev_a1, DEFENDER_FAMILY).await.expect("comp");
            let _ = tx.rollback().await;
            assert_eq!(del, a1_delivery_before, "wrong-device peer must not alter A1 delivery/refusal state");
            assert_eq!(rep, a1_report_before, "wrong-device peer must not alter A1 device_policy_reports");
            assert_eq!(comp, a1_compliance_before, "wrong-device peer must not alter A1 app.compliance");
        }
        // Verify Device B1's report landed strictly inside Tenant B (never leaking into Tenant A).
        {
            let mut tx = scope_b.begin_read(&world.db).await.expect("read b1");
            let b1_rep = tx.device_policy_report(&dev_b1, DEFENDER_FAMILY).await.expect("rep").expect("row");
            assert_eq!(b1_rep.sequence, 1);
            assert_eq!(tx.device_policy_report(&dev_a1, DEFENDER_FAMILY).await.expect("a1 in b"), None);
            let _ = tx.rollback().await;
        }

        drop((ws_a1, ws_a2, ws_b1));
        world.stop().await;
    });
}

/// `P2.4`, `PR-95`, `PR-108`, `PR-146`, `PR-149`, `PR-174`, `PR-176`, `TM-52`:
/// A peer offline for **180 days** (clock injected via `Wall::advance_ms` + `MonotonicClock::advance_ms`, zero
/// real sleep) while tenant policy changed:
/// - Reconnecting at Day 180 immediately receives the new compiled `policy.set(H2)` without rate-limit blocking.
/// - A 180-day-old offline report evaluated against `H1` is ingested with exact `collected_at_ms` beside Day-180
///   `received_at_ms` (`PR-176`) and retains `policy_sha256 = H1` (never falsely marking `H2` compliant).
/// - Replaying a stale report (`seq < stored_seq` or `seq == stored_seq` with different `report_id`) answers
///   `stale` and writes NOTHING (cannot overwrite current compliance).
/// - Accepting `H2` and submitting a fresh Day-180 `policy.report(policy_sha256 = H2)` converges compliance cleanly
///   with zero redundant deliveries or loops.
/// - A 180-day stale peer with incompatible `policy_schemas: {}` gets `unsupported_families = ["defender"]` and
///   receives NO empty `policy.set` (`PR-108`, `PR-149`, `TM-52`).
#[test]
fn p2_4_pr_146_pr_149_tm_52_180_day_stale_peer_reconnect_policy_update_and_stale_report() {
    const ONE_DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    const DAYS_30_MS: u64 = 30 * ONE_DAY_MS;
    const DAYS_150_MS: u64 = 150 * ONE_DAY_MS;

    ownrmm_db::testing::run(async {
        let Some(world) = World::start(quick_bounds()).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "180-Day Laptop Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "Remote", 0x94).await;
        let (stale_schema_dev, stale_schema_key) = enroll_device(&world, &cookie, &tenant, "Remote-Old", 0x95).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("found");

        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        let t0 = world.now_ms();

        // Day 0: Device connects, accepts P1 (`H1`), reports seq 1 (`compliant`), then goes offline for 180 days.
        let (mut ws, mut seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;
        let set1 = recv_policy_set(&mut ws).await;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;

        let r1_id = new_id().expect("id");
        let rep1 = PolicyReport {
            report_id: r1_id.clone(),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(set1.sha256),
            collected_at_ms: t0,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "pua_protection".to_owned(),
                PolicySettingReport {
                    state: ComplianceState::Compliant,
                    reason: None,
                    owner: None,
                    desired: Some(Value::Str("audit".to_owned())),
                    actual: Some(Value::Str("audit".to_owned())),
                    unmet_dependencies: Vec::new(),
                },
            )]),
            defender: Some(sample_defender_observation()),
        };
        assert_eq!(
            send_report_and_read_ack(&mut ws, &mut seq, rep1.clone()).await.status,
            PolicyReportAckStatus::Accepted
        );
        drop(ws);

        // Day 30: Policy changes while device is offline (`pua_protection = block` -> compiles `H2 != H1`).
        world.wall().advance_ms(DAYS_30_MS);
        world.state().0.clock.advance_ms(DAYS_30_MS);
        let doc2 = DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..DefenderPolicyDocument::default()
        };
        let policy_id = create_tenant_policy(&world, &scope, &admin.id, "Day30 Hardening", &doc2).await;
        let summary = assign_policy_and_compile(
            &world.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign day 30");
        assert!(summary.changed_devices.contains(&device_id));

        // Day 180 (150 more days later = 180 full days offline, ZERO real sleep!):
        world.wall().advance_ms(DAYS_150_MS);
        world.state().0.clock.advance_ms(DAYS_150_MS);
        let t180 = world.now_ms();
        assert!(t180 >= t0 + DAYS_30_MS + DAYS_150_MS);

        let (mut ws, mut seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), Some(set1.sha256)),
            true,
        )
        .await;

        // 1. Server immediately delivers updated `H2` on reconnect after 180 days!
        let set2 = recv_policy_set(&mut ws).await;
        assert_ne!(set2.sha256, set1.sha256);

        // 2. Peer uploads a queued offline report collected 179 days ago against `H1` (`PR-176`):
        //    Server stores exact `collected_at_ms` beside Day-180 `received_at_ms` and keeps `policy_sha256 = H1`.
        let r2_id = new_id().expect("id");
        let rep2_old_offline = PolicyReport {
            report_id: r2_id.clone(),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(set1.sha256),
            collected_at_ms: t0 + ONE_DAY_MS,
            time_source: InventoryTimeSource::DeviceWallClock,
            collected_offline: false,
            settings: BTreeMap::from([(
                "pua_protection".to_owned(),
                PolicySettingReport {
                    state: ComplianceState::Repaired,
                    reason: None,
                    owner: None,
                    desired: Some(Value::Str("audit".to_owned())),
                    actual: Some(Value::Str("off".to_owned())),
                    unmet_dependencies: Vec::new(),
                },
            )]),
            defender: Some(sample_defender_observation()),
        };
        let ack2 = send_report_and_read_ack(&mut ws, &mut seq, rep2_old_offline).await;
        assert_eq!(ack2.status, PolicyReportAckStatus::Accepted);

        let (rep2_row, comp2_rows) = {
            let mut tx = scope.begin_read(&world.db).await.expect("read day 180 offline report");
            let r = tx.device_policy_report(&device_id, DEFENDER_FAMILY).await.expect("rep").expect("row");
            let c = tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("comp");
            let _ = tx.rollback().await;
            (r, c)
        };
        assert_eq!(rep2_row.sequence, 2);
        assert_eq!(rep2_row.policy_sha256, Some(set1.sha256.0), "old offline report must stay tagged with H1, not H2");
        assert_eq!(rep2_row.collected_at_ms, t0 + ONE_DAY_MS);
        assert!(rep2_row.received_at_ms >= t180, "received_at_ms must use server Day-180 clock");
        assert_eq!(rep2_row.time_source, InventoryTimeSource::DeviceWallClock);

        // 3. Stale report replay (`seq = 1` AND `seq = 2` with different `report_id`) -> `stale`, ZERO overwrites!
        let ack_stale1 = send_report_and_read_ack(&mut ws, &mut seq, rep1).await;
        assert_eq!(ack_stale1.status, PolicyReportAckStatus::Stale);
        assert_eq!(ack_stale1.accepted_sequence, Some(2));
        assert_eq!(ack_stale1.accepted_report_id, Some(r2_id.clone()));

        let mut rep2_conflict = PolicyReport {
            report_id: new_id().expect("conflict id"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(set2.sha256),
            collected_at_ms: t180,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::new(),
            defender: Some(sample_defender_observation()),
        };
        rep2_conflict.policy_sha256 = None;
        let ack_stale2 = send_report_and_read_ack(&mut ws, &mut seq, rep2_conflict).await;
        assert_eq!(ack_stale2.status, PolicyReportAckStatus::Stale);
        assert_eq!(ack_stale2.accepted_sequence, Some(2));
        assert_eq!(ack_stale2.accepted_report_id, Some(r2_id));
        {
            let mut tx = scope.begin_read(&world.db).await.expect("verify no stale overwrite");
            assert_eq!(
                tx.device_policy_report(&device_id, DEFENDER_FAMILY).await.expect("rep").expect("row"),
                rep2_row
            );
            assert_eq!(tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("comp"), comp2_rows);
            let _ = tx.rollback().await;
        }

        // 4. Device accepts `H2` and submits fresh Day-180 report (`seq = 3`, `policy_sha256 = H2`) -> converged!
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;

        let r3_id = new_id().expect("id");
        let rep3_converged = PolicyReport {
            report_id: r3_id.clone(),
            sequence: 3,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(set2.sha256),
            collected_at_ms: t180,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "pua_protection".to_owned(),
                PolicySettingReport {
                    state: ComplianceState::Repaired,
                    reason: None,
                    owner: None,
                    desired: Some(Value::Str("block".to_owned())),
                    actual: Some(Value::Str("audit".to_owned())),
                    unmet_dependencies: Vec::new(),
                },
            )]),
            defender: Some(sample_defender_observation()),
        };
        assert_eq!(
            send_report_and_read_ack(&mut ws, &mut seq, rep3_converged).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert_no_pending_server_frame(&mut ws).await;

        {
            let mut tx = scope.begin_read(&world.db).await.expect("read converged");
            let r = tx.device_policy_report(&device_id, DEFENDER_FAMILY).await.expect("rep").expect("row");
            let c = tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("comp");
            assert_eq!(r.sequence, 3);
            assert_eq!(r.report_id, r3_id);
            assert_eq!(r.policy_sha256, Some(set2.sha256.0));
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].state, ComplianceState::Repaired);
            assert_eq!(c[0].desired_json.as_deref(), Some("\"block\""));
            assert_eq!(c[0].actual_json.as_deref(), Some("\"audit\""));
            let _ = tx.rollback().await;
        }

        // 5. A 180-day stale peer returning with empty/outdated `policy_schemas: {}` gets `unsupported_families`
        //    and receives NO empty `policy.set`, preserving its cached protections (`PR-108`, `PR-149`, `TM-52`).
        let (mut ws_old, _) = connect_and_hello(
            &world,
            &stale_schema_dev,
            &stale_schema_key,
            defender_hello(&[], BTreeMap::new(), None),
            true,
        )
        .await;
        assert_no_pending_server_frame(&mut ws_old).await;
        {
            let mut tx = scope.begin_read(&world.db).await.expect("read stale schema");
            let state = tx.device_policy_delivery_state(&stale_schema_dev).await.expect("state").expect("row");
            assert_eq!(
                state.compiled.expect("compiled").unsupported_families,
                [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY]
            );
            let _ = tx.rollback().await;
        }

        drop((ws, ws_old));
        world.stop().await;
    });
}

/// `F166` (`MT-62`, `MT-115`, `PR-95`, `PR-175.3`): an uncertain DB commit (`CommitThenError`) of a policy
/// assignment or recompiler sweep must still wake the connected device so it receives the committed policy
/// without waiting for reconnect, while steady-state unchanged heartbeats still perform zero DB queries.
#[test]
fn mt_62_pr_95_uncertain_commit_of_policy_assignment_or_recompile_still_wakes_connected_device() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(50),
            policy_recompile_sweep_interval: Duration::from_secs(3600),
            ..quick_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("f166-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "F166Clinic").await;
        let (device_id, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x66).await;
        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);

        let (mut ws, mut seq) = connect_and_hello(
            &world,
            &device_id,
            &key,
            defender_hello(&[POLICY_REPORT_FEATURE], schemas.clone(), None),
            true,
        )
        .await;
        let set1 = recv_policy_set(&mut ws).await;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set1.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;
        assert_no_pending_server_frame(&mut ws).await;

        // 1. Create a tenant policy via operator API, then assign it under simulated uncertain commit
        //    (PG commits H2, server observes Err(Unavailable)).
        tokio::time::sleep(Duration::from_millis(80)).await;
        let create_body = serde_json::json!({
            "family": DEFENDER_FAMILY,
            "name": "F166Assign",
            "document": { "pua_protection": { "value": "block", "locked": false } }
        })
        .to_string();
        let create_reply =
            world.call("POST", &format!("/api/v1/tenants/{tenant}/policies"), Some(&cookie), Some(&create_body)).await;
        assert_eq!(create_reply.status, 201, "create policy: {}", create_reply.text());
        let created: serde_json::Value = serde_json::from_slice(&create_reply.body).expect("policy json");
        let policy_id = created["id"].as_str().expect("policy id");
        let policy_ver = created["version"].as_u64().expect("version");

        *world.state().0.policy_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::CommitThenError);
        let assign_body = serde_json::json!({
            "policy_id": policy_id,
            "target": { "level": "tenant" },
            "base_policy_version": policy_ver,
            "base_tenant_revision": null,
            "base_global_version": null
        })
        .to_string();
        let assign_reply = world
            .call("PUT", &format!("/api/v1/tenants/{tenant}/policy-assignments"), Some(&cookie), Some(&assign_body))
            .await;
        assert_eq!(assign_reply.status, 503, "uncertain commit returns 503: {}", assign_reply.text());

        // Send an unchanged heartbeat reporting H1 on the existing connection; the server must still have
        // woken the channel and deliver H2 without reconnecting.
        let mut hb = sample_heartbeat(world.now_ms());
        hb.policy_sha256 = Some(set1.sha256);
        ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(hb)).await;
        seq += 1;

        let mut got_set2 = None;
        let mut got_hb_ack = false;
        for _ in 0..4 {
            let framed = tokio::time::timeout(Duration::from_secs(2), ws.recv_server_frame())
                .await
                .expect("F166: uncertain assignment commit must still wake connected device to deliver H2");
            match framed.frame {
                ServerFrame::PolicySet(set) => got_set2 = Some(set),
                ServerFrame::HeartbeatAck(_) => got_hb_ack = true,
                _ => {}
            }
            if got_set2.is_some() && got_hb_ack {
                break;
            }
        }
        let set2 = got_set2.expect("F166: expected policy.set H2 after uncertain assignment commit");
        assert!(got_hb_ack, "expected heartbeat.ack alongside policy.set H2");
        assert_ne!(set2.sha256, set1.sha256);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set2.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;
        assert_no_pending_server_frame(&mut ws).await;

        // 2. Global policy update (`policy_api.rs:2228`) under simulated uncertain commit:
        //    must still trigger `recompiler.request_sweep()` so the connected PC receives the new policy.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let fresh_cookie = world.session(&admin).await;
        let global_get =
            world.call("GET", &format!("/api/v1/policies/global/{DEFENDER_FAMILY}"), Some(&fresh_cookie), None).await;
        assert_eq!(global_get.status, 200);
        let global_json: serde_json::Value = serde_json::from_slice(&global_get.body).expect("global json");
        let base_version = global_json["version"].as_u64().expect("version");

        let global_put_body = serde_json::json!({
            "base_version": base_version,
            "document": {
                "network_protection": { "value": "block", "locked": false }
            }
        })
        .to_string();
        *world.state().0.policy_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::CommitThenError);
        let global_put = world
            .call(
                "PUT",
                &format!("/api/v1/policies/global/{DEFENDER_FAMILY}"),
                Some(&fresh_cookie),
                Some(&global_put_body),
            )
            .await;
        assert_eq!(global_put.status, 503, "uncertain global policy commit returns 503: {}", global_put.text());

        // The uncertain global commit must STILL trigger `recompiler.request_sweep()` so the connected
        // device receives the new compiled policy without waiting an hour!
        let set_global = tokio::time::timeout(Duration::from_secs(3), recv_policy_set(&mut ws))
            .await
            .expect("F166: uncertain global policy commit must still trigger recompiler sweep and wake device");
        assert_ne!(set_global.sha256, set2.sha256);
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::PolicyAck(PolicyAck { sha256: set_global.sha256, accepted: true, reason: None }),
        )
        .await;
        seq += 1;

        // 3. Direct recompiler uncertain commit (`recompiler.rs:296-302`):
        //    Update global policy directly in DB via transaction, then run `run_recompile_sweep_once`
        //    with `CommitThenError` armed so `recompiler.rs` hits its own commit error path.
        tokio::time::sleep(Duration::from_millis(80)).await;
        {
            let mut ptx = ownrmm_db::PlatformTx::begin(&world.db).await.expect("ptx");
            ptx.lock_platform_state().await.expect("lock ps");
            let _ = ptx.lock_global_policy(DEFENDER_FAMILY).await.expect("lock gp");
            let doc_json = r#"{"cloud_block_level":{"locked":false,"value":"high"},"network_protection":{"locked":false,"value":"block"}}"#;
            ptx.upsert_global_policy(&new_id().expect("id"), DEFENDER_FAMILY, doc_json, &admin.id, world.now_ms())
                .await
                .expect("upsert global");
            ptx.commit().await.expect("commit global");
        }
        *world.state().0.policy_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::CommitThenError);
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let report = crate::recompiler::run_recompile_sweep_once(&world.state().0, &stop_rx).await.expect("sweep");
        assert_eq!(report.errors, 1, "simulated commit error counts as 1 recompiler error");

        let set_recomp = tokio::time::timeout(Duration::from_secs(2), recv_policy_set(&mut ws))
            .await
            .expect("F166: uncertain recompiler commit must still wake connected device");
        assert_ne!(set_recomp.sha256, set_global.sha256);
        let _ = seq;

        drop(ws);
        world.stop().await;
    });
}
