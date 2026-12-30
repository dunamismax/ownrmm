//! Real-socket integration tests for `P2.5` Defender compliance matrix and per-device compliance detail
//! (`docs/spec/defender-baseline.md` `DF-39`, `DF-56`, `DF-61`, `DF-65`; `docs/spec/multi-tenancy.md`
//! `MT-127`, `MT-128`, `MT-129`; `docs/decisions.md` `Q-50`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ownrmm_db::{
    CommitPolicyReportInput, CommitPolicyReportOutcome, Hold, NewDevice, PolicyTarget, Role, SaveCompiledPolicyInput,
    TenantScope,
};
use ownrmm_policy::{DEFENDER_FUTURE_SKEW_TOLERANCE_MS, defender_stale_after_ms};
use ownrmm_proto::api::{
    ComplianceStaleReason, ComplianceStatus, ComplianceUnknownReason, DefenderComplianceMatrixResponse,
    DeviceDefenderComplianceDetail,
};
use ownrmm_proto::channel::{AgentFrame, PolicyAck, PolicySet, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, sha256};
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy::{
    DEFENDER_FAMILY, DefenderPolicyDocument, ProtectionMode, ScalarOverride, SchemaVersion, Toggle,
};
use ownrmm_proto::policy_report::{
    ComplianceState, DefenderReportObservation, DefenderRunningMode, POLICY_REPORT_FEATURE, PolicyOwner, PolicyReport,
    PolicyReportAckStatus, PolicySettingReport, dependency_code,
};

use super::channel::{TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::world::World;
use super::*;
use crate::entropy::new_id;
use crate::policy::assign_policy_and_compile;
use crate::state::Listener;

fn sample_observation() -> DefenderReportObservation {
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

fn setting(
    name: &str,
    state: ComplianceState,
    owner: Option<PolicyOwner>,
    reason: Option<&str>,
    desired: Option<Value>,
    actual: Option<Value>,
    unmet: Vec<&str>,
) -> (String, PolicySettingReport) {
    (
        name.to_owned(),
        PolicySettingReport {
            state,
            reason: reason.map(str::to_owned),
            owner,
            desired,
            actual,
            unmet_dependencies: unmet.into_iter().map(str::to_owned).collect(),
        },
    )
}

fn make_report(
    sequence: u64,
    policy_sha256: Option<Sha256Hex>,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    settings: Vec<(String, PolicySettingReport)>,
) -> PolicyReport {
    PolicyReport {
        report_id: new_id().expect("report id"),
        family: DEFENDER_FAMILY.to_owned(),
        schema_version: SchemaVersion::new(1, 0),
        policy_sha256,
        sequence,
        collected_at_ms,
        time_source,
        collected_offline: false,
        defender: Some(sample_observation()),
        settings: settings.into_iter().collect(),
        raised_settings: Vec::new(),
    }
}

fn compiled_defender_doc(drift_interval_minutes: u32) -> (Vec<u8>, [u8; 32]) {
    let val = Value::Object(BTreeMap::from([(
        "families".to_owned(),
        Value::Object(BTreeMap::from([(
            DEFENDER_FAMILY.to_owned(),
            Value::Object(BTreeMap::from([
                ("schema_version".to_owned(), Value::Int(1)),
                (
                    "settings".to_owned(),
                    Value::Object(BTreeMap::from([(
                        "drift_interval_minutes".to_owned(),
                        Value::Object(BTreeMap::from([(
                            "value".to_owned(),
                            Value::Int(i64::from(drift_interval_minutes)),
                        )])),
                    )])),
                ),
            ])),
        )])),
    )]));
    let bytes = json::to_canonical(&val);
    let hash = sha256(&bytes);
    (bytes, hash)
}

async fn create_site(world: &World, scope: &TenantScope, name: &str) -> Id {
    let id = new_id().expect("site id");
    let mut tx = scope.begin(&world.db).await.expect("begin site");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
    tx.create_site(&id, name, world.now_ms(), 500).await.expect("create_site");
    tx.commit().await.expect("commit site");
    id
}

async fn seed_device(world: &World, scope: &TenantScope, site_id: &Id, hostname: &str, key_byte: u8) -> Id {
    let id = new_id().expect("device id");
    let now_ms = world.now_ms();
    let mut tx = scope.begin(&world.db).await.expect("begin seed_device");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let mut pk = [0u8; 32];
    pk[0] = key_byte;
    pk[31] = key_byte.wrapping_mul(3).wrapping_add(1);
    assert!(
        tx.insert_device(&NewDevice {
            id: id.clone(),
            site: site_id.clone(),
            public_key: pk,
            enrollment_token: None,
            enrolled_ms: now_ms,
            hostname: Some(hostname.to_owned()),
            os_family: Some(OsFamily::Windows),
            os_version: Some("10.0.22631".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("0.1.0".to_owned()),
        })
        .await
        .expect("insert_device")
    );
    tx.commit().await.expect("commit seed_device");
    id
}

async fn save_compiled(world: &World, scope: &TenantScope, device_id: &Id, drift_interval_minutes: u32) -> [u8; 32] {
    let (bytes, hash) = compiled_defender_doc(drift_interval_minutes);
    let mut tx = scope.begin(&world.db).await.expect("begin save_compiled");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let (global_policy_version, builtin_policy_version) =
        match tx.lock_device_for_recompile(device_id).await.expect("lock device") {
            ownrmm_db::RecompileDeviceCheck::Due { global_policy_version, builtin_policy_version }
            | ownrmm_db::RecompileDeviceCheck::AlreadyCurrent {
                global_policy_version, builtin_policy_version, ..
            } => (global_policy_version, builtin_policy_version),
            ownrmm_db::RecompileDeviceCheck::RevokedOrMissing => {
                panic!("save_compiled called for revoked or missing device")
            }
        };
    tx.save_compiled_policy(&SaveCompiledPolicyInput {
        row_id: new_id().expect("compiled row id"),
        device_id: device_id.clone(),
        sha256: hash,
        document: &bytes,
        unsupported_families: &[],
        global_policy_version,
        builtin_policy_version,
        compiled_ms: world.now_ms(),
    })
    .await
    .expect("save_compiled_policy");
    tx.commit().await.expect("commit save_compiled");
    hash
}

async fn seed_report(world: &World, scope: &TenantScope, device_id: &Id, report: &PolicyReport, received_at_ms: u64) {
    let mut tx = scope.begin(&world.db).await.expect("begin seed_report");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let row_ids: Vec<Id> = (0..report.settings.len()).map(|_| new_id().expect("compliance row id")).collect();
    let outcome = tx
        .commit_policy_report(&CommitPolicyReportInput {
            report_row_id: new_id().expect("report row id"),
            device_id: device_id.clone(),
            report,
            compliance_row_ids: &row_ids,
            received_at_ms,
        })
        .await
        .expect("commit_policy_report");
    assert!(matches!(outcome, CommitPolicyReportOutcome::Accepted { .. }));
    tx.commit().await.expect("commit seed_report");
}

async fn wait_for<F, Fut>(label: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if cond().await {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {label}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn get_matrix(world: &World, path: &str, cookie: &str) -> DefenderComplianceMatrixResponse {
    let reply = world.call("GET", path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("DefenderComplianceMatrixResponse")
}

async fn get_device_detail(
    world: &World,
    tenant_id: &Id,
    device_id: &Id,
    cookie: &str,
) -> DeviceDefenderComplianceDetail {
    let path = format!("/api/v1/tenants/{tenant_id}/devices/{device_id}/compliance");
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("DeviceDefenderComplianceDetail")
}

/// Criterion 2 (`P2.5`, `Q-50`, `DF-65`): a real enrolled agent submits a compliant Defender report,
/// then stops sending Defender reports while reconnecting and sending fresh heartbeats past the
/// published staleness threshold (`2 * drift_interval_minutes * 1.1`). The device remains visibly
/// `stale` (`receipt_expired`) and is excluded from the current `compliant` count and `DF-56`
/// drilldowns even while `connected: true` and `last_seen_ms` advances.
#[test]
fn df_65_q_50_heartbeat_resumed_device_stays_stale_and_excluded_from_compliant() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            presence_batch_interval: Duration::from_millis(20),
            presence_flush_interval: Duration::from_millis(50),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic North").await;
        let (device_id, key) = enroll_device(world, &cookie, &tenant, "Main Office", 0x22).await;
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope lookup").expect("scope");

        // Create and assign a Defender policy with a 15-minute drift interval -> stale_after_ms = 33 min (1,980,000 ms).
        let policy_id = new_id().expect("policy id");
        let doc = DefenderPolicyDocument {
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..DefenderPolicyDocument::default()
        };
        let doc_json = String::from_utf8(doc.encode_canonical().expect("encode doc")).expect("utf8");
        {
            let mut tx = scope.begin(&world.db).await.expect("begin policy");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            tx.create_policy(&policy_id, DEFENDER_FAMILY, "Strict 15m", &doc_json, &admin.id, world.now_ms())
                .await
                .expect("create_policy");
            tx.commit().await.expect("commit policy");
        }

        // Assign the policy to the tenant and compile.
        assign_policy_and_compile(
            &world.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign_policy_and_compile");

        // Connect over the real agent WebSocket listener and receive `policy.set`.
        let addr = world.server.address(Listener::Agent);
        let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
        let welcome = ws.authenticate(&device_id, &key, world.now_ms()).await;
        assert!(welcome.features.contains(&POLICY_REPORT_FEATURE.to_owned()));

        let mut hello = sample_hello(&[START_GRANT_FEATURE, INVENTORY_FEATURE, POLICY_REPORT_FEATURE]);
        hello.policy_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)]);
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello.clone()))).await;
        let policy_set: PolicySet = match ws.recv_server_frame().await.frame {
            ServerFrame::PolicySet(set) => set,
            other => panic!("expected PolicySet, got {other:?}"),
        };
        let compiled_sha = policy_set.sha256;

        // Acknowledge policy and submit a compliant Defender report at T0.
        let t0 = world.now_ms();
        ws.send_agent_frame(2, None, AgentFrame::PolicyAck(PolicyAck::accepted(compiled_sha))).await;
        let report_1 = make_report(
            1,
            Some(compiled_sha),
            t0,
            InventoryTimeSource::ServerEstimate,
            vec![
                setting(
                    "realtime_protection",
                    ComplianceState::Compliant,
                    None,
                    None,
                    Some(Value::Bool(true)),
                    Some(Value::Bool(true)),
                    vec![],
                ),
                setting(
                    "pua_protection",
                    ComplianceState::Compliant,
                    None,
                    None,
                    Some(Value::Str("block".to_owned())),
                    Some(Value::Str("block".to_owned())),
                    vec![],
                ),
            ],
        );
        ws.send_agent_frame(3, None, AgentFrame::PolicyReport(Box::new(report_1))).await;
        match ws.recv_server_frame().await.frame {
            ServerFrame::PolicyReportAck(ack) => {
                assert_eq!(ack.status, PolicyReportAckStatus::Accepted);
                assert_eq!(ack.sequence, 1);
            }
            other => panic!("expected PolicyReportAck, got {other:?}"),
        }

        // Wait for presence to show connected.
        wait_for("device connected", || async {
            get_device_detail(world, &tenant, &device_id, &cookie).await.connected
        })
        .await;

        let expected_stale_ms = defender_stale_after_ms(15);
        assert_eq!(expected_stale_ms, 1_980_000);

        // Fresh report -> compliant across all three routes.
        let fleet = get_matrix(world, "/api/v1/fleet/compliance/defender", &cookie).await;
        assert_eq!(fleet.totals.total_devices, 1);
        assert_eq!(fleet.totals.compliant, 1);
        assert_eq!(fleet.totals.stale, 0);
        assert_eq!(fleet.totals.df56.compliant, 1);
        assert_eq!(fleet.devices[0].status, ComplianceStatus::Compliant);
        assert_eq!(fleet.devices[0].stale_reason, None);
        assert_eq!(fleet.devices[0].drift_interval_minutes, 15);
        assert_eq!(fleet.devices[0].stale_after_ms, expected_stale_ms);
        let received_t0 = fleet.devices[0].last_observation_received_ms.expect("received_t0");
        assert!(received_t0 >= t0);

        // 10 s before the threshold -> still compliant.
        world.wall().advance_ms(expected_stale_ms - 10_000);
        let before_boundary =
            get_matrix(world, &format!("/api/v1/tenants/{tenant}/compliance/defender"), &cookie).await;
        assert_eq!(before_boundary.totals.compliant, 1);
        assert_eq!(before_boundary.totals.stale, 0);
        assert_eq!(before_boundary.devices[0].status, ComplianceStatus::Compliant);

        // Disconnect, advance past threshold (+70s), reconnect and send fresh heartbeats WITHOUT a Defender report.
        drop(ws);
        world.wall().advance_ms(70_000);
        let t_hb = world.now_ms();
        assert!(t_hb >= t0 + expected_stale_ms);

        let mut ws2 = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws2.authenticate(&device_id, &key, t_hb).await;
        let mut hello2 = hello.clone();
        hello2.policy_sha256 = Some(compiled_sha);
        ws2.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello2))).await;

        // Send a heartbeat and confirm heartbeat.ack.
        let mut hb = sample_heartbeat(t_hb);
        hb.uptime_s = 1234;
        ws2.send_agent_frame(2, None, AgentFrame::Heartbeat(hb)).await;
        match ws2.recv_server_frame().await.frame {
            ServerFrame::HeartbeatAck(_) => {}
            other => panic!("expected HeartbeatAck, got {other:?}"),
        }

        // Wait for presence flush so last_seen_ms reflects the resumed heartbeat.
        wait_for("heartbeat last_seen_ms advanced", || async {
            let d = get_device_detail(world, &tenant, &device_id, &cookie).await;
            d.connected && d.last_seen_ms.is_some_and(|seen| seen >= t_hb)
        })
        .await;

        // Verify ALL THREE endpoints report `stale` (`receipt_expired`), `connected: true`,
        // `counts.compliant == 0`, `counts.stale == 1`, and `df56.compliant == 0`.
        let fleet_stale = get_matrix(world, "/api/v1/fleet/compliance/defender", &cookie).await;
        assert_eq!(fleet_stale.totals.compliant, 0, "stale device MUST be excluded from compliant count");
        assert_eq!(fleet_stale.totals.stale, 1);
        assert_eq!(fleet_stale.totals.unknown, 0);
        assert_eq!(fleet_stale.totals.df56.compliant, 0, "stale device MUST be excluded from current DF-56 counts");
        assert_eq!(fleet_stale.devices.len(), 1);
        let fdev = &fleet_stale.devices[0];
        assert!(fdev.connected, "heartbeats resumed so connected must be true");
        assert!(fdev.last_seen_ms.unwrap_or(0) >= t_hb);
        assert_eq!(fdev.status, ComplianceStatus::Stale);
        assert_eq!(fdev.stale_reason, Some(ComplianceStaleReason::ReceiptExpired));
        assert_eq!(fdev.last_observation_received_ms, Some(received_t0));

        let tenant_stale = get_matrix(world, &format!("/api/v1/tenants/{tenant}/compliance/defender"), &cookie).await;
        assert_eq!(tenant_stale.totals.compliant, 0);
        assert_eq!(tenant_stale.totals.stale, 1);
        assert_eq!(tenant_stale.devices[0].status, ComplianceStatus::Stale);
        assert_eq!(tenant_stale.devices[0].stale_reason, Some(ComplianceStaleReason::ReceiptExpired));

        let detail_stale = get_device_detail(world, &tenant, &device_id, &cookie).await;
        assert!(detail_stale.connected);
        assert_eq!(detail_stale.status, ComplianceStatus::Stale);
        assert_eq!(detail_stale.stale_reason, Some(ComplianceStaleReason::ReceiptExpired));
        assert_eq!(detail_stale.last_observation_received_ms, Some(received_t0));
        assert_eq!(detail_stale.settings.len(), 2, "historical settings remain visible on device detail");

        // Filtering by `status=compliant` or `df56_state=compliant` returns 0 devices; `status=stale` returns the device.
        let only_compliant = get_matrix(world, "/api/v1/fleet/compliance/defender?status=compliant", &cookie).await;
        assert!(only_compliant.devices.is_empty());
        let only_df56 = get_matrix(world, "/api/v1/fleet/compliance/defender?df56_state=compliant", &cookie).await;
        assert!(only_df56.devices.is_empty());
        let only_stale = get_matrix(world, "/api/v1/fleet/compliance/defender?status=stale", &cookie).await;
        assert_eq!(only_stale.devices.len(), 1);
        assert_eq!(only_stale.devices[0].device_id, device_id);

        // Now submit a fresh Defender report (`sequence = 2`): device returns to `compliant`.
        let report_2 = make_report(
            2,
            Some(compiled_sha),
            t_hb,
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "realtime_protection",
                ComplianceState::Compliant,
                None,
                None,
                Some(Value::Bool(true)),
                Some(Value::Bool(true)),
                vec![],
            )],
        );
        ws2.send_agent_frame(3, None, AgentFrame::PolicyReport(Box::new(report_2))).await;
        match ws2.recv_server_frame().await.frame {
            ServerFrame::PolicyReportAck(ack) => assert_eq!(ack.status, PolicyReportAckStatus::Accepted),
            other => panic!("expected PolicyReportAck, got {other:?}"),
        }

        let recovered = get_matrix(world, "/api/v1/fleet/compliance/defender", &cookie).await;
        assert_eq!(recovered.totals.compliant, 1);
        assert_eq!(recovered.totals.stale, 0);
        assert_eq!(recovered.devices[0].status, ComplianceStatus::Compliant);
        assert_eq!(recovered.devices[0].stale_reason, None);
        assert!(recovered.devices[0].last_observation_received_ms.unwrap_or(0) >= t_hb);

        drop(ws2);
        owned.stop().await;
    });
}

/// Proves 100% SQL-vs-Rust `classify_defender_device` parity across every `DF-65` boundary,
/// every `ComplianceStatus`, `ComplianceStaleReason`, `ComplianceUnknownReason`, all 9 `DF-56`
/// states, and all 6 `DF-39` authorities across all three HTTP endpoints.
#[test]
fn df_65_sql_and_rust_classifier_parity_across_every_boundary() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Parity Corp").await;
        let scope =
            TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope lookup").expect("scope");
        let site = create_site(world, &scope, "HQ").await;

        // Create a non-super_admin auditor BEFORE capturing `now` (sign-in advances wall clock by 30s).
        let auditor = world.operator("auditor-parity", false).await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;
        let auditor_cookie = world.session(&auditor).await;

        let now = world.now_ms();
        let stale_30 = defender_stale_after_ms(30); // 3_960_000 ms (66 min)
        assert_eq!(stale_30, 3_960_000);

        struct Case {
            id: Id,
            name: &'static str,
            expected_status: ComplianceStatus,
            expected_stale: Option<ComplianceStaleReason>,
            expected_unknown: Option<ComplianceUnknownReason>,
        }
        let mut cases = Vec::new();
        let mut key_seq: u8 = 10;
        let mut next_key = || {
            key_seq = key_seq.wrapping_add(1);
            key_seq
        };

        // 1. Unknown: never_reported (no compiled policy, no report)
        let id = seed_device(world, &scope, &site, "case-01-never-reported-no-cp", next_key()).await;
        cases.push(Case {
            id,
            name: "never_reported_no_cp",
            expected_status: ComplianceStatus::Unknown,
            expected_stale: None,
            expected_unknown: Some(ComplianceUnknownReason::NeverReported),
        });

        // 2. Unknown: no_policy_applied (report with policy_sha256: None, DF-55)
        let id = seed_device(world, &scope, &site, "case-02-no-policy-applied", next_key()).await;
        let rep = make_report(
            1,
            None,
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting("realtime_protection", ComplianceState::NotApplicable, None, None, None, None, vec![])],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "no_policy_applied",
            expected_status: ComplianceStatus::Unknown,
            expected_stale: None,
            expected_unknown: Some(ComplianceUnknownReason::NoPolicyApplied),
        });

        // 3. Unknown: never_reported (compiled policy exists, no report)
        let id = seed_device(world, &scope, &site, "case-03-never-reported", next_key()).await;
        let _ = save_compiled(world, &scope, &id, 30).await;
        cases.push(Case {
            id,
            name: "never_reported",
            expected_status: ComplianceStatus::Unknown,
            expected_stale: None,
            expected_unknown: Some(ComplianceUnknownReason::NeverReported),
        });

        // 4. Stale: policy_superseded
        let id = seed_device(world, &scope, &site, "case-04-superseded", next_key()).await;
        let _hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex([0xee; 32])),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting("realtime_protection", ComplianceState::Compliant, None, None, None, None, vec![])],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "policy_superseded",
            expected_status: ComplianceStatus::Stale,
            expected_stale: Some(ComplianceStaleReason::PolicySuperseded),
            expected_unknown: None,
        });

        // 5. Stale: receipt_expired at exact equality (now - received == stale_after_ms)
        let id = seed_device(world, &scope, &site, "case-05-receipt-exact", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - stale_30,
            InventoryTimeSource::ServerEstimate,
            vec![setting("realtime_protection", ComplianceState::Compliant, None, None, None, None, vec![])],
        );
        seed_report(world, &scope, &id, &rep, now - stale_30).await;
        cases.push(Case {
            id,
            name: "receipt_expired_exact",
            expected_status: ComplianceStatus::Stale,
            expected_stale: Some(ComplianceStaleReason::ReceiptExpired),
            expected_unknown: None,
        });

        // 6. Compliant just inside the freshness window (10 s headroom for live wall clock)
        let id = seed_device(world, &scope, &site, "case-06-compliant-boundary", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - (stale_30 - 10_000),
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "realtime_protection",
                ComplianceState::Compliant,
                None,
                None,
                Some(Value::Bool(true)),
                Some(Value::Bool(true)),
                vec![],
            )],
        );
        seed_report(world, &scope, &id, &rep, now - (stale_30 - 10_000)).await;
        cases.push(Case {
            id,
            name: "compliant_boundary",
            expected_status: ComplianceStatus::Compliant,
            expected_stale: None,
            expected_unknown: None,
        });

        // 7. Stale: observation_expired (received fresh, collected_at_ms offline-buffered >= stale_after_ms ago)
        let id = seed_device(world, &scope, &site, "case-07-obs-expired", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - stale_30,
            InventoryTimeSource::ServerEstimate,
            vec![setting("realtime_protection", ComplianceState::Compliant, None, None, None, None, vec![])],
        );
        seed_report(world, &scope, &id, &rep, now - 5_000).await;
        cases.push(Case {
            id,
            name: "observation_expired",
            expected_status: ComplianceStatus::Stale,
            expected_stale: Some(ComplianceStaleReason::ObservationExpired),
            expected_unknown: None,
        });

        // 8. Stale: ambiguous_observation_time (device_wall_clock)
        let id = seed_device(world, &scope, &site, "case-08-wall-clock", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::DeviceWallClock,
            vec![setting("realtime_protection", ComplianceState::Compliant, None, None, None, None, vec![])],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "device_wall_clock",
            expected_status: ComplianceStatus::Stale,
            expected_stale: Some(ComplianceStaleReason::AmbiguousObservationTime),
            expected_unknown: None,
        });

        let skew_ms = u64::try_from(DEFENDER_FUTURE_SKEW_TOLERANCE_MS).expect("skew tolerance");

        // 9. Stale: ambiguous_observation_time (future skew > +300,000 ms; +10s margin over live wall clock)
        let id = seed_device(world, &scope, &site, "case-09-future-skew-over", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now + skew_ms + 10_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting("realtime_protection", ComplianceState::Compliant, None, None, None, None, vec![])],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "future_skew_over",
            expected_status: ComplianceStatus::Stale,
            expected_stale: Some(ComplianceStaleReason::AmbiguousObservationTime),
            expected_unknown: None,
        });

        // 10. Compliant inside future skew tolerance (+290,000 ms)
        let id = seed_device(world, &scope, &site, "case-10-future-skew-ok", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now + skew_ms - 10_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "realtime_protection",
                ComplianceState::Compliant,
                None,
                None,
                Some(Value::Bool(true)),
                Some(Value::Bool(true)),
                vec![],
            )],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "future_skew_ok",
            expected_status: ComplianceStatus::Compliant,
            expected_stale: None,
            expected_unknown: None,
        });

        // 11. Failing: defender_off
        let id = seed_device(world, &scope, &site, "case-11-defender-off", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "realtime_protection",
                ComplianceState::DefenderOff,
                None,
                Some("third_party_av_active"),
                Some(Value::Bool(true)),
                Some(Value::Bool(false)),
                vec![],
            )],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "defender_off",
            expected_status: ComplianceStatus::Failing,
            expected_stale: None,
            expected_unknown: None,
        });

        // 12. Failing: managed_elsewhere covering all 6 DF-39 authorities (`PR-173`: owner IS NOT NULL iff managed_elsewhere)
        let id = seed_device(world, &scope, &site, "case-12-managed-elsewhere", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![
                setting(
                    "cloud_protection",
                    ComplianceState::ManagedElsewhere,
                    Some(PolicyOwner::Mdm),
                    Some("intune_mdm_controls_setting"),
                    Some(Value::Str("high".to_owned())),
                    Some(Value::Str("default".to_owned())),
                    vec![],
                ),
                setting(
                    "realtime_protection",
                    ComplianceState::ManagedElsewhere,
                    Some(PolicyOwner::OtherAntivirus),
                    Some("other_av_active"),
                    Some(Value::Bool(true)),
                    Some(Value::Bool(false)),
                    vec![],
                ),
                setting(
                    "tamper_protection",
                    ComplianceState::ManagedElsewhere,
                    Some(PolicyOwner::ControlledConfiguration),
                    Some("controlled_config"),
                    Some(Value::Bool(true)),
                    Some(Value::Bool(false)),
                    vec![],
                ),
                setting(
                    "network_protection",
                    ComplianceState::ManagedElsewhere,
                    Some(PolicyOwner::GroupPolicy),
                    Some("gpo_key_present"),
                    Some(Value::Str("block".to_owned())),
                    Some(Value::Str("audit".to_owned())),
                    vec![],
                ),
                setting(
                    "behavior_monitoring",
                    ComplianceState::ManagedElsewhere,
                    Some(PolicyOwner::TamperProtection),
                    Some("tamper_rejected"),
                    Some(Value::Bool(true)),
                    Some(Value::Bool(false)),
                    vec![],
                ),
                setting(
                    "pua_protection",
                    ComplianceState::ManagedElsewhere,
                    Some(PolicyOwner::Unknown),
                    Some("flapping_suppressed"),
                    Some(Value::Str("block".to_owned())),
                    Some(Value::Str("off".to_owned())),
                    vec![],
                ),
            ],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "managed_elsewhere",
            expected_status: ComplianceStatus::Failing,
            expected_stale: None,
            expected_unknown: None,
        });

        // 13. Failing: not_auditable + error
        let id = seed_device(world, &scope, &site, "case-13-not-auditable-error", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![
                setting(
                    "tamper_protection",
                    ComplianceState::NotAuditable,
                    None,
                    Some("wmi_denied"),
                    None,
                    None,
                    vec![],
                ),
                setting(
                    "pua_protection",
                    ComplianceState::Error,
                    None,
                    Some("com_timeout"),
                    Some(Value::Str("block".to_owned())),
                    None,
                    vec![],
                ),
            ],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "not_auditable_and_error",
            expected_status: ComplianceStatus::Failing,
            expected_stale: None,
            expected_unknown: None,
        });

        // 14. Failing: blocking not_enforced (reason = "tamper_protection")
        let id = seed_device(world, &scope, &site, "case-14-blocking-not-enforced", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "realtime_protection",
                ComplianceState::NotEnforced,
                None,
                Some("tamper_protection"),
                Some(Value::Bool(true)),
                Some(Value::Bool(false)),
                vec![],
            )],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "blocking_not_enforced",
            expected_status: ComplianceStatus::Failing,
            expected_stale: None,
            expected_unknown: None,
        });

        // 15. Drifting: drift (with desired vs actual and unmet_dependencies)
        let drift_device_id = seed_device(world, &scope, &site, "case-15-drift", next_key()).await;
        let hash = save_compiled(world, &scope, &drift_device_id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![
                setting(
                    "realtime_protection",
                    ComplianceState::Compliant,
                    None,
                    None,
                    Some(Value::Bool(true)),
                    Some(Value::Bool(true)),
                    vec![],
                ),
                setting(
                    "network_protection",
                    ComplianceState::Drift,
                    None,
                    Some("value_mismatch"),
                    Some(Value::Str("block".to_owned())),
                    Some(Value::Str("audit".to_owned())),
                    vec![dependency_code::CLOUD_PROTECTION_OFF],
                ),
            ],
        );
        seed_report(world, &scope, &drift_device_id, &rep, now - 1_000).await;
        cases.push(Case {
            id: drift_device_id.clone(),
            name: "drift",
            expected_status: ComplianceStatus::Drifting,
            expected_stale: None,
            expected_unknown: None,
        });

        // 16. Drifting: repaired
        let id = seed_device(world, &scope, &site, "case-16-repaired", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "pua_protection",
                ComplianceState::Repaired,
                None,
                Some("remediated_by_agent"),
                Some(Value::Str("block".to_owned())),
                Some(Value::Str("block".to_owned())),
                vec![],
            )],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "repaired",
            expected_status: ComplianceStatus::Drifting,
            expected_stale: None,
            expected_unknown: None,
        });

        // 17. NotApplicable: not_applicable + non-blocking not_enforced (server_opt_in + observation_only)
        let id = seed_device(world, &scope, &site, "case-17-not-applicable", next_key()).await;
        let hash = save_compiled(world, &scope, &id, 30).await;
        let rep = make_report(
            1,
            Some(Sha256Hex(hash)),
            now - 1_000,
            InventoryTimeSource::ServerEstimate,
            vec![
                setting(
                    "asr_rule_1",
                    ComplianceState::NotApplicable,
                    None,
                    Some("unsupported_os_edition"),
                    None,
                    None,
                    vec![],
                ),
                setting(
                    "tamper_protection",
                    ComplianceState::NotEnforced,
                    None,
                    Some("observation_only"),
                    None,
                    Some(Value::Bool(true)),
                    vec![],
                ),
                setting(
                    "realtime_protection",
                    ComplianceState::NotEnforced,
                    None,
                    Some("server_opt_in"),
                    None,
                    None,
                    vec![],
                ),
            ],
        );
        seed_report(world, &scope, &id, &rep, now - 1_000).await;
        cases.push(Case {
            id,
            name: "not_applicable",
            expected_status: ComplianceStatus::NotApplicable,
            expected_stale: None,
            expected_unknown: None,
        });

        // 18. Stale: offline_buffered (`Q-50`, `Q-264`, `DF-65.2`) — fresh synchronized server_estimate report
        //     collected offline MUST classify as `stale` (`offline_buffered`) and be excluded from `compliant`
        //     and current `df56` counts across super_admin fleet, non-super_admin fleet, tenant, and detail views.
        let id_offline = seed_device(world, &scope, &site, "case-18-offline-buffered", next_key()).await;
        let hash_offline = save_compiled(world, &scope, &id_offline, 15).await;
        let mut rep_offline = make_report(
            1,
            Some(Sha256Hex(hash_offline)),
            now - 60_000,
            InventoryTimeSource::ServerEstimate,
            vec![setting(
                "realtime_protection",
                ComplianceState::Compliant,
                None,
                None,
                Some(Value::Bool(true)),
                Some(Value::Bool(true)),
                vec![],
            )],
        );
        rep_offline.collected_offline = true;
        seed_report(world, &scope, &id_offline, &rep_offline, now - 1_000).await;
        cases.push(Case {
            id: id_offline.clone(),
            name: "offline_buffered",
            expected_status: ComplianceStatus::Stale,
            expected_stale: Some(ComplianceStaleReason::OfflineBuffered),
            expected_unknown: None,
        });

        // Query super_admin fleet, non-super_admin fleet, tenant, and device detail for every single case and assert 100% parity!
        let fleet = get_matrix(world, "/api/v1/fleet/compliance/defender?limit=200", &cookie).await;
        let non_sa_fleet = get_matrix(world, "/api/v1/fleet/compliance/defender?limit=200", &auditor_cookie).await;
        let tenant_m =
            get_matrix(world, &format!("/api/v1/tenants/{tenant}/compliance/defender?limit=200"), &cookie).await;

        assert_eq!(fleet.totals, tenant_m.totals, "fleet and tenant totals must match for single tenant");
        assert_eq!(fleet.totals, non_sa_fleet.totals, "super_admin and non-super_admin fleet totals must match");
        assert_eq!(fleet.totals.total_devices, u64::try_from(cases.len()).expect("len"));
        assert_eq!(
            fleet.totals.compliant
                + fleet.totals.drifting
                + fleet.totals.failing
                + fleet.totals.not_applicable
                + fleet.totals.stale
                + fleet.totals.unknown,
            fleet.totals.total_devices,
            "6 buckets must partition total exhaustively"
        );
        assert_eq!(fleet.totals.compliant, 2);
        assert_eq!(fleet.totals.drifting, 2);
        assert_eq!(fleet.totals.failing, 4);
        assert_eq!(fleet.totals.not_applicable, 1);
        assert_eq!(fleet.totals.stale, 6);
        assert_eq!(fleet.totals.unknown, 3);
        let fleet_df56_compliant =
            get_matrix(world, "/api/v1/fleet/compliance/defender?df56_state=compliant&limit=200", &cookie).await;
        let non_sa_df56_compliant =
            get_matrix(world, "/api/v1/fleet/compliance/defender?df56_state=compliant&limit=200", &auditor_cookie)
                .await;
        let tenant_df56_compliant = get_matrix(
            world,
            &format!("/api/v1/tenants/{tenant}/compliance/defender?df56_state=compliant&limit=200"),
            &cookie,
        )
        .await;
        assert!(
            !fleet_df56_compliant.devices.iter().any(|d| d.device_id == id_offline),
            "super_admin fleet df56_state=compliant must exclude offline_buffered device"
        );
        assert!(
            !non_sa_df56_compliant.devices.iter().any(|d| d.device_id == id_offline),
            "non-super_admin fleet df56_state=compliant must exclude offline_buffered device"
        );
        assert!(
            !tenant_df56_compliant.devices.iter().any(|d| d.device_id == id_offline),
            "tenant df56_state=compliant must exclude offline_buffered device"
        );
        assert_eq!(
            fleet.totals.df56.compliant,
            u64::try_from(fleet_df56_compliant.devices.len()).expect("len"),
            "totals.df56.compliant must match current df56_state=compliant devices (excluding offline_buffered)"
        );

        let fleet_by_id: BTreeMap<_, _> = fleet.devices.iter().map(|d| (d.device_id.clone(), d)).collect();
        let non_sa_by_id: BTreeMap<_, _> = non_sa_fleet.devices.iter().map(|d| (d.device_id.clone(), d)).collect();
        let tenant_by_id: BTreeMap<_, _> = tenant_m.devices.iter().map(|d| (d.device_id.clone(), d)).collect();

        for case in &cases {
            let f = fleet_by_id.get(&case.id).unwrap_or_else(|| panic!("missing in fleet: {}", case.name));
            let nf = non_sa_by_id.get(&case.id).unwrap_or_else(|| panic!("missing in non-sa fleet: {}", case.name));
            let t = tenant_by_id.get(&case.id).unwrap_or_else(|| panic!("missing in tenant: {}", case.name));
            let d = get_device_detail(world, &tenant, &case.id, &cookie).await;

            assert_eq!(f.status, case.expected_status, "fleet status mismatch for {}", case.name);
            assert_eq!(f.stale_reason, case.expected_stale, "fleet stale_reason mismatch for {}", case.name);
            assert_eq!(f.unknown_reason, case.expected_unknown, "fleet unknown_reason mismatch for {}", case.name);

            assert_eq!(nf.status, f.status, "non-sa fleet status mismatch for {}", case.name);
            assert_eq!(nf.stale_reason, f.stale_reason, "non-sa fleet stale_reason mismatch for {}", case.name);
            assert_eq!(nf.unknown_reason, f.unknown_reason, "non-sa fleet unknown_reason mismatch for {}", case.name);

            assert_eq!(t.status, f.status, "tenant vs fleet status mismatch for {}", case.name);
            assert_eq!(t.stale_reason, f.stale_reason, "tenant vs fleet stale_reason mismatch for {}", case.name);
            assert_eq!(t.unknown_reason, f.unknown_reason, "tenant vs fleet unknown_reason mismatch for {}", case.name);

            assert_eq!(d.status, f.status, "Rust classifier vs SQL status mismatch for {}", case.name);
            assert_eq!(
                d.stale_reason, f.stale_reason,
                "Rust classifier vs SQL stale_reason mismatch for {}",
                case.name
            );
            assert_eq!(
                d.unknown_reason, f.unknown_reason,
                "Rust classifier vs SQL unknown_reason mismatch for {}",
                case.name
            );
        }

        // Verify differing_fields payload on the drift device.
        let drift_dev = fleet_by_id.get(&drift_device_id).expect("drift device");
        assert_eq!(drift_dev.differing_count, 1);
        assert_eq!(drift_dev.differing_fields.len(), 1);
        let diff = &drift_dev.differing_fields[0];
        assert_eq!(diff.setting, "network_protection");
        assert_eq!(diff.state, ComplianceState::Drift);
        assert_eq!(diff.owner, None);
        assert_eq!(diff.desired, Some(serde_json::json!("block")));
        assert_eq!(diff.actual, Some(serde_json::json!("audit")));
        assert_eq!(diff.unmet_dependencies, vec![dependency_code::CLOUD_PROTECTION_OFF]);

        // Verify every single one of the 9 DF-56 state filters works and returns current devices only.
        for (state_param, expected_count) in [
            ("compliant", 3usize), // case-06, case-10, case-15
            ("repaired", 1),
            ("drift", 1),
            ("managed_elsewhere", 1),
            ("defender_off", 1),
            ("not_auditable", 1),
            ("error", 1),
            ("not_enforced", 2), // case-14 (blocking) + case-17 (non-blocking)
            ("not_applicable", 1),
        ] {
            let filtered =
                get_matrix(world, &format!("/api/v1/fleet/compliance/defender?df56_state={state_param}"), &cookie)
                    .await;
            assert_eq!(
                filtered.devices.len(),
                expected_count,
                "df56_state={state_param} count mismatch: {:?}",
                filtered.devices.iter().map(|d| &d.hostname).collect::<Vec<_>>()
            );
            assert!(
                filtered
                    .devices
                    .iter()
                    .all(|d| !matches!(d.status, ComplianceStatus::Stale | ComplianceStatus::Unknown)),
                "df56_state={state_param} must never return stale or unknown devices"
            );
        }

        // Verify every one of the 6 DF-39 authority filters works.
        for (owner_param, expected_count) in [
            ("other_antivirus", 1usize),
            ("controlled_configuration", 1),
            ("group_policy", 1),
            ("tamper_protection", 1),
            ("mdm", 1),
            ("unknown", 1),
        ] {
            let filtered =
                get_matrix(world, &format!("/api/v1/fleet/compliance/defender?owner={owner_param}"), &cookie).await;
            assert_eq!(
                filtered.devices.len(),
                expected_count,
                "owner={owner_param} count mismatch: {:?}",
                filtered.devices.iter().map(|d| &d.hostname).collect::<Vec<_>>()
            );
        }

        owned.stop().await;
    });
}

/// Multi-tenant isolation, wildcard-safe `q` search, cursor pagination, archived tenant access,
/// `super_admin.view` hourly deduplication (and 0 audit on 404), and `fleet_max_tenants` 409 cap.
#[test]
fn mt_127_mt_128_multi_tenant_isolation_wildcards_archived_pagination_and_audit() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { fleet_max_tenants: 2, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let auditor_a = world.operator("auditor-a", false).await;
        let admin_cookie = world.session(&admin).await;

        let tenant_a = world.tenant(&admin_cookie, "Alpha Health").await;
        let tenant_b = world.tenant(&admin_cookie, "Beta Legal").await;
        let tenant_c = world.tenant(&admin_cookie, "Gamma Archived").await;

        world.give(&tenant_a, &admin, &auditor_a, Role::Auditor).await;
        let auditor_cookie = world.session(&auditor_a).await;

        let scope_a = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("a").expect("a");
        let scope_b = TenantScope::for_operator(&world.db, &admin.id, &tenant_b).await.expect("b").expect("b");
        let scope_c = TenantScope::for_operator(&world.db, &admin.id, &tenant_c).await.expect("c").expect("c");

        let site_a1 = create_site(world, &scope_a, "Alpha East").await;
        let site_a2 = create_site(world, &scope_a, "Alpha West").await;
        let site_b1 = create_site(world, &scope_b, "Beta Main").await;
        let site_c1 = create_site(world, &scope_c, "Gamma Main").await;

        let d_a1 = seed_device(world, &scope_a, &site_a1, "alpha-100%_host", 1).await;
        let d_a2 = seed_device(world, &scope_a, &site_a1, "alpha-1000-host", 2).await;
        let d_a3 = seed_device(world, &scope_a, &site_a2, "alpha-west-01", 3).await;
        let d_b1 = seed_device(world, &scope_b, &site_b1, "beta-main-01", 4).await;
        let _d_c1 = seed_device(world, &scope_c, &site_c1, "gamma-old-01", 5).await;

        // Archive tenant C via the real operator route.
        let arch =
            world.call("POST", &format!("/api/v1/tenants/{tenant_c}/archive"), Some(&admin_cookie), Some("{}")).await;
        assert_eq!(arch.status, 200, "archive tenant_c: {}", arch.text());

        // Non-super_admin sees only tenant A, writes 0 audit entries, and gets 404 on foreign tenant/site.
        let audit_before = world.platform_audit().await.len();
        let aud_matrix = get_matrix(world, "/api/v1/fleet/compliance/defender", &auditor_cookie).await;
        assert_eq!(aud_matrix.totals.total_devices, 3);
        assert_eq!(aud_matrix.tenants.len(), 1);
        assert_eq!(aud_matrix.tenants[0].tenant_id, tenant_a);
        assert_eq!(aud_matrix.sites.len(), 2);
        assert_eq!(world.platform_audit().await.len(), audit_before, "non-super_admin writes 0 platform audit");

        for bad_path in [
            format!("/api/v1/fleet/compliance/defender?tenant_id={tenant_b}"),
            format!("/api/v1/fleet/compliance/defender?site_id={site_b1}"),
            format!("/api/v1/fleet/compliance/defender?tenant_id={tenant_c}"),
            format!("/api/v1/tenants/{tenant_b}/compliance/defender"),
            format!("/api/v1/tenants/{tenant_c}/compliance/defender"),
        ] {
            let r = world.call("GET", &bad_path, Some(&auditor_cookie), None).await;
            assert_eq!(r.status, 404, "expected 404 for {bad_path}, got {}: {}", r.status, r.text());
        }

        // Wildcard immunity: `q=100%25_` matches ONLY `alpha-100%_host`, NOT `alpha-1000-host`!
        let wild = get_matrix(world, "/api/v1/fleet/compliance/defender?q=100%25_", &auditor_cookie).await;
        assert_eq!(wild.devices.len(), 1);
        assert_eq!(wild.devices[0].device_id, d_a1);
        assert_eq!(wild.totals.total_devices, 3, "totals remain scoped to tenant/site, independent of q");

        // Cursor pagination across the 3 devices of tenant A (`limit=2` -> 2 + 1).
        let p1 = get_matrix(world, "/api/v1/fleet/compliance/defender?limit=2", &auditor_cookie).await;
        assert_eq!(p1.devices.len(), 2);
        let cursor = p1.next_cursor.expect("next_cursor on full page");
        let p2 =
            get_matrix(world, &format!("/api/v1/fleet/compliance/defender?limit=2&after={cursor}"), &auditor_cookie)
                .await;
        assert_eq!(p2.devices.len(), 1);
        assert_eq!(p2.next_cursor, None);
        let all_ids: BTreeSet<_> = p1.devices.iter().chain(p2.devices.iter()).map(|d| d.device_id.clone()).collect();
        assert_eq!(all_ids, BTreeSet::from([d_a1, d_a2, d_a3]));

        // super_admin: archived tenant C returns 404 on fleet with ZERO super_admin.view audit entry!
        let audit_before_sa = world.platform_audit().await.len();
        let sa_archived = world
            .call("GET", &format!("/api/v1/fleet/compliance/defender?tenant_id={tenant_c}"), Some(&admin_cookie), None)
            .await;
        assert_eq!(sa_archived.status, 404);
        assert_eq!(world.platform_audit().await.len(), audit_before_sa, "404 on fleet must NOT write super_admin.view");

        // super_admin: valid fleet read returns active tenants A + B (4 devices), writes 1 super_admin.view,
        // and deduplicates the second read within the hour.
        let sa_fleet = get_matrix(world, "/api/v1/fleet/compliance/defender", &admin_cookie).await;
        assert_eq!(sa_fleet.totals.total_devices, 4);
        assert_eq!(sa_fleet.tenants.len(), 2);
        assert!(sa_fleet.devices.iter().any(|d| d.device_id == d_b1));
        assert_eq!(world.platform_audit().await.len(), audit_before_sa + 1);

        let _ = get_matrix(world, "/api/v1/fleet/compliance/defender", &admin_cookie).await;
        assert_eq!(world.platform_audit().await.len(), audit_before_sa + 1, "hourly dedup");

        // super_admin: archived tenant C IS readable on single-tenant endpoint for historical audit.
        let sa_c = get_matrix(world, &format!("/api/v1/tenants/{tenant_c}/compliance/defender"), &admin_cookie).await;
        assert_eq!(sa_c.totals.total_devices, 1);
        assert_eq!(sa_c.devices.len(), 1);

        // fleet_max_tenants cap: give auditor_a roles in 3 active tenants (> cap of 2) -> 409 conflict!
        let tenant_d = world.tenant(&admin_cookie, "Delta Ops").await;
        world.give(&tenant_b, &admin, &auditor_a, Role::Auditor).await;
        world.give(&tenant_d, &admin, &auditor_a, Role::Auditor).await;
        let capped = world.call("GET", "/api/v1/fleet/compliance/defender", Some(&auditor_cookie), None).await;
        assert_eq!(capped.status, 409, "exceeding fleet_max_tenants must return 409 conflict: {}", capped.text());

        owned.stop().await;
    });
}
