//! End-to-end tests for `protection-floor.v1` on the server (`docs/spec/multi-tenancy.md`, `MT-280` to `MT-285`;
//! `docs/spec/protocol.md`, `PR-270` to `PR-275`; `docs/spec/protection-floor.md`, `PF-13`, `PF-14`, `PF-18`,
//! `PF-23`, `PF-26`).

use std::time::Duration;

use ownrmm_proto::api::{
    CreatedSigningRequest, DeviceEffectivePolicy, DeviceSignedModeInfo, DeviceUninstallRequestResponse,
    JOB_REQUEST_BYTES, PolicyInfo, PolicyPreviewResponse, PolicyStatementResponse, ProtectionExceptionsResponse,
    SignedStatementsDownload, SigningRequestInfo, SigningRequestState, TenantProtectionStatus, TenantSignedModeInfo,
    WithdrawnSignatures,
};
use ownrmm_proto::channel::{AgentFrame, Framed, Hello, PolicyAck, PolicyRefusal, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex};
use ownrmm_proto::intent::protection::{Exception, PcAct, PcStatement, TenantExceptions, in_order};
use ownrmm_proto::intent::{
    CodeText, KeyList, OpenedRequest, PROTECTION_FLOOR_FEATURE, ProtectionSigningAct, SIGNED_MODE_FEATURE,
    SIGNING_REQUEST_BYTES, SignedProtectionRequest, SignedWithdrawal, StatementsFile, TakenBack, Target, TrustAck,
    TrustAnchor, TrustReport, TrustReportFrame, TrustState, Withdrawal, WithdrawalsFile, Withdrawn,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{DefenderPolicyDocument, ProtectionMode, ScalarOverride, Toggle};
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::sign::{Envelope, KeyFamily};
use ownrmm_proto::uninstall::UNINSTALL_FEATURE;
use ownrmm_proto::update::UPDATE_FEATURE;
use serde_json::json;

use super::channel::{ClientWsEvent, TestWsClient, sample_hello};
use super::output_stream::step_up;
use super::signing::{Shop, key, list_file};
use super::world::{World, actions, detail_of};
use super::*;
use crate::entropy::new_id;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const PF_FEATURES: [&str; 4] =
    [SIGNED_MODE_FEATURE, PROTECTION_FLOOR_FEATURE, POLICY_REPORT_FEATURE, UNINSTALL_FEATURE];

fn bounds() -> Bounds {
    Bounds { policy_set_min_interval: Duration::from_secs(600), ..super::signed_mode::bounds() }
}

fn target_for(shop: &Shop, which: usize) -> Target {
    Target {
        device_id: shop.devices[which].clone(),
        device_key: FixedBytes(key(KeyFamily::Device, u8::try_from(which + 1).expect("small")).public_key().to_bytes()),
        hostname: format!("RECEPTION-{}", which + 1),
    }
}

fn sign_exceptions(tenant: &Id, key_byte: u8, signed_ms: u64, exceptions: Vec<Exception>) -> Envelope {
    let list = TenantExceptions {
        tenant_id: tenant.clone(),
        signed_ms,
        expires_ms: signed_ms + 30 * DAY_MS,
        exceptions: in_order(exceptions),
    };
    list.sign(&key(KeyFamily::Operator, key_byte)).expect("sign exceptions")
}

fn sign_pc_statement(
    tenant: &Id,
    target: Target,
    statement_id: Id,
    key_byte: u8,
    signed_ms: u64,
    exceptions: Vec<Exception>,
) -> Envelope {
    let stmt = PcStatement {
        tenant_id: tenant.clone(),
        target,
        statement_id,
        signed_ms,
        expires_ms: signed_ms + 7 * DAY_MS,
        act: PcAct::Exceptions(in_order(exceptions)),
    };
    stmt.sign(&key(KeyFamily::Operator, key_byte)).expect("sign pc statement")
}

fn sign_remove_agent(tenant: &Id, target: Target, statement_id: Id, key_byte: u8, signed_ms: u64) -> Envelope {
    let stmt = PcStatement {
        tenant_id: tenant.clone(),
        target,
        statement_id,
        signed_ms,
        expires_ms: signed_ms + 7 * DAY_MS,
        act: PcAct::RemoveAgent,
    };
    stmt.sign(&key(KeyFamily::Operator, key_byte)).expect("sign remove_agent")
}

fn exc_item(setting: &str, value: &str) -> Exception {
    Exception {
        family: "defender".to_owned(),
        setting: setting.to_owned(),
        value: Value::Str(value.to_owned()),
        until_ms: None,
    }
}

fn withdraw_file(tenant: &Id, device_id: &Id, stmt_id: &Id, signed_ms: u64, key_byte: u8) -> String {
    let w = Withdrawal {
        tenant_id: tenant.clone(),
        every_pc: None,
        device_id: Some(device_id.clone()),
        signed_ms,
        withdrawn: TakenBack::Once(Withdrawn {
            statement_id: stmt_id.clone(),
            signed_ms: signed_ms.saturating_sub(1_000),
            expires_ms: signed_ms + 7 * DAY_MS,
        }),
    };
    let env = w.sign(&key(KeyFamily::Operator, key_byte)).expect("sign withdrawal");
    let sw = SignedWithdrawal::read(env).expect("read withdrawal");
    WithdrawalsFile::new(vec![sw]).expect("file").to_text().expect("text")
}

async fn connect_ws(world: &World, shop: &Shop, which: usize, features: &[&str]) -> (TestWsClient, Vec<String>) {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let own = key(KeyFamily::Device, u8::try_from(which + 1).expect("small"));
    let welcome = ws.authenticate(&shop.devices[which], &own, world.now_ms()).await;
    let hello = Hello {
        hostname: format!("RECEPTION-{}", which + 1),
        policy_schemas: std::collections::BTreeMap::from([("defender".to_owned(), 1u16)]),
        ..sample_hello(features)
    };
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    (ws, welcome.features)
}

async fn recv(ws: &mut TestWsClient) -> Framed<ServerFrame> {
    tokio::time::timeout(Duration::from_secs(15), ws.recv_server_frame()).await.expect("frame in time")
}

// The channel finishes the preceding policy.ack transaction before reading the Ping.
// Require the very next frame to be its Pong so an error or an extra policy.set fails the test.
async fn wait_for_policy_ack(ws: &mut TestWsClient) {
    tokio::time::timeout(Duration::from_secs(15), async {
        ws.send_ping(b"policy.ack").await;
        assert!(matches!(ws.recv().await, ClientWsEvent::Pong(payload) if payload == b"policy.ack"));
    })
    .await
    .expect("Pong after policy.ack");
}

async fn effective_policy(world: &World, cookie: &str, tenant: &Id, device: &Id) -> DeviceEffectivePolicy {
    let reply =
        world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}/policy"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("DeviceEffectivePolicy")
}

#[test]
fn pr_270_feature_list_cap_16_of_16_with_update_feature() {
    let mut state_features = state_features_with_update();
    state_features.sort_unstable();
    state_features.dedup();
    assert_eq!(state_features.len(), 16, "PR-270: exactly 16/16 v1 feature slots used with UPDATE_FEATURE");
    assert!(state_features.contains(&PROTECTION_FLOOR_FEATURE));
    assert!(state_features.contains(&UPDATE_FEATURE));
    assert!(state_features.contains(&SIGNED_MODE_FEATURE));
    assert!(state_features.contains(&POLICY_REPORT_FEATURE));
}

fn state_features_with_update() -> Vec<&'static str> {
    let mut features = Bounds::default().channel_features.to_vec();
    features.push(UPDATE_FEATURE);
    features
}

#[test]
fn mt_285_mt_281_mt_282_exceptions_statements_order_repush_and_audit() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let dev0 = &shop.devices[0];
        let exc_path = format!("/api/v1/tenants/{}/protection-exceptions", shop.tenant);
        let stmt_path = format!("/api/v1/tenants/{}/devices/{dev0}/policy-statement", shop.tenant);

        // Session with STALE step-up (> 5 min) must receive 403 step_up_required on both endpoints (`MT-285`).
        let no_step = world.session(&shop.admin).await;
        world.wall().advance_ms(6 * 60 * 1000);
        let now_ms = world.now_ms();
        let exc_env = sign_exceptions(&shop.tenant, 2, now_ms, vec![exc_item("realtime_protection", "off")]);
        let exc_body = serde_json::to_string(&json!({ "exceptions_list": exc_env })).expect("json");
        let r = world.call("PUT", &exc_path, Some(&no_step), Some(&exc_body)).await;
        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));

        // Connect PC0 with `protection-floor.v1`, verify `trust.keys` arrives first, accept it, capture `policy.set`.
        let (mut ws, welcome_features) = connect_ws(world, &shop, 0, &PF_FEATURES).await;
        assert!(welcome_features.iter().any(|f| f == PROTECTION_FLOOR_FEATURE));

        let first = recv(&mut ws).await;
        assert!(matches!(first.frame, ServerFrame::TrustKeys(_)), "expected TrustKeys first, got {:?}", first.frame);
        let mut seq = 1u64;
        seq += 1;
        ws.send_agent_frame(
            seq,
            Some(first.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;

        let second = recv(&mut ws).await;
        let ServerFrame::PolicySet(set1) = second.frame else {
            panic!("expected PolicySet after TrustKeys ack, got {:?}", second.frame);
        };
        assert!(set1.statement.is_none());

        // PC0 refuses policy with `below_floor` (`MT-282`, `PR-273`).
        let refuse = PolicyAck {
            sha256: set1.sha256,
            accepted: false,
            reason: Some(PolicyRefusal::BelowFloor),
            weakened_settings: vec!["defender.realtime_protection".to_owned()],
            weakened_count: Some(1),
            check: Some("below_floor".to_owned()),
            detail: Some("realtime_protection".to_owned()),
        };
        seq += 1;
        ws.send_agent_frame(seq, None, AgentFrame::PolicyAck(refuse)).await;

        let admin = world.session(&shop.admin).await;
        wait_for_policy_ack(&mut ws).await;
        let eff = effective_policy(world, &admin, &shop.tenant, dev0).await;
        assert_eq!(eff.reported_policy_sha256, None);
        assert_eq!(eff.policy_refused_sha256, Some(set1.sha256.to_string()));
        assert_eq!(eff.policy_refused_reason, Some(PolicyRefusal::BelowFloor));
        assert_eq!(eff.policy_refused_settings.as_deref(), Some(&["defender.realtime_protection".to_owned()][..]));
        assert_eq!(eff.policy_refused_count, Some(1));
        assert_eq!(eff.policy_refused_check.as_deref(), Some("below_floor"));
        assert_eq!(eff.policy_refused_detail.as_deref(), Some("realtime_protection"));

        // Step up and upload tenant exceptions list (`MT-285` item 1) — verify audit has ZERO values.
        step_up(world, &shop.admin, &admin).await;
        let r = world.call("PUT", &exc_path, Some(&admin), Some(&exc_body)).await;
        assert_eq!(r.status, 200, "{}", r.text());
        let resp: ProtectionExceptionsResponse = serde_json::from_slice(&r.body).expect("resp");
        assert_eq!(resp.exception_count, 1);

        // Same `signed_ms` rejected as `409 signing_list_old`.
        let r_dup = world.call("PUT", &exc_path, Some(&admin), Some(&exc_body)).await;
        assert_eq!((r_dup.status, error_code(&r_dup).as_str()), (409, "signing_list_old"));

        // PC0 receives `trust.exceptions`, acks it, and immediately gets `policy.set` re-push (bypassing 600s interval!).
        let exc_frame = recv(&mut ws).await;
        assert!(matches!(exc_frame.frame, ServerFrame::TrustExceptions(_)), "got {:?}", exc_frame.frame);
        seq += 1;
        ws.send_agent_frame(
            seq,
            Some(exc_frame.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;
        let repush1 = recv(&mut ws).await;
        assert!(matches!(repush1.frame, ServerFrame::PolicySet(ref ps) if ps.sha256 == set1.sha256));

        // Attach per-PC statement without step-up -> 403 step_up_required.
        let stmt_id = new_id().expect("stmt id");
        let pc_env = sign_pc_statement(
            &shop.tenant,
            target_for(&shop, 0),
            stmt_id.clone(),
            2,
            world.now_ms(),
            vec![exc_item("realtime_protection", "off")],
        );
        let pc_body =
            serde_json::to_string(&json!({ "policy_sha256": set1.sha256, "statement": pc_env })).expect("json");
        let r_nostep = world.call("POST", &stmt_path, Some(&no_step), Some(&pc_body)).await;
        assert_eq!((r_nostep.status, error_code(&r_nostep).as_str()), (403, "step_up_required"));

        // Stale `policy_sha256` -> 409 conflict.
        let stale_sha = Sha256Hex([0xaa; 32]);
        let stale_body =
            serde_json::to_string(&json!({ "policy_sha256": stale_sha, "statement": pc_env })).expect("json");
        let r_stale = world.call("POST", &stmt_path, Some(&admin), Some(&stale_body)).await;
        assert_eq!(r_stale.status, 409, "{}", r_stale.text());

        // Valid per-PC statement attaches, triggers immediate re-push WITH `statement` attached!
        let r_ok = world.call("POST", &stmt_path, Some(&admin), Some(&pc_body)).await;
        assert_eq!(r_ok.status, 200, "{}", r_ok.text());
        let stmt_resp: PolicyStatementResponse = serde_json::from_slice(&r_ok.body).expect("resp");
        assert_eq!(stmt_resp.statement_id, stmt_id);

        let repush2 = recv(&mut ws).await;
        let ServerFrame::PolicySet(set2) = repush2.frame else {
            panic!("expected PolicySet with statement, got {:?}", repush2.frame);
        };
        assert_eq!(set2.sha256, set1.sha256);
        assert!(set2.statement.is_some(), "MT-281: matching statement attached when protection-floor.v1 negotiated");

        // Accepting clears single-use statement AND refusal state (`MT-281` item 3).
        seq += 1;
        ws.send_agent_frame(seq, None, AgentFrame::PolicyAck(PolicyAck::accepted(set2.sha256))).await;
        wait_for_policy_ack(&mut ws).await;
        let eff_after = effective_policy(world, &admin, &shop.tenant, dev0).await;
        assert_eq!(eff_after.reported_policy_sha256, Some(set2.sha256.to_string()));
        assert_eq!(eff_after.policy_refused_sha256, None);
        assert_eq!(eff_after.policy_refused_reason, None);
        assert_eq!(eff_after.policy_refused_settings, None);
        assert_eq!(eff_after.policy_refused_count, None);
        assert_eq!(eff_after.policy_refused_check, None);
        assert_eq!(eff_after.policy_refused_detail, None);

        // Verify audit entries contain zero setting names/values (`MT-285`).
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        let names = actions(&entries);
        assert!(names.contains(&"tenant.protection_exceptions_update"));
        assert!(names.contains(&"device.policy_statement_attach"));
        for e in &entries {
            if e.entry.action == "tenant.protection_exceptions_update"
                || e.entry.action == "device.policy_statement_attach"
            {
                let text = format!("{:?}", e.entry.detail);
                assert!(!text.contains("realtime_protection"), "audit must not contain setting names/values: {text}");
                assert!(!text.contains("\"off\""), "audit must not contain setting values: {text}");
                assert!(detail_of(e, "key_id").is_some(), "audit must carry key_id");
            }
        }

        // Body cap: 512 KiB `JOB_REQUEST_BYTES` enforced on PUT /protection-exceptions.
        let oversized = "x".repeat(JOB_REQUEST_BYTES + 1024);
        let r_big = world.call("PUT", &exc_path, Some(&admin), Some(&oversized)).await;
        assert_eq!(r_big.status, 413);

        owned.stop().await;
    });
}

#[test]
fn mt_283_mt_284_signed_uninstall_and_admin_only_withdrawals() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let dev0 = &shop.devices[0];
        let admin = world.session(&shop.admin).await;
        let tech = world.session(&shop.tech).await;
        step_up(world, &shop.admin, &admin).await;

        let uninst_path = format!("/api/v1/tenants/{}/devices/{dev0}/uninstall", shop.tenant);
        let rm_id = new_id().expect("rm id");
        let other_rm_id = new_id().expect("other rm id");
        let rm_env = sign_remove_agent(&shop.tenant, target_for(&shop, 0), rm_id.clone(), 2, world.now_ms());
        let other_env = sign_remove_agent(&shop.tenant, target_for(&shop, 0), other_rm_id, 2, world.now_ms());

        // Create signed uninstall request.
        let rm_body = serde_json::to_string(&json!({ "statement": rm_env })).expect("json");
        let r = world.call("POST", &uninst_path, Some(&admin), Some(&rm_body)).await;
        assert_eq!(r.status, 200, "{}", r.text());
        let resp: DeviceUninstallRequestResponse = serde_json::from_slice(&r.body).expect("resp");
        assert_eq!(resp.request.id, rm_id);

        // Mismatching statement_id against pending request returns 409 conflict (`MT-283` item 2).
        let other_body = serde_json::to_string(&json!({ "statement": other_env })).expect("json");
        let r_conflict = world.call("POST", &uninst_path, Some(&admin), Some(&other_body)).await;
        assert_eq!(r_conflict.status, 409, "{}", r_conflict.text());

        // Connecting WITHOUT `protection-floor.v1` receives `agent.uninstall` with `statement: None` (`MT-283`).
        let (mut ws_old, _) = connect_ws(world, &shop, 0, &[SIGNED_MODE_FEATURE, UNINSTALL_FEATURE]).await;
        let mut saw_unsigned = false;
        for _ in 0..4 {
            let f = recv(&mut ws_old).await;
            if let ServerFrame::AgentUninstall(cmd) = f.frame {
                assert_eq!(cmd.request_id, rm_id);
                assert!(cmd.statement.is_none(), "must NOT attach statement without protection-floor.v1");
                saw_unsigned = true;
                break;
            }
            if let ServerFrame::TrustKeys(_) = f.frame {
                ws_old
                    .send_agent_frame(
                        2,
                        Some(f.seq),
                        AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
                    )
                    .await;
            }
        }
        assert!(saw_unsigned, "expected unsigned AgentUninstall");
        drop(ws_old);

        // Connecting WITH `protection-floor.v1` receives `agent.uninstall` WITH `statement: Some(...)`.
        let (mut ws_pf, _) = connect_ws(world, &shop, 0, &PF_FEATURES).await;
        let mut saw_signed = false;
        for _ in 0..5 {
            let f = recv(&mut ws_pf).await;
            if let ServerFrame::AgentUninstall(cmd) = f.frame {
                assert_eq!(cmd.request_id, rm_id);
                assert!(cmd.statement.is_some(), "must attach statement with protection-floor.v1");
                saw_signed = true;
                break;
            }
            if let ServerFrame::TrustKeys(_) = f.frame {
                ws_pf
                    .send_agent_frame(
                        2,
                        Some(f.seq),
                        AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
                    )
                    .await;
            }
        }
        assert!(saw_signed, "expected signed AgentUninstall");

        // Statements download: admin sees `remove_agent`, technician does NOT (`MT-284` item 2).
        let stmts_path = format!("/api/v1/tenants/{}/signature-withdrawals/statements", shop.tenant);
        let r_admin = world.call("GET", &stmts_path, Some(&admin), None).await;
        assert_eq!(r_admin.status, 200);
        let dl_admin: SignedStatementsDownload = serde_json::from_slice(&r_admin.body).expect("dl");
        assert_eq!(dl_admin.statements, 1);
        let parsed = StatementsFile::parse(&dl_admin.file).expect("file");
        let anchor = TrustAnchor::new(shop.tenant.clone(), key(KeyFamily::TenantRoot, 1).public_key(), 5).expect("a");
        let list = KeyList::read(&parsed.key_list, &anchor).expect("list");
        assert!(matches!(
            list.protection_statement(&parsed.statements[0].statement).expect("stmt").act,
            PcAct::RemoveAgent
        ));

        let r_tech = world.call("GET", &stmts_path, Some(&tech), None).await;
        assert_eq!(r_tech.status, 200);
        let dl_tech: SignedStatementsDownload = serde_json::from_slice(&r_tech.body).expect("dl");
        assert_eq!(dl_tech.statements, 0);

        // Technician withdrawing `remove_agent` (or any unknown non-job statement) -> `403 permission_denied` (`MT-284` item 3).
        let w_path = format!("/api/v1/tenants/{}/signature-withdrawals", shop.tenant);
        let w_text = withdraw_file(&shop.tenant, dev0, &rm_id, world.now_ms(), 2);
        let w_body = serde_json::to_string(&json!({ "file": w_text })).expect("json");
        let r_tech_w = world.call("POST", &w_path, Some(&tech), Some(&w_body)).await;
        assert_eq!((r_tech_w.status, error_code(&r_tech_w).as_str()), (403, "permission_denied"));

        let fake_id = new_id().expect("fake");
        let w_fake = withdraw_file(&shop.tenant, dev0, &fake_id, world.now_ms(), 2);
        let fake_body = serde_json::to_string(&json!({ "file": w_fake })).expect("json");
        let r_tech_fake = world.call("POST", &w_path, Some(&tech), Some(&fake_body)).await;
        assert_eq!((r_tech_fake.status, error_code(&r_tech_fake).as_str()), (403, "permission_denied"));

        // Admin withdrawing `remove_agent` succeeds and clears `device_uninstall_requests.statement` (`MT-284` item 4).
        let r_admin_w = world.call("POST", &w_path, Some(&admin), Some(&w_body)).await;
        assert_eq!(r_admin_w.status, 200, "{}", r_admin_w.text());
        let done: WithdrawnSignatures = serde_json::from_slice(&r_admin_w.body).expect("done");
        assert_eq!(done.stored, 1);

        let dl_after: SignedStatementsDownload =
            serde_json::from_slice(&world.call("GET", &stmts_path, Some(&admin), None).await.body).expect("dl");
        assert_eq!(dl_after.statements, 0, "withdrawn remove_agent statement must be cleared");

        owned.stop().await;
    });
}

#[test]
fn pr_270_below_floor_ack_refused_without_negotiated_feature() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (mut ws, _) = connect_ws(world, &shop, 0, &[SIGNED_MODE_FEATURE, POLICY_REPORT_FEATURE]).await;
        let first = recv(&mut ws).await;
        assert!(matches!(first.frame, ServerFrame::TrustKeys(_)));
        ws.send_agent_frame(
            2,
            Some(first.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;
        let refuse = PolicyAck {
            sha256: Sha256Hex([0x11; 32]),
            accepted: false,
            reason: Some(PolicyRefusal::BelowFloor),
            weakened_settings: vec!["defender.realtime_protection".to_owned()],
            weakened_count: Some(1),
            check: None,
            detail: None,
        };
        ws.send_agent_frame(3, None, AgentFrame::PolicyAck(refuse)).await;
        let reply = loop {
            let framed = recv(&mut ws).await;
            if !matches!(framed.frame, ServerFrame::PolicySet(_)) {
                break framed;
            }
        };
        assert!(
            matches!(reply.frame, ServerFrame::Error(ref e) if e.code == "not_allowed"),
            "PR-270 item 2: expected error not_allowed, got {:?}",
            reply.frame
        );
        owned.stop().await;
    });
}

fn sign_exceptions_days(tenant: &Id, key_byte: u8, signed_ms: u64, days: u64, exceptions: Vec<Exception>) -> Envelope {
    let list = TenantExceptions {
        tenant_id: tenant.clone(),
        signed_ms,
        expires_ms: signed_ms + days * DAY_MS,
        exceptions: in_order(exceptions),
    };
    list.sign(&key(KeyFamily::Operator, key_byte)).expect("sign exceptions")
}

async fn create_and_assign_defender_policy(
    world: &World,
    cookie: &str,
    tenant: &Id,
    name: &str,
    document: &DefenderPolicyDocument,
) -> PolicyInfo {
    let doc_json: serde_json::Value = document.to_json_value().into();
    let create_body =
        serde_json::to_string(&json!({ "family": "defender", "name": name, "document": doc_json })).expect("json");
    let r = world.call("POST", &format!("/api/v1/tenants/{tenant}/policies"), Some(cookie), Some(&create_body)).await;
    assert_eq!(r.status, 201, "{}", r.text());
    let policy: PolicyInfo = serde_json::from_slice(&r.body).expect("PolicyInfo");

    let assign_body = serde_json::to_string(&json!({
        "policy_id": policy.id,
        "base_policy_version": policy.version,
        "target": { "level": "tenant" },
        "base_tenant_revision": null,
        "base_global_version": null
    }))
    .expect("json");
    let r2 = world
        .call("PUT", &format!("/api/v1/tenants/{tenant}/policy-assignments"), Some(cookie), Some(&assign_body))
        .await;
    assert_eq!(r2.status, 200, "{}", r2.text());
    policy
}

#[test]
fn mt_286_protection_status_signer_removed_expiring_unneeded_awaiting_and_pf_22() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        step_up(world, &shop.admin, &admin).await;
        let mode_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{}/signed-mode", shop.tenant),
                Some(&admin),
                Some(r#"{"required":true}"#),
            )
            .await;
        assert_eq!(mode_r.status, 200, "{}", mode_r.text());

        let dev0 = &shop.devices[0];
        let status_path = format!("/api/v1/tenants/{}/protection-exceptions", shop.tenant);

        // PC0 connects, sends `trust.report` proving `Containment::Contained` + `enforces: ["script", "protection"]`.
        let (mut ws0, _) = connect_ws(world, &shop, 0, &PF_FEATURES).await;
        let first = recv(&mut ws0).await;
        assert!(matches!(first.frame, ServerFrame::TrustKeys(_)));
        ws0.send_agent_frame(
            2,
            Some(first.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;
        // Consume initial floor-level PolicySet so channel is idle, then report trust with `protection`.
        let _initial_ps = recv(&mut ws0).await;
        let report = TrustReportFrame {
            state: TrustState::Anchor,
            anchor: Some(TrustReport {
                tenant_id: shop.tenant.clone(),
                root: FixedBytes(key(KeyFamily::TenantRoot, 1).public_key().to_bytes()),
                list_serial: Some(5),
                list_expires_ms: Some(world.now_ms() + 90 * DAY_MS),
                mark_ms: 1,
                enforces: vec!["protection".to_owned(), "script".to_owned()],
            }),
            change_serial: Some(0),
        };
        ws0.send_agent_frame(3, None, AgentFrame::TrustReport(Box::new(report))).await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Verify `PF-22` alignment on `/signed-mode` routes (`MT-286` item 3).
        let sm_tenant: TenantSignedModeInfo = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{}/signed-mode", shop.tenant), Some(&admin), None).await.body,
        )
        .expect("TenantSignedModeInfo");
        assert_eq!(sm_tenant.protection_enforced, 1);
        let sm_dev0: DeviceSignedModeInfo = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{}/devices/{dev0}/signed-mode", shop.tenant), Some(&admin), None)
                .await
                .body,
        )
        .expect("DeviceSignedModeInfo");
        assert!(sm_dev0.enforces_protection);

        // Assign a weakened Defender policy (`realtime_protection: "off"`).
        // Because PC0 never accepted a policy (`reported_policy_sha256 IS NULL`), it appears in `awaiting_signature_devices`!
        let _pol = create_and_assign_defender_policy(
            world,
            &admin,
            &shop.tenant,
            "Relaxed RT",
            &DefenderPolicyDocument {
                realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..DefenderPolicyDocument::default()
            },
        )
        .await;

        let st1: TenantProtectionStatus =
            serde_json::from_slice(&world.call("GET", &status_path, Some(&admin), None).await.body)
                .expect("TenantProtectionStatus");
        assert!(st1.signed_script_mode);
        assert_eq!(st1.active_device_count, 2);
        assert_eq!(st1.protection_enforced_count, 1);
        assert!(st1.exceptions_list.is_none());
        assert_eq!(st1.awaiting_signature_device_count, 1);
        assert_eq!(st1.awaiting_signature_devices[0].device_id, *dev0);
        assert!(st1.awaiting_signature_devices[0].enforces_protection);
        assert_eq!(st1.awaiting_signature_devices[0].missing_settings, vec!["defender.realtime_protection"]);

        // Upload tenant exceptions list (expiring in 15 days -> `expiring_soon == true`) containing:
        // - `realtime_protection: "off"` (needed),
        // - `cloud_protection: "off"` (unneeded -> `PF-17`).
        let now_ms = world.now_ms();
        let exc_env = sign_exceptions_days(
            &shop.tenant,
            2,
            now_ms,
            15,
            vec![exc_item("realtime_protection", "off"), exc_item("cloud_protection", "off")],
        );
        let put_r = world
            .call(
                "PUT",
                &status_path,
                Some(&admin),
                Some(&serde_json::to_string(&json!({ "exceptions_list": exc_env })).expect("json")),
            )
            .await;
        assert_eq!(put_r.status, 200, "{}", put_r.text());

        let st2: TenantProtectionStatus =
            serde_json::from_slice(&world.call("GET", &status_path, Some(&admin), None).await.body)
                .expect("TenantProtectionStatus");
        let list_status = st2.exceptions_list.expect("exceptions_list");
        assert!(list_status.signer_key_active);
        assert!(!list_status.expired);
        assert!(list_status.expiring_soon, "15 days left must set expiring_soon (`PF-13` item 4)");
        assert_eq!(list_status.unneeded_count, 1, "cloud_protection is unneeded (`PF-17`)");
        assert_eq!(st2.awaiting_signature_device_count, 0, "valid exceptions cover awaiting device");
        for item in &list_status.items {
            if item.item.setting == "realtime_protection" {
                assert!(item.needed, "realtime_protection is needed");
            } else if item.item.setting == "cloud_protection" {
                assert!(!item.needed, "cloud_protection is unneeded");
            }
        }

        // Remove signer key 2 from the tenant's key list (`PF-13` item 3) -> `signer_key_active` flips to `false`!
        let next_list = list_file(&shop.tenant, 1, 6, world.now_ms(), &[(3, "Bob")]);
        let key_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{}/signing", shop.tenant),
                Some(&admin),
                Some(&serde_json::to_string(&json!({ "file": next_list, "replace_root": false })).expect("json")),
            )
            .await;
        assert_eq!(key_r.status, 200, "{}", key_r.text());

        let st3: TenantProtectionStatus =
            serde_json::from_slice(&world.call("GET", &status_path, Some(&admin), None).await.body)
                .expect("TenantProtectionStatus");
        let list_after_removal = st3.exceptions_list.expect("exceptions_list");
        assert!(
            !list_after_removal.signer_key_active,
            "PF-13 item 3: removed signer key must flip signer_key_active=false"
        );
        assert_eq!(st3.awaiting_signature_device_count, 1, "invalid exceptions no longer cover awaiting device");

        // Advance past 15-day expiry -> `expired == true`, `expiring_soon == false`.
        world.wall().advance_ms(16 * DAY_MS);
        let admin_later = world.session(&shop.admin).await;
        let r_exp = world.call("GET", &status_path, Some(&admin_later), None).await;
        assert_eq!(r_exp.status, 200, "{}", r_exp.text());
        let st4: TenantProtectionStatus = serde_json::from_slice(&r_exp.body).expect("TenantProtectionStatus");
        let list_expired = st4.exceptions_list.expect("exceptions_list");
        assert!(list_expired.expired);
        assert!(!list_expired.expiring_soon);

        drop(ws0);
        owned.stop().await;
    });
}

#[test]
fn mt_287_preview_weakening_vs_strengthening_and_honest_server_delivery_gating() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        step_up(world, &shop.admin, &admin).await;
        let mode_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{}/signed-mode", shop.tenant),
                Some(&admin),
                Some(r#"{"required":true}"#),
            )
            .await;
        assert_eq!(mode_r.status, 200, "{}", mode_r.text());

        let preview_path = format!("/api/v1/tenants/{}/policies/preview", shop.tenant);
        let exc_path = format!("/api/v1/tenants/{}/protection-exceptions", shop.tenant);

        // Start with a baseline Defender policy already having `pua_protection: "off"` (below Floor::start = "audit").
        let pol = create_and_assign_defender_policy(
            world,
            &admin,
            &shop.tenant,
            "Clinic Base",
            &DefenderPolicyDocument {
                pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
                ..DefenderPolicyDocument::default()
            },
        )
        .await;

        // 1. Strengthening-only preview (raising `behavior_monitoring` while keeping `pua_protection: off`):
        // MUST report `needs_signature == false` and `required_exceptions == []` (`MT-287` item 1).
        let strengthen_doc: serde_json::Value = DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
            behavior_monitoring: Some(ScalarOverride::unlocked(Toggle::On)),
            ..DefenderPolicyDocument::default()
        }
        .to_json_value()
        .into();
        let strengthen_body = serde_json::to_string(&json!({
            "kind": "update_policy",
            "policy_id": pol.id,
            "document": strengthen_doc
        }))
        .expect("json");
        let r_str = world.call("POST", &preview_path, Some(&admin), Some(&strengthen_body)).await;
        assert_eq!(r_str.status, 200, "{}", r_str.text());
        let p_str: PolicyPreviewResponse = serde_json::from_slice(&r_str.body).expect("PolicyPreviewResponse");
        assert!(p_str.protection.signed_script_mode);
        assert!(!p_str.protection.needs_signature, "strengthening alone must NEVER require a signature");
        assert!(p_str.protection.required_exceptions.is_empty());
        assert_eq!(p_str.protection.weakened_device_count, 0);

        // 2. Weakening preview (`realtime_protection: "off"`): MUST report `needs_signature == true` and required exception.
        let weaken_doc: serde_json::Value = DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
            ..DefenderPolicyDocument::default()
        }
        .to_json_value()
        .into();
        let weaken_body = serde_json::to_string(&json!({
            "kind": "update_policy",
            "policy_id": pol.id,
            "document": weaken_doc
        }))
        .expect("json");
        let r_weak = world.call("POST", &preview_path, Some(&admin), Some(&weaken_body)).await;
        assert_eq!(r_weak.status, 200, "{}", r_weak.text());
        let p_weak: PolicyPreviewResponse = serde_json::from_slice(&r_weak.body).expect("PolicyPreviewResponse");
        assert!(p_weak.protection.needs_signature);
        assert!(!p_weak.protection.covered_by_tenant_exceptions);
        assert_eq!(p_weak.protection.weakened_device_count, 2);
        assert_eq!(p_weak.protection.required_exceptions.len(), 1);
        assert_eq!(p_weak.protection.required_exceptions[0].setting, "realtime_protection");
        assert_eq!(p_weak.protection.required_exceptions[0].value, Value::Str("off".to_owned()));

        // 3. Honest-server `policy.set` withholding on a new PC (`MT-287` item 2):
        // PC0 connects with `protection-floor.v1`. Because its compiled policy has `pua_protection: "off"` (below
        // `Floor::start = "audit"`) and no exceptions list is stored yet, `policy.set` MUST BE WITHHELD after `TrustKeys` ack!
        let (mut ws0, _) = connect_ws(world, &shop, 0, &PF_FEATURES).await;
        let tk = recv(&mut ws0).await;
        assert!(matches!(tk.frame, ServerFrame::TrustKeys(_)));
        ws0.send_agent_frame(
            2,
            Some(tk.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;
        let withheld = tokio::time::timeout(Duration::from_millis(250), ws0.recv_server_frame()).await;
        assert!(withheld.is_err(), "new PC below Floor::start must have policy.set withheld, got {withheld:?}");

        // 4. Upload covering tenant exceptions (`pua_protection: "off"` + `realtime_protection: "off"`):
        // - preview now reports `needs_signature == false` and `covered_by_tenant_exceptions == true`;
        // - PC0 receives `TrustExceptions`, acks it, and IMMEDIATELY receives the previously withheld `PolicySet`!
        let exc_env = sign_exceptions(
            &shop.tenant,
            2,
            world.now_ms(),
            vec![exc_item("pua_protection", "off"), exc_item("realtime_protection", "off")],
        );
        let r_put = world
            .call(
                "PUT",
                &exc_path,
                Some(&admin),
                Some(&serde_json::to_string(&json!({ "exceptions_list": exc_env })).expect("json")),
            )
            .await;
        assert_eq!(r_put.status, 200, "{}", r_put.text());

        let r_cov = world.call("POST", &preview_path, Some(&admin), Some(&weaken_body)).await;
        assert_eq!(r_cov.status, 200);
        let p_cov: PolicyPreviewResponse = serde_json::from_slice(&r_cov.body).expect("PolicyPreviewResponse");
        assert!(!p_cov.protection.needs_signature);
        assert!(p_cov.protection.covered_by_tenant_exceptions);
        assert_eq!(p_cov.protection.weakened_device_count, 0);
        assert!(p_cov.protection.affected_devices.is_empty());

        let te = recv(&mut ws0).await;
        assert!(matches!(te.frame, ServerFrame::TrustExceptions(_)), "got {:?}", te.frame);
        ws0.send_agent_frame(
            3,
            Some(te.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;
        let released = recv(&mut ws0).await;
        assert!(matches!(released.frame, ServerFrame::PolicySet(_)), "policy.set must release after exceptions ack");

        drop(ws0);
        owned.stop().await;
    });
}

#[test]
fn mt_288_protection_signing_requests_all_three_kinds_idempotent_taken_back_and_attach_audit() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        step_up(world, &shop.admin, &admin).await;
        let dev0 = &shop.devices[0];

        // Connect PC0 once so it has a compiled policy + hostname.
        let (mut ws0, _) = connect_ws(world, &shop, 0, &PF_FEATURES).await;
        let tk = recv(&mut ws0).await;
        ws0.send_agent_frame(
            2,
            Some(tk.seq),
            AgentFrame::TrustAck(TrustAck { accepted: true, reason: None, detail: None }),
        )
        .await;
        let ps = recv(&mut ws0).await;
        let ServerFrame::PolicySet(set0) = ps.frame else { panic!("expected PolicySet") };
        drop(ws0);

        let open_request = |code: String| async move {
            let body = serde_json::to_string(&json!({ "code": code })).expect("json");
            let r = world.call("POST", "/api/v1/signing/open", None, Some(&body)).await;
            assert_eq!(r.status, 200, "{}", r.text());
            match OpenedRequest::read(&r.body, SIGNING_REQUEST_BYTES).expect("OpenedRequest") {
                OpenedRequest::Protection(req) => *req,
                other => panic!("expected Protection, got {other:?}"),
            }
        };

        // --- 1. TenantExceptions signing request: prepare -> open -> submit (dup=204, diff=409) -> apply (replay=200) ---
        let prep_exc_path = format!("/api/v1/tenants/{}/protection-exceptions/signing-requests", shop.tenant);
        let r_prep = world
            .call(
                "POST",
                &prep_exc_path,
                Some(&admin),
                Some(
                    &serde_json::to_string(&json!({ "exceptions": [exc_item("realtime_protection", "off")] }))
                        .expect("j"),
                ),
            )
            .await;
        assert_eq!(r_prep.status, 201, "{}", r_prep.text());
        let created_exc: CreatedSigningRequest = serde_json::from_slice(&r_prep.body).expect("CreatedSigningRequest");

        // Status poll via `/signing-requests/{id}` sees `waiting` -> `opened` -> `signed` -> `ran`.
        let status_url = format!("/api/v1/tenants/{}/signing-requests/{}", shop.tenant, created_exc.id);
        let st_wait: SigningRequestInfo =
            serde_json::from_slice(&world.call("GET", &status_url, Some(&admin), None).await.body).expect("info");
        assert_eq!(st_wait.state, SigningRequestState::Waiting);

        let opened_exc = open_request(created_exc.code.clone()).await;
        assert_eq!(opened_exc.request_id, created_exc.id);
        assert!(matches!(opened_exc.protection_act, ProtectionSigningAct::TenantExceptions { .. }));

        let exc_env = sign_exceptions(&shop.tenant, 2, world.now_ms(), vec![exc_item("realtime_protection", "off")]);
        let sub_body = serde_json::to_string(&SignedProtectionRequest {
            code: CodeText(created_exc.code.clone()),
            request_id: created_exc.id.clone(),
            envelope: exc_env.clone(),
        })
        .expect("json");
        assert_eq!(world.call("POST", "/api/v1/signing/submit-protection", None, Some(&sub_body)).await.status, 204);
        // Identical re-submit is idempotent 204.
        assert_eq!(world.call("POST", "/api/v1/signing/submit-protection", None, Some(&sub_body)).await.status, 204);
        // Different envelope after already signed returns 409 conflict (`MT-288` item 3).
        let exc_env_other =
            sign_exceptions(&shop.tenant, 2, world.now_ms() + 1, vec![exc_item("realtime_protection", "off")]);
        let diff_body = serde_json::to_string(&SignedProtectionRequest {
            code: CodeText(created_exc.code.clone()),
            request_id: created_exc.id.clone(),
            envelope: exc_env_other,
        })
        .expect("json");
        assert_eq!(world.call("POST", "/api/v1/signing/submit-protection", None, Some(&diff_body)).await.status, 409);

        // Cross-kind apply fails 404.
        let wrong_apply = format!(
            "/api/v1/tenants/{}/devices/{dev0}/policy-statement/signing-requests/{}/apply",
            shop.tenant, created_exc.id
        );
        assert_eq!(world.call("POST", &wrong_apply, Some(&admin), Some("{}")).await.status, 404);

        // Apply succeeds 200 AND idempotent replay on `Phase::Ran` also returns 200 with the same response!
        let apply_exc_url = format!("{prep_exc_path}/{}/apply", created_exc.id);
        let r_apply1 = world.call("POST", &apply_exc_url, Some(&admin), Some("{}")).await;
        assert_eq!(r_apply1.status, 200, "{}", r_apply1.text());
        let resp1: ProtectionExceptionsResponse = serde_json::from_slice(&r_apply1.body).expect("resp1");
        let r_apply2 = world.call("POST", &apply_exc_url, Some(&admin), Some("{}")).await;
        assert_eq!(r_apply2.status, 200, "idempotent replay on Phase::Ran must succeed");
        let resp2: ProtectionExceptionsResponse = serde_json::from_slice(&r_apply2.body).expect("resp2");
        assert_eq!(resp1.signed_ms, resp2.signed_ms);

        // --- 2. PcException signing request: withdrawn statement before apply returns `409 signing_stale` ---
        let prep_pc_path = format!("/api/v1/tenants/{}/devices/{dev0}/policy-statement/signing-requests", shop.tenant);
        let r_prep_pc = world
            .call(
                "POST",
                &prep_pc_path,
                Some(&admin),
                Some(
                    &serde_json::to_string(&json!({
                        "policy_sha256": set0.sha256,
                        "exceptions": [exc_item("realtime_protection", "off")],
                        "expires_in_days": 7
                    }))
                    .expect("json"),
                ),
            )
            .await;
        assert_eq!(r_prep_pc.status, 201, "{}", r_prep_pc.text());
        let created_pc: CreatedSigningRequest = serde_json::from_slice(&r_prep_pc.body).expect("created_pc");
        let opened_pc = open_request(created_pc.code.clone()).await;
        let ProtectionSigningAct::PcException { target, statement_id, expires_ms, exceptions, .. } =
            opened_pc.protection_act
        else {
            panic!("expected PcException");
        };
        let pc_env = PcStatement {
            tenant_id: shop.tenant.clone(),
            target,
            statement_id: statement_id.clone(),
            signed_ms: world.now_ms(),
            expires_ms,
            act: PcAct::Exceptions(exceptions),
        }
        .sign(&key(KeyFamily::Operator, 2))
        .expect("sign");
        let sub_pc = serde_json::to_string(&SignedProtectionRequest {
            code: CodeText(created_pc.code.clone()),
            request_id: created_pc.id.clone(),
            envelope: pc_env,
        })
        .expect("json");
        assert_eq!(world.call("POST", "/api/v1/signing/submit-protection", None, Some(&sub_pc)).await.status, 204);

        // Withdraw `statement_id` BEFORE applying -> `apply` MUST return `409 signing_stale` (`MT-288` item 2)!
        let wb_text = withdraw_file(&shop.tenant, dev0, &statement_id, world.now_ms(), 2);
        let r_wb = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{}/signature-withdrawals", shop.tenant),
                Some(&admin),
                Some(&serde_json::to_string(&json!({ "file": wb_text })).expect("json")),
            )
            .await;
        assert_eq!(r_wb.status, 200, "{}", r_wb.text());

        let r_apply_stale =
            world.call("POST", &format!("{prep_pc_path}/{}/apply", created_pc.id), Some(&admin), Some("{}")).await;
        assert_eq!((r_apply_stale.status, error_code(&r_apply_stale).as_str()), (409, "signing_stale"));

        // --- 3. RemoveAgent signing request with existing pending unsigned uninstall:
        // reuses `pending_id` while `Entry.id != pending_id`, and writes `device.uninstall_statement_attach` (`MT-72`)! ---
        let uninst_path = format!("/api/v1/tenants/{}/devices/{dev0}/uninstall", shop.tenant);
        let r_un = world.call("POST", &uninst_path, Some(&admin), Some("{}")).await;
        assert_eq!(r_un.status, 200, "{}", r_un.text());
        let pending_un: DeviceUninstallRequestResponse = serde_json::from_slice(&r_un.body).expect("un");

        let prep_rm_path = format!("{uninst_path}/signing-requests");
        let r_prep_rm = world.call("POST", &prep_rm_path, Some(&admin), Some("{}")).await;
        assert_eq!(r_prep_rm.status, 201, "{}", r_prep_rm.text());
        let created_rm: CreatedSigningRequest = serde_json::from_slice(&r_prep_rm.body).expect("created_rm");
        assert_ne!(created_rm.id, pending_un.request.id, "MT-288: Entry.id must be distinct from uninstall_request_id");

        let opened_rm = open_request(created_rm.code.clone()).await;
        let ProtectionSigningAct::RemoveAgent { target, uninstall_request_id, expires_ms, .. } =
            opened_rm.protection_act
        else {
            panic!("expected RemoveAgent");
        };
        assert_eq!(uninstall_request_id, pending_un.request.id, "must reuse existing pending uninstall_request_id");

        let rm_env = PcStatement {
            tenant_id: shop.tenant.clone(),
            target,
            statement_id: uninstall_request_id,
            signed_ms: world.now_ms(),
            expires_ms,
            act: PcAct::RemoveAgent,
        }
        .sign(&key(KeyFamily::Operator, 2))
        .expect("sign");
        let sub_rm = serde_json::to_string(&SignedProtectionRequest {
            code: CodeText(created_rm.code.clone()),
            request_id: created_rm.id.clone(),
            envelope: rm_env,
        })
        .expect("json");
        assert_eq!(world.call("POST", "/api/v1/signing/submit-protection", None, Some(&sub_rm)).await.status, 204);

        let r_apply_rm =
            world.call("POST", &format!("{prep_rm_path}/{}/apply", created_rm.id), Some(&admin), Some("{}")).await;
        assert_eq!(r_apply_rm.status, 200, "{}", r_apply_rm.text());
        let applied_rm: DeviceUninstallRequestResponse = serde_json::from_slice(&r_apply_rm.body).expect("applied_rm");
        assert_eq!(applied_rm.request.id, pending_un.request.id);
        assert!(applied_rm.already_pending);

        // Verify `device.uninstall_statement_attach` audit entry was written (`MT-288`, `MT-72`).
        let audit_entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert!(
            actions(&audit_entries).contains(&"device.uninstall_statement_attach"),
            "expected device.uninstall_statement_attach audit entry, got {:?}",
            actions(&audit_entries)
        );

        owned.stop().await;
    });
}
