//! End-to-end tests for `protection-floor.v1` on the server (`docs/spec/multi-tenancy.md`, `MT-280` to `MT-285`;
//! `docs/spec/protocol.md`, `PR-270` to `PR-275`; `docs/spec/protection-floor.md`, `PF-13`, `PF-14`, `PF-18`,
//! `PF-23`, `PF-26`).

use std::time::Duration;

use ownrmm_proto::api::{
    DeviceEffectivePolicy, DeviceUninstallRequestResponse, JOB_REQUEST_BYTES, PolicyStatementResponse,
    ProtectionExceptionsResponse, SignedStatementsDownload, WithdrawnSignatures,
};
use ownrmm_proto::channel::{AgentFrame, Framed, Hello, PolicyAck, PolicyRefusal, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex};
use ownrmm_proto::intent::protection::{Exception, PcAct, PcStatement, TenantExceptions, in_order};
use ownrmm_proto::intent::{
    KeyList, PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE, SignedWithdrawal, StatementsFile, TakenBack, Target,
    TrustAck, TrustAnchor, Withdrawal, WithdrawalsFile, Withdrawn,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::sign::{Envelope, KeyFamily};
use ownrmm_proto::uninstall::UNINSTALL_FEATURE;
use ownrmm_proto::update::UPDATE_FEATURE;
use serde_json::json;

use super::channel::{TestWsClient, sample_hello};
use super::output_stream::step_up;
use super::signing::{Shop, key};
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
        tokio::time::sleep(Duration::from_millis(50)).await;
        let eff = effective_policy(world, &admin, &shop.tenant, dev0).await;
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
        tokio::time::sleep(Duration::from_millis(50)).await;
        let eff_after = effective_policy(world, &admin, &shop.tenant, dev0).await;
        assert_eq!(eff_after.policy_refused_reason, None);
        assert_eq!(eff_after.policy_refused_settings, None);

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
