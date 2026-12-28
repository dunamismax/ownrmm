//! Real-socket end-to-end integration tests for `P2.5g` (`MT-41`, `MT-55`, `MT-62`, `MT-63`, `MT-86`,
//! `MT-96`, `MT-121` to `MT-123`; `PR-92` to `PR-96`, `PR-144`; `TM-20`, `TM-23`, `TM-24`, `TM-56`; `DF-61`).
//!
//! Proves:
//! 1. Global policy changes (tightening without step-up, weakening requiring `super_admin` step-up + platform
//!    audit chain entry) trigger cross-tenant recompilation across two active tenants (skipping archived
//!    tenants) and deliver each affected hash to its live device.
//! 2. Built-in defaults upgrades (`DefenderBuiltins` v1 -> v2) advance `platform_state.builtin_policy_version`
//!    monotonically at startup, sweep across two tenants preserving `DF-61` `builtin` floor provenance, update
//!    weakening judgement to v2, and fail closed (`CandidateNotReady` / `503 unavailable` / keep channel open)
//!    on a downgraded v1 binary.
//! 3. Stopping and resuming a cross-tenant recompile sweep across two tenants (both via batch-level stop +
//!    server restart and via crashed-lease expiry) while local policies are edited concurrently converges every
//!    device to its exact combined final hash with no stale version ever winning.
//! 4. Cross-tenant `MT-55`/`PR-92` overflow preserves the device's existing compiled policy, upserts one
//!    deduplicated high-severity `policy_compile_limit` alert (with zero exclusion values leaked), resists
//!    false resolution from a crafted `policy_schemas = {}` `hello`, keeps the agent channel open on `hello`
//!    overflow, and resolves the alert on tenant recovery.
//! 5. A device whose row was held during a pass gets the policy soon after, not a minute later (`MT-122.7`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::{Role, TenantScope};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_proto::api::{DeviceEffectivePolicy, GlobalPolicyUpdateResponse, PolicyInfo, PolicyUpdateResponse};
use ownrmm_proto::channel::{AgentFrame, PolicyAck, PolicySet, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::policy::{
    CompiledFamily, CompiledPolicyDocument, DEFENDER_FAMILY, PolicyLevel, PolicyValue, ProtectionMode,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json;
use tokio::sync::Notify;

use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions};
use super::*;
use crate::serve::{StartError, start_candidate_with_builtins};

fn error_code(reply: &Reply) -> String {
    serde_json::from_slice::<serde_json::Value>(&reply.body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn defender_hello(schemas: BTreeMap<String, u16>, policy_sha256: Option<Sha256Hex>) -> ownrmm_proto::channel::Hello {
    let mut h = sample_hello(&[]);
    h.policy_schemas = schemas;
    h.policy_sha256 = policy_sha256;
    h
}

fn defender_v1_schemas() -> BTreeMap<String, u16> {
    BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)])
}

async fn poll_until<F, Fut>(timeout: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if check().await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn recv_policy_set(ws: &mut TestWsClient) -> PolicySet {
    let framed = ws.recv_server_frame().await;
    assert_eq!(framed.re, None, "policy.set is unsolicited and must omit re");
    match framed.frame {
        ServerFrame::PolicySet(set) => set,
        other => panic!("expected PolicySet, got {other:?}"),
    }
}

/// Acknowledges a policy, and returns once the server has handled that: it reads a connection's frames in order, so
/// its pong comes after. If an acknowledgement is still on its way when the next policy is compiled, the server sends that
/// one for the acknowledgement and again for the wakeup. Its limit of one a minute (`PR-95`) hides that, but these tests
/// set the limit to a millisecond.
async fn ack_policy_set(ws: &mut TestWsClient, seq: &mut u64, set: &PolicySet) {
    let sent_seq = *seq;
    *seq += 1;
    ws.send_agent_frame(
        sent_seq,
        None,
        AgentFrame::PolicyAck(PolicyAck { sha256: set.sha256, accepted: true, reason: None }),
    )
    .await;
    assert_no_pending_server_frame(ws).await;
}

async fn assert_no_pending_server_frame(ws: &mut TestWsClient) {
    ws.send_ping(b"sync").await;
    match ws.recv().await {
        ClientWsEvent::Pong(payload) => assert_eq!(payload, b"sync"),
        other => panic!("expected Pong(sync) with no pending frame, got {other:?}"),
    }
}

fn decode_set(set: &PolicySet, device_id: &Id) -> CompiledPolicyDocument {
    CompiledPolicyDocument::decode_policy_set(set, device_id, &defender_v1_schemas()).expect("decode policy.set")
}

struct ConnectedAgent {
    device_id: Id,
    key: SigningKey,
    ws: TestWsClient,
    seq: u64,
    current_set: PolicySet,
}

async fn enroll_and_connect(
    world: &World,
    admin_cookie: &str,
    tenant: &Id,
    site_name: &str,
    seed: u8,
) -> ConnectedAgent {
    let (device_id, key) = enroll_device(world, admin_cookie, tenant, site_name, seed).await;
    connect_existing(world, device_id, key, None).await
}

async fn connect_existing(
    world: &World,
    device_id: Id,
    key: SigningKey,
    reported_sha: Option<Sha256Hex>,
) -> ConnectedAgent {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(&device_id, &key, world.now_ms()).await;
    let mut seq = 1u64;
    ws.send_agent_frame(seq, None, AgentFrame::Hello(Box::new(defender_hello(defender_v1_schemas(), reported_sha))))
        .await;
    seq += 1;
    let current_set = recv_policy_set(&mut ws).await;
    ack_policy_set(&mut ws, &mut seq, &current_set).await;
    ConnectedAgent { device_id, key, ws, seq, current_set }
}

async fn effective_policy(world: &World, cookie: &str, tenant: &Id, device_id: &Id) -> DeviceEffectivePolicy {
    let r =
        world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device_id}/policy"), Some(cookie), None).await;
    assert_eq!(r.status, 200, "GET device policy: {}", r.text());
    serde_json::from_slice(&r.body).expect("DeviceEffectivePolicy")
}

async fn create_and_assign_tenant_policy(
    world: &World,
    cookie: &str,
    tenant: &Id,
    name: &str,
    document: serde_json::Value,
) -> PolicyInfo {
    let cr = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/policies"),
            Some(cookie),
            Some(&json!({"family": "defender", "name": name, "document": document}).to_string()),
        )
        .await;
    assert_eq!(cr.status, 201, "create policy {name}: {}", cr.text());
    let created: PolicyInfo = serde_json::from_slice(&cr.body).expect("PolicyInfo");

    let ar = world
        .call(
            "PUT",
            &format!("/api/v1/tenants/{tenant}/policy-assignments"),
            Some(cookie),
            Some(
                &json!({
                    "policy_id": created.id.as_str(),
                    "target": { "level": "tenant" },
                    "base_policy_version": created.version,
                    "base_tenant_revision": null,
                    "base_global_version": null
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(ar.status, 200, "assign policy {name}: {}", ar.text());
    created
}

fn make_paths(prefix: &str, count: usize) -> serde_json::Value {
    let values: Vec<String> = (0..count).map(|i| format!(r"C:\{prefix}\path_{i:03}")).collect();
    json!({ "values": values, "locked": false })
}

/// `P2.5g` (`MT-86`, `MT-62`, `MT-63`, `MT-122`, `TM-20`, `TM-23`, `TM-24`, `PR-92`..`PR-96`):
/// Global policy tighten (no step-up) and weaken (requires `super_admin` step-up + platform audit entry)
/// sweep across two active tenants (skipping an archived tenant) and deliver each affected hash to its live device.
#[test]
fn mt_86_mt_122_global_policy_change_sweeps_two_tenants_and_weakening_requires_step_up_and_platform_audit() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(1),
            policy_recompile_sweep_interval: Duration::from_secs(60),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("p25g-admin", true).await;
        let ta_a = world.operator("p25g-ta-a", false).await;
        let admin_fresh = world.session(&admin).await;
        let ta_cookie = world.session(&ta_a).await;

        let tenant_a = world.tenant(&admin_fresh, "Alpha Clinic").await;
        let tenant_b = world.tenant(&admin_fresh, "Beta Clinic").await;
        let tenant_c = world.tenant(&admin_fresh, "Gamma Archived").await;
        world.give(&tenant_a, &admin, &ta_a, Role::TenantAdmin).await;

        let mut dev_a1 = enroll_and_connect(world, &admin_fresh, &tenant_a, "A-HQ-1", 1).await;
        let mut dev_a2 = enroll_and_connect(world, &admin_fresh, &tenant_a, "A-HQ-2", 2).await;
        let mut dev_b1 = enroll_and_connect(world, &admin_fresh, &tenant_b, "B-HQ-1", 3).await;
        let mut dev_b2 = enroll_and_connect(world, &admin_fresh, &tenant_b, "B-HQ-2", 4).await;
        let mut dev_c1 = enroll_and_connect(world, &admin_fresh, &tenant_c, "C-HQ-1", 5).await;

        // Archive tenant C so we prove cross-tenant recompile skips archived tenants (`MT-7`, `MT-41`).
        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_c}/archive"), Some(&admin_fresh), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_c: {}", arch_r.text());
        let _ = dev_c1.ws.recv().await; // closed 4403 on archive

        // Tenant A sets a local tenant-level lock on network_protection = block; Tenant B has no local policy.
        let _pol_a = create_and_assign_tenant_policy(
            world,
            &admin_fresh,
            &tenant_a,
            "Tenant A Network Lock",
            json!({ "network_protection": { "value": "block", "locked": true } }),
        )
        .await;
        for dev in [&mut dev_a1, &mut dev_a2] {
            let set = recv_policy_set(&mut dev.ws).await;
            ack_policy_set(&mut dev.ws, &mut dev.seq, &set).await;
            dev.current_set = set;
        }

        // Advance wall clock past 5-minute step-up window so `admin_stale` has NO fresh proof.
        let admin_stale = admin_fresh;
        world.wall().advance_ms(300_000);

        // Non-super_admin is refused (`TM-24`).
        let ta_put = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&ta_cookie),
                Some(r#"{"base_version":0,"document":{"pua_protection":{"value":"block","locked":true}}}"#),
            )
            .await;
        assert_eq!(ta_put.status, 403);

        // 1. Tightening global policy succeeds WITHOUT fresh step-up, writes +1 platform audit, 0 tenant audit,
        //    and immediately wakes the cross-tenant recompile sweep across Tenant A and Tenant B!
        let p_audit_before = world.platform_audit().await.len();
        let a_audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let b_audit_before = world.tenant_audit(&tenant_b, &admin).await.len();

        let tight_r = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_stale),
                Some(
                    &json!({
                        "base_version": 0,
                        "document": {
                            "pua_protection": { "value": "block", "locked": true },
                            "network_protection": { "value": "block", "locked": false }
                        }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(tight_r.status, 200, "tight global put: {}", tight_r.text());
        let tight: GlobalPolicyUpdateResponse = serde_json::from_slice(&tight_r.body).expect("tight");
        assert!(!tight.weakened);
        assert_eq!(tight.policy.version, 1);
        assert_eq!(tight.policy.global_policy_version, 1);

        // All 4 connected active devices across BOTH tenants receive their exact updated policy hashes!
        for (tenant, dev) in
            [(&tenant_a, &mut dev_a1), (&tenant_a, &mut dev_a2), (&tenant_b, &mut dev_b1), (&tenant_b, &mut dev_b2)]
        {
            let set = recv_policy_set(&mut dev.ws).await;
            assert_ne!(set.sha256, dev.current_set.sha256, "device {} hash must change", dev.device_id);
            assert!(set.version > dev.current_set.version, "compiled version must increase");
            let doc = decode_set(&set, &dev.device_id);
            let CompiledFamily::Defender { settings, .. } = doc.families.get(DEFENDER_FAMILY).expect("defender") else {
                panic!("the defender family")
            };
            assert_eq!(settings.pua_protection.value, PolicyValue::Known(ProtectionMode::Block));
            assert_eq!(settings.pua_protection.source.level, PolicyLevel::Global);
            assert_eq!(settings.pua_protection.source.policy_version, 1);
            if tenant == &tenant_a {
                assert_eq!(settings.network_protection.source.level, PolicyLevel::Tenant);
            } else {
                assert_eq!(settings.network_protection.source.level, PolicyLevel::Global);
            }
            let eff = effective_policy(world, &admin_stale, tenant, &dev.device_id).await;
            assert_eq!(eff.effective_sha256.as_deref(), Some(set.sha256.to_string().as_str()));
            assert_eq!(eff.compiled_sha256.as_deref(), Some(set.sha256.to_string().as_str()));
            ack_policy_set(&mut dev.ws, &mut dev.seq, &set).await;
            dev.current_set = set;
        }

        // Archived tenant C's device was NOT recompiled: its version is the one that it was sent.
        let eff_c = effective_policy(world, &admin_stale, &tenant_c, &dev_c1.device_id).await;
        assert_eq!(eff_c.compiled_version, Some(dev_c1.current_set.version));

        // Audit check: +1 platform audit, 0 tenant audits (`MT-120`, `MT-122.5`).
        assert_eq!(world.platform_audit().await.len(), p_audit_before + 1);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), a_audit_before);
        assert_eq!(world.tenant_audit(&tenant_b, &admin).await.len(), b_audit_before);

        // 2. Weakening global policy is REFUSED without fresh super-admin proof (403, 0 platform audit, no delivery).
        let weak_body = json!({
            "base_version": 1,
            "document": {
                "pua_protection": { "value": "audit", "locked": false },
                "network_protection": { "value": "block", "locked": false }
            }
        })
        .to_string();
        let refused = world.call("PUT", "/api/v1/policies/global/defender", Some(&admin_stale), Some(&weak_body)).await;
        assert_eq!((refused.status, error_code(&refused).as_str()), (403, "step_up_required"));
        assert_eq!(world.platform_audit().await.len(), p_audit_before + 1);
        assert_no_pending_server_frame(&mut dev_a1.ws).await;
        assert_no_pending_server_frame(&mut dev_b1.ws).await;

        // 3. With a FRESH super-admin step-up proof, weakening succeeds, appends to platform audit chain, and
        //    sweeps every device across both tenants!
        let admin_stepup = world.session(&admin).await;
        let p_before_weak = world.platform_audit().await.len();
        let weak_ok_r =
            world.call("PUT", "/api/v1/policies/global/defender", Some(&admin_stepup), Some(&weak_body)).await;
        assert_eq!(weak_ok_r.status, 200, "weak global put: {}", weak_ok_r.text());
        let weak_ok: GlobalPolicyUpdateResponse = serde_json::from_slice(&weak_ok_r.body).expect("weak_ok");
        assert!(weak_ok.weakened);
        assert_eq!(weak_ok.policy.version, 2);
        assert_eq!(weak_ok.policy.global_policy_version, 2);

        let p_audit = world.platform_audit().await;
        assert_eq!(p_audit.len(), p_before_weak + 1);
        assert_eq!(actions(&p_audit).last(), Some(&"global_policy.update"));
        assert_eq!(
            p_audit.last().expect("last").entry.detail.get("weakened"),
            Some(&ownrmm_proto::json::Value::Bool(true))
        );

        for (tenant, dev) in
            [(&tenant_a, &mut dev_a1), (&tenant_a, &mut dev_a2), (&tenant_b, &mut dev_b1), (&tenant_b, &mut dev_b2)]
        {
            let set = recv_policy_set(&mut dev.ws).await;
            assert_ne!(set.sha256, dev.current_set.sha256);
            assert!(set.version > dev.current_set.version);
            let doc = decode_set(&set, &dev.device_id);
            let CompiledFamily::Defender { settings, .. } = doc.families.get(DEFENDER_FAMILY).expect("defender") else {
                panic!("the defender family")
            };
            assert_eq!(settings.pua_protection.value, PolicyValue::Known(ProtectionMode::Audit));
            assert_eq!(settings.pua_protection.source.level, PolicyLevel::Global);
            assert_eq!(settings.pua_protection.source.policy_version, 2);
            let eff = effective_policy(world, &admin_stepup, tenant, &dev.device_id).await;
            assert_eq!(eff.effective_sha256.as_deref(), Some(set.sha256.to_string().as_str()));
            ack_policy_set(&mut dev.ws, &mut dev.seq, &set).await;
        }

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `MT-122`, items 4 and 7: a pass leaves out a device whose row something else holds, and says nothing. That device
/// gets the global policy soon after the row is free, and not at the next periodic pass a minute later.
#[test]
fn mt_122_a_device_whose_row_was_held_during_the_pass_does_not_wait_for_the_next_minute() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(1),
            policy_recompile_first_wait: Duration::from_millis(1),
            ..roomy_bounds()
        };
        assert!(
            bounds.policy_recompile_sweep_interval > 2 * PATIENCE,
            "the periodic pass must not be what delivers it"
        );
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("held-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Held Clinic").await;
        let mut held = enroll_and_connect(world, &cookie, &tenant, "Held", 1).await;
        let mut free = enroll_and_connect(world, &cookie, &tenant, "Free", 2).await;

        // By now the waits after startup are half a second and more. The change has to begin them again: without that,
        // the seven passes below would take longer than a test waits.
        let recompiler = &world.state().0.recompiler;
        assert!(poll_until(PATIENCE, || async { recompiler.sweeps_completed() >= 10 }).await, "ten passes");

        let row = world.database.hold_device(&held.device_id).await;
        let changed = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&cookie),
                Some(r#"{"base_version":0,"document":{"pua_protection":{"value":"block","locked":true}}}"#),
            )
            .await;
        assert_eq!(changed.status, 200, "{}", changed.text());

        // The device whose row is free has its policy, so a pass has run. The other one was left out of it.
        let set = recv_policy_set(&mut free.ws).await;
        assert_ne!(set.sha256, free.current_set.sha256);
        assert_no_pending_server_frame(&mut held.ws).await;
        let left_out = effective_policy(world, &cookie, &tenant, &held.device_id).await;
        assert_eq!(left_out.compiled_sha256, Some(held.current_set.sha256.to_string()));
        // Several later passes find the row held, and the worker goes on looking.
        let passes = recompiler.sweeps_completed();
        assert!(poll_until(PATIENCE, || async { recompiler.sweeps_completed() >= passes + 7 }).await, "seven more");

        row.give_back().await;
        let set = recv_policy_set(&mut held.ws).await;
        assert_ne!(set.sha256, held.current_set.sha256);
        let now = effective_policy(world, &cookie, &tenant, &held.device_id).await;
        assert_eq!(now.compiled_sha256, Some(set.sha256.to_string()));
        owned.stop().await;
    });
}

/// `P2.5g` (`MT-86`, `MT-121`, `DF-61`, `TM-56`):
/// Upgrading built-in defaults (v1 -> v2) monotonically advances `platform_state.builtin_policy_version`,
/// sweeps across two tenants preserving `DF-61` `builtin` floor provenance, updates global weakening judgement
/// to v2, and fails closed on a downgraded v1 candidate or active binary.
#[test]
fn mt_86_mt_121_df_61_builtin_defaults_change_sweeps_two_tenants_and_guards_downgrade() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(1),
            policy_recompile_sweep_interval: Duration::from_secs(60),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };

        let admin = owned.operator("builtin-admin", true).await;
        let admin_cookie = owned.session(&admin).await;
        let tenant_a = owned.tenant(&admin_cookie, "Tenant Builtin A").await;
        let tenant_b = owned.tenant(&admin_cookie, "Tenant Builtin B").await;

        let mut dev_a1 = enroll_and_connect(&owned, &admin_cookie, &tenant_a, "Site A", 11).await;
        let dev_b1 = enroll_and_connect(&owned, &admin_cookie, &tenant_b, "Site B", 12).await;

        // Tenant A explicitly sets `network_protection = block`; Tenant B relies entirely on built-in defaults.
        let _pol_a = create_and_assign_tenant_policy(
            &owned,
            &admin_cookie,
            &tenant_a,
            "Tenant A Explicit Network",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        let set_a_v1 = recv_policy_set(&mut dev_a1.ws).await;
        ack_policy_set(&mut dev_a1.ws, &mut dev_a1.seq, &set_a_v1).await;
        dev_a1.current_set = set_a_v1;
        let hash_a_v1 = dev_a1.current_set.sha256;
        let hash_b_v1 = dev_b1.current_set.sha256;

        // Verify v1 compiled provenance on Dev B1.
        let doc_b_v1 = decode_set(&dev_b1.current_set, &dev_b1.device_id);
        let CompiledFamily::Defender { settings: sb1, .. } = doc_b_v1.families.get(DEFENDER_FAMILY).expect("defender")
        else {
            panic!("the defender family")
        };
        assert_eq!(sb1.network_protection.value, PolicyValue::Known(ProtectionMode::Audit));
        assert_eq!(sb1.network_protection.source.level, PolicyLevel::Builtin);
        assert_eq!(sb1.network_protection.source.policy_version, 1);
        assert_eq!(sb1.signature_max_age_hours.value, PolicyValue::Known(48));

        // Drop WS connections cleanly and restart server with upgraded built-ins v2!
        let dev_a1_id = dev_a1.device_id;
        let dev_a1_key = dev_a1.key;
        let dev_b1_id = dev_b1.device_id;
        let dev_b1_key = dev_b1.key;
        drop(dev_a1.ws);
        drop(dev_b1.ws);

        let mut builtins_v2 = DefenderBuiltins::v1();
        builtins_v2.version = 2;
        builtins_v2.network_protection = ProtectionMode::Block;
        builtins_v2.signature_max_age_hours = 24;

        let owned = owned.restart_with_builtins(bounds, builtins_v2).await;

        // Startup synchronized `platform_state.builtin_policy_version` to 2 BEFORE listeners bound (`MT-121.2`).
        assert_eq!(ownrmm_db::cross_tenant::builtin_policy_version(&owned.db).await.expect("v2"), 2);

        // Wait for startup recompile sweep to finish across both tenants.
        let ok = poll_until(Duration::from_secs(5), || async {
            owned.state().0.recompiler.sweeps_completed() >= 1
                && ownrmm_db::cross_tenant::due_recompile(&owned.db, 10).await.is_ok_and(|v| v.is_empty())
        })
        .await;
        assert!(ok, "startup built-in v2 recompile sweep should drain both tenants");

        let admin_v2 = owned.session(&admin).await;

        // Reconnect both agents reporting their v1 hashes -> both immediately receive their v2 compiled hashes!
        let dev_a1_v2 = connect_existing(&owned, dev_a1_id.clone(), dev_a1_key, Some(hash_a_v1)).await;
        let dev_b1_v2 = connect_existing(&owned, dev_b1_id.clone(), dev_b1_key, Some(hash_b_v1)).await;
        assert_ne!(dev_a1_v2.current_set.sha256, hash_a_v1);
        assert_ne!(dev_b1_v2.current_set.sha256, hash_b_v1);

        // Dev B1 carries upgraded v2 values with `source.level = builtin, policy_version = 2` (`DF-61` floor!).
        let doc_b_v2 = decode_set(&dev_b1_v2.current_set, &dev_b1_id);
        let CompiledFamily::Defender { settings: sb2, .. } = doc_b_v2.families.get(DEFENDER_FAMILY).expect("defender")
        else {
            panic!("the defender family")
        };
        assert_eq!(sb2.network_protection.value, PolicyValue::Known(ProtectionMode::Block));
        assert_eq!(sb2.network_protection.source.level, PolicyLevel::Builtin);
        assert_eq!(sb2.network_protection.source.policy_version, 2);
        assert_eq!(sb2.signature_max_age_hours.value, PolicyValue::Known(24));
        assert_eq!(sb2.signature_max_age_hours.source.level, PolicyLevel::Builtin);
        assert_eq!(sb2.signature_max_age_hours.source.policy_version, 2);

        // Dev A1 kept its explicit tenant override for `network_protection` and got v2 `builtin` for `signature_max_age_hours`.
        let doc_a_v2 = decode_set(&dev_a1_v2.current_set, &dev_a1_id);
        let CompiledFamily::Defender { settings: sa2, .. } = doc_a_v2.families.get(DEFENDER_FAMILY).expect("defender")
        else {
            panic!("the defender family")
        };
        assert_eq!(sa2.network_protection.source.level, PolicyLevel::Tenant);
        assert_eq!(sa2.signature_max_age_hours.value, PolicyValue::Known(24));
        assert_eq!(sa2.signature_max_age_hours.source.level, PolicyLevel::Builtin);
        assert_eq!(sa2.signature_max_age_hours.source.policy_version, 2);

        // Effective policy API matches byte-for-byte.
        let eff_b = effective_policy(&owned, &admin_v2, &tenant_b, &dev_b1_id).await;
        assert_eq!(eff_b.builtin_policy_version, 2);
        assert_eq!(eff_b.effective_sha256.as_deref(), Some(dev_b1_v2.current_set.sha256.to_string().as_str()));

        // Under v2, `signature_max_age_hours = 36` weakens built-in (24h) and is REFUSED without fresh proof!
        owned.wall().advance_ms(300_000);
        let stale_put = owned
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_v2),
                Some(r#"{"base_version":0,"document":{"signature_max_age_hours":{"value":36,"locked":false}}}"#),
            )
            .await;
        assert_eq!((stale_put.status, error_code(&stale_put).as_str()), (403, "step_up_required"));

        // Candidate downgrade check (`MT-121.2`): a v1 candidate MUST fail readiness against the v2 DB!
        let cand_cfg = config(&owned.database.web_url(), 1);
        let (cand_log, _) = Log::captured();
        let cand_err = start_candidate_with_builtins(&cand_cfg, bounds, DefenderBuiltins::v1(), cand_log)
            .await
            .expect_err("v1 candidate must fail against v2 DB");
        assert!(matches!(cand_err, StartError::CandidateNotReady(_)), "unexpected error: {cand_err:?}");

        // Active downgrade fail-closed guard (`MT-121.3`): starting a v1 binary against the v2 DB must NOT
        // downgrade `platform_state.builtin_policy_version`, must return 503 on policy preview/commit/effective
        // routes, and must keep agent channels open preserving the v2 compiled policy!
        let hash_b_v2 = dev_b1_v2.current_set.sha256;
        let dev_b1_key = dev_b1_v2.key;
        drop(dev_a1_v2.ws);
        drop(dev_b1_v2.ws);

        let bounds = Bounds { policy_recompile_first_wait: Duration::from_millis(1), ..bounds };
        let owned = owned.restart_with_builtins(bounds, DefenderBuiltins::v1()).await;
        assert_eq!(ownrmm_db::cross_tenant::builtin_policy_version(&owned.db).await.expect("still 2"), 2);
        let looked = poll_until(PATIENCE, || async { owned.state().0.recompiler.sweeps_completed() == 1 }).await;
        assert!(looked, "one pass at startup");

        let admin_v1 = owned.session(&admin).await;
        for (method, path, body) in [
            ("GET", format!("/api/v1/tenants/{tenant_b}/devices/{dev_b1_id}/policy"), None),
            (
                "POST",
                "/api/v1/policies/global/defender/preview".to_owned(),
                Some(r#"{"document":{"pua_protection":{"value":"block","locked":false}}}"#),
            ),
            (
                "PUT",
                "/api/v1/policies/global/defender".to_owned(),
                Some(r#"{"base_version":0,"document":{"pua_protection":{"value":"block","locked":false}}}"#),
            ),
        ] {
            let r = owned.call(method, &path, Some(&admin_v1), body).await;
            assert_eq!(
                (r.status, error_code(&r).as_str()),
                (503, "unavailable"),
                "{method} {path} must fail closed with 503: {}",
                r.text()
            );
        }

        // Agent `hello` on downgraded v1 server stays connected (NOT disconnected) and preserves v2 policy!
        let mut ws = TestWsClient::connect(owned.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(&dev_b1_id, &dev_b1_key, owned.now_ms()).await;
        ws.send_agent_frame(
            1,
            None,
            AgentFrame::Hello(Box::new(defender_hello(defender_v1_schemas(), Some(hash_b_v2)))),
        )
        .await;
        assert_no_pending_server_frame(&mut ws).await;
        let scope_b = TenantScope::for_device(&owned.db, &dev_b1_id).await.expect("scope").expect("dev");
        let mut rtx = scope_b.begin_read(&owned.db).await.expect("read");
        let delivery = rtx.device_policy_delivery_state(&dev_b1_id).await.expect("state").expect("exists");
        let _ = rtx.rollback().await;
        assert_eq!(delivery.compiled.as_ref().map(|c| c.sha256), Some(hash_b_v2.0));
        assert_eq!(delivery.compiled.as_ref().map(|c| c.builtin_policy_version), Some(2));
        // Defaults that are ahead do not pass soon, so the worker has not looked again (`MT-121.3`, `MT-122.7`).
        assert_eq!(owned.state().0.recompiler.sweeps_completed(), 1);

        drop(ws);
        owned.stop().await;
    });
}

/// `P2.5g` (`MT-41`, `MT-62`, `MT-86`, `MT-122`, `PR-95`):
/// Stops a recompile sweep mid-run across two tenants while local policies are edited concurrently (and also
/// exercises server stop/restart + crashed-lease expiry + a second global update + concurrent live edits),
/// proving every affected hash reaches its device and no stale version ever wins.
#[test]
fn mt_41_mt_86_mt_122_stop_and_resume_sweep_across_two_tenants_during_concurrent_local_edits_no_stale_wins() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(1),
            policy_recompile_sweep_interval: Duration::from_secs(60),
            policy_recompile_batch_limit: 1,
            policy_recompile_max_batches_per_pass: 1,
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };

        let admin = owned.operator("sweep-admin", true).await;
        let admin_cookie = owned.session(&admin).await;
        let tenant_a = owned.tenant(&admin_cookie, "Sweep Tenant A").await;
        let tenant_b = owned.tenant(&admin_cookie, "Sweep Tenant B").await;

        let dev_a1 = enroll_and_connect(&owned, &admin_cookie, &tenant_a, "SA-1", 21).await;
        let dev_a2 = enroll_and_connect(&owned, &admin_cookie, &tenant_a, "SA-2", 22).await;
        let dev_b1 = enroll_and_connect(&owned, &admin_cookie, &tenant_b, "SB-1", 23).await;
        let dev_b2 = enroll_and_connect(&owned, &admin_cookie, &tenant_b, "SB-2", 24).await;

        // Pause the background sweep cleanly after batch 1 (1 of 4 devices recompiled -> 3 still due!).
        let batch_hit = Arc::new(Notify::new());
        let batch_fired = Arc::new(AtomicBool::new(false));
        let recompiler = owned.state().0.recompiler.clone();
        let recompiler_in_hook = recompiler.clone();
        let hit_clone = batch_hit.clone();
        let fired_clone = batch_fired.clone();
        recompiler.set_batch_hook(Some(Arc::new(move |rep| {
            if rep.compiled >= 1 && !fired_clone.swap(true, Ordering::AcqRel) {
                recompiler_in_hook.set_paused(true);
                hit_clone.notify_one();
            }
        })));

        // Trigger global policy v1 (`pua_protection = block`).
        let g1_r = owned
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_cookie),
                Some(r#"{"base_version":0,"document":{"pua_protection":{"value":"block","locked":false}}}"#),
            )
            .await;
        assert_eq!(g1_r.status, 200, "global v1: {}", g1_r.text());

        // Wait until exactly 1 batch has run and paused the sweep!
        tokio::time::timeout(Duration::from_secs(5), batch_hit.notified())
            .await
            .expect("sweep should pause after batch 1");

        // While the sweep is STOPPED mid-run across the two tenants, edit local policies in BOTH tenants!
        // Tenant A assigns `network_protection = block`; Tenant B assigns `drift_interval_minutes = 15`.
        let pol_a = create_and_assign_tenant_policy(
            &owned,
            &admin_cookie,
            &tenant_a,
            "Concurrent Local A",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        let pol_b = create_and_assign_tenant_policy(
            &owned,
            &admin_cookie,
            &tenant_b,
            "Concurrent Local B",
            json!({ "drift_interval_minutes": { "value": 15, "locked": false } }),
        )
        .await;

        // Trigger global policy v2 (`cloud_block_level = high_plus`) while the sweep is STILL stopped,
        // and simulate a crashed worker holding an active 5-minute lease on `dev_b2`!
        let g2_r = owned
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_cookie),
                Some(
                    &json!({
                        "base_version": 1,
                        "document": {
                            "pua_protection": { "value": "block", "locked": false },
                            "cloud_block_level": { "value": "high_plus", "locked": false }
                        }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(g2_r.status, 200, "global v2: {}", g2_r.text());

        owned.database.set_device_policy_lease_offset_secs(&dev_b2.device_id, Some(300)).await;

        let dev_a1_id = dev_a1.device_id;
        let dev_a1_key = dev_a1.key;
        let dev_a1_old = dev_a1.current_set.sha256;
        let dev_a2_id = dev_a2.device_id;
        let dev_a2_key = dev_a2.key;
        let dev_a2_old = dev_a2.current_set.sha256;
        let dev_b1_id = dev_b1.device_id;
        let dev_b1_key = dev_b1.key;
        let dev_b1_old = dev_b1.current_set.sha256;
        let dev_b2_id = dev_b2.device_id;
        let dev_b2_key = dev_b2.key;
        let dev_b2_old = dev_b2.current_set.sha256;
        drop(dev_a1.ws);
        drop(dev_a2.ws);
        drop(dev_b1.ws);
        drop(dev_b2.ws);

        // Restart the server (resuming the sweep with normal batching!).
        let resume_bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(1),
            policy_recompile_sweep_interval: Duration::from_millis(50),
            policy_recompile_batch_limit: 2,
            policy_recompile_max_batches_per_pass: 10,
            ..roomy_bounds()
        };
        let owned = owned.restart_with_builtins(resume_bounds, DefenderBuiltins::v1()).await;
        let admin_resumed = owned.session(&admin).await;

        // While the resumed sweep runs, concurrently edit Tenant A's and Tenant B's local policies!
        let path_a = format!("/api/v1/tenants/{tenant_a}/policies/{}", pol_a.id);
        let body_a = json!({
            "base_version": pol_a.version,
            "base_tenant_revision": null,
            "base_global_version": null,
            "name": "Concurrent Local A",
            "document": {
                "network_protection": { "value": "block", "locked": false },
                "signature_max_age_hours": { "value": 24, "locked": false }
            }
        })
        .to_string();
        let path_b = format!("/api/v1/tenants/{tenant_b}/policies/{}", pol_b.id);
        let body_b = json!({
            "base_version": pol_b.version,
            "base_tenant_revision": null,
            "base_global_version": null,
            "name": "Concurrent Local B",
            "document": {
                "drift_interval_minutes": { "value": 15, "locked": false },
                "network_protection": { "value": "block", "locked": false }
            }
        })
        .to_string();
        let (edit_a_res, edit_b_res) = tokio::join!(
            owned.call("PUT", &path_a, Some(&admin_resumed), Some(&body_a)),
            owned.call("PUT", &path_b, Some(&admin_resumed), Some(&body_b)),
        );
        assert_eq!(edit_a_res.status, 200, "concurrent edit A: {}", edit_a_res.text());
        assert_eq!(edit_b_res.status, 200, "concurrent edit B: {}", edit_b_res.text());
        let _: PolicyUpdateResponse = serde_json::from_slice(&edit_a_res.body).expect("upd A");
        let _: PolicyUpdateResponse = serde_json::from_slice(&edit_b_res.body).expect("upd B");

        // Expire `dev_b2`'s simulated crashed lease (if still active) and wake the sweep!
        if owned.database.device_policy_lease_active(&dev_b2_id).await {
            owned.database.set_device_policy_lease_offset_secs(&dev_b2_id, Some(-1)).await;
        }
        owned.state().0.recompiler.request_sweep();

        let drained = poll_until(Duration::from_secs(5), || async {
            ownrmm_db::cross_tenant::due_recompile(&owned.db, 10).await.is_ok_and(|v| v.is_empty())
        })
        .await;
        assert!(drained, "resumed sweep must drain every device across both tenants");

        // Reconnect all 4 devices reporting their stale initial v0 hashes and verify EVERY device receives
        // its exact combined final policy (global v2 + local edit v2) — NO stale version won!
        for (tenant, dev_id, key, old_sha, expect_sig_24, expect_drift_15) in [
            (&tenant_a, dev_a1_id, dev_a1_key, dev_a1_old, true, false),
            (&tenant_a, dev_a2_id, dev_a2_key, dev_a2_old, true, false),
            (&tenant_b, dev_b1_id, dev_b1_key, dev_b1_old, false, true),
            (&tenant_b, dev_b2_id, dev_b2_key, dev_b2_old, false, true),
        ] {
            let eff = effective_policy(&owned, &admin_resumed, tenant, &dev_id).await;
            assert_eq!(eff.global_policy_version, 2);
            assert_eq!(
                eff.compiled_sha256, eff.effective_sha256,
                "persisted compiled policy must match latest cascade"
            );

            let connected = connect_existing(&owned, dev_id.clone(), key, Some(old_sha)).await;
            assert_eq!(Some(connected.current_set.sha256.to_string()), eff.effective_sha256);

            let doc = decode_set(&connected.current_set, &dev_id);
            let CompiledFamily::Defender { settings, .. } = doc.families.get(DEFENDER_FAMILY).expect("defender") else {
                panic!("the defender family")
            };
            assert_eq!(settings.pua_protection.value, PolicyValue::Known(ProtectionMode::Block));
            assert_eq!(settings.pua_protection.source.level, PolicyLevel::Global);
            assert_eq!(settings.pua_protection.source.policy_version, 2);
            assert_eq!(settings.cloud_block_level.source.level, PolicyLevel::Global);
            assert_eq!(settings.cloud_block_level.source.policy_version, 2);
            assert_eq!(settings.network_protection.value, PolicyValue::Known(ProtectionMode::Block));
            assert_eq!(settings.network_protection.source.level, PolicyLevel::Tenant);
            if expect_sig_24 {
                assert_eq!(settings.signature_max_age_hours.value, PolicyValue::Known(24));
                assert_eq!(settings.signature_max_age_hours.source.level, PolicyLevel::Tenant);
            }
            if expect_drift_15 {
                assert_eq!(settings.drift_interval_minutes.value, PolicyValue::Known(15));
                assert_eq!(settings.drift_interval_minutes.source.level, PolicyLevel::Tenant);
            }

            let scope = TenantScope::for_device(&owned.db, &dev_id).await.expect("scope").expect("dev");
            let mut rtx = scope.begin_read(&owned.db).await.expect("read");
            let state = rtx.device_policy_delivery_state(&dev_id).await.expect("delivery").expect("exists");
            let _ = rtx.rollback().await;
            assert_eq!(state.compiled.as_ref().map(|c| c.global_policy_version), Some(2));
            drop(connected.ws);
        }

        let reports = verify_audit_chains(&owned.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `P2.5g` (`MT-55`, `MT-123`, `PR-92`, `PR-66`, `PR-144`):
/// Global policy change that pushes Tenant A's device over 64 exclusions preserves its prior compiled document,
/// delivers normally to Tenant B, raises one deduplicated high-severity `policy_compile_limit` alert (with no
/// exclusion strings leaked), resists false resolution from a crafted `policy_schemas = {}` `hello`, keeps the
/// channel open on `hello` overflow, and resolves the alert on tenant recovery.
#[test]
fn mt_55_mt_123_global_overflow_preserves_existing_policy_alerts_deduplicated_and_recovers() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            policy_set_min_interval: Duration::from_millis(1),
            policy_recompile_sweep_interval: Duration::from_secs(60),
            // AL-29.2: only an alert's own wake-up can reach the delivery worker in this test.
            delivery_sweep_interval: Duration::from_secs(3600),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("overflow-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Overflow Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Clean Tenant B").await;

        let mut dev_a1 = enroll_and_connect(world, &admin_cookie, &tenant_a, "SA", 31).await;
        let mut dev_b1 = enroll_and_connect(world, &admin_cookie, &tenant_b, "SB", 32).await;

        // Tenant A assigns 40 exclusion_paths (step-up fresh).
        let pol_a = create_and_assign_tenant_policy(
            world,
            &admin_cookie,
            &tenant_a,
            "Tenant A 40 Exclusions",
            json!({ "exclusion_paths": make_paths("SecretTenantExcl", 40) }),
        )
        .await;
        let set_a_before = recv_policy_set(&mut dev_a1.ws).await;
        ack_policy_set(&mut dev_a1.ws, &mut dev_a1.seq, &set_a_before).await;
        dev_a1.current_set = set_a_before.clone();

        let passes = world.delivery_passes();
        // Global policy adds 30 exclusion_paths -> Tenant B (30 <= 64) succeeds; Tenant A (40 + 30 = 70 > 64) overflows!
        let g_r = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_cookie),
                Some(
                    &json!({"base_version": 0, "document": { "exclusion_paths": make_paths("GlobalExcl", 30) }})
                        .to_string(),
                ),
            )
            .await;
        assert_eq!(g_r.status, 200, "global 30 excl: {}", g_r.text());

        // Tenant B's device receives the new compiled policy normally!
        let set_b_after = recv_policy_set(&mut dev_b1.ws).await;
        assert_ne!(set_b_after.sha256, dev_b1.current_set.sha256);
        ack_policy_set(&mut dev_b1.ws, &mut dev_b1.seq, &set_b_after).await;

        // Wait until the open `policy_compile_limit` alert appears in Tenant A.
        let alerted = poll_until(Duration::from_secs(5), || async {
            let rows = world.database.alert_states_of_kind(&tenant_a, &dev_a1.device_id, "policy_compile_limit").await;
            rows.len() == 1 && rows[0].state == "open"
        })
        .await;
        assert!(alerted, "expected open policy_compile_limit alert for Tenant A device");
        world.until_delivery_woken(passes, "policy_compile_limit").await;

        // Tenant A's device received NO bogus policy.set and KEPT its prior compiled policy intact (`MT-55`).
        assert_no_pending_server_frame(&mut dev_a1.ws).await;
        let eff_a = effective_policy(world, &admin_cookie, &tenant_a, &dev_a1.device_id).await;
        assert_eq!(eff_a.compiled_sha256.as_deref(), Some(set_a_before.sha256.to_string().as_str()));
        assert_eq!(eff_a.compiled_version, Some(set_a_before.version));

        // Inspect alert detail: names set + counts, NEVER leaks exclusion path values (`PR-144`).
        let alerts = world.database.alert_states_of_kind(&tenant_a, &dev_a1.device_id, "policy_compile_limit").await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, "open");
        assert_eq!(alerts[0].severity, "high");
        assert_eq!(alerts[0].occurrences, 1);
        let detail: serde_json::Value = serde_json::from_str(&alerts[0].detail_json).expect("alert detail json");
        assert_eq!(detail["kind"], "set_limit_exceeded");
        assert_eq!(detail["family"], "defender");
        assert_eq!(detail["setting"], "exclusion_paths");
        assert_eq!(detail["count"], 70);
        assert_eq!(detail["limit"], 64);
        assert_eq!(detail["global_policy_version"], 1);
        assert_eq!(detail["builtin_policy_version"], 1);
        assert!(!alerts[0].detail_json.contains("SecretTenantExcl"), "must never leak exclusion values");
        assert!(!alerts[0].detail_json.contains("GlobalExcl"), "must never leak exclusion values");
        assert!(
            world.database.device_policy_lease_active(&dev_a1.device_id).await,
            "overflow must preserve 5-minute lease to avoid spin loops"
        );

        // Crafted `hello` with `policy_schemas = {}` MUST NOT resolve the open `policy_compile_limit` alert (`MT-123.2`, `PR-66`)!
        drop(dev_a1.ws);
        {
            let mut ws_empty =
                TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
            let _ = ws_empty.authenticate(&dev_a1.device_id, &dev_a1.key, world.now_ms()).await;
            ws_empty
                .send_agent_frame(
                    1,
                    None,
                    AgentFrame::Hello(Box::new(defender_hello(BTreeMap::new(), Some(set_a_before.sha256)))),
                )
                .await;
            assert_no_pending_server_frame(&mut ws_empty).await;
            drop(ws_empty);
        }
        let alerts_after_empty =
            world.database.alert_states_of_kind(&tenant_a, &dev_a1.device_id, "policy_compile_limit").await;
        assert_eq!(alerts_after_empty.len(), 1);
        assert_eq!(
            alerts_after_empty[0].state, "open",
            "policy_schemas = {{}} hello must not falsely resolve overflow alert"
        );

        // Reconnecting with `policy_schemas = {"defender": 1}` hits `MT-55` during `hello`, MUST keep the channel
        // open (not drop it!), and deduplicates onto the same alert (`occurrences = 2`, 1 row total)!
        let mut ws_back = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_back.authenticate(&dev_a1.device_id, &dev_a1.key, world.now_ms()).await;
        let mut seq_back = 1u64;
        ws_back
            .send_agent_frame(
                seq_back,
                None,
                AgentFrame::Hello(Box::new(defender_hello(defender_v1_schemas(), Some(set_a_before.sha256)))),
            )
            .await;
        seq_back += 1;
        assert_no_pending_server_frame(&mut ws_back).await;
        let alerts_after_back =
            world.database.alert_states_of_kind(&tenant_a, &dev_a1.device_id, "policy_compile_limit").await;
        assert_eq!(alerts_after_back.len(), 1);
        assert_eq!(alerts_after_back[0].state, "open");
        assert_eq!(alerts_after_back[0].occurrences, 2);

        // A device whose first `hello` overflows gets its alert from the channel, not from the recompiler: that
        // write wakes the fan-out too (`AL-29.2`).
        let (first_id, first_key) = enroll_device(world, &admin_cookie, &tenant_a, "SA2", 33).await;
        let mut ws_first = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let passes = world.delivery_passes();
        let _ = ws_first.authenticate(&first_id, &first_key, world.now_ms()).await;
        ws_first
            .send_agent_frame(1, None, AgentFrame::Hello(Box::new(defender_hello(defender_v1_schemas(), None))))
            .await;
        assert_no_pending_server_frame(&mut ws_first).await;
        world.until_delivery_woken(passes, "policy_compile_limit").await;
        drop(ws_first);

        // Recovery: Tenant A admin trims exclusions from 40 -> 20 (20 + 30 = 50 <= 64) with fresh step-up ->
        // live device receives the combined 50-exclusion policy AND the alert transitions to `resolved`!
        let fresh_recov = world.session(&admin).await;
        let recov_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policies/{}", pol_a.id),
                Some(&fresh_recov),
                Some(
                    &json!({
                        "base_version": pol_a.version,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                        "name": "Tenant A 40 Exclusions",
                        "document": { "exclusion_paths": make_paths("SecretTenantExcl", 20) }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(recov_r.status, 200, "recovery edit: {}", recov_r.text());

        let set_a_recov = recv_policy_set(&mut ws_back).await;
        ack_policy_set(&mut ws_back, &mut seq_back, &set_a_recov).await;
        let doc_recov = decode_set(&set_a_recov, &dev_a1.device_id);
        let CompiledFamily::Defender { settings: sr, .. } = doc_recov.families.get(DEFENDER_FAMILY).expect("defender")
        else {
            panic!("the defender family")
        };
        assert_eq!(sr.exclusion_paths.members.len(), 50);

        let alerts_resolved =
            world.database.alert_states_of_kind(&tenant_a, &dev_a1.device_id, "policy_compile_limit").await;
        assert_eq!(alerts_resolved.len(), 1);
        assert_eq!(alerts_resolved[0].state, "resolved");
        assert!(!alerts_resolved[0].has_notify_due, "notify_due_at must be NULL");
        assert!(!alerts_resolved[0].has_lease, "lease_until must be NULL");

        drop(ws_back);
        drop(dev_b1.ws);
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `MT-122`, `MT-123.1`, `MT-186.8`: when a schema change on `hello` hits a compile limit, the device must be
/// marked due (`builtin_policy_version = 0`) so `x_due_recompile` retries after the 5-minute lease expires without
/// requiring another policy edit.
#[test]
fn mt_122_mt_123_1_mt_186_8_hello_compile_limit_retries_after_lease_expiry() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(quick_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin-f163", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Retry Clinic").await;

        let (dev_id, dev_key) = enroll_device(world, &admin_cookie, &tenant, "Main", 0x63).await;

        // Create overflowing Defender cascade: 40 tenant exclusions + 30 global exclusions = 70 > 64.
        let _pol = create_and_assign_tenant_policy(
            world,
            &admin_cookie,
            &tenant,
            "Tenant 40",
            json!({ "exclusion_paths": make_paths("TenantExcl", 40) }),
        )
        .await;
        let global_r = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_cookie),
                Some(
                    &json!({
                        "base_version": 0,
                        "document": { "exclusion_paths": make_paths("GlobalExcl", 30) }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(global_r.status, 200, "{}", global_r.text());

        // First connect with empty `policy_schemas = {}` so the device compiles cleanly at current global/builtin
        // version (storing a valid empty-families compiled row at the latest versions).
        let mut ws1 = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws1.authenticate(&dev_id, &dev_key, world.now_ms()).await;
        ws1.send_agent_frame(1, None, AgentFrame::Hello(Box::new(defender_hello(BTreeMap::new(), None)))).await;
        assert_no_pending_server_frame(&mut ws1).await;
        drop(ws1);

        let scope = TenantScope::for_device(&world.db, &dev_id).await.expect("scope").expect("found");
        let before_compiled = {
            let mut rtx = scope.begin_read(&world.db).await.expect("read");
            let state = rtx.device_policy_delivery_state(&dev_id).await.expect("state").expect("row");
            let _ = rtx.rollback().await;
            state.compiled.expect("compiled at empty schemas")
        };

        // Reconnect announcing `policy_schemas = {"defender": 1}` -> hits compile limit during `hello`.
        let mut ws2 = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws2.authenticate(&dev_id, &dev_key, world.now_ms()).await;
        ws2.send_agent_frame(1, None, AgentFrame::Hello(Box::new(defender_hello(defender_v1_schemas(), None)))).await;
        assert_no_pending_server_frame(&mut ws2).await;

        let alerts_1 = world.database.alert_states_of_kind(&tenant, &dev_id, "policy_compile_limit").await;
        assert_eq!(alerts_1.len(), 1);
        assert_eq!(alerts_1[0].occurrences, 1);
        assert!(world.database.device_policy_lease_active(&dev_id).await);

        // Expire ONLY the 5-minute lease (zero policy edits) and run a recompiler sweep.
        world.database.make_policy_retry_due(&dev_id).await;
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let report = crate::recompiler::run_recompile_sweep_once(&world.state().0, &stop_rx).await.expect("sweep");
        assert_eq!(
            report.claimed, 1,
            "x_due_recompile must claim the device after lease expiry without another policy edit: {report:?}"
        );
        assert_eq!(report.limit_overflowed, 1, "recompiler must retry and hit compile limit again: {report:?}");

        let alerts_2 = world.database.alert_states_of_kind(&tenant, &dev_id, "policy_compile_limit").await;
        assert_eq!(alerts_2.len(), 1, "must deduplicate onto the single existing alert");
        assert_eq!(alerts_2[0].occurrences, 2, "retry must bump occurrence count without duplicate opened event");
        assert!(world.database.device_policy_lease_active(&dev_id).await, "retry must refresh 5-minute lease");

        let after_compiled = {
            let mut rtx = scope.begin_read(&world.db).await.expect("read");
            let state = rtx.device_policy_delivery_state(&dev_id).await.expect("state").expect("row");
            let _ = rtx.rollback().await;
            state.compiled.expect("old compiled row retained")
        };
        assert_eq!(after_compiled.sha256, before_compiled.sha256, "old compiled sha256 must stay untouched");
        assert_eq!(after_compiled.version, before_compiled.version, "old compiled version must stay untouched");

        drop(ws2);
        owned.stop().await;
    });
}
