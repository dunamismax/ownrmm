//! Real-socket integration tests for `P2.5a`: policy authoring, read-only preview, assignments, tenant tags,
//! device placement across sites/rings/tags, racing two previews, stale base-version rejection, in-transaction
//! weakening re-judgement, refused moves leaving targets unchanged, bypass defenses, `MT-55` overflow recovery,
//! live agent `policy.set` wakeup, and global policy authoring (`MT-63`, `MT-95`, `MT-96`, `MT-116` to `MT-120`).

use std::collections::BTreeMap;
use std::time::Duration;

use ownrmm_db::Role;
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::PlatformTx;
use ownrmm_proto::api::{
    CreatedEnrollmentToken, DeviceEffectivePolicy, DevicePlacementInfo, DevicePlacementResponse, DeviceRing,
    GlobalPolicyInfo, GlobalPolicyPreviewResponse, GlobalPolicyUpdateResponse, OsFamily, Page, PolicyAssignmentInfo,
    PolicyAssignmentResponse, PolicyCompileErrorKind, PolicyInfo, PolicyPreviewResponse, PolicySummary,
    PolicyUpdateResponse, PolicyWeakeningKind, PolicyWeakeningPass, SiteInfo, TagInfo,
};
use ownrmm_proto::channel::{AgentFrame, PolicySet, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Arch, Id, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::policy::DEFENDER_FAMILY;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json;

use super::authority::until;
use super::channel::{ClientWsEvent, TestWsClient, sample_hello};
use super::client::Payload;
use super::world::{Account, World, actions};
use super::*;
use crate::state::Listener;

async fn assert_no_pending_server_frame(ws: &mut TestWsClient) {
    ws.send_ping(b"sync-p25a").await;
    match ws.recv().await {
        ClientWsEvent::Pong(payload) => assert_eq!(payload, b"sync-p25a"),
        other => panic!("expected Pong with no pending server frame, got {other:?}"),
    }
}

async fn recv_policy_set(ws: &mut TestWsClient) -> PolicySet {
    let framed = ws.recv_server_frame().await;
    assert_eq!(framed.re, None, "policy.set is unsolicited");
    match framed.frame {
        ServerFrame::PolicySet(set) => set,
        other => panic!("expected PolicySet, got {other:?}"),
    }
}

pub(super) async fn create_site(world: &World, cookie: &str, tenant_id: &Id, name: &str) -> SiteInfo {
    let r = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/sites"),
            Some(cookie),
            Some(&json!({ "name": name }).to_string()),
        )
        .await;
    assert_eq!(r.status, 201, "create site: {}", r.text());
    serde_json::from_slice(&r.body).expect("SiteInfo")
}

async fn create_policy(
    world: &World,
    cookie: &str,
    tenant_id: &Id,
    name: &str,
    document: serde_json::Value,
) -> PolicyInfo {
    let body = json!({ "family": DEFENDER_FAMILY, "name": name, "document": document }).to_string();
    let r = world.call("POST", &format!("/api/v1/tenants/{tenant_id}/policies"), Some(cookie), Some(&body)).await;
    assert_eq!(r.status, 201, "create policy {name}: {}", r.text());
    serde_json::from_slice(&r.body).expect("PolicyInfo")
}

pub(super) async fn create_tag(world: &World, cookie: &str, tenant_id: &Id, name: &str, priority: i32) -> TagInfo {
    let body = json!({ "name": name, "priority": priority }).to_string();
    let r = world.call("POST", &format!("/api/v1/tenants/{tenant_id}/tags"), Some(cookie), Some(&body)).await;
    assert_eq!(r.status, 201, "create tag {name}: {}", r.text());
    serde_json::from_slice(&r.body).expect("TagInfo")
}

pub(super) async fn enroll_via_api(
    world: &World,
    cookie: &str,
    tenant_id: &Id,
    site_id: &Id,
    hostname: &str,
    seed: u8,
) -> (Id, SigningKey) {
    let tok_r = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/enrollment-tokens"),
            Some(cookie),
            Some(&json!({ "site_id": site_id.as_str(), "max_uses": 1, "lifetime_s": 3600 }).to_string()),
        )
        .await;
    assert_eq!(tok_r.status, 201, "create enrollment token: {}", tok_r.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_r.body).expect("CreatedEnrollmentToken");
    let token = EnrollmentToken::parse(&created.token).expect("valid token");
    let key = SigningKey::from_seed(KeyFamily::Device, &[seed; 32]);
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("v"),
        time_ms: world.now_ms(),
    };
    let body = build_enroll_request(&key, &token, facts).expect("enroll body");
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(CLIENT)
        .header("content-type", "application/json")
        .payload(Payload::Sized(body));
    let reply = world.server.send(Listener::Agent, &req).await;
    assert_eq!(reply.status, 200, "enroll {hostname}: {}", reply.text());
    let enrolled = EnrollResponse::decode(&reply.body).expect("EnrollResponse");
    (enrolled.device_id, key)
}

async fn tenant_audit_count(world: &World, tenant_id: &Id, admin: &Account) -> usize {
    world.tenant_audit(tenant_id, admin).await.len()
}

async fn platform_audit_count(world: &World) -> usize {
    let mut tx = PlatformTx::begin(&world.db).await.expect("ptx");
    tx.audit_entries(0, 1000).await.expect("platform audit").len()
}

/// `MT-116`, `MT-117`, `MT-118`, `MT-120`: full CRUD, pagination, strict query rejection, cosmetic rename
/// preserving `version`/`policy_revision`, no-op 0-audit short-circuit, revoked-device cleanup on tag delete,
/// foreign-tenant `404`, and archived-tenant `200`/`409`/`404` rules.
#[test]
fn mt_116_mt_118_policy_tag_assignment_crud_pagination_noops_and_validation() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(1), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("p25a-admin", true).await;
        let ta = world.operator("p25a-ta", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Policy Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Policy Tenant B").await;
        world.give(&tenant_a, &admin, &ta, Role::TenantAdmin).await;
        let ta_cookie = world.session(&ta).await;

        let site_a = create_site(world, &ta_cookie, &tenant_a, "Site A").await;
        let site_b = create_site(world, &admin_cookie, &tenant_b, "Site B").await;

        // Enroll one active and one revoked device in tenant A.
        let (dev_active, _) = enroll_via_api(world, &ta_cookie, &tenant_a, &site_a.id, "win-active", 0x11).await;
        let (dev_revoked, _) = enroll_via_api(world, &ta_cookie, &tenant_a, &site_a.id, "win-revoked", 0x12).await;

        // Create tags, place both devices on tag_1, then revoke dev_revoked so tag delete proves active+revoked
        // `device_tags` cleanup (MT-118, MT-120).
        let tag_1 = create_tag(world, &ta_cookie, &tenant_a, "Alpha Tag", 10).await;
        let tag_2 = create_tag(world, &ta_cookie, &tenant_a, "Beta Tag", 20).await;
        let tag_b = create_tag(world, &admin_cookie, &tenant_b, "Foreign Tag", 10).await;

        // Duplicate tag name or priority -> 409 conflict.
        let dup_name = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/tags"),
                Some(&ta_cookie),
                Some(r#"{"name":"Alpha Tag","priority":30}"#),
            )
            .await;
        assert_eq!((dup_name.status, error_code(&dup_name).as_str()), (409, "conflict"));
        let dup_prio = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/tags"),
                Some(&ta_cookie),
                Some(r#"{"name":"Gamma Tag","priority":10}"#),
            )
            .await;
        assert_eq!((dup_prio.status, error_code(&dup_prio).as_str()), (409, "conflict"));

        // Attach tag_1 to both devices, then revoke dev_revoked.
        for dev in [&dev_active, &dev_revoked] {
            let r = world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{tenant_a}/devices/{dev}/placement"),
                    Some(&ta_cookie),
                    Some(
                        &json!({
                            "site_id": site_a.id.as_str(),
                            "ring": "standard",
                            "tag_ids": [tag_1.id.as_str()],
                            "base_tenant_revision": null,
                            "base_global_version": null,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(r.status, 200, "place dev: {}", r.text());
        }
        let rev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_revoked}/revoke"),
                Some(&ta_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!(rev_r.status, 200);

        // Policy CRUD: create 3 policies, test duplicate name (409), invalid family (400), strict queries (400).
        let pol_1 = create_policy(
            world,
            &ta_cookie,
            &tenant_a,
            "A-Baseline",
            json!({ "network_protection": { "value": "block", "locked": true } }),
        )
        .await;
        let pol_2 = create_policy(
            world,
            &ta_cookie,
            &tenant_a,
            "B-Strict",
            json!({ "pua_protection": { "value": "block", "locked": true } }),
        )
        .await;
        let pol_b = create_policy(world, &admin_cookie, &tenant_b, "Foreign Pol", json!({})).await;

        assert_eq!(
            world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/policies"),
                    Some(&ta_cookie),
                    Some(r#"{"family":"defender","name":"A-Baseline","document":{}}"#),
                )
                .await
                .status,
            409
        );
        assert_eq!(
            world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/policies"),
                    Some(&ta_cookie),
                    Some(r#"{"family":"bitlocker","name":"Unsupported","document":{}}"#),
                )
                .await
                .status,
            400
        );
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/policies?unknown=1"), Some(&ta_cookie), None)
                .await
                .status,
            400
        );
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/tags?after=+10"), Some(&ta_cookie), None)
                .await
                .status,
            400
        );
        // Syntactically valid unknown family filter returns empty page (MT-118).
        let empty_fam = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/policies?family=other_fam"), Some(&ta_cookie), None)
            .await;
        assert_eq!(empty_fam.status, 200);
        let empty_page: Page<PolicySummary> = serde_json::from_slice(&empty_fam.body).expect("Page");
        assert!(empty_page.items.is_empty());

        // List tags with keyset ?after=10 returns only Beta Tag (priority 20).
        let tags_after =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/tags?after=10"), Some(&ta_cookie), None).await;
        assert_eq!(tags_after.status, 200);
        let tag_page: Page<TagInfo> = serde_json::from_slice(&tags_after.body).expect("Page<TagInfo>");
        assert_eq!(tag_page.items.len(), 1);
        assert_eq!(tag_page.items[0].id, tag_2.id);

        // Cosmetic name-only rename preserves `policies.version` and `tenants.policy_revision` (MT-117.1).
        let rev_before_rename = pol_1.tenant_revision;
        let renamed_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policies/{}", pol_1.id),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "base_version": pol_1.version,
                        "base_tenant_revision": rev_before_rename,
                        "base_global_version": 0,
                        "name": "A-Baseline Renamed",
                        "document": { "network_protection": { "value": "block", "locked": true } }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(renamed_r.status, 200, "rename: {}", renamed_r.text());
        let renamed: PolicyUpdateResponse = serde_json::from_slice(&renamed_r.body).expect("PolicyUpdateResponse");
        assert_eq!(renamed.policy.version, pol_1.version, "name-only rename must keep version unchanged");
        assert_eq!(
            renamed.policy.tenant_revision, rev_before_rename,
            "name-only rename must keep policy_revision unchanged"
        );
        assert_eq!(renamed.compiled_devices, 0);
        assert!(!renamed.weakened);

        // Identical PUT is a 200 no-op with 0 audit entries (MT-118, MT-120).
        let audit_before_noop = tenant_audit_count(world, &tenant_a, &admin).await;
        let noop_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policies/{}", pol_1.id),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "base_version": renamed.policy.version,
                        "base_tenant_revision": rev_before_rename,
                        "base_global_version": 0,
                        "name": "A-Baseline Renamed",
                        "document": { "network_protection": { "value": "block", "locked": true } }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(noop_r.status, 200);
        assert_eq!(tenant_audit_count(world, &tenant_a, &admin).await, audit_before_noop);

        // Assign pol_1 to revoked device -> 409 conflict; foreign policy/site/tag -> 404; bad UUID -> 400.
        let assign_revoked = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policy-assignments"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "policy_id": pol_1.id.as_str(),
                        "target": { "level": "device", "device_id": dev_revoked.as_str() },
                        "base_policy_version": 1,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((assign_revoked.status, error_code(&assign_revoked).as_str()), (409, "conflict"));

        let assign_foreign = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policy-assignments"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "policy_id": pol_b.id.as_str(),
                        "target": { "level": "tenant" },
                        "base_policy_version": 1,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((assign_foreign.status, error_code(&assign_foreign).as_str()), (404, "not_found"));

        let place_foreign_site = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_active}/placement"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "site_id": site_b.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((place_foreign_site.status, error_code(&place_foreign_site).as_str()), (404, "not_found"));

        let place_foreign_tag = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_active}/placement"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "site_id": site_a.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [tag_b.id.as_str()],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((place_foreign_tag.status, error_code(&place_foreign_tag).as_str()), (404, "not_found"));

        let bad_uuid = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_active}/placement"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "site_id": "not-a-uuid",
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((bad_uuid.status, error_code(&bad_uuid).as_str()), (400, "bad_request"));

        // Assign pol_2 to tag_1, verify filtered GET /policy-assignments, verify no-op re-assign writes 0 audit.
        let assign_tag = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policy-assignments"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "policy_id": pol_2.id.as_str(),
                        "target": { "level": "tag", "tag_id": tag_1.id.as_str() },
                        "base_policy_version": 1,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(assign_tag.status, 200, "{}", assign_tag.text());
        let assign_tag_resp: PolicyAssignmentResponse =
            serde_json::from_slice(&assign_tag.body).expect("PolicyAssignmentResponse");
        let audit_before_assign_noop = tenant_audit_count(world, &tenant_a, &admin).await;
        let assign_noop = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/policy-assignments"),
                Some(&ta_cookie),
                Some(
                    &json!({
                        "policy_id": pol_2.id.as_str(),
                        "target": { "level": "tag", "tag_id": tag_1.id.as_str() },
                        "base_policy_version": 1,
                        "base_tenant_revision": assign_tag_resp.tenant_revision,
                        "base_global_version": 0,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(assign_noop.status, 200);
        assert_eq!(tenant_audit_count(world, &tenant_a, &admin).await, audit_before_assign_noop);

        let filtered_a = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/policy-assignments?level=tag&policy_id={}", pol_2.id),
                Some(&ta_cookie),
                None,
            )
            .await;
        assert_eq!(filtered_a.status, 200);
        let a_page: Page<PolicyAssignmentInfo> = serde_json::from_slice(&filtered_a.body).expect("Page");
        assert_eq!(a_page.items.len(), 1);
        assert_eq!(a_page.items[0].id, assign_tag_resp.assignment.id);

        // MT-146: a tag that a rule targets is in use, and the refusal changes and records nothing.
        let audit_before_refusal = tenant_audit_count(world, &tenant_a, &admin).await;
        world.database.rule_on_tag(&tag_1.id).await;
        let in_use = world
            .call("DELETE", &format!("/api/v1/tenants/{tenant_a}/tags/{}", tag_1.id), Some(&ta_cookie), None)
            .await;
        assert_eq!((in_use.status, error_code(&in_use).as_str()), (409, "conflict"));
        assert_eq!(tenant_audit_count(world, &tenant_a, &admin).await, audit_before_refusal);
        world.database.delete_rule_on_tag(&tag_1.id).await;

        // A decision on an update that was made for the tag ends with it (WU-124).
        let decision_id = crate::entropy::new_id().expect("an id");
        let scope = ownrmm_db::TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup");
        let scope = scope.expect("a super_admin's scope");
        let mut tx = scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(ownrmm_db::Hold::Exclusive).await.expect("tenant");
        let target = ownrmm_db::PolicyTarget::Tag(tag_1.id.clone());
        let held = ownrmm_db::NewDecision {
            id: &decision_id,
            key: &ownrmm_proto::policy::UpdateKey::Kb(5_000_001),
            decision: ownrmm_proto::policy::UpdateDecision::Hold,
            locked: false,
            reason: "breaks the scanner",
            by: &admin.id,
            now_ms: world.now_ms(),
        };
        tx.set_update_decision(&target, &held, 5).await.expect("set");
        tx.commit().await.expect("commit");

        // Delete tag_1 (carries strict pol_2 and is attached to both dev_active and dev_revoked):
        // requires step-up, deletes both active+revoked device_tags (`devices_untagged == 2`) and assignment (`1`).
        let del_tag = world
            .call("DELETE", &format!("/api/v1/tenants/{tenant_a}/tags/{}", tag_1.id), Some(&ta_cookie), None)
            .await;
        assert_eq!(del_tag.status, 204, "delete tag_1: {}", del_tag.text());
        let chain = world.tenant_audit(&tenant_a, &admin).await;
        let last = chain.last().expect("tag.delete entry");
        assert_eq!(last.entry.action, "tag.delete");
        let detail = &last.entry.detail;
        assert_eq!(detail.get("devices_untagged"), Some(&ownrmm_proto::json::Value::Int(2)));
        assert_eq!(detail.get("assignments_removed"), Some(&ownrmm_proto::json::Value::Int(1)));
        assert_eq!(detail.get("decisions_ended"), Some(&ownrmm_proto::json::Value::Int(1)));
        let mut tx = scope.begin_read(&world.db).await.expect("begin");
        assert_eq!(tx.update_decisions().await.expect("read"), []);
        let ended = tx.ended_update_decisions(None, 5).await.expect("read");
        let ended: Vec<_> = ended.into_iter().map(|e| (e.decision.id, e.ended, e.ended_by)).collect();
        assert_eq!(ended, [(decision_id, ownrmm_db::DecisionEnd::TargetDeleted, ta.id.clone())]);
        drop(tx);

        // Archived tenant rules (MT-7, MT-116, MT-117.5): archive tenant_b, then check GET vs preview vs write.
        let arch =
            world.call("POST", &format!("/api/v1/tenants/{tenant_b}/archive"), Some(&admin_cookie), Some("{}")).await;
        assert_eq!(arch.status, 200, "archive tenant_b: {}", arch.text());
        assert_eq!(
            world.call("GET", &format!("/api/v1/tenants/{tenant_b}/policies"), Some(&admin_cookie), None).await.status,
            200
        );
        assert_eq!(
            world.call("GET", &format!("/api/v1/tenants/{tenant_b}/tags"), Some(&admin_cookie), None).await.status,
            200
        );
        // Preview on archived tenant returns 409 for super_admin!
        let arch_prev = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_b}/policies/preview"),
                Some(&admin_cookie),
                Some(
                    &json!({
                        "kind": "delete_policy",
                        "policy_id": pol_b.id.as_str(),
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((arch_prev.status, error_code(&arch_prev).as_str()), (409, "conflict"));
        let arch_write = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_b}/tags"),
                Some(&admin_cookie),
                Some(r#"{"name":"Archived Tag","priority":99}"#),
            )
            .await;
        assert_eq!((arch_write.status, error_code(&arch_write).as_str()), (409, "conflict"));

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `MT-117`: racing two previews, stale base-version rejection across policy/tenant/global revisions,
/// concurrent commit race, and in-transaction weakening re-judgement under exclusive tenant lock.
#[test]
fn mt_117_racing_two_previews_stale_base_versions_and_in_tx_weakening_rejudgement() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(1), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("race-admin", true).await;
        let ta1 = world.operator("race-ta1", false).await;
        let ta2 = world.operator("race-ta2", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Race Tenant").await;
        world.give(&tenant, &admin, &ta1, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &ta2, Role::TenantAdmin).await;
        let c1 = world.session(&ta1).await;
        let c2 = world.session(&ta2).await;

        let site = create_site(world, &c1, &tenant, "HQ").await;
        let (dev_id, _) = enroll_via_api(world, &c1, &tenant, &site.id, "race-win-1", 0x21).await;
        let pol = create_policy(
            world,
            &c1,
            &tenant,
            "Site Baseline",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        let assign_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/policy-assignments"),
                Some(&c1),
                Some(
                    &json!({
                        "policy_id": pol.id.as_str(),
                        "target": { "level": "site", "site_id": site.id.as_str() },
                        "base_policy_version": pol.version,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(assign_r.status, 200);

        // --- Race A: Two operators preview editing the same policy concurrently ---
        let prev_req_1 = json!({
            "kind": "update_policy",
            "policy_id": pol.id.as_str(),
            "document": {
                "network_protection": { "value": "block", "locked": true },
                "pua_protection": { "value": "block", "locked": false }
            }
        })
        .to_string();
        let prev_req_2 = json!({
            "kind": "update_policy",
            "policy_id": pol.id.as_str(),
            "document": {
                "network_protection": { "value": "block", "locked": true },
                "cloud_block_level": { "value": "high", "locked": false }
            }
        })
        .to_string();
        let preview_path = format!("/api/v1/tenants/{tenant}/policies/preview");
        let (p1_r, p2_r) = tokio::join!(
            world.call("POST", &preview_path, Some(&c1), Some(&prev_req_1)),
            world.call("POST", &preview_path, Some(&c2), Some(&prev_req_2)),
        );
        assert_eq!(p1_r.status, 200, "preview 1: {}", p1_r.text());
        assert_eq!(p2_r.status, 200, "preview 2: {}", p2_r.text());
        let p1: PolicyPreviewResponse = serde_json::from_slice(&p1_r.body).expect("p1");
        let p2: PolicyPreviewResponse = serde_json::from_slice(&p2_r.body).expect("p2");
        assert_eq!(p1.policy_version, Some(1));
        assert_eq!(p2.policy_version, Some(1));
        assert_eq!(p1.tenant_revision, p2.tenant_revision);

        // Race both commits concurrently against the same base_version = 1: exactly one wins (200),
        // the other loses with 409 conflict!
        let commit_1 = json!({
            "base_version": p1.policy_version.expect("v1"),
            "base_tenant_revision": p1.tenant_revision,
            "base_global_version": p1.global_policy_version,
            "name": "Site Baseline",
            "document": {
                "network_protection": { "value": "block", "locked": true },
                "pua_protection": { "value": "block", "locked": false }
            }
        })
        .to_string();
        let commit_2 = json!({
            "base_version": p2.policy_version.expect("v1"),
            "base_tenant_revision": p2.tenant_revision,
            "base_global_version": p2.global_policy_version,
            "name": "Site Baseline",
            "document": {
                "network_protection": { "value": "block", "locked": true },
                "cloud_block_level": { "value": "high", "locked": false }
            }
        })
        .to_string();
        let update_path = format!("/api/v1/tenants/{tenant}/policies/{}", pol.id);
        let (u1_r, u2_r) = tokio::join!(
            world.call("PUT", &update_path, Some(&c1), Some(&commit_1)),
            world.call("PUT", &update_path, Some(&c2), Some(&commit_2)),
        );
        let mut statuses = [u1_r.status, u2_r.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 409], "concurrent race: u1={} u2={}", u1_r.text(), u2_r.text());
        let loser = if u1_r.status == 409 { &u1_r } else { &u2_r };
        assert_eq!(error_code(loser), "conflict");

        // --- Race B: Stale base_global_version rejected even on tag rename (MT-119.7) ---
        let tag = create_tag(world, &c1, &tenant, "Tag Rev Check", 50).await;
        let g_r = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&admin_cookie),
                Some(r#"{"base_version":0,"document":{"pua_protection":{"value":"block","locked":false}}}"#),
            )
            .await;
        assert_eq!(g_r.status, 200, "global update: {}", g_r.text());
        let stale_tag = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/tags/{}", tag.id),
                Some(&c1),
                Some(
                    &json!({
                        "name": "Tag Renamed Stale Global",
                        "priority": 50,
                        "base_tenant_revision": null,
                        "base_global_version": 0,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((stale_tag.status, error_code(&stale_tag).as_str()), (409, "conflict"));

        // --- Race C: Preview saw non-weakening, concurrent commit changed state, commit re-judges weakening ---
        // Setup: tenant policy sets `network_protection: block` (unlocked) AND site_2 policy sets
        // `network_protection: block` (unlocked). A device sits on site_2.
        let site_2 = create_site(world, &c1, &tenant, "Branch").await;
        let place_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"),
                Some(&c1),
                Some(
                    &json!({
                        "site_id": site_2.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(place_r.status, 200, "move to site_2: {}", place_r.text());

        let pol_tenant = create_policy(
            world,
            &c1,
            &tenant,
            "Tenant Block",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        let pol_site2 = create_policy(
            world,
            &c1,
            &tenant,
            "Branch Block",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{tenant}/policy-assignments"),
                    Some(&c1),
                    Some(
                        &json!({
                            "policy_id": pol_tenant.id.as_str(),
                            "target": { "level": "tenant" },
                            "base_policy_version": 1,
                            "base_tenant_revision": null,
                            "base_global_version": null,
                        })
                        .to_string(),
                    ),
                )
                .await
                .status,
            200
        );
        let assign_site2_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/policy-assignments"),
                Some(&c1),
                Some(
                    &json!({
                        "policy_id": pol_site2.id.as_str(),
                        "target": { "level": "site", "site_id": site_2.id.as_str() },
                        "base_policy_version": 1,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(assign_site2_r.status, 200);
        let assign_site2: PolicyAssignmentResponse =
            serde_json::from_slice(&assign_site2_r.body).expect("assign_site2");

        // Operator 1 previews unassigning pol_site2: because pol_tenant ALSO sets `network_protection: block`,
        // preview says `weakens_defender == false` and `requires_step_up == false`!
        let prev_unassign_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&c1),
                Some(
                    &json!({ "kind": "unassign_policy", "assignment_id": assign_site2.assignment.id.as_str() })
                        .to_string(),
                ),
            )
            .await;
        assert_eq!(prev_unassign_r.status, 200, "{}", prev_unassign_r.text());
        let prev_unassign: PolicyPreviewResponse = serde_json::from_slice(&prev_unassign_r.body).expect("prev");
        assert!(!prev_unassign.weakens_defender, "while pol_tenant holds block, unassigning site_2 does not weaken");
        assert!(!prev_unassign.requires_step_up);

        // Now advance time so ta1's step-up proof goes stale, while ta2 gets a fresh session and weakens
        // pol_tenant from `block` to `audit`!
        world.wall().advance_ms(300_000);
        let c2_fresh = world.session(&ta2).await;
        let weaken_tenant_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/policies/{}", pol_tenant.id),
                Some(&c2_fresh),
                Some(
                    &json!({
                        "base_version": 1,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                        "name": "Tenant Block",
                        "document": { "network_protection": { "value": "audit", "locked": false } }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(weaken_tenant_r.status, 200, "weaken tenant: {}", weaken_tenant_r.text());

        // Now ta1 (with stale proof) tries to commit unassigning site_2 WITHOUT a base_tenant_revision check
        // (so only in-transaction weakening re-judgement can stop it!):
        let audit_before_refuse = tenant_audit_count(world, &tenant, &admin).await;
        let refused = world
            .call(
                "DELETE",
                &format!("/api/v1/tenants/{tenant}/policy-assignments/{}", assign_site2.assignment.id),
                Some(&c1),
                None,
            )
            .await;
        assert_eq!(
            (refused.status, error_code(&refused).as_str()),
            (403, "step_up_required"),
            "commit must re-judge weakening inside transaction and refuse stale proof"
        );
        assert_eq!(tenant_audit_count(world, &tenant, &admin).await, audit_before_refuse);

        // Verify assignment still exists untouched!
        let still_there = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/policy-assignments?level=site&policy_id={}", pol_site2.id),
                Some(&c1),
                None,
            )
            .await;
        assert_eq!(still_there.status, 200);
        let page: Page<PolicyAssignmentInfo> = serde_json::from_slice(&still_there.body).expect("page");
        assert_eq!(page.items.len(), 1, "refused unassign must leave assignment intact");

        // Also if ta1 DID pass `base_tenant_revision` from the preview, stale revision is rejected 409!
        let stale_del = world
            .call(
                "DELETE",
                &format!(
                    "/api/v1/tenants/{tenant}/policy-assignments/{}?base_tenant_revision={}",
                    assign_site2.assignment.id, prev_unassign.tenant_revision
                ),
                Some(&c2_fresh),
                None,
            )
            .await;
        assert_eq!((stale_del.status, error_code(&stale_del).as_str()), (409, "conflict"));

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `MT-117`, `MT-115`: moving a device across sites, rings, and tags — refused weakening moves change NO target
/// and send NO `policy.set`; approved moves recompile, match preview `after_document`/`after_sha256` byte-for-byte,
/// and push `policy.set` to the live connected agent channel.
#[test]
fn mt_117_device_placement_moves_refused_move_changes_no_target_and_live_agent_wakeup() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(1), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("move-admin", true).await;
        let ta = world.operator("move-ta", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Placement Tenant").await;
        world.give(&tenant, &admin, &ta, Role::TenantAdmin).await;
        let fresh = world.session(&ta).await;

        let site_strict = create_site(world, &fresh, &tenant, "Strict Site").await;
        let site_loose = create_site(world, &fresh, &tenant, "Loose Site").await;
        let tag_weak = create_tag(world, &fresh, &tenant, "Weak Tag", 50).await;
        let tag_strict = create_tag(world, &fresh, &tenant, "Strict Tag", 10).await;

        let pol_strict = create_policy(
            world,
            &fresh,
            &tenant,
            "Strict Defender",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        let pol_weak = create_policy(
            world,
            &fresh,
            &tenant,
            "Weak Defender",
            json!({ "network_protection": { "value": "off", "locked": false } }),
        )
        .await;
        let pol_pua_strict = create_policy(
            world,
            &fresh,
            &tenant,
            "Strict PUA",
            json!({ "pua_protection": { "value": "block", "locked": false } }),
        )
        .await;

        // Assign strict policy to site_strict, weak policy to canary ring and tag_weak, pua policy to tag_strict.
        for (pol, target) in [
            (&pol_strict, json!({ "level": "site", "site_id": site_strict.id.as_str() })),
            (&pol_weak, json!({ "level": "ring", "ring": "canary" })),
            (&pol_weak, json!({ "level": "tag", "tag_id": tag_weak.id.as_str() })),
            (&pol_pua_strict, json!({ "level": "tag", "tag_id": tag_strict.id.as_str() })),
        ] {
            let r = world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{tenant}/policy-assignments"),
                    Some(&fresh),
                    Some(
                        &json!({
                            "policy_id": pol.id.as_str(),
                            "target": target,
                            "base_policy_version": 1,
                            "base_tenant_revision": null,
                            "base_global_version": null,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(r.status, 200, "assign: {}", r.text());
        }

        // Enroll and connect live Windows agent on site_strict.
        let (dev_id, key) = enroll_via_api(world, &fresh, &tenant, &site_strict.id, "move-win-1", 0x31).await;
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(&dev_id, &key, world.now_ms()).await;
        let mut hello = sample_hello(&[]);
        hello.policy_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)]);
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
        until("hello registered", || {
            world.state().0.channels.connection_info(&dev_id).is_some_and(|info| info.hello_received)
        })
        .await;
        let initial_set = recv_policy_set(&mut ws).await;
        assert_no_pending_server_frame(&mut ws).await;

        // Make a stale session for ta (no fresh step-up).
        let stale = world.session(&ta).await;
        world.wall().advance_ms(300_000);
        // Advance past policy_set_min_interval (10s) so subsequent policy.set pushes immediately.
        world.wall().advance_ms(15_000);

        // 1. Non-weakening move (attach tag_strict) succeeds with STALE proof and wakes live agent!
        let non_weak_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"),
                Some(&stale),
                Some(
                    &json!({
                        "site_id": site_strict.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [tag_strict.id.as_str()],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(non_weak_r.status, 200, "non-weak placement: {}", non_weak_r.text());
        let non_weak: DevicePlacementResponse = serde_json::from_slice(&non_weak_r.body).expect("resp");
        assert!(!non_weak.weakened);
        assert!(non_weak.hash_changed);
        let pushed_strict = recv_policy_set(&mut ws).await;
        assert_ne!(pushed_strict.sha256, initial_set.sha256);
        assert_no_pending_server_frame(&mut ws).await;

        // Snapshot placement, effective policy, and audit count BEFORE refused moves.
        let before_pl: DevicePlacementInfo = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"), Some(&stale), None)
                .await
                .body,
        )
        .expect("before placement");
        let before_eff: DeviceEffectivePolicy = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/policy"), Some(&stale), None)
                .await
                .body,
        )
        .expect("before eff");
        let audit_before = tenant_audit_count(world, &tenant, &admin).await;

        // 2. Refused weakening moves across ALL THREE placement dimensions (site, ring, tag):
        // every one returns 403 step_up_required and changes NO target!
        for (label, target_site, target_ring, target_tags) in [
            ("site move to site_loose", &site_loose.id, "standard", vec![tag_strict.id.as_str()]),
            ("ring move to canary", &site_strict.id, "canary", vec![tag_strict.id.as_str()]),
            (
                "tag move adding tag_weak",
                &site_strict.id,
                "standard",
                vec![tag_strict.id.as_str(), tag_weak.id.as_str()],
            ),
            ("removing tag_strict", &site_strict.id, "standard", vec![]),
        ] {
            let refused = world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"),
                    Some(&stale),
                    Some(
                        &json!({
                            "site_id": target_site.as_str(),
                            "ring": target_ring,
                            "tag_ids": target_tags,
                            "base_tenant_revision": before_pl.tenant_revision,
                            "base_global_version": 0,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(
                (refused.status, error_code(&refused).as_str()),
                (403, "step_up_required"),
                "expected step_up_required for {label}"
            );

            // Assert zero mutation: placement, effective policy, audit chain, and live agent all untouched!
            let after_pl: DevicePlacementInfo = serde_json::from_slice(
                &world
                    .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"), Some(&stale), None)
                    .await
                    .body,
            )
            .expect("after placement");
            let after_eff: DeviceEffectivePolicy = serde_json::from_slice(
                &world
                    .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/policy"), Some(&stale), None)
                    .await
                    .body,
            )
            .expect("after eff");
            assert_eq!(after_pl, before_pl, "refused {label} changed device placement!");
            assert_eq!(after_eff, before_eff, "refused {label} changed compiled/effective policy!");
            assert_eq!(tenant_audit_count(world, &tenant, &admin).await, audit_before, "refused {label} wrote audit!");
            assert_no_pending_server_frame(&mut ws).await;
        }

        // 3. Preview the combined weakening move, then commit with fresh step-up, and assert preview-to-commit
        // byte-for-byte parity AND live agent policy.set wakeup!
        let fresh_2 = world.session(&ta).await;
        world.wall().advance_ms(15_000);
        let prev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh_2),
                Some(
                    &json!({
                        "kind": "place_device",
                        "device_id": dev_id.as_str(),
                        "site_id": site_loose.id.as_str(),
                        "ring": "canary",
                        "tag_ids": [tag_weak.id.as_str()],
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(prev_r.status, 200, "preview: {}", prev_r.text());
        let preview: PolicyPreviewResponse = serde_json::from_slice(&prev_r.body).expect("preview");
        assert!(preview.weakens_defender);
        assert!(preview.requires_step_up);
        assert_eq!(preview.sample_devices.len(), 1);

        let moved_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"),
                Some(&fresh_2),
                Some(
                    &json!({
                        "site_id": site_loose.id.as_str(),
                        "ring": "canary",
                        "tag_ids": [tag_weak.id.as_str()],
                        "base_tenant_revision": preview.tenant_revision,
                        "base_global_version": preview.global_policy_version,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(moved_r.status, 200, "approved move: {}", moved_r.text());
        let moved: DevicePlacementResponse = serde_json::from_slice(&moved_r.body).expect("moved");
        assert!(moved.weakened);
        assert!(moved.hash_changed);
        assert_eq!(moved.placement.site_id, site_loose.id);
        assert_eq!(moved.placement.ring, DeviceRing::Canary);
        assert_eq!(moved.placement.tags.len(), 1);
        assert_eq!(moved.placement.tags[0].id, tag_weak.id);

        let pushed_weak = recv_policy_set(&mut ws).await;
        assert_ne!(pushed_weak.sha256, pushed_strict.sha256);

        // Preview-to-commit parity (MT-117.5): GET .../devices/{id}/policy matches preview after_document & after_sha256!
        let eff_after: DeviceEffectivePolicy = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/policy"), Some(&fresh_2), None)
                .await
                .body,
        )
        .expect("eff after");
        assert_eq!(eff_after.effective_sha256.as_deref(), Some(preview.sample_devices[0].after_sha256.as_str()));
        assert_eq!(eff_after.effective_document.as_ref(), Some(&preview.sample_devices[0].after_document));

        ws.send_close(1000, "").await;
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `MT-117`: weakening bypass defenses — empty target, non-empty target hidden by narrower device override,
/// `LocksIgnored` parked weak value, `DF-61` built-in floor equality, `server_primary_antivirus` flip, and
/// global-induced `MT-55` >64-exclusion overflow & stepped-up tenant recovery.
#[test]
fn mt_117_weakening_bypass_defenses_empty_target_override_locks_ignored_and_overflow_recovery() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(1), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("bypass-admin", true).await;
        let ta = world.operator("bypass-ta", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Bypass Tenant").await;
        world.give(&tenant, &admin, &ta, Role::TenantAdmin).await;
        let fresh = world.session(&ta).await;

        let site = create_site(world, &fresh, &tenant, "Main Site").await;
        let empty_tag = create_tag(world, &fresh, &tenant, "Empty Tag", 10).await;
        let (dev_id, _) = enroll_via_api(world, &fresh, &tenant, &site.id, "bypass-win-1", 0x41).await;

        // 1. Empty target bypass: weak policy onto an empty tag requires step-up and populates target_previews.
        let pol_weak = create_policy(
            world,
            &fresh,
            &tenant,
            "Weak Tag Policy",
            json!({ "network_protection": { "value": "off", "locked": false } }),
        )
        .await;
        let empty_prev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh),
                Some(
                    &json!({
                        "kind": "assign_policy",
                        "policy_id": pol_weak.id.as_str(),
                        "target": { "level": "tag", "tag_id": empty_tag.id.as_str() },
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(empty_prev_r.status, 200);
        let empty_prev: PolicyPreviewResponse = serde_json::from_slice(&empty_prev_r.body).expect("empty_prev");
        assert!(empty_prev.empty_target_evaluated);
        assert!(empty_prev.empty_target_weakened);
        assert!(empty_prev.weakens_defender);
        assert!(empty_prev.requires_step_up);
        assert_eq!(empty_prev.target_previews.len(), 1);
        assert!(empty_prev.target_previews[0].empty_scope);

        // 2. Non-empty target with narrower device override (Q-87 Finding #1):
        // Lock `network_protection: block` directly on `dev_id` and assign `block` to `site`.
        // Weakening `site`'s policy does NOT change `dev_id`'s effective value, yet target-baseline evaluation
        // on `site` catches the weakening so future devices enrolled into `site` cannot be weakened silently!
        let pol_dev_lock = create_policy(
            world,
            &fresh,
            &tenant,
            "Device Lock",
            json!({ "network_protection": { "value": "block", "locked": true } }),
        )
        .await;
        let pol_site = create_policy(
            world,
            &fresh,
            &tenant,
            "Site Policy",
            json!({ "network_protection": { "value": "block", "locked": false } }),
        )
        .await;
        for (pol, target) in [
            (&pol_dev_lock, json!({ "level": "device", "device_id": dev_id.as_str() })),
            (&pol_site, json!({ "level": "site", "site_id": site.id.as_str() })),
        ] {
            assert_eq!(
                world
                    .call(
                        "PUT",
                        &format!("/api/v1/tenants/{tenant}/policy-assignments"),
                        Some(&fresh),
                        Some(
                            &json!({
                                "policy_id": pol.id.as_str(),
                                "target": target,
                                "base_policy_version": 1,
                                "base_tenant_revision": null,
                                "base_global_version": null,
                            })
                            .to_string(),
                        ),
                    )
                    .await
                    .status,
                200
            );
        }
        let override_prev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh),
                Some(
                    &json!({
                        "kind": "update_policy",
                        "policy_id": pol_site.id.as_str(),
                        "document": { "network_protection": { "value": "off", "locked": false } }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(override_prev_r.status, 200);
        let override_prev: PolicyPreviewResponse = serde_json::from_slice(&override_prev_r.body).expect("override");
        assert!(override_prev.weakens_defender, "target baseline must catch non-empty override bypass");
        assert!(override_prev.requires_step_up);
        assert_eq!(override_prev.target_previews.len(), 1);
        assert!(!override_prev.target_previews[0].empty_scope);
        assert!(override_prev.target_previews[0].weakens);
        assert!(override_prev.findings.iter().any(|f| f.includes_target_baseline));

        // 3. `LocksIgnored` pass: tenant policy locks `pua_protection: block`, then editing `pol_dev_lock` to
        // park `pua_protection: off` under that lock STILL requires step-up (`LocksIgnored`).
        let pol_t_lock = create_policy(
            world,
            &fresh,
            &tenant,
            "Tenant PUA Lock",
            json!({ "pua_protection": { "value": "block", "locked": true } }),
        )
        .await;
        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{tenant}/policy-assignments"),
                    Some(&fresh),
                    Some(
                        &json!({
                            "policy_id": pol_t_lock.id.as_str(),
                            "target": { "level": "tenant" },
                            "base_policy_version": 1,
                            "base_tenant_revision": null,
                            "base_global_version": null,
                        })
                        .to_string(),
                    ),
                )
                .await
                .status,
            200
        );
        let parked_prev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh),
                Some(
                    &json!({
                        "kind": "update_policy",
                        "policy_id": pol_dev_lock.id.as_str(),
                        "document": {
                            "network_protection": { "value": "block", "locked": true },
                            "pua_protection": { "value": "off", "locked": false }
                        }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(parked_prev_r.status, 200);
        let parked_prev: PolicyPreviewResponse = serde_json::from_slice(&parked_prev_r.body).expect("parked");
        assert!(parked_prev.weakens_defender);
        assert!(
            parked_prev
                .findings
                .iter()
                .any(|f| f.pass == PolicyWeakeningPass::LocksIgnored && f.setting == "pua_protection"),
            "expected LocksIgnored finding: {:?}",
            parked_prev.findings
        );

        // 4. `DF-61` built-in floor -> explicit equal value (`BuiltinFloorToExplicit`) and `server_primary_antivirus`
        // choice change (`ChoiceChanged`) both require step-up (`MT-96`).
        let pol_floor = create_policy(
            world,
            &fresh,
            &tenant,
            "Built-in Equal",
            json!({ "network_protection": { "value": "audit", "locked": false } }),
        )
        .await;
        let floor_prev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh),
                Some(
                    &json!({
                        "kind": "assign_policy",
                        "policy_id": pol_floor.id.as_str(),
                        "target": { "level": "tag", "tag_id": empty_tag.id.as_str() },
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(floor_prev_r.status, 200);
        let floor_prev: PolicyPreviewResponse = serde_json::from_slice(&floor_prev_r.body).expect("floor");
        assert!(floor_prev.weakens_defender, "DF-61 builtin floor -> explicit equal value must require step-up");
        assert!(
            floor_prev.findings.iter().any(|f| f.kind == PolicyWeakeningKind::BuiltinFloorToExplicit),
            "expected BuiltinFloorToExplicit: {:?}",
            floor_prev.findings
        );

        let pol_srv_av = create_policy(
            world,
            &fresh,
            &tenant,
            "Server AV ThirdParty",
            json!({ "server_primary_antivirus": { "value": "third_party", "locked": false } }),
        )
        .await;
        let srv_prev: PolicyPreviewResponse = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant}/policies/preview"),
                    Some(&fresh),
                    Some(
                        &json!({
                            "kind": "assign_policy",
                            "policy_id": pol_srv_av.id.as_str(),
                            "target": { "level": "tag", "tag_id": empty_tag.id.as_str() },
                        })
                        .to_string(),
                    ),
                )
                .await
                .body,
        )
        .expect("srv_prev");
        assert!(srv_prev.weakens_defender, "server_primary_antivirus undeclared -> third_party must weaken");
        assert!(
            srv_prev.findings.iter().any(|f| f.kind == PolicyWeakeningKind::ChoiceChanged),
            "expected ChoiceChanged: {:?}",
            srv_prev.findings
        );

        // 5. Global-induced `MT-55` >64-exclusion overflow and stepped-up tenant recovery (Q-87 Finding #2):
        // Put 40 path exclusions in pol_t_lock, then 30 distinct path exclusions in global policy -> total 70 > 64!
        let make_paths = |prefix: &str, count: usize| -> serde_json::Value {
            let arr: Vec<String> = (0..count).map(|i| format!("C:\\{prefix}\\dir_{i:02}")).collect();
            json!({ "values": arr, "locked": false })
        };
        let t_40 = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/policies/{}", pol_t_lock.id),
                Some(&fresh),
                Some(
                    &json!({
                        "base_version": 1,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                        "name": "Tenant PUA Lock",
                        "document": {
                            "pua_protection": { "value": "block", "locked": true },
                            "exclusion_paths": make_paths("TenantExcl", 40)
                        }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(t_40.status, 200, "t_40: {}", t_40.text());
        let g_30 = world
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
        assert_eq!(g_30.status, 200, "g_30: {}", g_30.text());

        // GET .../devices/{id}/policy must return 200 with structured `compile_error: set_limit_exceeded` (never 500)!
        let eff_overflow_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/policy"), Some(&fresh), None).await;
        assert_eq!(eff_overflow_r.status, 200, "overflow GET must be 200: {}", eff_overflow_r.text());
        let eff_overflow: DeviceEffectivePolicy = serde_json::from_slice(&eff_overflow_r.body).expect("eff_overflow");
        assert!(eff_overflow.effective_document.is_none());
        assert_eq!(eff_overflow.compile_error, Some(PolicyCompileErrorKind::SetLimitExceeded));

        // Still-overflowing edit (35 tenant + 30 global = 65 > 64) -> 409 conflict on both preview and commit!
        let still_over_prev = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh),
                Some(
                    &json!({
                        "kind": "update_policy",
                        "policy_id": pol_t_lock.id.as_str(),
                        "document": {
                            "pua_protection": { "value": "block", "locked": true },
                            "exclusion_paths": make_paths("TenantExcl", 35)
                        }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((still_over_prev.status, error_code(&still_over_prev).as_str()), (409, "conflict"));

        // Recovery edit (trim tenant to 20 -> 20 + 30 = 50 <= 64): preview succeeds with `before_sha256: null`
        // and fails safe to `weakens_defender = true` (`UnknownSettingChanged` on `"*"`); commit refuses with
        // stale proof and succeeds with fresh step-up!
        let recov_prev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/policies/preview"),
                Some(&fresh),
                Some(
                    &json!({
                        "kind": "update_policy",
                        "policy_id": pol_t_lock.id.as_str(),
                        "document": {
                            "pua_protection": { "value": "block", "locked": true },
                            "exclusion_paths": make_paths("TenantExcl", 20)
                        }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(recov_prev_r.status, 200, "recovery preview: {}", recov_prev_r.text());
        let recov_prev: PolicyPreviewResponse = serde_json::from_slice(&recov_prev_r.body).expect("recov_prev");
        assert!(recov_prev.weakens_defender);
        assert!(recov_prev.requires_step_up);
        assert_eq!(recov_prev.sample_devices[0].before_sha256, None);
        assert!(
            recov_prev
                .findings
                .iter()
                .any(|f| f.setting == "*" && f.kind == PolicyWeakeningKind::UnknownSettingChanged),
            "expected fail-safe UnknownSettingChanged finding: {:?}",
            recov_prev.findings
        );

        let stale = world.session(&ta).await;
        world.wall().advance_ms(300_000);
        let recov_body = json!({
            "base_version": 2,
            "base_tenant_revision": recov_prev.tenant_revision,
            "base_global_version": recov_prev.global_policy_version,
            "name": "Tenant PUA Lock",
            "document": {
                "pua_protection": { "value": "block", "locked": true },
                "exclusion_paths": make_paths("TenantExcl", 20)
            }
        })
        .to_string();
        let recov_refused = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/policies/{}", pol_t_lock.id),
                Some(&stale),
                Some(&recov_body),
            )
            .await;
        assert_eq!((recov_refused.status, error_code(&recov_refused).as_str()), (403, "step_up_required"));

        let fresh_recov = world.session(&ta).await;
        let recov_ok = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/policies/{}", pol_t_lock.id),
                Some(&fresh_recov),
                Some(&recov_body),
            )
            .await;
        assert_eq!(recov_ok.status, 200, "recovery commit: {}", recov_ok.text());

        // Now GET .../devices/{id}/policy compiles cleanly again!
        let eff_fixed: DeviceEffectivePolicy = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/policy"), Some(&fresh_recov), None)
                .await
                .body,
        )
        .expect("eff fixed");
        assert!(eff_fixed.effective_document.is_some());
        assert_eq!(eff_fixed.compile_error, None);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// `MT-116`, `MT-117`, `MT-119`, `MT-120`: global policy `GET`/`POST .../preview`/`PUT`, unknown family `404`,
/// non-`super_admin` `403`, empty `{}` no-op before first save, stale `base_version` `409`, non-weakening without
/// step-up, weakening requiring fresh step-up, and platform audit chain integrity.
#[test]
fn mt_116_mt_117_mt_119_global_policy_authoring_preview_stale_base_and_step_up() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(1), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("global-admin", true).await;
        let ta = world.operator("global-ta", false).await;
        let stale_admin = world.session(&admin).await;
        let ta_cookie = world.session(&ta).await;
        world.wall().advance_ms(300_000);

        // Non-super_admin -> 403 on GET, preview, PUT; unknown family -> 404 for super_admin.
        assert_eq!(world.call("GET", "/api/v1/policies/global/defender", Some(&ta_cookie), None).await.status, 403);
        assert_eq!(world.call("GET", "/api/v1/policies/global/unknown", Some(&stale_admin), None).await.status, 404);

        // Initial GET before first save: id = null, version = 0, document = {}.
        let init_r = world.call("GET", "/api/v1/policies/global/defender", Some(&stale_admin), None).await;
        assert_eq!(init_r.status, 200, "{}", init_r.text());
        let init: GlobalPolicyInfo = serde_json::from_slice(&init_r.body).expect("GlobalPolicyInfo");
        assert_eq!(init.id, None);
        assert_eq!(init.version, 0);
        assert_eq!(init.global_policy_version, 0);
        assert_eq!(init.document, json!({}));

        // Empty `{}` PUT at base_version 0 is a 200 no-op with 0 audit entries (MT-117.4).
        let p_before = platform_audit_count(world).await;
        let noop_r = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&stale_admin),
                Some(r#"{"base_version":0,"document":{}}"#),
            )
            .await;
        assert_eq!(noop_r.status, 200);
        let noop: GlobalPolicyUpdateResponse = serde_json::from_slice(&noop_r.body).expect("noop");
        assert_eq!(noop.policy.version, 0);
        assert_eq!(platform_audit_count(world).await, p_before);

        // Non-weakening tighten succeeds with STALE super_admin proof -> version 1, +1 platform audit.
        let tight_r = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&stale_admin),
                Some(r#"{"base_version":0,"document":{"network_protection":{"value":"block","locked":true}}}"#),
            )
            .await;
        assert_eq!(tight_r.status, 200, "{}", tight_r.text());
        let tight: GlobalPolicyUpdateResponse = serde_json::from_slice(&tight_r.body).expect("tight");
        assert!(!tight.weakened);
        assert_eq!(tight.policy.version, 1);
        assert_eq!(tight.policy.global_policy_version, 1);
        assert!(tight.policy.id.is_some());
        assert_eq!(platform_audit_count(world).await, p_before + 1);

        // Stale base_version 0 -> 409 conflict.
        let stale_ver = world
            .call(
                "PUT",
                "/api/v1/policies/global/defender",
                Some(&stale_admin),
                Some(r#"{"base_version":0,"document":{"network_protection":{"value":"block","locked":true}}}"#),
            )
            .await;
        assert_eq!((stale_ver.status, error_code(&stale_ver).as_str()), (409, "conflict"));

        // Preview weakening works with stale proof, reports weakens_defender = true, writes 0 audit.
        let p_before_prev = platform_audit_count(world).await;
        let prev_r = world
            .call(
                "POST",
                "/api/v1/policies/global/defender/preview",
                Some(&stale_admin),
                Some(r#"{"document":{"network_protection":{"value":"audit","locked":false}}}"#),
            )
            .await;
        assert_eq!(prev_r.status, 200);
        let prev: GlobalPolicyPreviewResponse = serde_json::from_slice(&prev_r.body).expect("prev");
        assert!(prev.weakens_defender);
        assert!(prev.requires_step_up);
        assert!(!prev.findings.is_empty());
        assert_eq!(platform_audit_count(world).await, p_before_prev);

        // Weakening PUT refused with stale proof (403 step_up_required, 0 audit), succeeds with fresh proof!
        let weak_body = r#"{"base_version":1,"document":{"network_protection":{"value":"audit","locked":false}}}"#;
        let refused = world.call("PUT", "/api/v1/policies/global/defender", Some(&stale_admin), Some(weak_body)).await;
        assert_eq!((refused.status, error_code(&refused).as_str()), (403, "step_up_required"));
        assert_eq!(platform_audit_count(world).await, p_before_prev);

        let fresh_admin = world.session(&admin).await;
        let p_before_ok = platform_audit_count(world).await;
        let ok_r = world.call("PUT", "/api/v1/policies/global/defender", Some(&fresh_admin), Some(weak_body)).await;
        assert_eq!(ok_r.status, 200, "{}", ok_r.text());
        let ok: GlobalPolicyUpdateResponse = serde_json::from_slice(&ok_r.body).expect("ok");
        assert!(ok.weakened);
        assert_eq!(ok.policy.version, 2);
        assert_eq!(ok.policy.global_policy_version, 2);
        assert_eq!(platform_audit_count(world).await, p_before_ok + 1);

        let platform = world.platform_audit().await;
        assert_eq!(actions(&platform).iter().filter(|a| **a == "global_policy.update").count(), 2);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}
