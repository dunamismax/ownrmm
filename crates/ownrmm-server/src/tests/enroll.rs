//! Real-socket integration tests for `P1.3d`: `POST /v1/agent/enroll` (`docs/spec/protocol.md`, PR-12, PR-27
//! to PR-40, PR-125, PR-159, PR-162; `docs/spec/multi-tenancy.md`, MT-7, MT-17, MT-38, MT-101, MT-104 to
//! MT-106; `docs/security.md`, sections 1, 5, 6 and 14).

use std::time::{Duration, Instant};

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::{ArchiveOutcome, Hold, TenantScope};
use ownrmm_proto::api::{CreatedEnrollmentToken, EnrollmentTokenInfo, SiteInfo};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Arch, FixedBytes, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{
    EnrollFacts, EnrollPayload, EnrollResponse, EnrollmentToken, ErrorBody, build_enroll_request,
};
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SigningKey};
use serde_json::json as sjson;

use super::client::{Payload, Reply, request, same_answer, second_after};
use super::world::{Account, World, actions, detail_of};
use super::*;
use crate::ratelimit::{LockoutRule, Rule};
use crate::room::Stage;

fn facts_for(audience: &str, hostname: &str, now_ms: u64) -> EnrollFacts {
    EnrollFacts {
        audience: audience.to_owned(),
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("version"),
        time_ms: now_ms,
    }
}

pub(super) fn enroll_body(
    key: &SigningKey,
    token: &EnrollmentToken,
    audience: &str,
    hostname: &str,
    now_ms: u64,
) -> Vec<u8> {
    build_enroll_request(key, token, facts_for(audience, hostname, now_ms)).expect("enroll body")
}

pub(super) async fn post_enroll(world: &World, from: &str, body: Vec<u8>) -> Reply {
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(from)
        .header("content-type", "application/json")
        .header("accept-encoding", "identity")
        .payload(Payload::Sized(body));
    world.server.send(Listener::Agent, &req).await
}

async fn create_site(world: &World, cookie: &str, tenant: &Id, name: &str) -> SiteInfo {
    let reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/sites"),
            Some(cookie),
            Some(&sjson!({ "name": name }).to_string()),
        )
        .await;
    assert_eq!(reply.status, 201, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("SiteInfo")
}

async fn mint_token(
    world: &World,
    cookie: &str,
    tenant: &Id,
    site: &Id,
    lifetime_s: Option<u64>,
    max_uses: Option<u32>,
) -> CreatedEnrollmentToken {
    let body = sjson!({
        "site_id": site.as_str(),
        "lifetime_s": lifetime_s,
        "max_uses": max_uses,
    })
    .to_string();
    let reply =
        world.call("POST", &format!("/api/v1/tenants/{tenant}/enrollment-tokens"), Some(cookie), Some(&body)).await;
    assert_eq!(reply.status, 201, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("CreatedEnrollmentToken")
}

async fn token_info(world: &World, cookie: &str, tenant: &Id, token_id: &Id) -> EnrollmentTokenInfo {
    let reply =
        world.call("GET", &format!("/api/v1/tenants/{tenant}/enrollment-tokens/{token_id}"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("EnrollmentTokenInfo")
}

async fn revoke_token(world: &World, cookie: &str, tenant: &Id, token_id: &Id) -> EnrollmentTokenInfo {
    let reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/enrollment-tokens/{token_id}/revoke"),
            Some(cookie),
            Some("{}"),
        )
        .await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("EnrollmentTokenInfo")
}

async fn archive_tenant_in_db(world: &World, tenant: &Id, actor: &Account) {
    let scope = TenantScope::for_operator(&world.db, &actor.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
    assert!(matches!(
        tx.archive_tenant(&actor.id, world.now_ms()).await.expect("archive"),
        ArchiveOutcome::Archived(_)
    ));
    tx.commit().await.expect("commit archive");
}

#[test]
fn pr_27_to_pr_40_mt_38_mt_106_enroll_admit_fields_extra_members_and_listener_isolation() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;
        let site_a1 = create_site(world, &admin_s, &tenant_a, "Clinic East").await;
        let site_a2 = create_site(world, &admin_s, &tenant_a, "Clinic West").await;
        let site_b = create_site(world, &admin_s, &tenant_b, "Branch B").await;

        let issued = mint_token(world, &admin_s, &tenant_a, &site_a1.id, Some(3_600), Some(2)).await;
        let token = EnrollmentToken::parse(&issued.token).expect("valid token");

        // D-16 / PR-162: reachable ONLY on the agent listener; operator listener returns 404.
        let key1 = SigningKey::from_seed(KeyFamily::Device, &[0x11; 32]);
        let body1 = enroll_body(&key1, &token, AGENT_ORIGIN, "ws-east-01", world.now_ms());
        let on_operator = world
            .server
            .via_proxy(
                Listener::Operator,
                request("POST", "/v1/agent/enroll")
                    .origin(ORIGIN)
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(body1.clone())),
            )
            .await;
        assert_eq!((on_operator.status, error_code(&on_operator).as_str()), (404, "not_found"));

        // PR-162: non-POST methods on `/v1/agent/enroll` return 405 `method_not_allowed` in agent error shape.
        for method in ["GET", "PUT", "DELETE"] {
            let reply = world.server.via_proxy(Listener::Agent, request(method, "/v1/agent/enroll")).await;
            assert_eq!(reply.status, 405, "{method}");
            assert_eq!(ErrorBody::decode(&reply.body).expect("ErrorBody").error, "method_not_allowed");
            assert_baseline_headers(&reply);
        }

        // TM-48: unmarked request on agent listener is refused 403 `forbidden`.
        let unmarked = world
            .server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll").from(CLIENT).payload(Payload::Sized(body1.clone())),
            )
            .await;
        assert_eq!((unmarked.status, error_code(&unmarked).as_str()), (403, "forbidden"));

        // PR-30, PR-37, PR-38: valid enrollment via exact `ownrmm-agent-core` / `ownrmm-proto` wire format.
        let reply1 = post_enroll(world, CLIENT, body1).await;
        assert_eq!(reply1.status, 200, "{}", reply1.text());
        assert_baseline_headers(&reply1);
        let enrolled1 = EnrollResponse::decode(&reply1.body).expect("EnrollResponse");
        assert!(enrolled1.server_time_ms > 0);

        // Verify stored device record and site binding in PostgreSQL.
        let dev_scope =
            TenantScope::for_device(&world.db, &enrolled1.device_id).await.expect("lookup").expect("device scope");
        assert_eq!(dev_scope.tenant(), &tenant_a);
        {
            let mut tx = dev_scope.begin_read(&world.db).await.expect("read tx");
            let dev = tx.device(&enrolled1.device_id).await.expect("device").expect("present");
            assert_eq!(dev.public_key, key1.public_key().to_bytes());
            let detail = tx.device_detail(&enrolled1.device_id).await.expect("device detail").expect("present");
            assert_eq!(detail.summary.site, site_a1.id);
            assert_eq!(detail.summary.hostname.as_deref(), Some("ws-east-01"));
            assert_eq!(detail.summary.os_family, Some(OsFamily::Windows));
            assert_eq!(detail.summary.arch, Some(Arch::X86_64));
            assert_eq!(detail.summary.agent_version.as_deref(), Some("0.1.0"));
            assert_eq!(detail.enrollment_token.as_ref(), Some(&issued.enrollment_token.id));
            assert_eq!(detail.summary.revoked_ms, None);
        }

        // Token spent 1 use.
        let tok_after1 = token_info(world, &admin_s, &tenant_a, &issued.enrollment_token.id).await;
        assert_eq!((tok_after1.uses, tok_after1.max_uses), (1, 2));

        // MT-106: `device.enroll` audit entry in Tenant A's chain, zero in Tenant B.
        let audit_a = world.tenant_audit(&tenant_a, &admin).await;
        let last = audit_a.last().expect("device.enroll entry");
        assert_eq!(last.entry.action, "device.enroll");
        assert_eq!(last.entry.actor, AuditActor::Device(enrolled1.device_id.clone()));
        assert_eq!(last.entry.target, Some(("device".to_owned(), Some(enrolled1.device_id.clone()))));
        assert_eq!(detail_of(last, "site_id"), Some(site_a1.id.as_str()));
        assert_eq!(detail_of(last, "enrollment_token_id"), Some(issued.enrollment_token.id.as_str()));
        assert_eq!(detail_of(last, "os_family"), Some("windows"));
        assert_eq!(detail_of(last, "arch"), Some("x86_64"));
        assert_eq!(detail_of(last, "agent_version"), Some("0.1.0"));
        assert_eq!(actions(&world.tenant_audit(&tenant_b, &admin).await), ["tenant.create", "site.create"]);

        // PR-12 / PR-28 / PR-159: extra `site_id` and `tenant_id` in BOTH outer body and signed proof payload
        // are ignored; device is strictly bound to `(tenant_a, site_a1)` from the token row.
        let key2 = SigningKey::from_seed(KeyFamily::Device, &[0x22; 32]);
        let payload2 = EnrollPayload {
            public_key: FixedBytes(key2.public_key().to_bytes()),
            token_sha256: token.sha256(),
            audience: AGENT_ORIGIN.to_owned(),
            hostname: "ws-east-02".to_owned(),
            os_family: OsFamily::Windows,
            arch: Arch::Aarch64,
            agent_version: Version::parse("0.2.0").expect("version"),
            time_ms: world.now_ms(),
        };
        let mut payload2_val = serde_json::to_value(&payload2).expect("value");
        payload2_val["site_id"] = sjson!(site_a2.id.as_str());
        payload2_val["tenant_id"] = sjson!(tenant_b.as_str());
        let proof2 = Envelope::seal(&key2, Purpose::Enroll, "", serde_json::to_vec(&payload2_val).expect("bytes"))
            .expect("seal");
        let outer2 = sjson!({
            "token": token.expose(),
            "proof": proof2,
            "site_id": site_b.id.as_str(),
            "tenant_id": tenant_b.as_str(),
        });
        let reply2 = post_enroll(world, CLIENT, serde_json::to_vec(&outer2).expect("bytes")).await;
        assert_eq!(reply2.status, 200, "{}", reply2.text());
        let enrolled2 = EnrollResponse::decode(&reply2.body).expect("EnrollResponse");
        assert_ne!(enrolled2.device_id, enrolled1.device_id);
        let dev2_scope =
            TenantScope::for_device(&world.db, &enrolled2.device_id).await.expect("lookup").expect("device2 scope");
        assert_eq!(dev2_scope.tenant(), &tenant_a);
        {
            let mut tx = dev2_scope.begin_read(&world.db).await.expect("read tx");
            let dev2 = tx.device_detail(&enrolled2.device_id).await.expect("device detail").expect("present");
            assert_eq!(dev2.summary.site, site_a1.id, "must bind to token's site, ignoring extra site_id");
            assert_eq!(dev2.summary.arch, Some(Arch::Aarch64));
        }
        assert_eq!(token_info(world, &admin_s, &tenant_a, &issued.enrollment_token.id).await.uses, 2);

        // No token string or token hash ever reaches audit entries or server logs (Q-46, PR-144).
        let token_hash_hex = token.sha256().to_string();
        let all_logs = world.server.log.lines().join("\n");
        assert!(!all_logs.contains(token.expose()) && !all_logs.contains(&token_hash_hex));
        for stored in world.tenant_audit(&tenant_a, &admin).await {
            let dbg = format!("{:?}", stored.entry);
            assert!(!dbg.contains(token.expose()) && !dbg.contains(&token_hash_hex));
        }

        // End-to-end audit chain verification.
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|report| report.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn pr_35_pr_36_pr_39_pr_125_pr_159_idempotent_repeat_key_binding_uniform_refusal_and_cooldown() {
    ownrmm_db::testing::run(async {
        // Keep rate limits roomy so we can test all 13 refusal causes cleanly; lower `devices_per_tenant` to 2.
        let roomy = Rule { limit: 100_000, window_ms: 60_000 };
        let roomy_lockout = LockoutRule { limit: 100_000, window_ms: 600_000, lockout_ms: 600_000 };
        let bounds =
            Bounds { enroll_requests: roomy, enroll_refusals: roomy_lockout, devices_per_tenant: 2, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let _stopped_wall = world.wall().stop();

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;
        let tenant_archived = world.tenant(&admin_s, "Archived Tenant").await;

        let site_a1 = create_site(world, &admin_s, &tenant_a, "Site A1").await;
        let site_a2 = create_site(world, &admin_s, &tenant_a, "Site A2").await;
        let site_b = create_site(world, &admin_s, &tenant_b, "Site B").await;
        let site_arch = create_site(world, &admin_s, &tenant_archived, "Site Arch").await;

        // Mint tokens:
        // - tok_repeat: 1 use, 300 s lifetime on (tenant_a, site_a1) for PR-35 lost-answer repeat tests.
        // - tok_other_site: 5 uses, 3600 s on (tenant_a, site_a2) for PR-36 cross-site refusal.
        // - tok_other_tenant: 5 uses, 3600 s on (tenant_b, site_b) for PR-36 cross-tenant refusal.
        // - tok_expired: 5 uses, 60 s on (tenant_a, site_a1) for PR-37 expired refusal.
        // - tok_revoked: 5 uses, 3600 s on (tenant_a, site_a1), immediately revoked.
        // - tok_archived: 5 uses, 3600 s on (tenant_archived, site_arch), then tenant_archived is archived.
        let tok_repeat_res = mint_token(world, &admin_s, &tenant_a, &site_a1.id, Some(300), Some(1)).await;
        let tok_other_site_res = mint_token(world, &admin_s, &tenant_a, &site_a2.id, Some(3_600), Some(5)).await;
        let tok_other_tenant_res = mint_token(world, &admin_s, &tenant_b, &site_b.id, Some(3_600), Some(5)).await;
        let tok_expired_res = mint_token(world, &admin_s, &tenant_a, &site_a1.id, Some(60), Some(5)).await;
        let tok_revoked_res = mint_token(world, &admin_s, &tenant_a, &site_a1.id, Some(3_600), Some(5)).await;
        let tok_archived_res = mint_token(world, &admin_s, &tenant_archived, &site_arch.id, Some(3_600), Some(5)).await;
        revoke_token(world, &admin_s, &tenant_a, &tok_revoked_res.enrollment_token.id).await;
        archive_tenant_in_db(world, &tenant_archived, &admin).await;

        let tok_repeat = EnrollmentToken::parse(&tok_repeat_res.token).expect("tok");
        let tok_other_site = EnrollmentToken::parse(&tok_other_site_res.token).expect("tok");
        let tok_other_tenant = EnrollmentToken::parse(&tok_other_tenant_res.token).expect("tok");
        let tok_expired = EnrollmentToken::parse(&tok_expired_res.token).expect("tok");
        let tok_revoked = EnrollmentToken::parse(&tok_revoked_res.token).expect("tok");
        let tok_archived = EnrollmentToken::parse(&tok_archived_res.token).expect("tok");

        // --- PR-35: enroll Device 1, then simulate lost answer across exhausted, expired, and revoked states ---
        let key1 = SigningKey::from_seed(KeyFamily::Device, &[0x31; 32]);
        let req1 = enroll_body(&key1, &tok_repeat, AGENT_ORIGIN, "repeat-pc", world.now_ms());
        let first = post_enroll(world, CLIENT, req1.clone()).await;
        assert_eq!(first.status, 200, "{}", first.text());
        let device1 = EnrollResponse::decode(&first.body).expect("EnrollResponse").device_id;
        let audit_after_enroll = world.tenant_audit(&tenant_a, &admin).await.len();
        assert_eq!(token_info(world, &admin_s, &tenant_a, &tok_repeat_res.enrollment_token.id).await.uses, 1);

        // 1) Repeat when token is EXHAUSTED -> same device_id, 0 uses spent, 0 audit entries.
        let rep_spent = post_enroll(world, CLIENT, req1.clone()).await;
        assert_eq!(rep_spent.status, 200, "{}", rep_spent.text());
        assert_eq!(EnrollResponse::decode(&rep_spent.body).expect("resp").device_id, device1);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_after_enroll);
        assert_eq!(token_info(world, &admin_s, &tenant_a, &tok_repeat_res.enrollment_token.id).await.uses, 1);

        // 2) Advance wall clock past tok_repeat's 300 s expiry (also expires tok_expired's 60 s lifetime!).
        //    Repeat when token is EXPIRED -> STILL same device_id, 0 uses spent, 0 audit entries.
        world.wall().advance_ms(301_000);
        let rep_expired = post_enroll(world, CLIENT, req1.clone()).await;
        assert_eq!(rep_expired.status, 200, "{}", rep_expired.text());
        assert_eq!(EnrollResponse::decode(&rep_expired.body).expect("resp").device_id, device1);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_after_enroll);

        // 3) Revoke tok_repeat (use a fresh admin session since wall clock advanced > 5 min? Revoke needs no step-up,
        //    and session idle is 60 min so admin_s is still live!).
        revoke_token(world, &admin_s, &tenant_a, &tok_repeat_res.enrollment_token.id).await;
        let audit_after_revoke = world.tenant_audit(&tenant_a, &admin).await.len();
        let rep_revoked = post_enroll(world, CLIENT, req1.clone()).await;
        assert_eq!(rep_revoked.status, 200, "{}", rep_revoked.text());
        assert_eq!(EnrollResponse::decode(&rep_revoked.body).expect("resp").device_id, device1);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_after_revoke);

        // --- PR-36 / MT-17: already-registered key1 CANNOT move to another site or another tenant ---
        let move_site =
            post_enroll(world, CLIENT, enroll_body(&key1, &tok_other_site, AGENT_ORIGIN, "repeat-pc", world.now_ms()))
                .await;
        assert_eq!(move_site.status, 403);
        assert_eq!(ErrorBody::decode(&move_site.body).expect("err").error, ErrorBody::ENROLLMENT_REFUSED);
        assert_eq!(token_info(world, &admin_s, &tenant_a, &tok_other_site_res.enrollment_token.id).await.uses, 0);

        let move_tenant = post_enroll(
            world,
            CLIENT,
            enroll_body(&key1, &tok_other_tenant, AGENT_ORIGIN, "repeat-pc", world.now_ms()),
        )
        .await;
        assert_eq!(move_tenant.status, 403);
        assert_eq!(same_answer(&move_tenant, &move_site), Ok(()));
        assert_eq!(token_info(world, &admin_s, &tenant_b, &tok_other_tenant_res.enrollment_token.id).await.uses, 0);

        // Device 1 is still on (tenant_a, site_a1).
        {
            let scope = TenantScope::for_device(&world.db, &device1).await.expect("lookup").expect("scope");
            assert_eq!(scope.tenant(), &tenant_a);
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            assert_eq!(tx.device(&device1).await.expect("dev").expect("present").site, site_a1.id);
        }

        // Fill tenant_a to `devices_per_tenant = 2` so we can also test `device_limit`.
        let key2 = SigningKey::from_seed(KeyFamily::Device, &[0x32; 32]);
        let ok2 =
            post_enroll(world, CLIENT, enroll_body(&key2, &tok_other_site, AGENT_ORIGIN, "dev-2", world.now_ms()))
                .await;
        assert_eq!(ok2.status, 200, "{}", ok2.text());

        // Mint a separate fresh token on tenant_a so we can test a fresh exhausted token (distinct from tok_repeat
        // which is now revoked + expired + exhausted). Need fresh step-up because wall advanced 301 s.
        let admin_fresh = world.session(&admin).await;
        let tok_spent_only_res = mint_token(world, &admin_fresh, &tenant_a, &site_a1.id, Some(3_600), Some(1)).await;
        let tok_spent_only = EnrollmentToken::parse(&tok_spent_only_res.token).expect("tok");
        // Spend tok_spent_only on Tenant B? No, tenant_a is at device_limit=2! Let's spend a 1-use token on tenant_b
        // so it is purely exhausted (unrevoked, unexpired, under device cap).
        let tok_b_spent_res = mint_token(world, &admin_fresh, &tenant_b, &site_b.id, Some(3_600), Some(1)).await;
        let tok_b_spent = EnrollmentToken::parse(&tok_b_spent_res.token).expect("tok");
        let key_b1 = SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]);
        assert_eq!(
            post_enroll(world, CLIENT, enroll_body(&key_b1, &tok_b_spent, AGENT_ORIGIN, "b-1", world.now_ms()))
                .await
                .status,
            200
        );

        // --- PR-39 / PR-159: all refusal causes for a fresh unregistered key return the exact same 403 ---
        let fresh_key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
        let unknown_token = EnrollmentToken::from_random(&[0xee; 32]);

        // Build malformed/tampered proof bodies that should map to `EnrollError::Refused` (PR-33, PR-39).
        let mut bad_sig_json: serde_json::Value =
            serde_json::from_slice(&enroll_body(&fresh_key, &tok_other_tenant, AGENT_ORIGIN, "h", world.now_ms()))
                .expect("json");
        let orig_sig = bad_sig_json["proof"]["signature"].as_str().expect("sig").to_owned();
        let mut flipped = orig_sig.into_bytes();
        flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
        bad_sig_json["proof"]["signature"] = sjson!(String::from_utf8(flipped).expect("utf8"));

        let bad_token_str = {
            let mut v: serde_json::Value =
                serde_json::from_slice(&enroll_body(&fresh_key, &tok_other_tenant, AGENT_ORIGIN, "h", world.now_ms()))
                    .expect("json");
            v["token"] = sjson!("not-a-valid-token");
            serde_json::to_vec(&v).expect("bytes")
        };

        let non_empty_key_id = {
            let payload = EnrollPayload {
                public_key: FixedBytes(fresh_key.public_key().to_bytes()),
                token_sha256: tok_other_tenant.sha256(),
                audience: AGENT_ORIGIN.to_owned(),
                hostname: "h".to_owned(),
                os_family: OsFamily::Windows,
                arch: Arch::X86_64,
                agent_version: Version::parse("0.1.0").expect("v"),
                time_ms: world.now_ms(),
            };
            let proof = Envelope::seal(
                &fresh_key,
                Purpose::Enroll,
                "unexpected-key-id",
                ownrmm_proto::json::encode(&payload, 8192).expect("enc"),
            )
            .expect("seal");
            serde_json::to_vec(&sjson!({ "token": tok_other_tenant.expose(), "proof": proof })).expect("bytes")
        };

        let wrong_purpose = {
            let payload = EnrollPayload {
                public_key: FixedBytes(fresh_key.public_key().to_bytes()),
                token_sha256: tok_other_tenant.sha256(),
                audience: AGENT_ORIGIN.to_owned(),
                hostname: "h".to_owned(),
                os_family: OsFamily::Windows,
                arch: Arch::X86_64,
                agent_version: Version::parse("0.1.0").expect("v"),
                time_ms: world.now_ms(),
            };
            let proof = Envelope::seal(
                &fresh_key,
                Purpose::Handshake,
                "",
                ownrmm_proto::json::encode(&payload, 8192).expect("enc"),
            )
            .expect("seal");
            serde_json::to_vec(&sjson!({ "token": tok_other_tenant.expose(), "proof": proof })).expect("bytes")
        };

        let wrong_token_hash = {
            let payload = EnrollPayload {
                public_key: FixedBytes(fresh_key.public_key().to_bytes()),
                token_sha256: Sha256Hex::of(b"some-other-token"),
                audience: AGENT_ORIGIN.to_owned(),
                hostname: "h".to_owned(),
                os_family: OsFamily::Windows,
                arch: Arch::X86_64,
                agent_version: Version::parse("0.1.0").expect("v"),
                time_ms: world.now_ms(),
            };
            let proof = Envelope::seal(
                &fresh_key,
                Purpose::Enroll,
                "",
                ownrmm_proto::json::encode(&payload, 8192).expect("enc"),
            )
            .expect("seal");
            serde_json::to_vec(&sjson!({ "token": tok_other_tenant.expose(), "proof": proof })).expect("bytes")
        };

        let refusal_cases: Vec<(&str, Vec<u8>)> = vec![
            ("exhausted", enroll_body(&fresh_key, &tok_b_spent, AGENT_ORIGIN, "h", world.now_ms())),
            ("expired", enroll_body(&fresh_key, &tok_expired, AGENT_ORIGIN, "h", world.now_ms())),
            ("revoked", enroll_body(&fresh_key, &tok_revoked, AGENT_ORIGIN, "h", world.now_ms())),
            ("device_limit", enroll_body(&fresh_key, &tok_spent_only, AGENT_ORIGIN, "h", world.now_ms())),
            ("unknown_token", enroll_body(&fresh_key, &unknown_token, AGENT_ORIGIN, "h", world.now_ms())),
            ("archived_tenant", enroll_body(&fresh_key, &tok_archived, AGENT_ORIGIN, "h", world.now_ms())),
            ("wrong_audience", enroll_body(&fresh_key, &tok_other_tenant, "wrong.example.test", "h", world.now_ms())),
            ("bad_signature", serde_json::to_vec(&bad_sig_json).expect("bytes")),
            ("malformed_token", bad_token_str),
            ("non_empty_key_id", non_empty_key_id),
            ("wrong_purpose", wrong_purpose),
            ("wrong_token_sha256", wrong_token_hash),
            // NUL byte in hostname on an otherwise valid, live token must refuse uniformly (403, never 500 oracle).
            (
                "nul_hostname_live_token",
                enroll_body(&fresh_key, &tok_other_tenant, AGENT_ORIGIN, "probe\0bad", world.now_ms()),
            ),
        ];

        for (i, (label, body)) in refusal_cases.into_iter().enumerate() {
            if i == 1 {
                // Prove byte-for-byte uniformity holds across a Date header second boundary too.
                second_after(move_site.date().expect("date")).await;
            }
            let reply = post_enroll(world, CLIENT, body).await;
            assert_eq!(reply.status, 403, "{label}: {}", reply.text());
            assert_eq!(same_answer(&reply, &move_site), Ok(()), "{label} answer differed from baseline");
            assert_baseline_headers(&reply);
        }

        // Verify exact audit reasons recorded for the four known-token refusals above (MT-106, PR-159).
        let audit_a = world.tenant_audit(&tenant_a, &admin).await;
        let refused_reasons_a: Vec<&str> = audit_a
            .iter()
            .filter(|e| e.entry.action == "device.enroll_refused")
            .filter_map(|e| detail_of(e, "reason"))
            .collect();
        assert_eq!(refused_reasons_a, ["key_taken", "expired", "revoked", "device_limit"]);
        let audit_b = world.tenant_audit(&tenant_b, &admin).await;
        let refused_reasons_b: Vec<&str> = audit_b
            .iter()
            .filter(|e| e.entry.action == "device.enroll_refused")
            .filter_map(|e| detail_of(e, "reason"))
            .collect();
        assert_eq!(refused_reasons_b, ["key_taken", "exhausted"]);

        // --- PR-36: revoking Device 1 makes repeating with its original token return 403 `key_taken` ---
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lk").expect("sc");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.revoke_device(&device1, world.now_ms()).await.expect("revoke device");
            tx.commit().await.expect("commit");
        }
        let after_dev_revoke = post_enroll(world, CLIENT, req1).await;
        assert_eq!(same_answer(&after_dev_revoke, &move_site), Ok(()));
        let last_a = world.tenant_audit(&tenant_a, &admin).await;
        let last_refusal = last_a.last().expect("refusal entry");
        assert_eq!(last_refusal.entry.action, "device.enroll_refused");
        assert_eq!(detail_of(last_refusal, "reason"), Some("key_taken"));
        assert_eq!(detail_of(last_refusal, "client").map(str::len), Some(8));

        // --- PR-125: 60-second per-token audit cooldown + unaudited refusal log summary ---
        let count_before_cd = world.tenant_audit(&tenant_a, &admin).await.len();
        world.wall().advance_ms(59_999);
        let cd_suppressed =
            post_enroll(world, CLIENT, enroll_body(&fresh_key, &tok_revoked, AGENT_ORIGIN, "h", world.now_ms())).await;
        assert_eq!(same_answer(&cd_suppressed, &move_site), Ok(()));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), count_before_cd, "suppressed inside 60s");

        world.wall().advance_ms(1); // now >= 60_000 ms since previous audit on tok_revoked
        let cd_audited =
            post_enroll(world, CLIENT, enroll_body(&fresh_key, &tok_revoked, AGENT_ORIGIN, "h", world.now_ms())).await;
        assert_eq!(same_answer(&cd_audited, &move_site), Ok(()));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), count_before_cd + 1, "audited after 60s");

        // PR-125: unaudited refusals (unknown token, malformed proof, archived tenant, cooldown-suppressed)
        // produced periodic count log lines and never leaked any token string.
        let counted_logs = world.server.logged("enrollment_refusals_counted");
        assert!(!counted_logs.is_empty(), "expected PR-125 periodic refusal count log line");
        let log_dump = world.server.log.lines().join("\n");
        assert!(!log_dump.contains(unknown_token.expose()));
        assert!(!log_dump.contains(tok_archived.expose()));

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|report| report.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn pr_32_enrollment_rate_limit_applies_before_body_is_read() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            enroll_requests: Rule { limit: 3, window_ms: 300_000 },
            body_timeout: Duration::from_millis(600),
            ..quick_bounds()
        };
        let server = TestServer::start(bounds).await;
        let limited_client = "203.0.113.10";
        let fresh_client = "203.0.113.11";

        // Spend all 3 allowed enrollment requests with invalid JSON (400 does not trigger refusal lockout).
        for _ in 0..3 {
            let reply = server
                .send(
                    Listener::Agent,
                    &request("POST", "/v1/agent/enroll")
                        .mark(AGENT_MARK)
                        .from(limited_client)
                        .payload(Payload::Sized(b"{}".to_vec())),
                )
                .await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"));
        }

        // Request 4 declares 512 bytes and NEVER sends any body bytes. Because PR-32 checks the rate limit
        // BEFORE reading the body, the server answers 429 immediately rather than waiting 600 ms for 408!
        let started = Instant::now();
        let slow = server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from(limited_client)
                    .payload(Payload::DeclaredOnly(512)),
            )
            .await;
        let elapsed = started.elapsed();
        assert_eq!(slow.status, 429, "{}", slow.text());
        assert_eq!(ErrorBody::decode(&slow.body).expect("err").error, "rate_limited");
        let retry_after: u64 = slow.header("retry-after").expect("retry-after").parse().expect("u64");
        assert!((1..=300).contains(&retry_after), "{retry_after}");
        assert!(elapsed < Duration::from_millis(450), "waited {elapsed:?}, should not have read the body");
        assert_baseline_headers(&slow);

        // Request 5 sends an oversized chunked body (> 8 KiB, no Content-Length). Rate limit fires before
        // reading any chunk, returning 429 instead of 413.
        let chunked_huge = server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from(limited_client)
                    .payload(Payload::Chunked(vec![vec![b'x'; 9 * 1024]])),
            )
            .await;
        assert_eq!((chunked_huge.status, error_code(&chunked_huge).as_str()), (429, "rate_limited"));

        // Control: an unlimited client with the same stalled body DOES hit 408 timeout, and with an oversized
        // chunked body DOES hit 413 too_large.
        let control_slow = server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from(fresh_client)
                    .payload(Payload::DeclaredOnly(512)),
            )
            .await;
        assert_eq!((control_slow.status, error_code(&control_slow).as_str()), (408, "timeout"));
        let control_huge = server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from(fresh_client)
                    .payload(Payload::Chunked(vec![vec![b'x'; 9 * 1024]])),
            )
            .await;
        assert_eq!((control_huge.status, error_code(&control_huge).as_str()), (413, "too_large"));

        assert!(server.stop().await);
    });
}

#[test]
fn pr_159_pr_39_tenth_refusal_near_window_edge_locks_out_ten_full_minutes_and_excludes_408_and_503() {
    ownrmm_db::testing::run(async {
        // Production enrollment rules: 30 req / 5 min, 10 refusals / 10 min -> 10 FULL minutes lockout!
        // Short body_timeout + agent_bodies=1 so we can also prove 408 and 503 do not count towards refusals.
        let bounds = Bounds {
            body_timeout: Duration::from_millis(250),
            agent_bodies: 1,
            agent_db_concurrency: 1,
            agent_db_wait: Duration::from_millis(120),
            ..quick_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        // Stop the monotonic clock so we test the exact 10-minute (600,000 ms) boundary to the millisecond!
        let _stopped_mono = world.state().0.clock.stop();

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant Lockout").await;
        let site = create_site(world, &admin_s, &tenant, "Main").await;
        let valid_issued = mint_token(world, &admin_s, &tenant, &site.id, Some(86_400), Some(10)).await;
        let valid_token = EnrollmentToken::parse(&valid_issued.token).expect("token");

        let client = "203.0.113.55";
        let other_client = "203.0.113.56";
        let unknown_token = EnrollmentToken::from_random(&[0xaa; 32]);
        let key_bad = SigningKey::from_seed(KeyFamily::Device, &[0x51; 32]);
        let bad_body = enroll_body(&key_bad, &unknown_token, AGENT_ORIGIN, "probe", world.now_ms());

        // Refusal 1 at t = 0 opens the 10-minute counting window [0, 600_000).
        assert_eq!(post_enroll(world, client, bad_body.clone()).await.status, 403);

        // Advance to t = 590_000 ms (only 10 s left before the counting window closes; also opens a fresh
        // 5-minute ENROLL_REQUESTS window so we have 30 request slots available).
        world.state().0.clock.advance_ms(590_000);

        // Refusals 2..9 at t = 590_000 ms -> all 403, not locked out yet (9 total).
        for n in 2..=9 {
            let reply = post_enroll(world, client, bad_body.clone()).await;
            assert_eq!(reply.status, 403, "refusal {n}");
        }

        // PR-39 / PR-159: 400, 413, 408 and 503 MUST NOT count towards the refusal limit OR PR-125 counters!
        let unaudited_snapshot = || -> [u64; 3] {
            std::array::from_fn(|i| {
                world.state().0.enroll_refusals_unaudited[i].load(std::sync::atomic::Ordering::Relaxed)
            })
        };
        let unaudited_before = unaudited_snapshot();
        // 1) 400 bad_request
        let r400 = post_enroll(world, client, b"{not json".to_vec()).await;
        assert_eq!((r400.status, error_code(&r400).as_str()), (400, "bad_request"));
        // 2) 413 too_large (declared > 8 KiB)
        let r413 = world
            .server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from(client)
                    .payload(Payload::DeclaredOnly(9 * 1024)),
            )
            .await;
        assert_eq!((r413.status, error_code(&r413).as_str()), (413, "too_large"));
        // 3) 408 timeout (stalled body)
        let r408 = world
            .server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll").mark(AGENT_MARK).from(client).payload(Payload::DeclaredOnly(200)),
            )
            .await;
        assert_eq!((r408.status, error_code(&r408).as_str()), (408, "timeout"));
        // 4) 503 unavailable via body room displacement (`agent_bodies = 1`)
        let room = world.state().room(Stage::Body, Listener::Agent).clone();
        let displaced = tokio::spawn({
            let addr = world.server.address(Listener::Agent);
            async move {
                client::send(
                    addr,
                    &request("POST", "/v1/agent/enroll")
                        .mark(AGENT_MARK)
                        .from(client)
                        .payload(Payload::DeclaredOnly(200)),
                )
                .await
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while room.occupied() == 0 {
            assert!(Instant::now() < deadline, "holder never entered body room");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // A second arriving body displaces the first (which gets 503 unavailable).
        let newcomer = post_enroll(world, other_client, b"{}".to_vec()).await;
        assert_eq!(newcomer.status, 400);
        let r503_body = displaced.await.expect("displaced task");
        assert_eq!((r503_body.status, error_code(&r503_body).as_str()), (503, "unavailable"));
        // 5) 503 unavailable via `agent_db_slots` saturation (`agent_db_concurrency = 1`)
        let held_permit = world.state().0.agent_db_slots.clone().acquire_owned().await.expect("permit");
        let r503_db = post_enroll(world, client, bad_body.clone()).await;
        assert_eq!((r503_db.status, error_code(&r503_db).as_str()), (503, "unavailable"));
        drop(held_permit);

        // After 400, 413, 408 and two 503s, `client` is STILL at 9 refusals (NOT locked out) and PR-125
        // unaudited counters are untouched!
        assert_eq!(unaudited_snapshot(), unaudited_before, "400/413/408/503 must not increment PR-125 counters");
        let key_ok1 = SigningKey::from_seed(KeyFamily::Device, &[0x52; 32]);
        let ok_before_10th = post_enroll(
            world,
            client,
            enroll_body(&key_ok1, &valid_token, AGENT_ORIGIN, "before-10th", world.now_ms()),
        )
        .await;
        assert_eq!(ok_before_10th.status, 200, "non-refusals must not have triggered lockout");

        // Advance to t = 599_500 ms (500 ms before the 10-minute counting window [0, 600_000) closes)
        // and send the 10th refusal!
        world.state().0.clock.advance_ms(9_500); // now 599_500 ms
        let tenth = post_enroll(world, client, bad_body.clone()).await;
        assert_eq!(tenth.status, 403);

        // Lockout now holds until 599_500 + 600_000 = 1_199_500 ms (TEN FULL MINUTES from the 10th refusal).
        let key_ok2 = SigningKey::from_seed(KeyFamily::Device, &[0x53; 32]);
        let ok2_body = enroll_body(&key_ok2, &valid_token, AGENT_ORIGIN, "after-lockout", world.now_ms());

        // Immediately at t = 599_500 ms: locked out with retry-after = 600 (reflecting lockout, NOT ENROLL_REQUESTS!).
        let locked_now = post_enroll(world, client, ok2_body.clone()).await;
        assert_eq!((locked_now.status, error_code(&locked_now).as_str()), (429, "rate_limited"));
        assert_eq!(locked_now.header("retry-after"), Some("600"));

        // Lockout also fires BEFORE reading a slow body, AND never enters `Stage::Body` to displace a
        // legitimate arriving body (agent_bodies == 1)!
        let legit_holder = tokio::spawn({
            let addr = world.server.address(Listener::Agent);
            async move {
                client::send(
                    addr,
                    &request("POST", "/v1/agent/enroll")
                        .mark(AGENT_MARK)
                        .from(other_client)
                        .payload(Payload::DeclaredOnly(200)),
                )
                .await
            }
        });
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while room.occupied() == 0 {
            assert!(Instant::now() < wait_deadline, "legitimate holder never entered body room");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let unaudited_before_429 = unaudited_snapshot();
        let locked_slow = world
            .server
            .send(
                Listener::Agent,
                &request("POST", "/v1/agent/enroll").mark(AGENT_MARK).from(client).payload(Payload::DeclaredOnly(300)),
            )
            .await;
        assert_eq!((locked_slow.status, error_code(&locked_slow).as_str()), (429, "rate_limited"));
        assert_eq!(locked_slow.header("retry-after"), Some("600"));
        assert_eq!(unaudited_snapshot(), unaudited_before_429, "429 must not increment PR-125 counters");
        // The legitimate holder was NOT displaced with 503 — it timed out naturally with 408!
        let legit_reply = legit_holder.await.expect("legit holder task");
        assert_eq!((legit_reply.status, error_code(&legit_reply).as_str()), (408, "timeout"));

        // Advance to t = 601_000 ms (1 full second PAST the old counting window edge of 600_000 ms!):
        // MUST STILL BE REFUSED with retry-after = 599!
        world.state().0.clock.advance_ms(1_500);
        let past_old_edge = post_enroll(world, client, ok2_body.clone()).await;
        assert_eq!((past_old_edge.status, error_code(&past_old_edge).as_str()), (429, "rate_limited"));
        assert_eq!(past_old_edge.header("retry-after"), Some("599"));

        // Another client address is unaffected and can enroll normally.
        let key_other = SigningKey::from_seed(KeyFamily::Device, &[0x54; 32]);
        let other_ok = post_enroll(
            world,
            other_client,
            enroll_body(&key_other, &valid_token, AGENT_ORIGIN, "other-pc", world.now_ms()),
        )
        .await;
        assert_eq!(other_ok.status, 200, "{}", other_ok.text());

        // Advance to t = 1_199_499 ms (1 ms short of 10 full minutes from the 10th refusal): STILL 429, retry-after = 1!
        world.state().0.clock.advance_ms(598_499);
        let one_ms_left = post_enroll(world, client, ok2_body.clone()).await;
        assert_eq!((one_ms_left.status, error_code(&one_ms_left).as_str()), (429, "rate_limited"));
        assert_eq!(one_ms_left.header("retry-after"), Some("1"));

        // Advance 1 ms to t = 1_199_500 ms (exactly 10 full minutes from the 10th refusal): unlocked!
        world.state().0.clock.advance_ms(1);
        let unlocked = post_enroll(world, client, ok2_body).await;
        assert_eq!(unlocked.status, 200, "{}", unlocked.text());

        // Zero `device.enroll_refused` audit entries were written for 408/503/400/413/unknown-token attempts.
        let refused_audits: Vec<_> = world
            .tenant_audit(&tenant, &admin)
            .await
            .into_iter()
            .filter(|e| e.entry.action == "device.enroll_refused")
            .collect();
        assert!(refused_audits.is_empty(), "unexpected refusal audits: {refused_audits:?}");

        owned.stop().await;
    });
}

#[test]
fn pr_34_concurrent_last_use_race_admits_exactly_one_device() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Race Tenant").await;
        let site = create_site(world, &admin_s, &tenant, "Race Site").await;
        let issued = mint_token(world, &admin_s, &tenant, &site.id, Some(3_600), Some(1)).await;
        let token = EnrollmentToken::parse(&issued.token).expect("token");

        let addr = world.server.address(Listener::Agent);
        let now_ms = world.now_ms();
        let mut handles = Vec::new();
        for i in 0_u8..6 {
            let key = SigningKey::from_seed(KeyFamily::Device, &[0x60 + i; 32]);
            let body = enroll_body(&key, &token, AGENT_ORIGIN, &format!("race-{i}"), now_ms);
            let client_ip = format!("203.0.113.{}", 70 + i);
            handles.push(tokio::spawn(async move {
                let req = request("POST", "/v1/agent/enroll")
                    .mark(AGENT_MARK)
                    .from(&client_ip)
                    .header("content-type", "application/json")
                    .payload(Payload::Sized(body));
                client::send(addr, &req).await
            }));
        }

        let mut ok_count = 0_usize;
        let mut refused_count = 0_usize;
        for handle in handles {
            let reply = handle.await.expect("task");
            match reply.status {
                200 => {
                    let _ = EnrollResponse::decode(&reply.body).expect("EnrollResponse");
                    ok_count += 1;
                }
                403 => {
                    assert_eq!(ErrorBody::decode(&reply.body).expect("ErrorBody").error, ErrorBody::ENROLLMENT_REFUSED);
                    refused_count += 1;
                }
                other => panic!("unexpected status {other}: {}", reply.text()),
            }
        }
        assert_eq!((ok_count, refused_count), (1, 5), "PR-34: exactly one device may spend the last use");
        assert_eq!(token_info(world, &admin_s, &tenant, &issued.enrollment_token.id).await.uses, 1);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|report| report.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}
