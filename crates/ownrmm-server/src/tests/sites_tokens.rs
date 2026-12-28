//! Real-socket integration tests for `P1.3c`: `GET /api/v1/tenants`, `/api/v1/tenants/{tenant_id}/sites`,
//! and `/api/v1/tenants/{tenant_id}/enrollment-tokens` (PR-12, PR-27, PR-28, PR-113, PR-125, PR-144, PR-159,
//! Q-46, Q-96, MT-7, MT-16, MT-44, MT-65, MT-72, MT-94, MT-95, MT-100 to MT-106).

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::{NewSession, PlatformTx};
use ownrmm_db::testing::waiting_for_a_lock;
use ownrmm_db::{
    AdmissionOutcome, ArchiveOutcome, EnrollmentAdmission, EnrollmentRefusalReason, Hold, NewDevice, Role, TenantScope,
};
use ownrmm_proto::api::{AuditEvent, CreatedEnrollmentToken, EnrollmentTokenInfo, Page, SiteInfo, TenantSummary};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Arch, FixedBytes, Id, OsFamily, Version, b64_encode, hex_encode};
use ownrmm_proto::enroll::{EnrollPayload, EnrollmentToken, TOKEN_PREFIX, verify_enroll_request};
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SigningKey};
use serde_json::json as sjson;

use super::authenticator::{Authenticator, Fault};
use super::world::{Account, World, actions, detail_of};
use super::*;
use crate::ceremony::COOKIE_NAME as CEREMONY_COOKIE;
use crate::entropy::{new_id, random_bytes};
use crate::session::Token;

const HOUR_MS: u64 = 3_600_000;
const PROOF_WINDOW_MS: u64 = 300_000;

async fn session_without_proof(world: &World, account: &Account) -> String {
    let token = Token::new(random_bytes().expect("random bytes"));
    let now_ms = world.now_ms();
    let mut tx = PlatformTx::begin(&world.db).await.expect("a tx");
    tx.create_session(&NewSession {
        id: new_id().expect("a session id"),
        operator: account.id.clone(),
        token_sha256: token.sha256(),
        created_ms: now_ms,
        expires_ms: now_ms + 12 * HOUR_MS,
        step_up_ms: None,
    })
    .await
    .expect("a session");
    tx.commit().await.expect("a commit");
    let set = token.set_cookie(43_200);
    set.to_str().expect("ASCII").split(';').next().expect("name=value").to_owned()
}

fn ceremony_cookie_of(reply: &Reply) -> String {
    let set = reply.header("set-cookie").expect("set-cookie");
    assert!(set.starts_with(&format!("{CEREMONY_COOKIE}=")), "{set}");
    set.split(';').next().expect("name=value").to_owned()
}

fn id_of(body: &[u8]) -> Id {
    let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    Id::parse(parsed["ceremony_id"].as_str().expect("ceremony_id")).expect("UUID")
}

fn public_key_of(body: &[u8]) -> serde_json::Value {
    let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
    parsed["public_key"].clone()
}

async fn register_passkey(world: &World, session: &str, auth: &mut Authenticator) {
    let opts = world.call("POST", "/api/v1/account/passkeys/options", Some(session), Some("{}")).await;
    assert_eq!(opts.status, 200, "{}", opts.text());
    let both = format!("{session}; {}", ceremony_cookie_of(&opts));
    let reg_cred = auth.register(ORIGIN, &public_key_of(&opts.body), &Fault::default());
    let reg_body = sjson!({
        "ceremony_id": id_of(&opts.body).as_str(),
        "label": "Test Key",
        "credential": reg_cred,
    })
    .to_string();
    let reg = world.call("POST", "/api/v1/account/passkeys", Some(&both), Some(&reg_body)).await;
    assert_eq!(reg.status, 200, "{}", reg.text());
    let assert_cred = auth.assert(ORIGIN, &public_key_of(&reg.body), &Fault::default());
    let confirm_body = sjson!({
        "ceremony_id": id_of(&reg.body).as_str(),
        "credential": assert_cred,
    })
    .to_string();
    let confirm = world.call("POST", "/api/v1/account/passkeys/confirm", Some(&both), Some(&confirm_body)).await;
    assert_eq!(confirm.status, 201, "{}", confirm.text());
}

async fn passkey_step_up(world: &World, session: &str, auth: &mut Authenticator) {
    let opts = world.call("POST", "/api/v1/session/step-up/passkey/options", Some(session), Some("{}")).await;
    assert_eq!(opts.status, 200, "{}", opts.text());
    let both = format!("{session}; {}", ceremony_cookie_of(&opts));
    let cred = auth.assert(ORIGIN, &public_key_of(&opts.body), &Fault::default());
    let body = sjson!({ "ceremony_id": id_of(&opts.body).as_str(), "credential": cred }).to_string();
    let done = world.call("POST", "/api/v1/session/step-up/passkey", Some(&both), Some(&body)).await;
    assert_eq!(done.status, 200, "{}", done.text());
}

async fn archive_in_db(world: &World, tenant: &Id, actor: &Account) {
    let scope = TenantScope::for_operator(&world.db, &actor.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
    let outcome = tx.archive_tenant(&actor.id, world.now_ms()).await.expect("archive");
    assert!(matches!(outcome, ArchiveOutcome::Archived(_)));
    tx.commit().await.expect("commit archive");
}

#[test]
fn mt_100_mt_102_mt_103_mt_106_sites_crud_pagination_roles_isolation_and_archived_tenant() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { sites_page: 3, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let tenant_admin = world.operator("ta", false).await;
        let technician = world.operator("tech", false).await;
        let auditor = world.operator("aud", false).await;
        let outsider = world.operator("out", false).await;

        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;
        world.give(&tenant_a, &admin, &tenant_admin, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &technician, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        // Sessions WITHOUT step-up prove site mutations rule out `TagChangeWeakensDefender` (MT-100).
        let admin_no_step = session_without_proof(world, &admin).await;
        let ta_no_step = session_without_proof(world, &tenant_admin).await;
        let tech_s = session_without_proof(world, &technician).await;
        let aud_s = session_without_proof(world, &auditor).await;
        let out_s = session_without_proof(world, &outsider).await;

        let sites_a = format!("/api/v1/tenants/{tenant_a}/sites");
        let sites_b = format!("/api/v1/tenants/{tenant_b}/sites");

        // Create a site in Tenant B to test cross-tenant isolation.
        let r = world.call("POST", &sites_b, Some(&out_s), Some(r#"{"name":"Branch B"}"#)).await;
        assert_eq!(r.status, 201, "{}", r.text());
        let site_b: SiteInfo = serde_json::from_slice(&r.body).expect("SiteInfo");

        // Validation: invalid names, extra fields, and oversized bodies -> 400 / 413, 0 audit entries.
        let long_name = "x".repeat(129);
        for bad in [
            sjson!({ "name": "" }).to_string(),
            sjson!({ "name": " Leading" }).to_string(),
            sjson!({ "name": "Trailing " }).to_string(),
            sjson!({ "name": "Line\nBreak" }).to_string(),
            sjson!({ "name": "Tab\tChar" }).to_string(),
            sjson!({ "name": long_name }).to_string(),
            sjson!({ "name": "HQ", "extra": true }).to_string(),
            sjson!({}).to_string(),
        ] {
            let reply = world.call("POST", &sites_a, Some(&ta_no_step), Some(&bad)).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "{bad}");
        }
        let huge = format!(r#"{{"name":"{}"}}"#, "a".repeat(17 * 1024));
        let reply = world.call("POST", &sites_a, Some(&ta_no_step), Some(&huge)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (413, "too_large"));
        assert_eq!(actions(&world.tenant_audit(&tenant_a, &admin).await), ["tenant.create"]);

        // Create 7 sites out of alphabetical order (mix of super_admin and tenant_admin, no step-up).
        let names = ["Delta", "Bravo", "Golf", "Alpha", "Foxtrot", "Echo", "Charlie"];
        let mut created_sites = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let cookie = if i % 2 == 0 { &ta_no_step } else { &admin_no_step };
            let r = world.call("POST", &sites_a, Some(cookie), Some(&sjson!({ "name": name }).to_string())).await;
            assert_eq!(r.status, 201, "{name}: {}", r.text());
            assert_baseline_headers(&r);
            let info: SiteInfo = serde_json::from_slice(&r.body).expect("SiteInfo");
            assert_eq!(info.name, *name);
            created_sites.push(info);
        }

        // Duplicate name -> 409 conflict, 0 audit.
        let before_audit = world.tenant_audit(&tenant_a, &admin).await.len();
        let dup = world.call("POST", &sites_a, Some(&ta_no_step), Some(r#"{"name":"Alpha"}"#)).await;
        assert_eq!((dup.status, error_code(&dup).as_str()), (409, "conflict"));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), before_audit);

        // Role matrix on sites: technician & auditor read (200), cannot mutate (403); outsider -> 404 everywhere.
        let alpha = created_sites.iter().find(|s| s.name == "Alpha").expect("Alpha").clone();
        let alpha_path = format!("{sites_a}/{}", alpha.id);
        for (cookie, label) in [(&admin_no_step, "sa"), (&ta_no_step, "ta"), (&tech_s, "tech"), (&aud_s, "aud")] {
            let r = world.call("GET", &sites_a, Some(cookie), None).await;
            assert_eq!(r.status, 200, "list as {label}");
            let r = world.call("GET", &alpha_path, Some(cookie), None).await;
            assert_eq!(r.status, 200, "show as {label}");
            let got: SiteInfo = serde_json::from_slice(&r.body).expect("SiteInfo");
            assert_eq!(got, alpha);
        }
        for (cookie, label) in [(&tech_s, "tech"), (&aud_s, "aud")] {
            assert_eq!(
                world.call("POST", &sites_a, Some(cookie), Some(r#"{"name":"Nope"}"#)).await.status,
                403,
                "create {label}"
            );
            assert_eq!(
                world.call("PUT", &alpha_path, Some(cookie), Some(r#"{"name":"Nope"}"#)).await.status,
                403,
                "rename {label}"
            );
            assert_eq!(world.call("DELETE", &alpha_path, Some(cookie), None).await.status, 403, "delete {label}");
        }
        for (method, path, body) in [
            ("GET", sites_a.as_str(), None),
            ("GET", alpha_path.as_str(), None),
            ("POST", sites_a.as_str(), Some(r#"{"name":"Outsider"}"#)),
            ("PUT", alpha_path.as_str(), Some(r#"{"name":"Outsider"}"#)),
            ("DELETE", alpha_path.as_str(), None),
        ] {
            let r = world.call(method, path, Some(&out_s), body).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "outsider {method} {path}");
        }

        // Unknown site UUID, malformed site UUID, and another tenant's site UUID -> 404 not_found (MT-65, MT-102).
        for bad_site in ["00000000-0000-4000-8000-000000000000", "not-a-uuid", site_b.id.as_str()] {
            let path = format!("{sites_a}/{bad_site}");
            assert_eq!(world.call("GET", &path, Some(&admin_no_step), None).await.status, 404, "GET {bad_site}");
            assert_eq!(
                world.call("PUT", &path, Some(&admin_no_step), Some(r#"{"name":"X"}"#)).await.status,
                404,
                "PUT {bad_site}"
            );
            assert_eq!(world.call("DELETE", &path, Some(&admin_no_step), None).await.status, 404, "DELETE {bad_site}");
        }

        // Cursor pagination (page size 3 over 7 sites -> 3 + 3 + 1) in strict `name ASC` order (MT-103).
        let p1: Page<SiteInfo> =
            serde_json::from_slice(&world.call("GET", &sites_a, Some(&tech_s), None).await.body).expect("p1");
        assert_eq!(p1.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Alpha", "Bravo", "Charlie"]);
        let c1 = p1.next_cursor.expect("cursor 1");
        let p2: Page<SiteInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{sites_a}?after={c1}"), Some(&tech_s), None).await.body,
        )
        .expect("p2");
        assert_eq!(p2.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Delta", "Echo", "Foxtrot"]);
        let c2 = p2.next_cursor.expect("cursor 2");
        let p3: Page<SiteInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{sites_a}?after={c2}"), Some(&tech_s), None).await.body,
        )
        .expect("p3");
        assert_eq!(p3.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Golf"]);
        assert_eq!(p3.next_cursor, None);

        // Invalid site cursors and query params -> 400 bad_request.
        let padded = format!("{}=", b64_encode(b"ab"));
        for bad_q in [
            "after=",
            "foo=bar",
            &format!("after={c1}&extra=1"),
            &format!("after={padded}"),
            &format!("after={}", b64_encode(b"Bad\nCtrl")),
        ] {
            let r = world.call("GET", &format!("{sites_a}?{bad_q}"), Some(&tech_s), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{bad_q}");
        }

        // Rename site + unchanged no-op + duplicate rename + cursor stability when cursor's site is renamed/deleted.
        let charlie = created_sites.iter().find(|s| s.name == "Charlie").expect("Charlie").clone();
        let charlie_path = format!("{sites_a}/{}", charlie.id);
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        // Unchanged name -> 200, 0 audit (MT-72).
        let same = world.call("PUT", &charlie_path, Some(&ta_no_step), Some(r#"{"name":"Charlie"}"#)).await;
        assert_eq!(same.status, 200);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);
        // Duplicate name -> 409, 0 audit.
        let dup_r = world.call("PUT", &charlie_path, Some(&ta_no_step), Some(r#"{"name":"Alpha"}"#)).await;
        assert_eq!((dup_r.status, error_code(&dup_r).as_str()), (409, "conflict"));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);
        // Rename Charlie -> Hotel (moves past Golf) -> 200, +1 site.rename with name & previous_name.
        let renamed = world.call("PUT", &charlie_path, Some(&ta_no_step), Some(r#"{"name":"Hotel"}"#)).await;
        assert_eq!(renamed.status, 200, "{}", renamed.text());
        let audit_after = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(audit_after.len(), audit_before + 1);
        let last = audit_after.last().expect("entry");
        assert_eq!(last.entry.action, "site.rename");
        assert_eq!(last.entry.actor, AuditActor::Operator(tenant_admin.id.clone()));
        assert_eq!((detail_of(last, "name"), detail_of(last, "previous_name")), (Some("Hotel"), Some("Charlie")));
        // Cursor c1 was base64url("Charlie"): pagination STILL continues cleanly from "Delta" even though
        // "Charlie" was renamed!
        let after_c1: Page<SiteInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{sites_a}?after={c1}"), Some(&tech_s), None).await.body,
        )
        .expect("after c1");
        assert_eq!(after_c1.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Delta", "Echo", "Foxtrot"]);

        // Delete Golf -> 204, +1 site.delete, and pagination now hits exact multiple of 3 (6 sites -> empty p3).
        let golf = created_sites.iter().find(|s| s.name == "Golf").expect("Golf").clone();
        let del = world.call("DELETE", &format!("{sites_a}/{}", golf.id), Some(&ta_no_step), None).await;
        assert_eq!(del.status, 204);
        assert_eq!(world.call("GET", &format!("{sites_a}/{}", golf.id), Some(&ta_no_step), None).await.status, 404);
        let chain = world.tenant_audit(&tenant_a, &admin).await;
        let del_entry = chain.last().expect("delete entry");
        assert_eq!(del_entry.entry.action, "site.delete");
        assert_eq!(detail_of(del_entry, "name"), Some("Golf"));
        let ex1: Page<SiteInfo> =
            serde_json::from_slice(&world.call("GET", &sites_a, Some(&tech_s), None).await.body).expect("ex1");
        assert_eq!(ex1.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Alpha", "Bravo", "Delta"]);
        let ex_c1 = ex1.next_cursor.expect("exact cursor 1");
        let ex2: Page<SiteInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{sites_a}?after={ex_c1}"), Some(&tech_s), None).await.body,
        )
        .expect("ex2");
        assert_eq!(ex2.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Echo", "Foxtrot", "Hotel"]);
        let ex_c2 = ex2.next_cursor.expect("exact cursor 2 on exact multiple of page size");
        let ex3: Page<SiteInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{sites_a}?after={ex_c2}"), Some(&tech_s), None).await.body,
        )
        .expect("ex3");
        assert!(ex3.items.is_empty());
        assert_eq!(ex3.next_cursor, None);

        // Delete in-use site: (a) referenced by an enrollment token -> 409; (b) referenced by a device -> 409 (MT-16).
        let ta_fresh = world.session(&tenant_admin).await;
        let tok_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/enrollment-tokens"),
                Some(&ta_fresh),
                Some(&sjson!({ "site_id": alpha.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string()),
            )
            .await;
        assert_eq!(tok_r.status, 201);
        let in_use_tok = world.call("DELETE", &alpha_path, Some(&ta_no_step), None).await;
        assert_eq!((in_use_tok.status, error_code(&in_use_tok).as_str()), (409, "conflict"));

        let bravo = created_sites.iter().find(|s| s.name == "Bravo").expect("Bravo").clone();
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("l").expect("s");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            assert!(
                tx.insert_device(&NewDevice {
                    id: new_id().expect("id"),
                    site: bravo.id.clone(),
                    public_key: [0x44; 32],
                    enrollment_token: None,
                    enrolled_ms: world.now_ms(),
                    hostname: Some("dev-1".to_owned()),
                    os_family: Some(OsFamily::Windows),
                    os_version: None,
                    arch: Some(Arch::X86_64),
                    agent_version: Some("0.1.0".to_owned()),
                })
                .await
                .expect("insert device")
            );
            tx.commit().await.expect("commit device");
        }
        let in_use_dev = world.call("DELETE", &format!("{sites_a}/{}", bravo.id), Some(&ta_no_step), None).await;
        assert_eq!((in_use_dev.status, error_code(&in_use_dev).as_str()), (409, "conflict"));

        // Archived tenant (MT-7, MT-100): super_admin reads (200) and gets 409 on writes; tenant roles get 404.
        archive_in_db(world, &tenant_a, &admin).await;
        assert_eq!(world.call("GET", &sites_a, Some(&admin_no_step), None).await.status, 200);
        assert_eq!(world.call("GET", &alpha_path, Some(&admin_no_step), None).await.status, 200);
        assert_eq!(
            world.call("POST", &sites_a, Some(&admin_no_step), Some(r#"{"name":"After Archive"}"#)).await.status,
            409
        );
        assert_eq!(
            world.call("PUT", &alpha_path, Some(&admin_no_step), Some(r#"{"name":"After Archive"}"#)).await.status,
            409
        );
        assert_eq!(world.call("DELETE", &alpha_path, Some(&admin_no_step), None).await.status, 409);

        for (cookie, label) in [(&ta_no_step, "ta"), (&tech_s, "tech"), (&aud_s, "aud")] {
            assert_eq!(world.call("GET", &sites_a, Some(cookie), None).await.status, 404, "archived list {label}");
            assert_eq!(world.call("GET", &alpha_path, Some(cookie), None).await.status, 404, "archived show {label}");
            assert_eq!(
                world.call("POST", &sites_a, Some(cookie), Some(r#"{"name":"X"}"#)).await.status,
                404,
                "archived create {label}"
            );
            assert_eq!(
                world.call("PUT", &alpha_path, Some(cookie), Some(r#"{"name":"X"}"#)).await.status,
                404,
                "archived rename {label}"
            );
            assert_eq!(
                world.call("DELETE", &alpha_path, Some(cookie), None).await.status,
                404,
                "archived delete {label}"
            );
        }

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn mt_104_q_96_sites_and_enrollment_tokens_per_tenant_storage_bounds() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { sites_per_tenant: 3, enrollment_tokens_per_tenant: 3, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Bounded A").await;
        let tenant_b = world.tenant(&admin_s, "Bounded B").await;

        let sites_a = format!("/api/v1/tenants/{tenant_a}/sites");
        let tokens_a = format!("/api/v1/tenants/{tenant_a}/enrollment-tokens");

        // 3 sites succeed, 4th returns 409 conflict with 0 audit entries.
        let mut sites = Vec::new();
        for i in 1..=3 {
            let r = world
                .call("POST", &sites_a, Some(&admin_s), Some(&sjson!({ "name": format!("S{i}") }).to_string()))
                .await;
            assert_eq!(r.status, 201);
            sites.push(serde_json::from_slice::<SiteInfo>(&r.body).expect("SiteInfo"));
        }
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let over = world.call("POST", &sites_a, Some(&admin_s), Some(r#"{"name":"S4"}"#)).await;
        assert_eq!((over.status, error_code(&over).as_str()), (409, "conflict"));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);

        // Deleting an unreferenced site frees a slot.
        assert_eq!(world.call("DELETE", &format!("{sites_a}/{}", sites[2].id), Some(&admin_s), None).await.status, 204);
        assert_eq!(world.call("POST", &sites_a, Some(&admin_s), Some(r#"{"name":"S4"}"#)).await.status, 201);

        // 3 enrollment tokens succeed; revoking one does NOT free a slot because rows stay for PR-35 (MT-104).
        let body = sjson!({ "site_id": sites[0].id.as_str(), "lifetime_s": null, "max_uses": null }).to_string();
        let mut token_ids = Vec::new();
        for _ in 0..3 {
            let r = world.call("POST", &tokens_a, Some(&admin_s), Some(&body)).await;
            assert_eq!(r.status, 201, "{}", r.text());
            let created: CreatedEnrollmentToken = serde_json::from_slice(&r.body).expect("CreatedEnrollmentToken");
            token_ids.push(created.enrollment_token.id);
        }
        let rev = world.call("POST", &format!("{tokens_a}/{}/revoke", token_ids[0]), Some(&admin_s), Some("{}")).await;
        assert_eq!(rev.status, 200);
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let over_tok = world.call("POST", &tokens_a, Some(&admin_s), Some(&body)).await;
        assert_eq!((over_tok.status, error_code(&over_tok).as_str()), (409, "conflict"));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);

        // Tenant B's own quota is completely independent.
        let sb = world
            .call("POST", &format!("/api/v1/tenants/{tenant_b}/sites"), Some(&admin_s), Some(r#"{"name":"B1"}"#))
            .await;
        assert_eq!(sb.status, 201);
        let site_b: SiteInfo = serde_json::from_slice(&sb.body).expect("SiteInfo");
        let tb = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_b}/enrollment-tokens"),
                Some(&admin_s),
                Some(&sjson!({ "site_id": site_b.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string()),
            )
            .await;
        assert_eq!(tb.status, 201);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn pr_27_pr_28_q_46_d_14_enrollment_tokens_lifecycle_step_up_bounds_and_secret_handling() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { enrollment_tokens_page: 2, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let tenant_admin = world.operator("ta", false).await;
        let technician = world.operator("tech", false).await;
        let auditor = world.operator("aud", false).await;
        let outsider = world.operator("out", false).await;

        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;
        world.give(&tenant_a, &admin, &tenant_admin, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &technician, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        let site_a1: SiteInfo = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/sites"),
                    Some(&admin_s),
                    Some(r#"{"name":"Site 1"}"#),
                )
                .await
                .body,
        )
        .expect("site 1");
        let site_a2: SiteInfo = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/sites"),
                    Some(&admin_s),
                    Some(r#"{"name":"Site 2"}"#),
                )
                .await
                .body,
        )
        .expect("site 2");
        let site_b1: SiteInfo = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_b}/sites"),
                    Some(&admin_s),
                    Some(r#"{"name":"Site B"}"#),
                )
                .await
                .body,
        )
        .expect("site B");

        // Register a passkey on tenant_admin so we prove BOTH TOTP and passkey step-up for token creation.
        let mut ta_auth = Authenticator::new("p13c-ta");
        let ta_reg_s = world.session(&tenant_admin).await;
        register_passkey(world, &ta_reg_s, &mut ta_auth).await;

        let tokens_a = format!("/api/v1/tenants/{tenant_a}/enrollment-tokens");
        let default_body = sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string();

        // 1. CreatesToken demands step-up ONLY on creation (Never, Stale, WrongSession -> 403 step_up_required).
        let ta_never = session_without_proof(world, &tenant_admin).await;
        let ta_stale = world.session(&tenant_admin).await;
        world.wall().advance_ms(PROOF_WINDOW_MS);
        let ta_sibling_fresh = world.session(&tenant_admin).await;
        for (cookie, label) in [(&ta_never, "never/wrong_session"), (&ta_stale, "stale")] {
            let r = world.call("POST", &tokens_a, Some(cookie), Some(&default_body)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"), "{label}");
        }

        // Fresh TOTP proof (from sign-in) -> 201 Created with defaults (24h, 1 use).
        let r_def = world.call("POST", &tokens_a, Some(&ta_sibling_fresh), Some(&default_body)).await;
        assert_eq!(r_def.status, 201, "{}", r_def.text());
        assert_baseline_headers(&r_def);
        let def_tok: CreatedEnrollmentToken = serde_json::from_slice(&r_def.body).expect("CreatedEnrollmentToken");
        assert!(def_tok.token.starts_with(TOKEN_PREFIX));
        assert_eq!(def_tok.token.len(), TOKEN_PREFIX.len() + 43);
        let parsed_tok = EnrollmentToken::parse(&def_tok.token).expect("valid PR-27 token");
        assert_eq!(def_tok.enrollment_token.site_id, site_a1.id);
        assert_eq!(def_tok.enrollment_token.max_uses, 1);
        assert_eq!(def_tok.enrollment_token.uses, 0);
        assert_eq!(def_tok.enrollment_token.created_by, tenant_admin.id);
        assert_eq!(def_tok.enrollment_token.expires_ms, def_tok.enrollment_token.created_ms + 86_400_000);
        assert_eq!(def_tok.enrollment_token.revoked_ms, None);

        // Q-46 / PR-144: Debug never reveals the token; only SHA-256 of the WHOLE token string is stored in DB.
        let debug_str = format!("{def_tok:?}");
        assert!(!debug_str.contains(&def_tok.token), "Debug leaked token: {debug_str}");
        assert!(debug_str.contains(def_tok.enrollment_token.id.as_str()));
        let tok_hex = hex_encode(&parsed_tok.sha256().0);
        {
            let found_scope = TenantScope::for_enrollment_token(&world.db, &parsed_tok.sha256().0)
                .await
                .expect("lookup")
                .expect("scope");
            assert_eq!(found_scope.tenant(), &tenant_a);
            // Hash of raw 32 bytes (instead of whole token string) must NOT match!
            let raw_32 =
                ownrmm_proto::encoding::b64_decode(def_tok.token.strip_prefix(TOKEN_PREFIX).expect("prefix"), 32)
                    .expect("raw 32");
            let wrong_hash = ownrmm_proto::encoding::sha256(&raw_32);
            assert!(
                TenantScope::for_enrollment_token(&world.db, &wrong_hash).await.expect("lookup").is_none(),
                "server must hash the whole token string, not raw bytes alone (PR-27)"
            );
        }

        // Fresh passkey step-up -> 201 Created at exact minimum bounds (60s, 1 use) and maximum bounds (30d, 10,000 uses).
        let ta_pk_s = session_without_proof(world, &tenant_admin).await;
        passkey_step_up(world, &ta_pk_s, &mut ta_auth).await;
        world.wall().advance_ms(1_000);
        let min_body = sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": 60, "max_uses": 1 }).to_string();
        let r_min = world.call("POST", &tokens_a, Some(&ta_pk_s), Some(&min_body)).await;
        assert_eq!(r_min.status, 201, "{}", r_min.text());
        let min_tok: CreatedEnrollmentToken = serde_json::from_slice(&r_min.body).expect("min");
        assert_eq!(min_tok.enrollment_token.expires_ms, min_tok.enrollment_token.created_ms + 60_000);
        assert_eq!(min_tok.enrollment_token.max_uses, 1);

        world.wall().advance_ms(1_000);
        let max_body =
            sjson!({ "site_id": site_a2.id.as_str(), "lifetime_s": 2_592_000, "max_uses": 10_000 }).to_string();
        let r_max = world.call("POST", &tokens_a, Some(&ta_pk_s), Some(&max_body)).await;
        assert_eq!(r_max.status, 201, "{}", r_max.text());
        let max_tok: CreatedEnrollmentToken = serde_json::from_slice(&r_max.body).expect("max");
        assert_eq!(max_tok.enrollment_token.expires_ms, max_tok.enrollment_token.created_ms + 2_592_000_000);
        assert_eq!(max_tok.enrollment_token.max_uses, 10_000);
        assert_eq!(max_tok.enrollment_token.site_id, site_a2.id);

        // Out-of-range TTL/uses, missing required nullable fields, extra fields, malformed site_id -> 400.
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        for bad in [
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": 59, "max_uses": 1 }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": 2_592_001, "max_uses": 1 }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": 60, "max_uses": 0 }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": 60, "max_uses": 10_001 }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "max_uses": 1 }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": 60 }).to_string(),
            sjson!({ "site_id": "not-a-uuid", "lifetime_s": null, "max_uses": null }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": null, "max_uses": null, "tenant_id": tenant_b.as_str() }).to_string(),
            sjson!({ "site_id": site_a1.id.as_str(), "lifetime_s": null, "max_uses": null, "site": site_a2.id.as_str() }).to_string(),
        ] {
            let r = world.call("POST", &tokens_a, Some(&ta_pk_s), Some(&bad)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{bad}");
        }
        // Unknown site UUID and another tenant's site UUID -> 404 not_found (MT-65, MT-102).
        for missing_site in ["00000000-0000-4000-8000-000000000000", site_b1.id.as_str()] {
            let body = sjson!({ "site_id": missing_site, "lifetime_s": null, "max_uses": null }).to_string();
            let r = world.call("POST", &tokens_a, Some(&ta_pk_s), Some(&body)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{missing_site}");
        }
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);

        // 2. GET list/show and POST revoke rule out `CreatesToken` (work WITHOUT step-up!) and NEVER expose secret.
        let list_r = world.call("GET", &tokens_a, Some(&ta_never), None).await;
        assert_eq!(list_r.status, 200, "{}", list_r.text());
        assert!(!list_r.text().contains(&def_tok.token));
        assert!(!list_r.text().contains(&tok_hex));
        let p1: Page<EnrollmentTokenInfo> = serde_json::from_slice(&list_r.body).expect("p1");
        assert_eq!(p1.items.len(), 2);
        // Ordered `(created_at DESC, id DESC)`: max_tok (newest), then min_tok.
        assert_eq!(p1.items[0].id, max_tok.enrollment_token.id);
        assert_eq!(p1.items[1].id, min_tok.enrollment_token.id);
        let c1 = p1.next_cursor.expect("cursor");
        let p2: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{tokens_a}?after={c1}"), Some(&ta_stale), None).await.body,
        )
        .expect("p2");
        assert_eq!(p2.items.len(), 1);
        assert_eq!(p2.items[0].id, def_tok.enrollment_token.id);
        assert_eq!(p2.next_cursor, None);

        // Filter by site_id (exact multiple of page size 2 on site_a1 -> trailing empty page), combine site_id
        // & after in both orders, unknown/foreign site_id and after -> empty page 200.
        let filtered_a1: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{tokens_a}?site_id={}", site_a1.id), Some(&ta_never), None).await.body,
        )
        .expect("filtered a1");
        assert_eq!(filtered_a1.items.len(), 2);
        let a1_cursor = filtered_a1.next_cursor.expect("exact-multiple cursor on site_a1");
        let filtered_a1_p2: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world
                .call("GET", &format!("{tokens_a}?site_id={}&after={a1_cursor}", site_a1.id), Some(&ta_never), None)
                .await
                .body,
        )
        .expect("filtered a1 p2");
        assert!(filtered_a1_p2.items.is_empty());
        assert_eq!(filtered_a1_p2.next_cursor, None);
        let filtered: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{tokens_a}?site_id={}", site_a2.id), Some(&ta_never), None).await.body,
        )
        .expect("filtered");
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].id, max_tok.enrollment_token.id);
        let combined: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world
                .call(
                    "GET",
                    &format!("{tokens_a}?after={}&site_id={}", min_tok.enrollment_token.id, site_a1.id),
                    Some(&ta_never),
                    None,
                )
                .await
                .body,
        )
        .expect("combined");
        assert_eq!(combined.items.len(), 1);
        assert_eq!(combined.items[0].id, def_tok.enrollment_token.id);
        let foreign_filter: Page<EnrollmentTokenInfo> = serde_json::from_slice(
            &world.call("GET", &format!("{tokens_a}?site_id={}", site_b1.id), Some(&ta_never), None).await.body,
        )
        .expect("foreign filter");
        assert!(foreign_filter.items.is_empty());
        // Create a real token in Tenant B so we test foreign-tenant token_id across show, revoke, and after.
        let admin_b_s = world.session(&admin).await;
        let tok_b_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_b}/enrollment-tokens"),
                Some(&admin_b_s),
                Some(&sjson!({ "site_id": site_b1.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string()),
            )
            .await;
        assert_eq!(tok_b_r.status, 201, "{}", tok_b_r.text());
        let tok_b: CreatedEnrollmentToken = serde_json::from_slice(&tok_b_r.body).expect("tok_b");
        for missing_after in ["00000000-0000-4000-8000-000000000000", tok_b.enrollment_token.id.as_str()] {
            let empty_after: Page<EnrollmentTokenInfo> = serde_json::from_slice(
                &world.call("GET", &format!("{tokens_a}?after={missing_after}"), Some(&ta_never), None).await.body,
            )
            .expect("empty after");
            assert!(empty_after.items.is_empty(), "after={missing_after}");
            assert_eq!(empty_after.next_cursor, None);
        }
        assert_eq!(world.call("GET", &format!("{tokens_a}?site_id=bad"), Some(&ta_never), None).await.status, 400);
        assert_eq!(
            world
                .call(
                    "GET",
                    &format!("{tokens_a}?site_id={}&site_id={}", site_a1.id, site_a2.id),
                    Some(&ta_never),
                    None
                )
                .await
                .status,
            400
        );

        // Show single token without step-up -> 200, no secret; unknown/malformed/foreign -> 404.
        let show_r =
            world.call("GET", &format!("{tokens_a}/{}", def_tok.enrollment_token.id), Some(&ta_never), None).await;
        assert_eq!(show_r.status, 200);
        assert!(!show_r.text().contains(&def_tok.token));
        assert_eq!(
            serde_json::from_slice::<EnrollmentTokenInfo>(&show_r.body).expect("info"),
            def_tok.enrollment_token
        );
        for missing_tok in ["not-a-uuid", "00000000-0000-4000-8000-000000000000", tok_b.enrollment_token.id.as_str()] {
            assert_eq!(
                world.call("GET", &format!("{tokens_a}/{missing_tok}"), Some(&ta_never), None).await.status,
                404,
                "GET {missing_tok}"
            );
            assert_eq!(
                world
                    .call("POST", &format!("{tokens_a}/{missing_tok}/revoke"), Some(&ta_never), Some("{}"))
                    .await
                    .status,
                404,
                "POST revoke {missing_tok}"
            );
        }
        // Tenant B's token must remain unrevoked after the cross-tenant revoke attempt!
        let tok_b_check: EnrollmentTokenInfo = serde_json::from_slice(
            &world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant_b}/enrollment-tokens/{}", tok_b.enrollment_token.id),
                    Some(&admin_s),
                    None,
                )
                .await
                .body,
        )
        .expect("tok_b check");
        assert_eq!(tok_b_check.revoked_ms, None);

        // Oversized bodies (> 16 KiB SMALL_REQUEST_BYTES) -> 413 too_large on create and revoke.
        let huge_tok = format!(
            r#"{{"site_id":"{}","lifetime_s":null,"max_uses":null,"pad":"{}"}}"#,
            site_a1.id,
            "z".repeat(17 * 1024)
        );
        assert_eq!(world.call("POST", &tokens_a, Some(&ta_pk_s), Some(&huge_tok)).await.status, 413);
        let huge_revoke = format!(r#"{{"pad":"{}"}}"#, "z".repeat(17 * 1024));
        assert_eq!(
            world
                .call(
                    "POST",
                    &format!("{tokens_a}/{}/revoke", def_tok.enrollment_token.id),
                    Some(&ta_never),
                    Some(&huge_revoke)
                )
                .await
                .status,
            413
        );

        // Revoke WITHOUT step-up (`ta_never`) -> 200 + 1 audit; repeat revoke -> 200 + 0 audit (MT-72).
        let revoke_path = format!("{tokens_a}/{}/revoke", def_tok.enrollment_token.id);
        // Non-empty body rejected by EmptyRequest.
        assert_eq!(world.call("POST", &revoke_path, Some(&ta_never), Some(r#"{"x":1}"#)).await.status, 400);
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let rev1 = world.call("POST", &revoke_path, Some(&ta_never), Some("{}")).await;
        assert_eq!(rev1.status, 200, "{}", rev1.text());
        assert!(!rev1.text().contains(&def_tok.token));
        let rev_info: EnrollmentTokenInfo = serde_json::from_slice(&rev1.body).expect("revoked");
        assert!(rev_info.revoked_ms.is_some());
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before + 1);
        let rev2 = world.call("POST", &revoke_path, Some(&ta_stale), Some("{}")).await;
        assert_eq!(rev2.status, 200);
        assert_eq!(
            serde_json::from_slice::<EnrollmentTokenInfo>(&rev2.body).expect("rev2").revoked_ms,
            rev_info.revoked_ms
        );
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before + 1);

        // Roles: technician/auditor -> 403, outsider -> 404 across all 4 token routes.
        let tech_s = world.session(&technician).await;
        let aud_s = world.session(&auditor).await;
        let out_s = world.session(&outsider).await;
        for (cookie, want) in [(&tech_s, 403), (&aud_s, 403), (&out_s, 404)] {
            assert_eq!(world.call("GET", &tokens_a, Some(cookie), None).await.status, want);
            assert_eq!(
                world
                    .call("GET", &format!("{tokens_a}/{}", min_tok.enrollment_token.id), Some(cookie), None)
                    .await
                    .status,
                want
            );
            assert_eq!(world.call("POST", &tokens_a, Some(cookie), Some(&default_body)).await.status, want);
            assert_eq!(world.call("POST", &revoke_path, Some(cookie), Some("{}")).await.status, want);
        }

        // Server logs and audit entries must NEVER contain any secret token or its SHA-256 hex (Q-46, TM-34).
        let logs = world.server.log.lines().join("\n");
        let tenant_entries = world.tenant_audit(&tenant_a, &admin).await;
        let platform_entries = world.platform_audit().await;
        for secret in [&def_tok.token, &min_tok.token, &max_tok.token, &tok_hex] {
            assert!(!logs.contains(secret), "server log leaked secret");
            for entry in tenant_entries.iter().chain(platform_entries.iter()) {
                assert!(!format!("{:?}", entry.entry).contains(secret), "audit leaked secret");
            }
        }

        // Archived tenant: super_admin reads (200) and gets 409 on create/revoke; tenant roles get 404.
        archive_in_db(world, &tenant_a, &admin).await;
        let admin_fresh = world.session(&admin).await;
        assert_eq!(world.call("GET", &tokens_a, Some(&admin_fresh), None).await.status, 200);
        assert_eq!(
            world
                .call("GET", &format!("{tokens_a}/{}", min_tok.enrollment_token.id), Some(&admin_fresh), None)
                .await
                .status,
            200
        );
        assert_eq!(world.call("POST", &tokens_a, Some(&admin_fresh), Some(&default_body)).await.status, 409);
        assert_eq!(world.call("POST", &revoke_path, Some(&admin_fresh), Some("{}")).await.status, 409);
        let ta_fresh2 = world.session(&tenant_admin).await;
        assert_eq!(world.call("GET", &tokens_a, Some(&ta_fresh2), None).await.status, 404);
        assert_eq!(world.call("POST", &tokens_a, Some(&ta_fresh2), Some(&default_body)).await.status, 404);
        assert_eq!(world.call("POST", &revoke_path, Some(&ta_fresh2), Some("{}")).await.status, 404);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn pr_12_pr_28_pr_125_site_binding_ignores_extra_fields_and_refusal_audits_aggregate() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;

        let site_a: SiteInfo = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/sites"),
                    Some(&admin_s),
                    Some(r#"{"name":"Bound Site"}"#),
                )
                .await
                .body,
        )
        .expect("site A");
        let site_other: SiteInfo = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/sites"),
                    Some(&admin_s),
                    Some(r#"{"name":"Other Site"}"#),
                )
                .await
                .body,
        )
        .expect("other site");
        let site_b: SiteInfo = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_b}/sites"),
                    Some(&admin_s),
                    Some(r#"{"name":"Foreign Site"}"#),
                )
                .await
                .body,
        )
        .expect("site B");

        // Issue a 1-use token bound to (tenant_a, site_a) through the operator API.
        let tokens_a = format!("/api/v1/tenants/{tenant_a}/enrollment-tokens");
        let create_r = world
            .call(
                "POST",
                &tokens_a,
                Some(&admin_s),
                Some(&sjson!({ "site_id": site_a.id.as_str(), "lifetime_s": 3600, "max_uses": 1 }).to_string()),
            )
            .await;
        assert_eq!(create_r.status, 201, "{}", create_r.text());
        let issued: CreatedEnrollmentToken = serde_json::from_slice(&create_r.body).expect("CreatedEnrollmentToken");
        let token = EnrollmentToken::parse(&issued.token).expect("valid token");

        // PR-12 / PR-28 / PR-159: build a signed enrollment request containing EXTRA `site_id` and `tenant_id`
        // members in BOTH the signed proof payload and the outer request JSON, pointing at `site_other`/`site_b`
        // and `tenant_b`. `verify_enroll_request` ignores unknown members (PR-12) and admission binds the device
        // strictly to `(tenant_a, site_a)` from the token's row!
        let dev_key = SigningKey::from_seed(KeyFamily::Device, &[0x77; 32]);
        let payload = EnrollPayload {
            public_key: FixedBytes(dev_key.public_key().to_bytes()),
            token_sha256: token.sha256(),
            audience: "rmm-agent.example.test".to_owned(),
            hostname: "workstation-1".to_owned(),
            os_family: OsFamily::Windows,
            arch: Arch::X86_64,
            agent_version: Version::parse("0.1.0").expect("version"),
            time_ms: world.now_ms(),
        };
        let mut payload_val: serde_json::Value = serde_json::to_value(&payload).expect("payload json");
        payload_val["site_id"] = sjson!(site_other.id.as_str());
        payload_val["tenant_id"] = sjson!(tenant_b.as_str());
        let payload_bytes = serde_json::to_vec(&payload_val).expect("payload bytes");
        let proof = Envelope::seal(&dev_key, Purpose::Enroll, "", payload_bytes).expect("sealed");
        let outer = sjson!({
            "token": token.expose(),
            "proof": proof,
            "site_id": site_b.id.as_str(),
            "tenant_id": tenant_b.as_str(),
        });
        let verified = verify_enroll_request(&serde_json::to_vec(&outer).expect("bytes"), "rmm-agent.example.test")
            .expect("PR-12 ignores extra site/tenant members");

        let device_id = new_id().expect("device id");
        {
            let scope = TenantScope::for_enrollment_token(&world.db, &verified.token.sha256().0)
                .await
                .expect("lookup")
                .expect("scope");
            assert_eq!(scope.tenant(), &tenant_a);
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            let locked = tx
                .lock_enrollment_token_by_hash(&verified.token.sha256().0)
                .await
                .expect("lock token")
                .expect("token row");
            let outcome = tx
                .complete_enrollment(
                    &locked,
                    &EnrollmentAdmission {
                        device_id: device_id.clone(),
                        public_key: verified.public_key.to_bytes(),
                        hostname: verified.payload.hostname.clone(),
                        os_family: verified.payload.os_family,
                        arch: verified.payload.arch,
                        agent_version: verified.payload.agent_version.to_string(),
                        now_ms: world.now_ms(),
                        client_short: "a1b2c3d4".to_owned(),
                        max_devices: 10_000,
                    },
                )
                .await
                .expect("admit");
            assert_eq!(
                outcome,
                AdmissionOutcome::Admitted {
                    device_id: device_id.clone(),
                    site_id: site_a.id.clone(),
                    token_id: issued.enrollment_token.id.clone(),
                }
            );
            tx.commit().await.expect("commit admission");
        }

        // Verify via operator API that token uses == 1 and site_id == site_a.
        let tok_now: EnrollmentTokenInfo = serde_json::from_slice(
            &world.call("GET", &format!("{tokens_a}/{}", issued.enrollment_token.id), Some(&admin_s), None).await.body,
        )
        .expect("token info");
        assert_eq!((tok_now.uses, tok_now.site_id), (1, site_a.id.clone()));

        // PR-125 audit aggregation: trigger 3 refusals on this now-exhausted token within 60 seconds, then a 4th
        // at +60,000 ms. Only 1 `device.enroll_refused` entry is written inside the 60s window, and a 2nd once
        // the 60s window elapses!
        let base_ms = world.now_ms();
        let attempt_refusal = |now_ms: u64, key_byte: u8| {
            let token_hash = verified.token.sha256().0;
            async move {
                let scope =
                    TenantScope::for_enrollment_token(&world.db, &token_hash).await.expect("lookup").expect("scope");
                let mut tx = scope.begin(&world.db).await.expect("tx");
                tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
                let locked = tx.lock_enrollment_token_by_hash(&token_hash).await.expect("lock").expect("token");
                let outcome = tx
                    .complete_enrollment(
                        &locked,
                        &EnrollmentAdmission {
                            device_id: new_id().expect("id"),
                            public_key: [key_byte; 32],
                            hostname: "other-host".to_owned(),
                            os_family: OsFamily::Windows,
                            arch: Arch::X86_64,
                            agent_version: "0.1.0".to_owned(),
                            now_ms,
                            client_short: "deadbeef".to_owned(),
                            max_devices: 10_000,
                        },
                    )
                    .await
                    .expect("refuse");
                tx.commit().await.expect("commit");
                outcome
            }
        };

        assert_eq!(
            attempt_refusal(base_ms + 1_000, 0x81).await,
            AdmissionOutcome::Refused {
                token_id: issued.enrollment_token.id.clone(),
                reason: EnrollmentRefusalReason::Exhausted,
                audited: true,
            }
        );
        assert_eq!(
            attempt_refusal(base_ms + 20_000, 0x82).await,
            AdmissionOutcome::Refused {
                token_id: issued.enrollment_token.id.clone(),
                reason: EnrollmentRefusalReason::Exhausted,
                audited: false,
            }
        );
        assert_eq!(
            attempt_refusal(base_ms + 60_999, 0x83).await,
            AdmissionOutcome::Refused {
                token_id: issued.enrollment_token.id.clone(),
                reason: EnrollmentRefusalReason::Exhausted,
                audited: false,
            }
        );

        let audit_page: Page<AuditEvent> = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/audit"), Some(&admin_s), None).await.body,
        )
        .expect("audit page");
        let refused_entries: Vec<_> = audit_page.items.iter().filter(|e| e.action == "device.enroll_refused").collect();
        assert_eq!(refused_entries.len(), 1, "PR-125: at most one refusal audit per minute per token");
        assert_eq!(refused_entries[0].detail["reason"], "exhausted");
        assert_eq!(refused_entries[0].detail["client"], "deadbeef");

        // At +60,000 ms after the first audited refusal (base_ms + 61_000), a 2nd audit entry is written.
        assert_eq!(
            attempt_refusal(base_ms + 61_000, 0x84).await,
            AdmissionOutcome::Refused {
                token_id: issued.enrollment_token.id.clone(),
                reason: EnrollmentRefusalReason::Exhausted,
                audited: true,
            }
        );
        let audit_page2: Page<AuditEvent> = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/audit"), Some(&admin_s), None).await.body,
        )
        .expect("audit page 2");
        assert_eq!(audit_page2.items.iter().filter(|e| e.action == "device.enroll_refused").count(), 2);

        // PR-125: an unknown token names no tenant and writes zero audit entries.
        let p_before = world.platform_audit().await.len();
        let t_before = world.tenant_audit(&tenant_a, &admin).await.len();
        assert!(TenantScope::for_enrollment_token(&world.db, &[0xee; 32]).await.expect("lookup").is_none());
        assert_eq!(world.platform_audit().await.len(), p_before);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), t_before);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn mt_44_mt_94_mt_100_mt_103_tenants_list_pagination_non_renewal_and_hourly_audit() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { tenants_page: 2, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        // The clock stands ten minutes into an hour. Each sign-in moves it 30 s on, so near the end of a real hour the
        // views below fell into two.
        world.wall().set_ms(world.now_ms() / HOUR_MS * HOUR_MS + 600_000);

        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let admin_s = world.session(&admin).await;

        // Empty database (0 tenants) -> 200 empty page + 1 `super_admin.view` for this session's UTC hour.
        let empty_r = world.call("GET", "/api/v1/tenants", Some(&admin_s), None).await;
        assert_eq!(empty_r.status, 200, "{}", empty_r.text());
        let empty_page: Page<TenantSummary> = serde_json::from_slice(&empty_r.body).expect("empty page");
        assert!(empty_page.items.is_empty());
        assert_eq!(empty_page.next_cursor, None);
        assert_eq!(
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count(),
            1
        );

        // MT-105: a second `GET /api/v1/tenants` in the same `(session, "tenants", UTC hour)` writes no audit
        // entry and therefore MUST NOT wait for `app.platform_audit_chain_head`!
        let head_blocker = world.database.connect(2).await;
        let mut head_tx = PlatformTx::begin(&head_blocker).await.expect("head tx");
        head_tx.lock_audit_chain().await.expect("hold platform audit head");
        let non_blocking = world.call("GET", "/api/v1/tenants", Some(&admin_s), None).await;
        assert_eq!(non_blocking.status, 200, "repeat view in same hour must not block on platform head");
        head_tx.rollback().await;
        head_blocker.close().await;

        let t_alpha = world.tenant(&admin_s, "Alpha Corp").await;
        let t_beta_1 = world.tenant(&admin_s, "Beta Corp").await;
        let t_beta_2 = world.tenant(&admin_s, "Beta Corp").await;
        let t_gamma = world.tenant(&admin_s, "Gamma Corp").await;
        world.give(&t_alpha, &admin, &ta, Role::TenantAdmin).await;

        // Add 2 sites and 1 active + 1 revoked device to Alpha Corp; archive Gamma Corp.
        let s1: SiteInfo = serde_json::from_slice(
            &world
                .call("POST", &format!("/api/v1/tenants/{t_alpha}/sites"), Some(&admin_s), Some(r#"{"name":"S1"}"#))
                .await
                .body,
        )
        .expect("s1");
        assert_eq!(
            world
                .call("POST", &format!("/api/v1/tenants/{t_alpha}/sites"), Some(&admin_s), Some(r#"{"name":"S2"}"#))
                .await
                .status,
            201
        );
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &t_alpha).await.expect("l").expect("s");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let mut dev_ids = [new_id().expect("id"), new_id().expect("id")];
            dev_ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            let [dev_active, dev_revoked] = dev_ids;
            assert!(
                tx.insert_device(&NewDevice {
                    id: dev_active,
                    site: s1.id.clone(),
                    public_key: [0x11; 32],
                    enrollment_token: None,
                    enrolled_ms: world.now_ms(),
                    hostname: Some("active".to_owned()),
                    os_family: Some(OsFamily::Windows),
                    os_version: None,
                    arch: Some(Arch::X86_64),
                    agent_version: Some("0.1.0".to_owned()),
                })
                .await
                .expect("active")
            );
            assert!(
                tx.insert_device(&NewDevice {
                    id: dev_revoked.clone(),
                    site: s1.id.clone(),
                    public_key: [0x12; 32],
                    enrollment_token: None,
                    enrolled_ms: world.now_ms(),
                    hostname: Some("revoked".to_owned()),
                    os_family: Some(OsFamily::Windows),
                    os_version: None,
                    arch: Some(Arch::X86_64),
                    agent_version: Some("0.1.0".to_owned()),
                })
                .await
                .expect("revoked")
            );
            tx.revoke_device(&dev_revoked, world.now_ms()).await.expect("revoke");
            tx.commit().await.expect("commit");
        }
        archive_in_db(world, &t_gamma, &admin).await;

        // Non-super_admin gets 403 permission_denied with 0 audit entries.
        let ta_s = world.session(&ta).await;
        let p_before = world.platform_audit().await.len();
        let denied = world.call("GET", "/api/v1/tenants", Some(&ta_s), None).await;
        assert_eq!((denied.status, error_code(&denied).as_str()), (403, "permission_denied"));
        assert_eq!(world.platform_audit().await.len(), p_before);

        // Super_admin walks all 4 tenants in `(name ASC, id ASC)` order (page size 2 -> 2 + 2 + 0).
        let (beta_lo, beta_hi) = if t_beta_1.as_str() < t_beta_2.as_str() {
            (t_beta_1.clone(), t_beta_2.clone())
        } else {
            (t_beta_2.clone(), t_beta_1.clone())
        };
        let p1_r = world.call("GET", "/api/v1/tenants", Some(&admin_s), None).await;
        assert_eq!(p1_r.status, 200, "{}", p1_r.text());
        let p1: Page<TenantSummary> = serde_json::from_slice(&p1_r.body).expect("p1");
        assert_eq!(p1.items.len(), 2);
        assert_eq!(
            p1.items[0],
            TenantSummary {
                id: t_alpha.clone(),
                name: "Alpha Corp".to_owned(),
                archived: false,
                sites: 2,
                devices: 1,
                signed_script_mode: false,
            }
        );
        assert_eq!(p1.items[1].id, beta_lo);
        let c1 = p1.next_cursor.expect("c1");

        // First call wrote 1 `super_admin.view` entry; second page in same session & UTC hour writes 0!
        let views_after_p1 =
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count();
        assert_eq!(views_after_p1, 1);

        let p2: Page<TenantSummary> = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants?after={c1}"), Some(&admin_s), None).await.body,
        )
        .expect("p2");
        assert_eq!(p2.items.len(), 2);
        assert_eq!(p2.items[0].id, beta_hi);
        assert_eq!(
            p2.items[1],
            TenantSummary {
                id: t_gamma.clone(),
                name: "Gamma Corp".to_owned(),
                archived: true,
                sites: 0,
                devices: 0,
                signed_script_mode: false,
            }
        );
        let c2 = p2.next_cursor.expect("c2");
        let p3: Page<TenantSummary> = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants?after={c2}"), Some(&admin_s), None).await.body,
        )
        .expect("p3");
        assert!(p3.items.is_empty());
        assert_eq!(p3.next_cursor, None);

        // Unknown UUID cursor -> empty page 200; malformed/extra query -> 400.
        let empty_u: Page<TenantSummary> = serde_json::from_slice(
            &world
                .call("GET", "/api/v1/tenants?after=00000000-0000-4000-8000-000000000000", Some(&admin_s), None)
                .await
                .body,
        )
        .expect("empty");
        assert!(empty_u.items.is_empty());
        assert_eq!(world.call("GET", "/api/v1/tenants?after=not-a-uuid", Some(&admin_s), None).await.status, 400);
        assert_eq!(world.call("GET", "/api/v1/tenants?extra=1", Some(&admin_s), None).await.status, 400);

        // Still only 1 `super_admin.view` entry in the same UTC hour!
        assert_eq!(
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count(),
            1
        );

        // Q-45: `GET /api/v1/tenants` NEVER renews the session! Even though it commits a `PlatformTx`
        // for `sa_view_uses`, the session expires at 60 minutes idle from sign-in.
        world.wall().stop();
        let idle_s = world.session(&admin).await;
        // Separate session in the same UTC hour writes its own `super_admin.view` (+1 -> 2).
        assert_eq!(world.call("GET", "/api/v1/tenants", Some(&idle_s), None).await.status, 200);
        assert_eq!(
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count(),
            2
        );
        world.wall().advance_ms(HOUR_MS - 1_000);
        // 1 second before the idle limit (and in a new UTC hour -> +1 -> 3): still allowed!
        assert_eq!(world.call("GET", "/api/v1/tenants", Some(&idle_s), None).await.status, 200);
        assert_eq!(
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count(),
            3
        );
        // 1 second later (at exact 1-hour idle limit): session is dead because GET never renewed!
        world.wall().advance_ms(1_000);
        assert_eq!(world.call("GET", "/api/v1/tenants", Some(&idle_s), None).await.status, 401);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn mt_95_site_and_token_changes_rejudge_authority_at_commit() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;

        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Race Tenant").await;
        world.give(&tenant_a, &admin, &ta, Role::TenantAdmin).await;
        let site_a: SiteInfo = serde_json::from_slice(
            &world
                .call("POST", &format!("/api/v1/tenants/{tenant_a}/sites"), Some(&admin_s), Some(r#"{"name":"S1"}"#))
                .await
                .body,
        )
        .expect("site");

        // 1. Role removed while `POST .../sites` waits for the tenant's exclusive lock -> 404, nothing created.
        world.wall().stop();
        let ta_s = world.session(&ta).await;
        let blocker_db = world.database.connect(2).await;
        let scope = TenantScope::for_operator(&blocker_db, &admin.id, &tenant_a).await.expect("l").expect("s");
        let mut hold_tx = scope.begin(&blocker_db).await.expect("tx");
        hold_tx.lock_tenant(Hold::Exclusive).await.expect("hold tenant");

        let addr = world.server.address(Listener::Operator);
        let path = format!("/api/v1/tenants/{tenant_a}/sites");
        let req =
            World::build("POST", &path, Some(&ta_s), Some(r#"{"name":"Raced Site"}"#)).mark(OPERATOR_MARK).from(CLIENT);
        let in_flight = tokio::spawn(async move { client::send(addr, &req).await });

        // Wait until the server's transaction is waiting on the tenant's lock.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiting_for_a_lock(&world.db).await == 0 {
            assert!(std::time::Instant::now() < deadline, "server never reached tenant lock");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Remove tenant_admin's role under the held exclusive tenant lock and commit.
        hold_tx.remove_operator_role(&ta.id).await.expect("remove role");
        hold_tx.commit().await.expect("commit role removal");

        let reply = in_flight.await.expect("join");
        assert_eq!((reply.status, error_code(&reply).as_str()), (404, "not_found"));
        let listed: Page<SiteInfo> =
            serde_json::from_slice(&world.call("GET", &path, Some(&admin_s), None).await.body).expect("list");
        assert_eq!(listed.items.len(), 1, "raced site must not have been created");

        // 2. Step-up goes stale while `POST .../enrollment-tokens` waits for the tenant's exclusive lock -> 403
        //    step_up_required, nothing created.
        let admin_fresh = world.session(&admin).await;
        let mut hold_tx2 = scope.begin(&blocker_db).await.expect("tx2");
        hold_tx2.lock_tenant(Hold::Exclusive).await.expect("hold tenant 2");

        let tok_path = format!("/api/v1/tenants/{tenant_a}/enrollment-tokens");
        let tok_body = sjson!({ "site_id": site_a.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string();
        let req2 =
            World::build("POST", &tok_path, Some(&admin_fresh), Some(&tok_body)).mark(OPERATOR_MARK).from(CLIENT);
        let in_flight2 = tokio::spawn(async move { client::send(addr, &req2).await });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiting_for_a_lock(&world.db).await == 0 {
            assert!(std::time::Instant::now() < deadline, "server never reached tenant lock");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Advance clock past the 5-minute step-up window while the request is waiting on the tenant lock.
        world.wall().advance_ms(PROOF_WINDOW_MS);
        hold_tx2.rollback().await;

        let reply2 = in_flight2.await.expect("join2");
        assert_eq!((reply2.status, error_code(&reply2).as_str()), (403, "step_up_required"));
        let toks: Page<EnrollmentTokenInfo> =
            serde_json::from_slice(&world.call("GET", &tok_path, Some(&admin_fresh), None).await.body)
                .expect("list tokens");
        assert!(toks.items.is_empty(), "stale step-up must not have created a token");

        // 3. `GET /api/v1/tenants` (1st call in UTC hour -> queues `super_admin.view`) waits at
        //    `app.platform_audit_chain_head`; if the session expires there, it rolls back `sa_view_uses` and
        //    writes 0 `super_admin.view` entries (MT-95, MT-105).
        let views_before =
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count();
        let sa_exp = world.session(&admin).await;
        let mut head_tx = PlatformTx::begin(&blocker_db).await.expect("head tx");
        head_tx.lock_audit_chain().await.expect("lock platform head");
        let req3 = World::build("GET", "/api/v1/tenants", Some(&sa_exp), None).mark(OPERATOR_MARK).from(CLIENT);
        let in_flight3 = tokio::spawn(async move { client::send(addr, &req3).await });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiting_for_a_lock(&world.db).await == 0 {
            assert!(std::time::Instant::now() < deadline, "GET /api/v1/tenants never reached platform head");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        world.wall().advance_ms(HOUR_MS);
        head_tx.rollback().await;
        let reply3 = in_flight3.await.expect("join3");
        assert_eq!((reply3.status, error_code(&reply3).as_str()), (401, "unauthenticated"));
        assert_eq!(
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count(),
            views_before,
            "expired GET /api/v1/tenants must roll back super_admin.view"
        );

        // 4. `GET /api/v1/tenants` raced against `super_admin` demotion at operator lock -> 403 permission_denied
        //    and 0 `super_admin.view` entries (MT-95).
        let sa2 = world.operator("sa2", true).await;
        let sa2_s = world.session(&sa2).await;
        let mut op_tx = PlatformTx::begin(&blocker_db).await.expect("op tx");
        op_tx.lock_operator(&sa2.id).await.expect("lock sa2");
        let req4 = World::build("GET", "/api/v1/tenants", Some(&sa2_s), None).mark(OPERATOR_MARK).from(CLIENT);
        let in_flight4 = tokio::spawn(async move { client::send(addr, &req4).await });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiting_for_a_lock(&world.db).await == 0 {
            assert!(std::time::Instant::now() < deadline, "GET /api/v1/tenants never reached operator lock");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        op_tx
            .change_operator(
                &sa2.id,
                &ownrmm_db::platform::OperatorChange {
                    email: sa2.email.clone(),
                    display_name: "sa2".to_owned(),
                    is_super_admin: false,
                    disabled: false,
                },
                world.now_ms(),
            )
            .await
            .expect("demote sa2");
        op_tx.commit().await.expect("commit demotion");
        let reply4 = in_flight4.await.expect("join4");
        assert_eq!((reply4.status, error_code(&reply4).as_str()), (403, "permission_denied"));
        assert_eq!(
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count(),
            views_before
        );

        // 5. Tenant archived while `POST .../sites` by `super_admin` waits on the tenant's exclusive lock ->
        //    `409 conflict` and no site created (MT-7, MT-95, MT-100).
        let admin_s2 = world.session(&admin).await;
        let mut hold_tx3 = scope.begin(&blocker_db).await.expect("tx3");
        hold_tx3.lock_tenant(Hold::Exclusive).await.expect("hold tenant 3");
        let req5 = World::build("POST", &path, Some(&admin_s2), Some(r#"{"name":"After Archive Race"}"#))
            .mark(OPERATOR_MARK)
            .from(CLIENT);
        let in_flight5 = tokio::spawn(async move { client::send(addr, &req5).await });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiting_for_a_lock(&world.db).await == 0 {
            assert!(std::time::Instant::now() < deadline, "POST .../sites never reached tenant lock");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let outcome = hold_tx3.archive_tenant(&admin.id, world.now_ms()).await.expect("archive");
        assert!(matches!(outcome, ArchiveOutcome::Archived(_)));
        hold_tx3.commit().await.expect("commit archive");
        let reply5 = in_flight5.await.expect("join5");
        assert_eq!((reply5.status, error_code(&reply5).as_str()), (409, "conflict"));
        let listed_after: Page<SiteInfo> =
            serde_json::from_slice(&world.call("GET", &path, Some(&admin_s2), None).await.body).expect("list after");
        assert_eq!(listed_after.items.len(), 1);

        blocker_db.close().await;
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}
