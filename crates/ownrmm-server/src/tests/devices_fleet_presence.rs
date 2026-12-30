//! Real-socket integration tests for `P1.3`: `GET /api/v1/tenants/{tenant_id}/devices`,
//! `GET /api/v1/tenants/{tenant_id}/devices/{device_id}`, `GET /api/v1/fleet/devices`, batched in-memory
//! presence flushing, server restart epoch rollover, and stale-epoch replay immunity
//! (`docs/spec/multi-tenancy.md`, MT-7, MT-37, MT-40, MT-44, MT-65, MT-94, MT-95, MT-97, MT-100, MT-102 to
//! MT-106; `docs/spec/protocol.md`, PR-27 to PR-53; Q-45, Q-95).

use std::time::Duration;

use ownrmm_db::cross_tenant::{self, Presence};
use ownrmm_db::{Hold, NewDevice, Role, TenantScope};
use ownrmm_proto::api::{
    CreatedEnrollmentToken, DeviceInfo, DeviceRing, DeviceSummary, FleetDeviceInfo, Page, SiteInfo,
};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json as sjson;

use super::authority::until;
use super::channel::{TestWsClient, sample_heartbeat, sample_hello};
use super::client::{Payload, request};
use super::world::{World, actions, detail_of};
use super::*;
use crate::ratelimit::Rule;

fn generous_bounds() -> Bounds {
    let roomy = Rule { limit: 100_000, window_ms: 60_000 };
    Bounds {
        health_timeout: Bounds::default().health_timeout,
        operator_requests: roomy,
        agent_requests: roomy,
        enroll_requests: roomy,
        channel_upgrades: roomy,
        ..roomy_bounds()
    }
}

async fn enroll_device(world: &World, key: &SigningKey, token_text: &str, hostname: &str, from: &str) -> Id {
    let token = ownrmm_proto::enroll::EnrollmentToken::parse(token_text).expect("valid token");
    let facts = ownrmm_proto::enroll::EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: ownrmm_proto::encoding::Version::parse("0.1.0").expect("version"),
        time_ms: world.now_ms(),
    };
    let body = ownrmm_proto::enroll::build_enroll_request(key, &token, facts).expect("enroll request");
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(from)
        .header("content-type", "application/json")
        .payload(Payload::Sized(body));
    let reply = world.server.send(Listener::Agent, &req).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice::<ownrmm_proto::enroll::EnrollResponse>(&reply.body).expect("EnrollResponse").device_id
}

async fn create_site_and_token(
    world: &World,
    cookie: &str,
    tenant: &Id,
    site_name: &str,
    max_uses: u32,
) -> (SiteInfo, CreatedEnrollmentToken) {
    let site_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/sites"),
            Some(cookie),
            Some(&sjson!({ "name": site_name }).to_string()),
        )
        .await;
    assert_eq!(site_reply.status, 201, "{}", site_reply.text());
    let site: SiteInfo = serde_json::from_slice(&site_reply.body).expect("SiteInfo");

    let tok_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/enrollment-tokens"),
            Some(cookie),
            Some(&sjson!({ "site_id": site.id.as_str(), "lifetime_s": 3600, "max_uses": max_uses }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "{}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("CreatedEnrollmentToken");
    (site, created)
}

async fn connect_and_hello_on(server: &TestServer, device_id: &Id, key: &SigningKey, from: &str) -> TestWsClient {
    let addr = server.address(Listener::Agent);
    let mut ws = TestWsClient::connect(addr, from, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device_id, key, server.running.state.0.wall.now_ms()).await;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
    until("hello registered", || {
        server.running.state.0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    ws
}

async fn connect_and_hello(world: &World, device_id: &Id, key: &SigningKey, from: &str) -> TestWsClient {
    connect_and_hello_on(&world.server, device_id, key, from).await
}

/// MT-100, MT-102, MT-103, MT-65, Q-45: tenant device listing and detail — ordering `(hostname ASC NULLS LAST,
/// id ASC)`, cursor pagination across non-null and NULL hostnames, `site_id` and `include_revoked` filters,
/// strict query validation, role permissions, foreign-tenant `404`, non-renewal, zero audits, and archived
/// tenant read-only behavior (`super_admin` `200`, tenant roles `404`).
#[test]
fn mt_100_mt_102_mt_103_devices_list_detail_pagination_filters_roles_and_archived_tenant() {
    ownrmm_db::testing::run(async {
        let mut bounds = generous_bounds();
        bounds.devices_page = 3;
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("devlist-admin", true).await;
        let tenant_admin = world.operator("devlist-ta", false).await;
        let tech = world.operator("devlist-tech", false).await;
        let auditor = world.operator("devlist-aud", false).await;
        let outsider = world.operator("devlist-out", false).await;

        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Devices Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Devices Tenant B").await;
        world.give(&tenant_a, &admin, &tenant_admin, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &tech, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        let ta_s = world.session(&tenant_admin).await;
        let tech_s = world.session(&tech).await;
        let aud_s = world.session(&auditor).await;
        let out_s = world.session(&outsider).await;

        // Fresh admin session for step-up actions (creating enrollment tokens).
        let admin_fresh = world.session(&admin).await;
        let (site1, tok1) = create_site_and_token(world, &admin_fresh, &tenant_a, "Clinic North", 10).await;
        let (site2, tok2) = create_site_and_token(world, &admin_fresh, &tenant_a, "Clinic South", 10).await;
        let (_site_b, tok_b) = create_site_and_token(world, &admin_fresh, &tenant_b, "Foreign Site", 5).await;

        // Enroll 4 named devices in Tenant A across site1 and site2, plus 1 in Tenant B.
        let k_charlie = SigningKey::from_seed(KeyFamily::Device, &[11; 32]);
        let k_alpha = SigningKey::from_seed(KeyFamily::Device, &[12; 32]);
        let k_bravo = SigningKey::from_seed(KeyFamily::Device, &[13; 32]);
        let k_revoked = SigningKey::from_seed(KeyFamily::Device, &[14; 32]);
        let k_foreign = SigningKey::from_seed(KeyFamily::Device, &[15; 32]);

        let dev_charlie = enroll_device(world, &k_charlie, &tok1.token, "charlie-pc", "203.0.113.10").await;
        let dev_alpha = enroll_device(world, &k_alpha, &tok1.token, "alpha-pc", "203.0.113.11").await;
        let dev_bravo = enroll_device(world, &k_bravo, &tok2.token, "bravo-pc", "203.0.113.12").await;
        let dev_revoked = enroll_device(world, &k_revoked, &tok1.token, "delta-revoked", "203.0.113.13").await;
        let dev_foreign = enroll_device(world, &k_foreign, &tok_b.token, "foreign-pc", "203.0.113.14").await;

        // Insert 2 NULL-hostname devices directly in Tenant A to prove NULLS LAST pagination across the boundary.
        let null_lo = Id::from_bytes([0x01; 16]);
        let null_hi = Id::from_bytes([0x02; 16]);
        {
            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let now_ms = world.now_ms();
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            for (dev_id, pk, site_id) in [(&null_lo, [0x21; 32], &site1.id), (&null_hi, [0x22; 32], &site2.id)] {
                assert!(
                    tx.insert_device(&NewDevice {
                        id: dev_id.clone(),
                        site: site_id.clone(),
                        public_key: pk,
                        enrollment_token: Some(tok1.enrollment_token.id.clone()),
                        enrolled_ms: now_ms,
                        hostname: None,
                        os_family: Some(OsFamily::Windows),
                        os_version: None,
                        arch: Some(Arch::X86_64),
                        agent_version: Some("0.1.0".to_owned()),
                    })
                    .await
                    .expect("insert null-hostname device")
                );
            }
            tx.commit().await.expect("commit");
        }

        // Revoke `dev_revoked` through the real API.
        let rev_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_revoked}/revoke"),
                Some(&admin_fresh),
                Some("{}"),
            )
            .await;
        assert_eq!(rev_reply.status, 200, "{}", rev_reply.text());

        let platform_before = world.platform_audit().await.len();
        let tenant_before = world.tenant_audit(&tenant_a, &admin).await.len();

        // Paginate Tenant A devices (default include_revoked=false, page size 3):
        // Expected order: alpha-pc, bravo-pc, charlie-pc (page 1), then null_lo, null_hi (page 2).
        let p1 = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices"), Some(&tech_s), None).await;
        assert_eq!(p1.status, 200, "{}", p1.text());
        let page1: Page<DeviceSummary> = serde_json::from_slice(&p1.body).expect("Page 1");
        assert_eq!(
            page1.items.iter().map(|d| d.id.clone()).collect::<Vec<_>>(),
            vec![dev_alpha.clone(), dev_bravo.clone(), dev_charlie.clone()]
        );
        assert_eq!(page1.next_cursor.as_deref(), Some(dev_charlie.as_str()));

        let p2 = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices?after={dev_charlie}"), Some(&aud_s), None)
            .await;
        assert_eq!(p2.status, 200, "{}", p2.text());
        let page2: Page<DeviceSummary> = serde_json::from_slice(&p2.body).expect("Page 2");
        assert_eq!(
            page2.items.iter().map(|d| d.id.clone()).collect::<Vec<_>>(),
            vec![null_lo.clone(), null_hi.clone()]
        );
        assert_eq!(page2.next_cursor, None);

        // Cursor at null_lo returns only null_hi; cursor at null_hi returns empty.
        let p_null =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices?after={null_lo}"), Some(&ta_s), None).await;
        assert_eq!(p_null.status, 200);
        let page_null: Page<DeviceSummary> = serde_json::from_slice(&p_null.body).expect("Page null");
        assert_eq!(page_null.items.iter().map(|d| d.id.clone()).collect::<Vec<_>>(), vec![null_hi.clone()]);
        assert_eq!(page_null.next_cursor, None);

        // include_revoked=true includes delta-revoked (6 devices = exact multiple of page=3 -> page 2 has cursor,
        // page 3 is empty with next_cursor=null).
        let mut all_with_revoked = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..5 {
            let url = match &cursor {
                None => format!("/api/v1/tenants/{tenant_a}/devices?include_revoked=true"),
                Some(c) => format!("/api/v1/tenants/{tenant_a}/devices?include_revoked=true&after={c}"),
            };
            let r = world.call("GET", &url, Some(&admin_fresh), None).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let page: Page<DeviceSummary> = serde_json::from_slice(&r.body).expect("Page");
            all_with_revoked.extend(page.items);
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(
            all_with_revoked.iter().map(|d| d.id.clone()).collect::<Vec<_>>(),
            vec![
                dev_alpha.clone(),
                dev_bravo.clone(),
                dev_charlie.clone(),
                dev_revoked.clone(),
                null_lo.clone(),
                null_hi.clone()
            ]
        );
        assert!(all_with_revoked[3].revoked_ms.is_some());

        // Filter by site_id (site2 has bravo-pc + null_hi).
        let s2 = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices?site_id={}", site2.id), Some(&tech_s), None)
            .await;
        assert_eq!(s2.status, 200);
        let page_s2: Page<DeviceSummary> = serde_json::from_slice(&s2.body).expect("site2 page");
        assert_eq!(
            page_s2.items.iter().map(|d| d.id.clone()).collect::<Vec<_>>(),
            vec![dev_bravo.clone(), null_hi.clone()]
        );

        // Unknown / foreign site_id and unknown / foreign cursor return empty page (MT-103).
        for q in [
            format!("site_id={}", _site_b.id),
            "site_id=00000000-0000-4000-8000-000000000000".to_owned(),
            format!("after={dev_foreign}"),
            "after=00000000-0000-4000-8000-000000000000".to_owned(),
        ] {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices?{q}"), Some(&tech_s), None).await;
            assert_eq!(r.status, 200, "{q}");
            let page: Page<DeviceSummary> = serde_json::from_slice(&r.body).expect("empty page");
            assert!(page.items.is_empty() && page.next_cursor.is_none(), "{q}");
        }

        // Strict query parsing: bad params -> 400 (MT-103).
        for bad in [
            "unknown=1",
            "include_revoked=yes",
            "site_id=bad",
            "after=bad",
            "include_revoked=true&include_revoked=false",
        ] {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices?{bad}"), Some(&tech_s), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{bad}");
        }

        // Device detail (`GET /api/v1/tenants/{tenant_id}/devices/{device_id}`):
        let d_reply =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_alpha}"), Some(&aud_s), None).await;
        assert_eq!(d_reply.status, 200, "{}", d_reply.text());
        let detail: DeviceInfo = serde_json::from_slice(&d_reply.body).expect("DeviceInfo");
        assert_eq!(detail.id, dev_alpha);
        assert_eq!(detail.site_id, site1.id);
        assert_eq!(detail.hostname.as_deref(), Some("alpha-pc"));
        assert_eq!(detail.os_family, Some(OsFamily::Windows));
        assert_eq!(detail.arch, Some(Arch::X86_64));
        assert_eq!(detail.agent_version.as_deref(), Some("0.1.0"));
        assert_eq!(detail.ring, DeviceRing::Standard);
        assert!(!detail.connected);
        assert_eq!(detail.enrollment_token_id, Some(tok1.enrollment_token.id));
        assert_eq!(detail.revoked_ms, None);

        // Foreign device, unknown device, malformed device, and outsider tenant access -> 404 (MT-65, MT-102).
        for (cookie, path) in [
            (&tech_s, format!("/api/v1/tenants/{tenant_a}/devices/{dev_foreign}")),
            (&tech_s, format!("/api/v1/tenants/{tenant_a}/devices/00000000-0000-4000-8000-000000000000")),
            (&tech_s, format!("/api/v1/tenants/{tenant_a}/devices/not-a-uuid")),
            (&out_s, format!("/api/v1/tenants/{tenant_a}/devices")),
            (&out_s, format!("/api/v1/tenants/{tenant_a}/devices/{dev_alpha}")),
        ] {
            let r = world.call("GET", &path, Some(cookie), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{path}");
        }

        // Zero audit entries written by reads (MT-106).
        assert_eq!(world.platform_audit().await.len(), platform_before);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), tenant_before);

        // Q-45: GET device list and detail reads never renew a session (advancing past idle ends the session).
        let tech_idle_s = world.session(&tech).await;
        world.wall().advance_ms(3_600_000 - 1_000);
        assert_eq!(
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices"), Some(&tech_idle_s), None).await.status,
            200
        );
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_alpha}"), Some(&tech_idle_s), None)
                .await
                .status,
            200
        );
        world.wall().advance_ms(2_000);
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_alpha}"), Some(&tech_idle_s), None)
                .await
                .status,
            401
        );

        // Archive Tenant A: super_admin still reads `200`, tenant roles get `404` (MT-7, MT-100).
        let admin_archive_s = world.session(&admin).await;
        let ta_s2 = world.session(&tenant_admin).await;
        let aud_s2 = world.session(&auditor).await;
        let arch = world
            .call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&admin_archive_s), Some("{}"))
            .await;
        assert_eq!(arch.status, 200, "{}", arch.text());

        assert_eq!(
            world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant_a}/devices?include_revoked=true"),
                    Some(&admin_archive_s),
                    None
                )
                .await
                .status,
            200
        );
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_alpha}"), Some(&admin_archive_s), None)
                .await
                .status,
            200
        );
        for cookie in [&ta_s2, &aud_s2] {
            assert_eq!(
                world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices"), Some(cookie), None).await.status,
                404
            );
            assert_eq!(
                world
                    .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_alpha}"), Some(cookie), None)
                    .await
                    .status,
                404
            );
        }

        owned.stop().await;
    });
}

/// MT-44, MT-94, MT-95, MT-100, MT-103, MT-104, Q-45, Q-95: `GET /api/v1/fleet/devices` for `super_admin`
/// (x_sa_devices + hourly `super_admin.view` audit + non-renewal + archived exclusion) and non-`super_admin`
/// (sequential multi-tenant merge ordered by `device_id ASC`, zero audit entries, role-removal/archive
/// skipping, zero-tenant `401` re-judging, and `fleet_max_tenants` `409 conflict` with `401` precedence).
#[test]
fn mt_44_mt_94_mt_95_mt_100_mt_103_q_95_fleet_devices_super_admin_and_multi_tenant_merge() {
    ownrmm_db::testing::run(async {
        let mut bounds = generous_bounds();
        bounds.fleet_page = 2;
        bounds.fleet_max_tenants = 2;
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("fleet-admin", true).await;
        let multi = world.operator("fleet-multi", false).await;
        let lonely = world.operator("fleet-lonely", false).await;

        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Fleet A").await;
        let tenant_b = world.tenant(&admin_s, "Fleet B").await;
        let tenant_c = world.tenant(&admin_s, "Fleet C").await;
        let tenant_archived = world.tenant(&admin_s, "Fleet Archived").await;

        world.give(&tenant_a, &admin, &multi, Role::Technician).await;
        world.give(&tenant_b, &admin, &multi, Role::Auditor).await;
        // multi has NO role in tenant_c yet (so 2 active tenants == fleet_max_tenants).

        let admin_fresh = world.session(&admin).await;
        let (_sa, tok_a) = create_site_and_token(world, &admin_fresh, &tenant_a, "Site A", 5).await;
        let (_sb, tok_b) = create_site_and_token(world, &admin_fresh, &tenant_b, "Site B", 5).await;
        let (_sc, tok_c) = create_site_and_token(world, &admin_fresh, &tenant_c, "Site C", 5).await;
        let (_sd, tok_d) = create_site_and_token(world, &admin_fresh, &tenant_archived, "Site D", 5).await;

        let dev_a1 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[31; 32]),
            &tok_a.token,
            "a-1",
            "203.0.113.21",
        )
        .await;
        let dev_a2_rev = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[32; 32]),
            &tok_a.token,
            "a-rev",
            "203.0.113.22",
        )
        .await;
        let dev_a3 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[36; 32]),
            &tok_a.token,
            "a-3",
            "203.0.113.26",
        )
        .await;
        let dev_b1 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[33; 32]),
            &tok_b.token,
            "b-1",
            "203.0.113.23",
        )
        .await;
        let dev_b2 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[37; 32]),
            &tok_b.token,
            "b-2",
            "203.0.113.27",
        )
        .await;
        let dev_b3 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[38; 32]),
            &tok_b.token,
            "b-3",
            "203.0.113.28",
        )
        .await;
        let dev_c1 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[34; 32]),
            &tok_c.token,
            "c-1",
            "203.0.113.24",
        )
        .await;
        let dev_d1 = enroll_device(
            world,
            &SigningKey::from_seed(KeyFamily::Device, &[35; 32]),
            &tok_d.token,
            "archived-1",
            "203.0.113.25",
        )
        .await;

        // Revoke dev_a2_rev and archive tenant_archived.
        assert_eq!(
            world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a2_rev}/revoke"),
                    Some(&admin_fresh),
                    Some("{}")
                )
                .await
                .status,
            200
        );
        assert_eq!(
            world
                .call("POST", &format!("/api/v1/tenants/{tenant_archived}/archive"), Some(&admin_fresh), Some("{}"))
                .await
                .status,
            200
        );

        // --- 1. Super-admin fleet view: sees all 6 active devices across A, B, C, never archived D ---
        let sa_s = world.session(&admin).await;
        let plat_before = world.platform_audit().await.len();

        let mut sa_ids = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..8 {
            let url = match &cursor {
                None => "/api/v1/fleet/devices".to_owned(),
                Some(c) => format!("/api/v1/fleet/devices?after={c}"),
            };
            let r = world.call("GET", &url, Some(&sa_s), None).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let page: Page<FleetDeviceInfo> = serde_json::from_slice(&r.body).expect("Page<FleetDeviceInfo>");
            sa_ids.extend(page.items.into_iter().map(|d| d.device_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let mut expected_sa =
            vec![dev_a1.clone(), dev_a3.clone(), dev_b1.clone(), dev_b2.clone(), dev_b3.clone(), dev_c1.clone()];
        expected_sa.sort();
        assert_eq!(sa_ids, expected_sa, "super_admin fleet ordered by device_id ASC, excluding revoked & archived");
        assert!(!sa_ids.contains(&dev_d1));

        // Exactly ONE `super_admin.view` ("devices") entry in the same UTC hour across all paginated calls (MT-94).
        let plat_after = world.platform_audit().await;
        assert_eq!(plat_after.len(), plat_before + 1);
        assert_eq!(actions(&plat_after[plat_before..]), ["super_admin.view"]);
        assert_eq!(detail_of(&plat_after[plat_before], "view"), Some("devices"));

        // include_revoked=true includes dev_a2_rev (still excludes archived tenant D).
        let mut sa_all = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..8 {
            let url = match &cursor {
                None => "/api/v1/fleet/devices?include_revoked=true".to_owned(),
                Some(c) => format!("/api/v1/fleet/devices?include_revoked=true&after={c}"),
            };
            let r = world.call("GET", &url, Some(&sa_s), None).await;
            assert_eq!(r.status, 200);
            let page: Page<FleetDeviceInfo> = serde_json::from_slice(&r.body).expect("Page");
            sa_all.extend(page.items.into_iter().map(|d| d.device_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let mut expected_sa_all = vec![
            dev_a1.clone(),
            dev_a2_rev.clone(),
            dev_a3.clone(),
            dev_b1.clone(),
            dev_b2.clone(),
            dev_b3.clone(),
            dev_c1.clone(),
        ];
        expected_sa_all.sort();
        assert_eq!(sa_all, expected_sa_all);
        assert_eq!(world.platform_audit().await.len(), plat_before + 1, "still same UTC hour");

        // Next UTC hour records a second `super_admin.view` (first renew via activity so session stays live).
        world.wall().advance_ms(30 * 60_000);
        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&sa_s), None).await.status, 204);
        world.wall().advance_ms(35 * 60_000);
        assert_eq!(world.call("GET", "/api/v1/fleet/devices", Some(&sa_s), None).await.status, 200);
        assert_eq!(world.platform_audit().await.len(), plat_before + 2, "new UTC hour audits once more");

        // Q-45: super_admin GET /api/v1/fleet/devices never renews the session (idle expires even though it writes sa_view_uses).
        let sa_idle_s = world.session(&admin).await;
        world.wall().advance_ms(3_600_000 - 1_000);
        assert_eq!(world.call("GET", "/api/v1/fleet/devices", Some(&sa_idle_s), None).await.status, 200);
        world.wall().advance_ms(2_000);
        assert_eq!(world.call("GET", "/api/v1/fleet/devices", Some(&sa_idle_s), None).await.status, 401);

        // --- 2. Non-super_admin multi-tenant merge (both A and B hold 3 > fleet_page=2 devices; exact multiple 6) ---
        let multi_s = world.session(&multi).await;
        let plat_before_non_sa = world.platform_audit().await.len();

        let mut multi_ids = Vec::new();
        let mut pages_fetched = 0usize;
        let mut cursor: Option<String> = None;
        for _ in 0..8 {
            let url = match &cursor {
                None => "/api/v1/fleet/devices?include_revoked=true".to_owned(),
                Some(c) => format!("/api/v1/fleet/devices?include_revoked=true&after={c}"),
            };
            let r = world.call("GET", &url, Some(&multi_s), None).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let page: Page<FleetDeviceInfo> = serde_json::from_slice(&r.body).expect("Page");
            pages_fetched += 1;
            multi_ids.extend(page.items.into_iter().map(|d| d.device_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let mut expected_multi =
            vec![dev_a1.clone(), dev_a2_rev.clone(), dev_a3.clone(), dev_b1.clone(), dev_b2.clone(), dev_b3.clone()];
        expected_multi.sort();
        assert_eq!(multi_ids, expected_multi, "multi sees A (3) + B (3) merged by device_id ASC, never unassigned C");
        assert_eq!(pages_fetched, 4, "6 items at page=2 -> 3 full pages + 1 empty final page with next_cursor=null");
        assert_eq!(
            world.platform_audit().await.len(),
            plat_before_non_sa,
            "non-super_admin fleet view writes 0 audit entries"
        );

        // Strict query validation -> 400.
        for bad in
            ["unknown=1", "include_revoked=1", "after=not-a-uuid", "site_id=00000000-0000-4000-8000-000000000000"]
        {
            let r = world.call("GET", &format!("/api/v1/fleet/devices?{bad}"), Some(&multi_s), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{bad}");
        }

        // --- 3. Q-95: exceeding `fleet_max_tenants` (3 > 2) answers `409 conflict`, and `401` takes precedence ---
        world.give(&tenant_c, &admin, &multi, Role::Technician).await;
        let over_limit = world.call("GET", "/api/v1/fleet/devices", Some(&multi_s), None).await;
        assert_eq!((over_limit.status, error_code(&over_limit).as_str()), (409, "conflict"));

        // Revoked / expired session on > fleet_max_tenants still gets `401`, never `409` (MT-95).
        let multi_expired = world.session(&multi).await;
        world.wall().advance_ms(3_600_001);
        assert_eq!(world.call("GET", "/api/v1/fleet/devices", Some(&multi_expired), None).await.status, 401);

        // Archiving tenant_c brings active assigned tenants back to 2 -> `200` again (MT-37).
        let admin_arch = world.session(&admin).await;
        let multi_s2 = world.session(&multi).await;
        assert_eq!(
            world
                .call("POST", &format!("/api/v1/tenants/{tenant_c}/archive"), Some(&admin_arch), Some("{}"))
                .await
                .status,
            200
        );
        let back_ok = world.call("GET", "/api/v1/fleet/devices", Some(&multi_s2), None).await;
        assert_eq!(back_ok.status, 200, "{}", back_ok.text());

        // --- 4. MT-95: super_admin demotion between gate and lock falls back to non-super_admin path ---
        let demote_op = world.operator("fleet-demote", true).await;
        world.give(&tenant_a, &admin, &demote_op, Role::Auditor).await;
        let demote_s = world.session(&demote_op).await;
        // Hold demote_op's in-memory turn so GET /api/v1/fleet/devices passes the gate (seeing is_super_admin=true)
        // and queues for the turn; demote in PostgreSQL before releasing the turn!
        let held_turn = world.state().0.turns.take(&demote_op.id).await.expect("hold turn");
        let pending_fleet = super::authority::flight(world, "GET", "/api/v1/fleet/devices", &demote_s, None);
        until("fleet request queued on turn", || world.state().0.turns.waiting_for(&demote_op.id) == 1).await;
        world.database.demote_super_admin(&demote_op.id).await;
        let plat_before_demote = world.platform_audit().await.len();
        drop(held_turn);
        let demoted_reply = super::authority::landed(pending_fleet).await;
        assert_eq!(demoted_reply.status, 200, "{}", demoted_reply.text());
        let demoted_page: Page<FleetDeviceInfo> = serde_json::from_slice(&demoted_reply.body).expect("Page");
        // Demoted operator fell back to non-super_admin path: sees only tenant_a's active devices, 0 sa audit!
        assert!(demoted_page.items.iter().all(|d| d.tenant_id == tenant_a));
        assert_eq!(world.platform_audit().await.len(), plat_before_demote);

        // --- 5. Zero-tenant operator: `200 []` while live, `401` once idle/revoked (MT-95, MT-100) ---
        let lonely_s = world.session(&lonely).await;
        let empty_r = world.call("GET", "/api/v1/fleet/devices", Some(&lonely_s), None).await;
        assert_eq!(empty_r.status, 200);
        let empty_page: Page<FleetDeviceInfo> = serde_json::from_slice(&empty_r.body).expect("empty page");
        assert!(empty_page.items.is_empty() && empty_page.next_cursor.is_none());

        // Advancing past idle without renewal -> `401` (proves GET never renewed and zero-tenant still re-judges).
        world.wall().advance_ms(3_600_001);
        assert_eq!(world.call("GET", "/api/v1/fleet/devices", Some(&lonely_s), None).await.status, 401);

        owned.stop().await;
    });
}

/// P1.3 / MT-40 / MT-104: presence is kept in memory and flushed in batches — only what changed writes,
/// connects and disconnects flush in the next batch immediately, steady-state `last_seen_at` writes at most
/// once per `Bounds::presence_flush_interval`, batches split at `Bounds::presence_batch_max`, displaced
/// connections do not overwrite replacements, and the live background flusher persists connects & disconnects.
#[test]
fn mt_40_mt_104_p1_3_batched_presence_flushing_connect_heartbeat_throttle_and_disconnect() {
    ownrmm_db::testing::run(async {
        let mut bounds = generous_bounds();
        // Long periodic tick in part 1 so deterministic manual flush assertions see exact batch counts.
        bounds.presence_batch_interval = Duration::from_secs(3600);
        bounds.presence_flush_interval = Duration::from_secs(60);
        bounds.presence_batch_max = 2;
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;

        let admin = world.operator("pres-admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Presence Tenant").await;
        let (_site, tok) = create_site_and_token(world, &admin_s, &tenant, "HQ", 10).await;

        let k1 = SigningKey::from_seed(KeyFamily::Device, &[41; 32]);
        let k2 = SigningKey::from_seed(KeyFamily::Device, &[42; 32]);
        let k3 = SigningKey::from_seed(KeyFamily::Device, &[43; 32]);
        let d1 = enroll_device(world, &k1, &tok.token, "host-1", "203.0.113.31").await;
        let d2 = enroll_device(world, &k2, &tok.token, "host-2", "203.0.113.32").await;
        let d3 = enroll_device(world, &k3, &tok.token, "host-3", "203.0.113.33").await;

        let t0 = world.wall().stop();
        let m0 = world.state().0.clock.stop();

        // Connect all 3 devices simultaneously.
        let mut ws1 = connect_and_hello(world, &d1, &k1, "203.0.113.31").await;
        let _ws2 = connect_and_hello(world, &d2, &k2, "203.0.113.32").await;
        let ws3 = connect_and_hello(world, &d3, &k3, "203.0.113.33").await;

        // Batch max is 2 -> 3 connects split into 2 batches (2 + 1), updating 3 rows.
        let report = world.state().0.presence.flush_once(&world.db, m0).await.expect("flush connects");
        assert!(report.epoch >= 1);
        assert_eq!((report.batches, report.attempted, report.updated), (2, 3, 3));

        // API reflects connected=true and last_seen_ms=t0 across device detail and fleet view.
        let detail: DeviceInfo = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{d1}"), Some(&admin_s), None).await.body,
        )
        .expect("DeviceInfo");
        assert!(detail.connected);
        assert_eq!(detail.last_seen_ms, Some(t0));

        // Second flush with nothing changed writes 0 batches (0 DB statements).
        let noop = world.state().0.presence.flush_once(&world.db, m0 + 5_000).await.expect("noop flush");
        assert_eq!((noop.batches, noop.attempted, noop.updated), (0, 0, 0));

        // Send a heartbeat on d1 inside the 60 s presence_flush_interval (advance monotonic by 35 s so PR-59 accepts it).
        world.wall().advance_ms(35_000);
        world.state().0.clock.advance_ms(35_000);
        ws1.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(t0 + 35_000))).await;
        until("d1 heartbeat seen in memory", || {
            world.state().0.channels.connection_info(&d1).is_some_and(|i| i.last_seen_ms == t0 + 35_000)
        })
        .await;

        // Inside the 60 s interval: steady-state heartbeat does NOT trigger a DB write!
        let throttled = world.state().0.presence.flush_once(&world.db, m0 + 59_999).await.expect("throttled flush");
        assert_eq!((throttled.batches, throttled.attempted, throttled.updated), (0, 0, 0));

        // At 60 s: exactly d1 (the one device whose seen_ms changed) flushes in 1 batch of 1!
        let steady = world.state().0.presence.flush_once(&world.db, m0 + 60_000).await.expect("steady flush");
        assert_eq!((steady.batches, steady.attempted, steady.updated), (1, 1, 1));
        let detail_after_hb: DeviceInfo = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{d1}"), Some(&admin_s), None).await.body,
        )
        .expect("DeviceInfo");
        assert!(detail_after_hb.connected);
        assert_eq!(detail_after_hb.last_seen_ms, Some(t0 + 35_000));

        // Displace d3 with a newer connection C2; closing C1 must NOT mark d3 disconnected.
        let _ws3_new = connect_and_hello(world, &d3, &k3, "203.0.113.33").await;
        drop(ws3);
        until("displaced d3 probe done", || world.state().0.channels.connection_info(&d3).is_some()).await;
        // Disconnect d1 cleanly; disconnect goes into the very next batch immediately (1 ms later!).
        world.wall().advance_ms(1_000);
        drop(ws1);
        until("d1 unregistered", || world.state().0.channels.connection_info(&d1).is_none()).await;

        // At m0 + 60_001: d1's immediate disconnect AND d3's updated seen_ms from its replacement C2 (d3 last
        // flushed at m0, so >= 60 s elapsed) both flush in 1 batch of 2, while unchanged d2 writes nothing.
        let disc = world.state().0.presence.flush_once(&world.db, m0 + 60_001).await.expect("disconnect flush");
        assert_eq!((disc.batches, disc.attempted, disc.updated), (1, 2, 2));

        let d1_info: DeviceInfo = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{d1}"), Some(&admin_s), None).await.body,
        )
        .expect("d1");
        assert!(!d1_info.connected);
        assert_eq!(d1_info.last_seen_ms, Some(t0 + 36_000));

        let d3_info: DeviceInfo = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{d3}"), Some(&admin_s), None).await.body,
        )
        .expect("d3");
        assert!(d3_info.connected, "displaced C1 close must leave replacement C2 connected");

        // Disconnected d1 was pruned from in-memory presence table (only d2 + d3 remain).
        assert_eq!(world.state().0.presence.tracked_len(), 2);

        owned.stop().await;

        // Also verify the live background flusher task flushes connects & disconnects automatically.
        let mut live_bounds = generous_bounds();
        live_bounds.presence_batch_interval = Duration::from_millis(25);
        let Some(live_owned) = World::start(live_bounds).await else { return };
        let live = &live_owned;
        let admin = live.operator("bg-admin", true).await;
        let admin_s = live.session(&admin).await;
        let tenant = live.tenant(&admin_s, "BG Presence Tenant").await;
        let (_site, tok) = create_site_and_token(live, &admin_s, &tenant, "BG Site", 5).await;
        let key = SigningKey::from_seed(KeyFamily::Device, &[49; 32]);
        let dev = enroll_device(live, &key, &tok.token, "bg-host", "203.0.113.39").await;

        let ws = connect_and_hello(live, &dev, &key, "203.0.113.39").await;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let r = live.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev}"), Some(&admin_s), None).await;
            let info: DeviceInfo = serde_json::from_slice(&r.body).expect("DeviceInfo");
            if info.connected {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "background flusher did not persist connect in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(ws);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let r = live.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev}"), Some(&admin_s), None).await;
            let info: DeviceInfo = serde_json::from_slice(&r.body).expect("DeviceInfo");
            if !info.connected {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "background flusher did not persist disconnect in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        live_owned.stop().await;
    });
}

/// P1.3 / MT-40: after a server restart (taking a new `presence_epoch`), a device left connected from the old
/// epoch immediately appears disconnected, replaying a flush with the old epoch changes zero rows, and the
/// fleet endpoint shows the latest state.
#[test]
fn mt_40_p1_3_restart_and_stale_epoch_replay_changes_no_row_and_fleet_shows_latest() {
    ownrmm_db::testing::run(async {
        let Some(database) = ownrmm_db::testing::TestDatabase::create().await else { return };
        let web_url = database.web_url();
        let db = database.connect(2).await;

        // --- Server 1 (epoch1) ---
        let mut bounds1 = generous_bounds();
        bounds1.presence_batch_interval = Duration::from_secs(3600);
        let server1 = TestServer::start_on_both(bounds1, &web_url, Vec::new(), Vec::new()).await;
        let epoch1 = server1.running.state.0.presence.epoch().expect("server 1 acquired presence_epoch at startup");
        let t1 = server1.running.state.0.wall.stop();

        // Create super_admin, tenant, site, token and enroll 2 devices on Server 1.
        let admin_id = crate::entropy::new_id().expect("id");
        let seed = ownrmm_db::credentials::TotpSeed::new(crate::entropy::random_bytes().expect("rng"));
        let keys = ownrmm_db::credentials::SealingKeys::parse(SEALING_KEYS).expect("keys");
        let sealed = keys
            .seal(
                ownrmm_db::credentials::SealedPlace::OperatorTotpSeed,
                &admin_id,
                crate::entropy::random_bytes().expect("nonce"),
                seed.bytes(),
            )
            .expect("sealed");
        let hash = ownrmm_db::credentials::PasswordHash::create(
            b"restart-test-password",
            crate::entropy::random_bytes().expect("salt"),
            ownrmm_db::credentials::PasswordParams { memory_kib: 64, passes: 1, lanes: 1 },
        )
        .expect("hash");
        {
            let mut tx = ownrmm_db::platform::PlatformTx::begin(&db).await.expect("tx");
            tx.create_operator(&ownrmm_db::platform::NewOperator {
                id: admin_id.clone(),
                email: "restart-admin@example.test".to_owned(),
                display_name: "Restart Admin".to_owned(),
                is_super_admin: true,
                created_ms: t1,
            })
            .await
            .expect("op");
            tx.set_password(&admin_id, &hash, t1).await.expect("pw");
            tx.set_totp(&admin_id, &sealed, true, t1).await.expect("totp");
            tx.commit().await.expect("commit");
        }

        async fn sign_in(srv: &TestServer, seed: &ownrmm_db::credentials::TotpSeed, now_ms: u64) -> String {
            let code = seed.code_text_at(ownrmm_db::credentials::TotpSeed::step_at(now_ms));
            let body = sjson!({
                "email": "restart-admin@example.test",
                "password": "restart-test-password",
                "totp": code,
            })
            .to_string();
            let req = super::world::World::build("POST", "/api/v1/session", None, Some(&body));
            let reply = srv.via_proxy(Listener::Operator, req).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            super::world::cookie_of(&reply)
        }

        let s1_cookie = sign_in(&server1, &seed, t1).await;
        let tenant_reply = server1
            .via_proxy(
                Listener::Operator,
                super::world::World::build(
                    "POST",
                    "/api/v1/tenants",
                    Some(&s1_cookie),
                    Some(r#"{"name":"Restart Fleet"}"#),
                ),
            )
            .await;
        assert_eq!(tenant_reply.status, 201);
        let tenant: Id = serde_json::from_slice::<ownrmm_proto::api::TenantInfo>(&tenant_reply.body).expect("t").id;

        let site_reply = server1
            .via_proxy(
                Listener::Operator,
                super::world::World::build(
                    "POST",
                    &format!("/api/v1/tenants/{tenant}/sites"),
                    Some(&s1_cookie),
                    Some(r#"{"name":"Main"}"#),
                ),
            )
            .await;
        assert_eq!(site_reply.status, 201);
        let site: SiteInfo = serde_json::from_slice(&site_reply.body).expect("site");

        let tok_reply = server1
            .via_proxy(
                Listener::Operator,
                super::world::World::build(
                    "POST",
                    &format!("/api/v1/tenants/{tenant}/enrollment-tokens"),
                    Some(&s1_cookie),
                    Some(&sjson!({ "site_id": site.id.as_str(), "lifetime_s": 3600, "max_uses": 5 }).to_string()),
                ),
            )
            .await;
        assert_eq!(tok_reply.status, 201);
        let tok: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("tok");

        async fn enroll_on(
            srv: &TestServer,
            tok_text: &str,
            key: &SigningKey,
            host: &str,
            from: &str,
            now_ms: u64,
        ) -> Id {
            let token = ownrmm_proto::enroll::EnrollmentToken::parse(tok_text).expect("tok");
            let body = ownrmm_proto::enroll::build_enroll_request(
                key,
                &token,
                ownrmm_proto::enroll::EnrollFacts {
                    audience: AGENT_ORIGIN.to_owned(),
                    hostname: host.to_owned(),
                    os_family: OsFamily::Windows,
                    arch: Arch::X86_64,
                    agent_version: ownrmm_proto::encoding::Version::parse("0.1.0").expect("v"),
                    time_ms: now_ms,
                },
            )
            .expect("req");
            let req = super::client::request("POST", "/v1/agent/enroll")
                .mark(AGENT_MARK)
                .from(from)
                .header("content-type", "application/json")
                .payload(super::client::Payload::Sized(body));
            let r = srv.send(Listener::Agent, &req).await;
            assert_eq!(r.status, 200, "{}", r.text());
            serde_json::from_slice::<ownrmm_proto::enroll::EnrollResponse>(&r.body).expect("resp").device_id
        }

        let key_a = SigningKey::from_seed(KeyFamily::Device, &[51; 32]);
        let key_b = SigningKey::from_seed(KeyFamily::Device, &[52; 32]);
        let dev_a = enroll_on(&server1, &tok.token, &key_a, "crashed-host-a", "203.0.113.51", t1).await;
        let dev_b = enroll_on(&server1, &tok.token, &key_b, "reconnected-host-b", "203.0.113.52", t1).await;

        let ws_a = connect_and_hello_on(&server1, &dev_a, &key_a, "203.0.113.51").await;
        let ws_b = connect_and_hello_on(&server1, &dev_b, &key_b, "203.0.113.52").await;
        let r1 = server1.running.state.0.presence.flush_once(&db, 0).await.expect("flush 1");
        assert_eq!((r1.epoch, r1.updated), (epoch1, 2));

        // Verify both appear connected on Server 1's fleet endpoint.
        let fleet1: Page<FleetDeviceInfo> = serde_json::from_slice(
            &server1
                .via_proxy(
                    Listener::Operator,
                    super::world::World::build("GET", "/api/v1/fleet/devices", Some(&s1_cookie), None),
                )
                .await
                .body,
        )
        .expect("fleet 1");
        assert_eq!(fleet1.items.len(), 2);
        assert!(fleet1.items.iter().all(|d| d.connected && d.last_seen_ms == Some(t1)));

        // --- Server 2 restarts on the SAME database (takes epoch2 = epoch1 + 1) while Server 1's rows still say
        //     connected=true at epoch1 (simulating Server 1 crashing/partitioning without a final flush) ---
        server1.running.state.0.scheduler.set_pause_listener(true);
        let _ = database.terminate_listener_backends().await;
        let mut bounds2 = generous_bounds();
        bounds2.presence_batch_interval = Duration::from_secs(3600);
        let server2 = TestServer::start_on_both(bounds2, &web_url, Vec::new(), Vec::new()).await;
        let epoch2 = server2.running.state.0.presence.epoch().expect("server 2 acquired presence_epoch at startup");
        assert_eq!(epoch2, epoch1 + 1);
        let t2 = t1 + 120_000;
        server2.running.state.0.wall.set_ms(t2);

        // Immediately after restart: BOTH devices show `connected: false` on Server 2's fleet endpoint because
        // their stored epoch is `epoch1 != epoch2` (MT-40).
        let s2_cookie = sign_in(&server2, &seed, t2).await;
        let fleet_after_restart: Page<FleetDeviceInfo> = serde_json::from_slice(
            &server2
                .via_proxy(
                    Listener::Operator,
                    super::world::World::build("GET", "/api/v1/fleet/devices", Some(&s2_cookie), None),
                )
                .await
                .body,
        )
        .expect("fleet after restart");
        assert_eq!(fleet_after_restart.items.len(), 2);
        assert!(
            fleet_after_restart.items.iter().all(|d| !d.connected && d.last_seen_ms == Some(t1)),
            "stale epoch1 devices must appear disconnected after restart"
        );

        // Device B reconnects to Server 2 and flushes under epoch2.
        let ws_b2 = connect_and_hello_on(&server2, &dev_b, &key_b, "203.0.113.52").await;
        let r2 = server2.running.state.0.presence.flush_once(&db, 0).await.expect("flush 2");
        assert_eq!((r2.epoch, r2.updated), (epoch2, 1));

        // Replay a stale flush with the old `epoch1` trying to mark dev_a connected and dev_b disconnected with
        // bogus timestamps: MUST change zero rows!
        let stale_batch = vec![
            Presence { tenant: tenant.clone(), device: dev_a.clone(), seen_ms: t2 + 999_000, connected: true },
            Presence { tenant: tenant.clone(), device: dev_b.clone(), seen_ms: t1 - 5_000, connected: false },
        ];
        let stale_updated = cross_tenant::presence_flush(&db, epoch1, &stale_batch).await.expect("stale flush");
        assert_eq!(stale_updated, 0, "stale-epoch replay must change zero rows");

        // Fleet endpoint and tenant device list BOTH show the exact latest state:
        // dev_a: connected=false, last_seen_ms=t1; dev_b: connected=true, last_seen_ms=t2.
        let fleet_latest: Page<FleetDeviceInfo> = serde_json::from_slice(
            &server2
                .via_proxy(
                    Listener::Operator,
                    super::world::World::build("GET", "/api/v1/fleet/devices", Some(&s2_cookie), None),
                )
                .await
                .body,
        )
        .expect("fleet latest");
        let by_id = |id: &Id| fleet_latest.items.iter().find(|d| d.device_id == *id).expect("device in fleet");
        let a = by_id(&dev_a);
        let b = by_id(&dev_b);
        assert!(!a.connected && a.last_seen_ms == Some(t1), "dev_a unchanged by stale flush: {a:?}");
        assert!(b.connected && b.last_seen_ms == Some(t2), "dev_b unchanged by stale flush: {b:?}");

        // Clean shutdown of Server 1 (now stale epoch1 -> its final disconnect flush updates 0 rows and cannot
        // disturb dev_b on Server 2!) and Server 2 (graceful shutdown flushes dev_b's clean disconnect!).
        drop(ws_a);
        drop(ws_b);
        assert!(server1.stop().await);
        // Confirm Server 1's shutdown flush did NOT disturb dev_b!
        let fleet_still_live: Page<FleetDeviceInfo> = serde_json::from_slice(
            &server2
                .via_proxy(
                    Listener::Operator,
                    super::world::World::build("GET", "/api/v1/fleet/devices", Some(&s2_cookie), None),
                )
                .await
                .body,
        )
        .expect("fleet still live");
        assert!(
            fleet_still_live.items.iter().find(|d| d.device_id == dev_b).expect("b").connected,
            "Server 1 shutdown flush with stale epoch1 must not disconnect dev_b on Server 2"
        );

        drop(ws_b2);
        assert!(server2.stop().await);

        // Verify Server 2's graceful shutdown flushed dev_b as disconnected in the database.
        let scope = TenantScope::for_operator(&db, &admin_id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin_read(&db).await.expect("read");
        let b_after_stop = tx.device_detail(&dev_b).await.expect("detail").expect("dev_b");
        assert!(!b_after_stop.summary.connected, "graceful shutdown flushed dev_b disconnect");
        drop(tx);

        db.close().await;
        database.destroy().await;
    });
}
