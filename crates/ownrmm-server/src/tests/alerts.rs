//! Real-socket integration tests for `P2.6c` Session 2: operator alert API routes, shared monitor
//! evaluation/commit helper, `x_due_stale_monitors` background worker, concurrent ack-vs-recovery races,
//! reopening, restart/replay stability, and `duplicate_identity` alerts through the HTTP API
//! (`docs/spec/alerting.md`, `AL-1` to `AL-20`; `docs/spec/multi-tenancy.md`, `MT-65`, `MT-72`, `MT-94`,
//! `MT-95`, `MT-131` to `MT-134`; `docs/security.md`, sections 6 and 14).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::testing::waiting_for_a_lock;
use ownrmm_db::{AlertEventWrite, AlertTransitionWrite, Hold, Role, SiteOfflineMemberUpsert, TenantScope};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_policy::monitor::{EvalOutcome, MonitorEval, MonitorObservation, MonitorPolicyConfig};
use ownrmm_proto::alert::{
    AlertActorKind, AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorPhase,
    alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{
    AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, SiteInfo, SiteOfflineMembersPage,
};
use ownrmm_proto::channel::{AgentFrame, Bye, ByeReason, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::json::Value;
use serde_json::json as sjson;
use tokio::sync::{Notify, oneshot};

use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions, detail_of};
use super::*;
use crate::entropy::new_id;
use crate::monitor_worker::{MonitorCommitResult, MonitorEvalRequest, MonitorEventActor, evaluate_and_commit_monitor};
use crate::serve::start_candidate;

fn error_code(reply: &client::Reply) -> String {
    let err: ownrmm_proto::api::ApiError = serde_json::from_slice(&reply.body).expect("ApiError");
    err.error
}

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn create_site(world: &World, cookie: &str, tenant_id: &Id, name: &str) -> SiteInfo {
    let reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/sites"),
            Some(cookie),
            Some(&sjson!({ "name": name }).to_string()),
        )
        .await;
    assert_eq!(reply.status, 201, "create site {name}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("SiteInfo")
}

struct SeedAlert<'a> {
    site_id: Option<Id>,
    device_id: Option<Id>,
    kind: &'a str,
    dedup_key: &'a str,
    severity: AlertSeverity,
    title: &'a str,
    flapping: bool,
    opened_ms: u64,
}

async fn seed_open_alert(world: &World, admin_id: &Id, tenant_id: &Id, seed: SeedAlert<'_>) -> Id {
    let alert_id = new_id().expect("alert id");
    let ev_id = alert_event_id(tenant_id, &alert_id, 1);
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant_id).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
    tx.apply_alert_transition(
        &AlertTransitionWrite::Open {
            alert_id: alert_id.clone(),
            device_id: seed.device_id,
            site_id: seed.site_id,
            kind: seed.kind.to_owned(),
            dedup_key: seed.dedup_key.to_owned(),
            severity: seed.severity,
            title: seed.title.to_owned(),
            detail_json: r#"{"source":"test"}"#.to_owned(),
            flapping: seed.flapping,
            flapping_since_ms: seed.flapping.then_some(seed.opened_ms),
            notify_due_at_ms: Some(seed.opened_ms),
        },
        &[AlertEventWrite {
            id: ev_id,
            alert_id: alert_id.clone(),
            seq: 1,
            event_kind: AlertEventKind::Opened,
            state_after: AlertState::Open,
            severity: seed.severity,
            flapping: seed.flapping,
            suppressed: seed.flapping,
            actor_kind: AlertActorKind::System,
            actor_id: None,
            detail_json: r#"{"source":"test"}"#.to_owned(),
            occurred_ms: seed.opened_ms,
            notify_eligible: !seed.flapping,
        }],
        seed.opened_ms,
    )
    .await
    .expect("seed open alert");
    tx.commit().await.expect("commit seeded alert");
    alert_id
}

async fn resolve_seeded_alert(world: &World, admin_id: &Id, tenant_id: &Id, alert_id: &Id, now_ms: u64) {
    let ev_id = alert_event_id(tenant_id, alert_id, 2);
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant_id).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
    tx.apply_alert_transition(
        &AlertTransitionWrite::Resolve {
            alert_id: alert_id.clone(),
            reason: AlertResolvedReason::Recovered,
            schedule_notify_at_ms: Some(now_ms),
            clear_notify: false,
            delivery_watermark_seq: 0,
        },
        &[AlertEventWrite {
            id: ev_id,
            alert_id: alert_id.clone(),
            seq: 2,
            event_kind: AlertEventKind::Recovered,
            state_after: AlertState::Resolved,
            severity: AlertSeverity::Warning,
            flapping: false,
            suppressed: false,
            actor_kind: AlertActorKind::System,
            actor_id: None,
            detail_json: r#"{"resolved_reason":"recovered"}"#.to_owned(),
            occurred_ms: now_ms,
            notify_eligible: true,
        }],
        now_ms,
    )
    .await
    .expect("resolve alert");
    tx.commit().await.expect("commit resolve");
}

fn fast_monitor_config(reopen_window_ms: u64, stale_after_ms: u64) -> MonitorPolicyConfig {
    MonitorPolicyConfig {
        debounce_samples: 1,
        debounce_ms: 0,
        recovery_samples: 1,
        recovery_ms: 0,
        reopen_window_ms,
        flap_window_ms: 600_000,
        flap_enter_transitions: 10,
        flap_clear_ms: 600_000,
        stale_after_ms,
        recovery_reason: AlertResolvedReason::Recovered,
    }
}

#[test]
fn al_2_al_9_al_19_al_20_mt_133_mt_134_alert_api_roles_isolation_archived_fleet_dedup_cap_pagination_and_validation() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("alert-sa", true).await;
        let ta_ab = world.operator("alert-ta-ab", false).await;
        let tech_a = world.operator("alert-tech-a", false).await;
        let auditor_a = world.operator("alert-aud-a", false).await;
        let outsider = world.operator("alert-outsider", false).await;
        let nobody_roles = world.operator("alert-zero", false).await;

        let sa_s = world.session(&admin).await;
        let tenant_a = world.tenant(&sa_s, "Alert Tenant A").await;
        let tenant_b = world.tenant(&sa_s, "Alert Tenant B").await;
        let tenant_c = world.tenant(&sa_s, "Alert Tenant C Archived").await;

        world.give(&tenant_a, &admin, &ta_ab, Role::TenantAdmin).await;
        world.give(&tenant_b, &admin, &ta_ab, Role::TenantAdmin).await;
        world.give(&tenant_c, &admin, &ta_ab, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &tech_a, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor_a, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        // Enroll real devices in Tenant A and Tenant B.
        let (dev_a1, _) = enroll_device(world, &sa_s, &tenant_a, "Site A1", 0x11).await;
        let (dev_a2, _) = enroll_device(world, &sa_s, &tenant_a, "Site A2", 0x12).await;
        let (dev_b1, _) = enroll_device(world, &sa_s, &tenant_b, "Site B1", 0x13).await;
        let site_c = create_site(world, &sa_s, &tenant_c, "Site C1").await;

        // Look up enrolled site IDs.
        let site_a1 = {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a1}"), Some(&sa_s), None).await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("dev_a1");
            d.site_id
        };
        let site_a2 = {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a2}"), Some(&sa_s), None).await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("dev_a2");
            d.site_id
        };
        let site_b1 = {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant_b}/devices/{dev_b1}"), Some(&sa_s), None).await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("dev_b1");
            d.site_id
        };

        let base_ms = world.now_ms();
        // Tenant A alerts:
        // 1. Open site-grouped device_offline alert (with 2 members: dev_a1 active, dev_a2 recovered).
        let alert_a_offline = seed_open_alert(
            world,
            &admin.id,
            &tenant_a,
            SeedAlert {
                site_id: Some(site_a1.clone()),
                device_id: None,
                kind: "device_offline",
                dedup_key: &format!("device_offline:site:{site_a1}"),
                severity: AlertSeverity::High,
                title: "1 device lost connectivity at site",
                flapping: false,
                opened_ms: base_ms + 1_000,
            },
        )
        .await;
        {
            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.upsert_site_offline_members(
                &alert_a_offline,
                &site_a1,
                &[
                    SiteOfflineMemberUpsert {
                        row_id: new_id().expect("m1"),
                        device_id: dev_a1.clone(),
                        last_seen_ms: base_ms,
                    },
                    SiteOfflineMemberUpsert {
                        row_id: new_id().expect("m2"),
                        device_id: dev_a2.clone(),
                        last_seen_ms: base_ms.saturating_sub(5_000),
                    },
                ],
                base_ms + 1_000,
            )
            .await
            .expect("upsert members");
            tx.commit().await.expect("commit members");

            let mut tx2 = scope.begin(&world.db).await.expect("tx2");
            tx2.lock_tenant(Hold::Shared).await.expect("lock tenant 2");
            tx2.mark_site_offline_members_recovered(&alert_a_offline, std::slice::from_ref(&dev_a2), base_ms + 1_500)
                .await
                .expect("mark dev_a2 recovered");
            tx2.commit().await.expect("commit recovered member");
        }

        // 2. Open flapping alert on dev_a1 (effective_status = suppressed).
        let alert_a_flap = seed_open_alert(
            world,
            &admin.id,
            &tenant_a,
            SeedAlert {
                site_id: Some(site_a1.clone()),
                device_id: Some(dev_a1.clone()),
                kind: "disk_space",
                dedup_key: &format!("disk_space:{dev_a1}:flap"),
                severity: AlertSeverity::Critical,
                title: "Disk C: critical free space",
                flapping: true,
                opened_ms: base_ms + 2_000,
            },
        )
        .await;

        // 3. Resolved alert on dev_a2 (then revoke dev_a2 to prove revoked-device alerts remain visible).
        let alert_a_resolved = seed_open_alert(
            world,
            &admin.id,
            &tenant_a,
            SeedAlert {
                site_id: Some(site_a2.clone()),
                device_id: Some(dev_a2.clone()),
                kind: "pending_reboot",
                dedup_key: &format!("pending_reboot:{dev_a2}"),
                severity: AlertSeverity::Warning,
                title: "Pending reboot > 72h",
                flapping: false,
                opened_ms: base_ms + 3_000,
            },
        )
        .await;
        resolve_seeded_alert(world, &admin.id, &tenant_a, &alert_a_resolved, base_ms + 3_500).await;

        let sa_fresh = world.session(&admin).await;
        let rev_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a2}/revoke"), Some(&sa_fresh), Some("{}"))
            .await;
        assert_eq!(rev_r.status, 200, "revoke dev_a2: {}", rev_r.text());

        // Tenant B alert: open.
        let alert_b_open = seed_open_alert(
            world,
            &admin.id,
            &tenant_b,
            SeedAlert {
                site_id: Some(site_b1.clone()),
                device_id: Some(dev_b1.clone()),
                kind: "service_state",
                dedup_key: &format!("service_state:{dev_b1}:svc"),
                severity: AlertSeverity::High,
                title: "Watched service stopped",
                flapping: false,
                opened_ms: base_ms + 4_000,
            },
        )
        .await;

        // Tenant C alert, then archive Tenant C via API.
        let alert_c_hist = seed_open_alert(
            world,
            &admin.id,
            &tenant_c,
            SeedAlert {
                site_id: Some(site_c.id.clone()),
                device_id: None,
                kind: "disk_space",
                dedup_key: "disk_space:archived:c",
                severity: AlertSeverity::Warning,
                title: "Historical alert in archived tenant",
                flapping: false,
                opened_ms: base_ms + 5_000,
            },
        )
        .await;
        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_c}/archive"), Some(&sa_fresh), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_c: {}", arch_r.text());

        let ta_s = world.session(&ta_ab).await;
        let tech_s = world.session(&tech_a).await;
        let aud_s = world.session(&auditor_a).await;
        let out_s = world.session(&outsider).await;
        let zero_s = world.session(&nobody_roles).await;

        // 1. super_admin fleet alerts: archived tenant_id / unknown site_id / mismatched device_id -> 404 with 0 audit (MT-94).
        let plat_before_404 = world.platform_audit().await.len();
        for bad_scope in [
            format!("/api/v1/fleet/alerts?tenant_id={tenant_c}"),
            format!("/api/v1/fleet/alerts?site_id={}", site_c.id),
            format!("/api/v1/fleet/alerts?tenant_id={tenant_a}&site_id={site_b1}"),
            format!("/api/v1/fleet/alerts?tenant_id={tenant_a}&device_id={dev_b1}"),
            format!("/api/v1/fleet/alerts?site_id={site_a2}&device_id={dev_a1}"),
            "/api/v1/fleet/alerts?site_id=00000000-0000-4000-8000-000000000000".to_owned(),
        ] {
            let r = world.call("GET", &bad_scope, Some(&sa_fresh), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_scope}");
        }
        assert_eq!(
            world.platform_audit().await.len(),
            plat_before_404,
            "404 on fleet alerts must NOT record super_admin.view"
        );

        // 2. super_admin fleet alerts: active tenants A + B (excludes archived C), exact totals, hourly dedup.
        let r_sa1 = world.call("GET", "/api/v1/fleet/alerts?limit=2", Some(&sa_fresh), None).await;
        assert_eq!(r_sa1.status, 200, "{}", r_sa1.text());
        let p_sa1: AlertListResponse = serde_json::from_slice(&r_sa1.body).expect("p_sa1");
        assert_eq!(p_sa1.alerts.len(), 2);
        assert_eq!(p_sa1.alerts[0].id, alert_b_open);
        assert_eq!(p_sa1.alerts[1].id, alert_a_resolved);
        assert_eq!(
            (p_sa1.totals.open, p_sa1.totals.acknowledged, p_sa1.totals.suppressed, p_sa1.totals.resolved),
            (2, 0, 1, 1)
        );
        let cursor1 = p_sa1.next_cursor.as_deref().expect("cursor1");
        assert!(!cursor1.contains("Alert"), "cursor must contain zero endpoint/tenant text (AL-2)");

        // Follow cursor with `%3A` URL-encoding (as browser URLSearchParams sends it).
        let encoded_cursor = cursor1.replace(':', "%3A");
        let r_sa2 = world
            .call("GET", &format!("/api/v1/fleet/alerts?limit=2&after={encoded_cursor}"), Some(&sa_fresh), None)
            .await;
        assert_eq!(r_sa2.status, 200, "{}", r_sa2.text());
        let p_sa2: AlertListResponse = serde_json::from_slice(&r_sa2.body).expect("p_sa2");
        assert_eq!(p_sa2.alerts.len(), 2);
        assert_eq!(p_sa2.alerts[0].id, alert_a_flap);
        assert_eq!(p_sa2.alerts[0].effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(p_sa2.alerts[1].id, alert_a_offline);
        assert_eq!(p_sa2.alerts[1].offline_member_count, 1);
        assert_eq!(p_sa2.next_cursor, None);

        let plat_after_sa = world.platform_audit().await;
        let sa_views: Vec<_> = plat_after_sa[plat_before_404..].iter().collect();
        assert_eq!(actions(&plat_after_sa[plat_before_404..]), ["super_admin.view"]);
        assert_eq!(detail_of(sa_views[0], "view"), Some("alerts"));

        // 3. Non-super_admin (ta_ab assigned A, B, archived C): merges active A & B, excludes archived C, 0 platform audits.
        let plat_before_ta = world.platform_audit().await.len();
        let r_ta1 = world.call("GET", "/api/v1/fleet/alerts?limit=2", Some(&ta_s), None).await;
        assert_eq!(r_ta1.status, 200, "{}", r_ta1.text());
        let p_ta1: AlertListResponse = serde_json::from_slice(&r_ta1.body).expect("p_ta1");
        assert_eq!(p_ta1.alerts.len(), 2);
        assert_eq!(p_ta1.alerts[0].id, alert_b_open);
        assert_eq!(p_ta1.alerts[1].id, alert_a_resolved);
        assert_eq!(p_ta1.totals, p_sa1.totals);
        let ta_cursor = p_ta1.next_cursor.as_deref().expect("ta cursor").replace(':', "%3A");
        let r_ta2 =
            world.call("GET", &format!("/api/v1/fleet/alerts?limit=2&after={ta_cursor}"), Some(&ta_s), None).await;
        assert_eq!(r_ta2.status, 200, "{}", r_ta2.text());
        let p_ta2: AlertListResponse = serde_json::from_slice(&r_ta2.body).expect("p_ta2");
        assert_eq!(p_ta2.alerts.len(), 2);
        assert_eq!(p_ta2.alerts[0].id, alert_a_flap);
        assert_eq!(p_ta2.alerts[1].id, alert_a_offline);
        assert_eq!(p_ta2.next_cursor, None);

        // Non-super_admin requesting archived tenant C or foreign/mismatched scope -> 404.
        for bad_scope in [
            format!("/api/v1/fleet/alerts?tenant_id={tenant_c}"),
            format!("/api/v1/fleet/alerts?tenant_id={tenant_a}&site_id={site_b1}"),
            format!("/api/v1/fleet/alerts?site_id={site_a2}&device_id={dev_a1}"),
        ] {
            let r = world.call("GET", &bad_scope, Some(&ta_s), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_scope}");
        }
        // Outsider (assigned B only) asking for Tenant A or Site A1 -> 404.
        let r_out_a =
            world.call("GET", &format!("/api/v1/fleet/alerts?tenant_id={tenant_a}"), Some(&out_s), None).await;
        assert_eq!((r_out_a.status, error_code(&r_out_a).as_str()), (404, "not_found"));
        let r_out_s = world.call("GET", &format!("/api/v1/fleet/alerts?site_id={site_a1}"), Some(&out_s), None).await;
        assert_eq!((r_out_s.status, error_code(&r_out_s).as_str()), (404, "not_found"));

        // Zero-tenant operator: unfiltered -> 200 empty; filtered -> 404.
        let r_z = world.call("GET", "/api/v1/fleet/alerts", Some(&zero_s), None).await;
        assert_eq!(r_z.status, 200);
        let p_z: AlertListResponse = serde_json::from_slice(&r_z.body).expect("zero page");
        assert!(p_z.alerts.is_empty());
        let r_zf = world.call("GET", &format!("/api/v1/fleet/alerts?tenant_id={tenant_a}"), Some(&zero_s), None).await;
        assert_eq!((r_zf.status, error_code(&r_zf).as_str()), (404, "not_found"));
        assert_eq!(world.platform_audit().await.len(), plat_before_ta, "non-super_admin writes 0 platform audits");

        // 4. Tenant alerts route: filters, totals independence, archived tenant, invalid queries.
        let r_filt = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts?status=suppressed"), Some(&aud_s), None)
            .await;
        assert_eq!(r_filt.status, 200, "{}", r_filt.text());
        let p_filt: AlertListResponse = serde_json::from_slice(&r_filt.body).expect("p_filt");
        assert_eq!(p_filt.alerts.len(), 1);
        assert_eq!(p_filt.alerts[0].id, alert_a_flap);
        // Totals stay exact for the whole tenant scope regardless of `status=suppressed`!
        assert_eq!(
            (p_filt.totals.open, p_filt.totals.acknowledged, p_filt.totals.suppressed, p_filt.totals.resolved),
            (1, 0, 1, 1)
        );

        // Revoked device alert still returned when filtering by `device_id`.
        let r_rev = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts?device_id={dev_a2}"), Some(&aud_s), None)
            .await;
        assert_eq!(r_rev.status, 200);
        let p_rev: AlertListResponse = serde_json::from_slice(&r_rev.body).expect("p_rev");
        assert_eq!(p_rev.alerts.len(), 1);
        assert_eq!(p_rev.alerts[0].id, alert_a_resolved);

        // Archived tenant C: super_admin 200 on list/detail/members, 409 on acknowledge; tenant_admin 404 on all.
        let r_c_sa = world.call("GET", &format!("/api/v1/tenants/{tenant_c}/alerts"), Some(&sa_fresh), None).await;
        assert_eq!(r_c_sa.status, 200);
        let p_c_sa: AlertListResponse = serde_json::from_slice(&r_c_sa.body).expect("p_c_sa");
        assert_eq!(p_c_sa.alerts.len(), 1);
        assert_eq!(p_c_sa.alerts[0].id, alert_c_hist);
        let r_c_sa_det = world
            .call("GET", &format!("/api/v1/tenants/{tenant_c}/alerts/{alert_c_hist}"), Some(&sa_fresh), None)
            .await;
        assert_eq!(r_c_sa_det.status, 200);
        let r_c_sa_ack = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_c}/alerts/{alert_c_hist}/acknowledge"),
                Some(&sa_fresh),
                Some("{}"),
            )
            .await;
        assert_eq!((r_c_sa_ack.status, error_code(&r_c_sa_ack).as_str()), (409, "conflict"));
        for path in [
            format!("/api/v1/tenants/{tenant_c}/alerts"),
            format!("/api/v1/tenants/{tenant_c}/alerts/{alert_c_hist}"),
            format!("/api/v1/tenants/{tenant_c}/alerts/{alert_c_hist}/members"),
        ] {
            let r = world.call("GET", &path, Some(&ta_s), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "archived {path}");
        }
        let r_c_ta_ack = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_c}/alerts/{alert_c_hist}/acknowledge"),
                Some(&ta_s),
                Some("{}"),
            )
            .await;
        assert_eq!((r_c_ta_ack.status, error_code(&r_c_ta_ack).as_str()), (404, "not_found"));

        // Invalid query parameters on tenant/fleet/detail/members -> 400.
        for bad_url in [
            format!("/api/v1/tenants/{tenant_a}/alerts?tenant_id={tenant_a}"),
            format!("/api/v1/tenants/{tenant_a}/alerts?limit=0"),
            format!("/api/v1/tenants/{tenant_a}/alerts?limit=201"),
            format!("/api/v1/tenants/{tenant_a}/alerts?state=bad"),
            format!("/api/v1/tenants/{tenant_a}/alerts?kind=BadKind"),
            format!("/api/v1/tenants/{tenant_a}/alerts?after=bad"),
            format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}?extra=1"),
            format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}/members?active_only=1"),
            format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}/members?limit=201"),
            format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}/members?after=2:0:{dev_a1}"),
        ] {
            let r = world.call("GET", &bad_url, Some(&aud_s), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{bad_url}");
        }

        // 5. Detail + paginated `/members` (active first, then recovered; active_only=true; %3A cursor).
        let r_det = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}"), Some(&aud_s), None)
            .await;
        assert_eq!(r_det.status, 200, "{}", r_det.text());
        let det: AlertDetailResponse = serde_json::from_slice(&r_det.body).expect("AlertDetailResponse");
        assert_eq!(det.alert.id, alert_a_offline);
        assert_eq!(det.events.len(), 1);
        assert_eq!(det.offline_members.len(), 2);
        assert_eq!(det.offline_members[0].device_id, dev_a1);
        assert!(det.offline_members[0].recovered_ms.is_none());
        assert_eq!(det.offline_members[1].device_id, dev_a2);
        assert!(det.offline_members[1].recovered_ms.is_some());

        let r_m1 = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}/members?limit=1"),
                Some(&aud_s),
                None,
            )
            .await;
        assert_eq!(r_m1.status, 200);
        let m1: SiteOfflineMembersPage = serde_json::from_slice(&r_m1.body).expect("m1");
        assert_eq!(m1.members.len(), 1);
        assert_eq!(m1.members[0].device_id, dev_a1);
        let m_cur = m1.next_cursor.as_deref().expect("member cursor").replace(':', "%3A");
        let r_m2 = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}/members?limit=1&after={m_cur}"),
                Some(&aud_s),
                None,
            )
            .await;
        assert_eq!(r_m2.status, 200);
        let m2: SiteOfflineMembersPage = serde_json::from_slice(&r_m2.body).expect("m2");
        assert_eq!(m2.members.len(), 1);
        assert_eq!(m2.members[0].device_id, dev_a2);
        assert_eq!(m2.next_cursor, None);

        let r_m_active = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_offline}/members?active_only=true"),
                Some(&aud_s),
                None,
            )
            .await;
        assert_eq!(r_m_active.status, 200);
        let m_act: SiteOfflineMembersPage = serde_json::from_slice(&r_m_active.body).expect("m_act");
        assert_eq!(m_act.members.len(), 1);
        assert_eq!(m_act.members[0].device_id, dev_a1);

        // Cross-tenant isolation on detail/members/acknowledge -> 404.
        let r_cross =
            world.call("GET", &format!("/api/v1/tenants/{tenant_b}/alerts/{alert_a_offline}"), Some(&ta_s), None).await;
        assert_eq!((r_cross.status, error_code(&r_cross).as_str()), (404, "not_found"));

        // 6. Acknowledge: auditor -> 403; invalid notes -> 400; flapping open alert -> 200 keeps flapping;
        //    already acknowledged -> 409 alert_already_acknowledged; already resolved -> 409 alert_already_resolved.
        let aud_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let r_aud_ack = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_flap}/acknowledge"),
                Some(&aud_s),
                Some("{}"),
            )
            .await;
        assert_eq!((r_aud_ack.status, error_code(&r_aud_ack).as_str()), (403, "permission_denied"));

        let too_long = "x".repeat(513);
        for bad_body in [
            r#"{"note":""}"#.to_owned(),
            sjson!({ "note": too_long }).to_string(),
            r#"{"note":"bad\u0000nul"}"#.to_owned(),
            r#"{"note":"bad\u001besc"}"#.to_owned(),
            r#"{"unexpected":1}"#.to_owned(),
        ] {
            let r = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_flap}/acknowledge"),
                    Some(&tech_s),
                    Some(&bad_body),
                )
                .await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{bad_body}");
        }
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), aud_before, "refusals write 0 audit entries");

        // Technician acknowledges flapping open alert: preserves `flapping = true` (`effective_status = suppressed`).
        let r_ack_flap = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_flap}/acknowledge"),
                Some(&tech_s),
                Some(r#"{"note":"Checking flapping disk\n\tstep 1"}"#),
            )
            .await;
        assert_eq!(r_ack_flap.status, 200, "{}", r_ack_flap.text());
        let acked: AcknowledgeAlertResponse = serde_json::from_slice(&r_ack_flap.body).expect("acked");
        assert_eq!(acked.alert.state, AlertState::Acknowledged);
        assert!(acked.alert.flapping);
        assert_eq!(acked.alert.effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(acked.alert.acknowledged_by, Some(tech_a.id.clone()));
        assert_eq!(acked.alert.last_event_seq, 2);
        assert_eq!(acked.event.id, alert_event_id(&tenant_a, &alert_a_flap, 2));
        assert_eq!(acked.event.event_kind, AlertEventKind::Acknowledged);

        let t_aud = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(actions(&t_aud[aud_before..]), ["alert.acknowledge"]);
        assert_eq!(detail_of(&t_aud[aud_before], "alert_id"), Some(alert_a_flap.as_str()));
        assert_eq!(detail_of(&t_aud[aud_before], "event_id"), Some(acked.event.id.as_str()));
        assert_eq!(detail_of(&t_aud[aud_before], "kind"), Some("disk_space"));

        // Repeat acknowledge -> 409 alert_already_acknowledged, 0 audit entries.
        let r_dup_ack = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_flap}/acknowledge"),
                Some(&tech_s),
                Some("{}"),
            )
            .await;
        assert_eq!((r_dup_ack.status, error_code(&r_dup_ack).as_str()), (409, "alert_already_acknowledged"));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), aud_before + 1);

        // Acknowledge resolved alert -> 409 alert_already_resolved, 0 audit entries.
        let r_res_ack = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_a_resolved}/acknowledge"),
                Some(&tech_s),
                Some("{}"),
            )
            .await;
        assert_eq!((r_res_ack.status, error_code(&r_res_ack).as_str()), (409, "alert_already_resolved"));
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), aud_before + 1);

        // 7. `fleet_max_tenants = 1` cap: restart server with cap=1; non-super_admin with 2 active tenants -> 409,
        //    ended session -> 401 first, super_admin -> 200.
        let capped_bounds = Bounds { fleet_max_tenants: 1, ..roomy_bounds() };
        let owned = owned.restart_with_builtins(capped_bounds, DefenderBuiltins::v1()).await;
        let world = &owned;
        let r_cap_ta = world.call("GET", "/api/v1/fleet/alerts", Some(&ta_s), None).await;
        assert_eq!((r_cap_ta.status, error_code(&r_cap_ta).as_str()), (409, "conflict"));
        let r_cap_sa = world.call("GET", "/api/v1/fleet/alerts", Some(&sa_fresh), None).await;
        assert_eq!(r_cap_sa.status, 200);
        // Sign out ta_s, then verify 401 takes precedence over 409!
        let signout = world.call("DELETE", "/api/v1/session", Some(&ta_s), None).await;
        assert_eq!(signout.status, 204);
        let r_cap_ended = world.call("GET", "/api/v1/fleet/alerts", Some(&ta_s), None).await;
        assert_eq!((r_cap_ended.status, error_code(&r_cap_ended).as_str()), (401, "unauthenticated"));

        owned.stop().await;
    });
}

#[test]
fn al_9_mt_95_mt_131_real_socket_concurrent_acknowledge_vs_recovery_both_interleavings() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("race-sa", true).await;
        let tech = world.operator("race-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Race Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (device, _) = enroll_device(world, &sa_s, &tenant, "Race Site", 0x21).await;
        let site_id = {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}"), Some(&sa_s), None).await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("device");
            d.site_id
        };
        let tech_s = world.session(&tech).await;
        let cfg = fast_monitor_config(1_800_000, 300_000);

        // --- Interleaving A: Real-socket `POST .../acknowledge` wins the `app.alerts` row lock while
        //     monitor recovery waits on `FOR NO KEY UPDATE`, then Ack commits (`seq=2`) and Recovery
        //     resolves cleanly (`seq=3`), preserving acknowledgement fields and audit record. ---
        let dedup_a = format!("disk_space:{device}:race_a");
        let t0 = world.now_ms();
        let open_a = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_a.clone(),
                config: cfg,
                observation: MonitorObservation {
                    observed_at_ms: t0,
                    observation_key: Some("race-a-fail".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low A".to_owned(),
                        detail: BTreeMap::from([("mount".to_owned(), Value::Str("C:\\".to_owned()))]),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            t0,
        )
        .await
        .expect("open race A");
        let alert_a = match open_a {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(id), .. } => id,
            other => panic!("expected open alert A, got {other:?}"),
        };

        let entered = Arc::new(Notify::new());
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        {
            let entered_c = entered.clone();
            let release_c = release_rx.clone();
            *world.state().0.commit_hook.lock().expect("hook lock") = Some(Arc::new(move || {
                let entered_c = entered_c.clone();
                let release_c = release_c.clone();
                Box::pin(async move {
                    entered_c.notify_one();
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                })
            }));
        }

        let op_addr = world.server.running.operator;
        let ack_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_a}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack wins race A"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_task = tokio::spawn(async move { client::send(op_addr, &ack_req).await });
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ack entered commit hook");

        // Now start concurrent recovery; it locks MonitorState then blocks on `app.alerts` row lock!
        let state_c = world.state().clone();
        let tenant_c = tenant.clone();
        let dev_c = device.clone();
        let site_c = site_id.clone();
        let dedup_ac = dedup_a.clone();
        let rec_task = tokio::spawn(async move {
            evaluate_and_commit_monitor(
                &state_c,
                &tenant_c,
                &MonitorEvalRequest {
                    device_id: Some(dev_c.clone()),
                    site_id: Some(site_c),
                    kind: "disk_space".to_owned(),
                    dedup_key: dedup_ac,
                    config: cfg,
                    observation: MonitorObservation {
                        observed_at_ms: t0 + 1_000,
                        observation_key: Some("race-a-ok".to_owned()),
                        verdict: MonitorEval::Healthy,
                    },
                    actor: MonitorEventActor::Device(dev_c),
                    last_detail_override: None,
                },
                t0 + 1_000,
            )
            .await
        });

        let deadline = Instant::now() + PATIENCE;
        while waiting_for_a_lock(&world.db).await < 1 {
            assert!(Instant::now() < deadline, "recovery never queued behind ack's app.alerts lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_tx.send(());

        let ack_reply = ack_task.await.expect("ack join");
        let rec_res = rec_task.await.expect("rec join").expect("recovery succeeded");
        assert_eq!(ack_reply.status, 200, "ack won race A: {}", ack_reply.text());
        assert!(matches!(rec_res, MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. }));

        let det_a_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_a}"), Some(&sa_s), None).await;
        assert_eq!(det_a_r.status, 200);
        let det_a: AlertDetailResponse = serde_json::from_slice(&det_a_r.body).expect("det_a");
        assert_eq!(det_a.alert.state, AlertState::Resolved);
        assert_eq!(det_a.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_a.alert.acknowledged_by, Some(tech.id.clone()));
        assert_eq!(det_a.acknowledged_note.as_deref(), Some("Ack wins race A"));
        assert_eq!(det_a.alert.last_event_seq, 3);
        let seq_kinds: Vec<(u64, AlertEventKind, Id)> =
            det_a.events.iter().map(|e| (e.seq, e.event_kind, e.id.clone())).collect();
        assert_eq!(
            seq_kinds,
            vec![
                (3, AlertEventKind::Recovered, alert_event_id(&tenant, &alert_a, 3)),
                (2, AlertEventKind::Acknowledged, alert_event_id(&tenant, &alert_a, 2)),
                (1, AlertEventKind::Opened, alert_event_id(&tenant, &alert_a, 1)),
            ]
        );
        let audit_after_a = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(audit_after_a.iter().filter(|e| e.entry.action == "alert.acknowledge").count(), 1);

        // --- Interleaving B: Monitor recovery wins `app.alerts` lock while real-socket `POST .../acknowledge`
        //     waits on `FOR NO KEY UPDATE`, then Recovery commits (`seq=2`, `resolved`) and Ack observes
        //     `resolved`, writes 0 events/audits, and returns `409 alert_already_resolved`. ---
        let dedup_b = format!("disk_space:{device}:race_b");
        let open_b = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_b.clone(),
                config: cfg,
                observation: MonitorObservation {
                    observed_at_ms: t0,
                    observation_key: Some("race-b-fail".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low B".to_owned(),
                        detail: BTreeMap::from([("mount".to_owned(), Value::Str("D:\\".to_owned()))]),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            t0,
        )
        .await
        .expect("open race B");
        let alert_b = match open_b {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(id), .. } => id,
            other => panic!("expected open alert B, got {other:?}"),
        };

        let entered_b = Arc::new(Notify::new());
        let (release_b_tx, release_b_rx) = oneshot::channel::<()>();
        let release_b_rx = Arc::new(tokio::sync::Mutex::new(Some(release_b_rx)));
        {
            let entered_c = entered_b.clone();
            let release_c = release_b_rx.clone();
            *world.state().0.monitor_commit_hook.lock().expect("mhook lock") = Some(Arc::new(move |_key| {
                let entered_c = entered_c.clone();
                let release_c = release_c.clone();
                Box::pin(async move {
                    entered_c.notify_one();
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                })
            }));
        }

        let state_b = world.state().clone();
        let tenant_b = tenant.clone();
        let dev_b = device.clone();
        let site_b = site_id.clone();
        let dedup_bc = dedup_b.clone();
        let rec_b_task = tokio::spawn(async move {
            evaluate_and_commit_monitor(
                &state_b,
                &tenant_b,
                &MonitorEvalRequest {
                    device_id: Some(dev_b.clone()),
                    site_id: Some(site_b),
                    kind: "disk_space".to_owned(),
                    dedup_key: dedup_bc,
                    config: cfg,
                    observation: MonitorObservation {
                        observed_at_ms: t0 + 1_000,
                        observation_key: Some("race-b-ok".to_owned()),
                        verdict: MonitorEval::Healthy,
                    },
                    actor: MonitorEventActor::Device(dev_b),
                    last_detail_override: None,
                },
                t0 + 1_000,
            )
            .await
        });
        tokio::time::timeout(PATIENCE, entered_b.notified()).await.expect("recovery B entered commit hook");

        // Now spawn real-socket acknowledge; it must block on Recovery B's `app.alerts` row lock!
        let ack_b_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_b}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack loses race B"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_b_task = tokio::spawn(async move { client::send(op_addr, &ack_b_req).await });

        let deadline = Instant::now() + PATIENCE;
        while waiting_for_a_lock(&world.db).await < 1 {
            assert!(Instant::now() < deadline, "ack B never queued behind recovery B's app.alerts lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        *world.state().0.monitor_commit_hook.lock().expect("mhook lock") = None;
        let _ = release_b_tx.send(());

        let rec_b_res = rec_b_task.await.expect("rec B join").expect("rec B ok");
        let ack_b_reply = ack_b_task.await.expect("ack B join");
        assert!(matches!(rec_b_res, MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. }));
        assert_eq!((ack_b_reply.status, error_code(&ack_b_reply).as_str()), (409, "alert_already_resolved"));

        let det_b_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_b}"), Some(&sa_s), None).await;
        assert_eq!(det_b_r.status, 200);
        let det_b: AlertDetailResponse = serde_json::from_slice(&det_b_r.body).expect("det_b");
        assert_eq!(det_b.alert.state, AlertState::Resolved);
        assert_eq!(det_b.alert.acknowledged_by, None);
        assert_eq!(det_b.acknowledged_note, None);
        assert_eq!(det_b.events.len(), 2);
        assert_eq!(det_b.events[0].seq, 2);
        assert_eq!(det_b.events[0].event_kind, AlertEventKind::Recovered);
        assert_eq!(det_b.events[1].seq, 1);
        assert_eq!(det_b.events[1].event_kind, AlertEventKind::Opened);

        // Zero additional alert.acknowledge audit entries written in Race B.
        let audit_after_b = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(audit_after_b.iter().filter(|e| e.entry.action == "alert.acknowledge").count(), 1);

        owned.stop().await;
    });
}

#[test]
fn al_4_al_6_al_8_mt_132_reopen_restart_replay_stable_event_ids_and_stale_monitor_worker() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("life-sa", true).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Lifecycle Tenant").await;
        let archived_tenant = world.tenant(&sa_s, "Archived Stale Tenant").await;
        let (device, _) = enroll_device(world, &sa_s, &tenant, "Life Site", 0x31).await;
        let site_id = {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}"), Some(&sa_s), None).await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("device");
            d.site_id
        };
        let (arch_device, _) = enroll_device(world, &sa_s, &archived_tenant, "Arch Site", 0x32).await;
        let arch_site = {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{archived_tenant}/devices/{arch_device}"), Some(&sa_s), None)
                .await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("arch device");
            d.site_id
        };

        // 1. Reopen inside `reopen_window_ms` keeps incident ID; beyond `reopen_window_ms` opens epoch 2.
        let cfg = fast_monitor_config(60_000, 300_000);
        let dedup = format!("disk_space:{device}:reopen");
        let t0 = world.now_ms();
        let expected_id_e1 = alert_incident_id(&tenant, &dedup, 1);
        let expected_id_e2 = alert_incident_id(&tenant, &dedup, 2);

        let fail_req = |ts: u64, key: &str| MonitorEvalRequest {
            device_id: Some(device.clone()),
            site_id: Some(site_id.clone()),
            kind: "disk_space".to_owned(),
            dedup_key: dedup.clone(),
            config: cfg,
            observation: MonitorObservation {
                observed_at_ms: ts,
                observation_key: Some(key.to_owned()),
                verdict: MonitorEval::Failing {
                    severity: AlertSeverity::Warning,
                    title: "Disk low".to_owned(),
                    detail: BTreeMap::from([("mount".to_owned(), Value::Str("C:\\".to_owned()))]),
                    owners_digest: None,
                },
            },
            actor: MonitorEventActor::Device(device.clone()),
            last_detail_override: None,
        };
        let ok_req = |ts: u64, key: &str| MonitorEvalRequest {
            device_id: Some(device.clone()),
            site_id: Some(site_id.clone()),
            kind: "disk_space".to_owned(),
            dedup_key: dedup.clone(),
            config: cfg,
            observation: MonitorObservation {
                observed_at_ms: ts,
                observation_key: Some(key.to_owned()),
                verdict: MonitorEval::Healthy,
            },
            actor: MonitorEventActor::Device(device.clone()),
            last_detail_override: None,
        };

        // Open epoch 1 (seq 1).
        let res1 = evaluate_and_commit_monitor(world.state(), &tenant, &fail_req(t0, "k1"), t0).await.expect("open");
        assert!(
            matches!(res1, MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(ref id), .. } if id == &expected_id_e1)
        );

        // Recover epoch 1 (seq 2).
        evaluate_and_commit_monitor(world.state(), &tenant, &ok_req(t0 + 10_000, "k2"), t0 + 10_000)
            .await
            .expect("recover");

        // Fail again at exact reopen_window_ms boundary (10_000 + 60_000 = 70_000): reopens in place (seq 3).
        let res_reopen = evaluate_and_commit_monitor(world.state(), &tenant, &fail_req(t0 + 70_000, "k3"), t0 + 70_000)
            .await
            .expect("reopen");
        assert!(
            matches!(res_reopen, MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(ref id), .. } if id == &expected_id_e1)
        );

        let det_e1_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_id_e1}"), Some(&sa_s), None).await;
        assert_eq!(det_e1_r.status, 200);
        let det_e1: AlertDetailResponse = serde_json::from_slice(&det_e1_r.body).expect("det_e1");
        assert_eq!(det_e1.alert.reopen_count, 1);
        assert_eq!(det_e1.alert.state, AlertState::Open);
        assert_eq!(det_e1.events[0].seq, 3);
        assert_eq!(det_e1.events[0].event_kind, AlertEventKind::Reopened);
        assert_eq!(det_e1.events[0].id, alert_event_id(&tenant, &expected_id_e1, 3));

        // Recover (seq 4), then fail 60_001 ms later -> opens new incident epoch 2 (seq 1).
        evaluate_and_commit_monitor(world.state(), &tenant, &ok_req(t0 + 80_000, "k4"), t0 + 80_000)
            .await
            .expect("recover 2");
        let res_e2 = evaluate_and_commit_monitor(world.state(), &tenant, &fail_req(t0 + 140_001, "k5"), t0 + 140_001)
            .await
            .expect("open e2");
        assert!(
            matches!(res_e2, MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(ref id), .. } if id == &expected_id_e2)
        );
        let e2_event_1 = alert_event_id(&tenant, &expected_id_e2, 1);

        // 2. Restart server & replay exact observation key `k5` + older timestamp -> idempotent no-op,
        //    identical `alert_id` and `last_event_id` preserved across restart (`AL-4`).
        let owned = owned.restart_with_builtins(roomy_bounds(), DefenderBuiltins::v1()).await;
        let world = &owned;
        world.wall().stop();
        let replay_key =
            evaluate_and_commit_monitor(world.state(), &tenant, &fail_req(t0 + 145_000, "k5"), t0 + 145_000)
                .await
                .expect("replay key");
        assert!(matches!(
            replay_key,
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::DuplicateOrOutOfOrder, ref event_ids, .. }
                if event_ids.is_empty()
        ));
        let replay_old =
            evaluate_and_commit_monitor(world.state(), &tenant, &fail_req(t0 + 140_000, "k-old"), t0 + 145_000)
                .await
                .expect("replay old");
        assert!(matches!(
            replay_old,
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::DuplicateOrOutOfOrder, ref event_ids, .. }
                if event_ids.is_empty()
        ));

        let det_e2_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_id_e2}"), Some(&sa_s), None).await;
        assert_eq!(det_e2_r.status, 200);
        let det_e2: AlertDetailResponse = serde_json::from_slice(&det_e2_r.body).expect("det_e2");
        assert_eq!(det_e2.alert.id, expected_id_e2);
        assert_eq!(det_e2.alert.occurrences, 1);
        assert_eq!(det_e2.alert.last_event_id, Some(e2_event_1.clone()));
        assert_eq!(det_e2.events.len(), 1);
        assert_eq!(det_e2.events[0].id, e2_event_1);

        // 3. Stale-monitor expiry worker (`x_due_stale_monitors`, `AL-8`, `Q-50`):
        //    Seed timestamps safely in the past relative to real PG `now()` AND `world.now_ms()` so
        //    `stale_due_at = past_ts + 60_000 <= PG now()` is immediately due with zero sleeping.
        let now_ms = world.now_ms();
        let past_ts = now_ms.saturating_sub(120_000);
        let stale_cfg_open = fast_monitor_config(60_000, 60_000);
        let stale_cfg_debounce = MonitorPolicyConfig { debounce_samples: 2, ..stale_cfg_open };

        // Case A: debouncing monitor (1 of 2 failing samples) whose `stale_due_at <= now()`.
        let dedup_deb = format!("disk_space:{device}:stale_debounce");
        let deb_res = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_deb.clone(),
                config: stale_cfg_debounce,
                observation: MonitorObservation {
                    observed_at_ms: past_ts,
                    observation_key: Some("deb-1".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::Warning,
                        title: "Transient disk blip".to_owned(),
                        detail: BTreeMap::new(),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            past_ts,
        )
        .await
        .expect("debouncing sample");
        assert!(matches!(
            deb_res,
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: None, ref next, .. }
                if next.phase == MonitorPhase::Debouncing
        ));

        // Case B: open incident whose `stale_due_at <= now()` (must mark observation_stale=true, NEVER resolve!).
        let dedup_open = format!("disk_space:{device}:stale_open");
        let open_res = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_open.clone(),
                config: stale_cfg_open,
                observation: MonitorObservation {
                    observed_at_ms: past_ts,
                    observation_key: Some("open-stale-1".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low silent".to_owned(),
                        detail: BTreeMap::new(),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            past_ts,
        )
        .await
        .expect("open stale alert");
        let stale_alert_id = match open_res {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(id), .. } => id,
            other => panic!("expected stale alert id, got {other:?}"),
        };

        // Case C: open incident in an archived tenant (must NOT be touched by `x_due_stale_monitors`).
        let dedup_arch = format!("disk_space:{arch_device}:stale_arch");
        let arch_open = evaluate_and_commit_monitor(
            world.state(),
            &archived_tenant,
            &MonitorEvalRequest {
                device_id: Some(arch_device.clone()),
                site_id: Some(arch_site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_arch.clone(),
                config: stale_cfg_open,
                observation: MonitorObservation {
                    observed_at_ms: past_ts,
                    observation_key: Some("arch-open-1".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Archived stale".to_owned(),
                        detail: BTreeMap::new(),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(arch_device.clone()),
                last_detail_override: None,
            },
            past_ts,
        )
        .await
        .expect("arch open");
        let arch_alert_id = match arch_open {
            MonitorCommitResult::Evaluated { alert_id: Some(id), .. } => id,
            other => panic!("expected arch alert id, got {other:?}"),
        };
        let sa_fresh = world.session(&admin).await;
        let arch_r = world
            .call("POST", &format!("/api/v1/tenants/{archived_tenant}/archive"), Some(&sa_fresh), Some("{}"))
            .await;
        assert_eq!(arch_r.status, 200, "archive tenant: {}", arch_r.text());

        // Trigger the live background `StaleMonitorSweeper` worker and wait for it to finish a pass!
        let before_sweeps = world.state().0.stale_monitors.sweeps_completed();
        world.state().0.stale_monitors.request_sweep();
        until("stale monitor sweep completed", || world.state().0.stale_monitors.sweeps_completed() > before_sweeps)
            .await;

        // Verify Case A: debouncing reset cleanly to healthy, zero alert opened.
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let rec = tx.lock_monitor_state_by_key(&dedup_deb).await.expect("lock ms").expect("ms exists");
            assert_eq!(rec.phase, MonitorPhase::Healthy);
            assert_eq!(rec.consecutive_fail, 0);
            assert_eq!(rec.alert_id, None);
            assert_eq!(rec.stale_due_at_ms, None);
            let _ = tx.rollback().await;
        }

        // Verify Case B: open alert marked `observation_stale = true` with `stale_marked`, NEVER resolved (`Q-50`)!
        let stale_det_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{stale_alert_id}"), Some(&sa_fresh), None)
            .await;
        assert_eq!(stale_det_r.status, 200);
        let stale_det: AlertDetailResponse = serde_json::from_slice(&stale_det_r.body).expect("stale_det");
        assert_eq!(stale_det.alert.state, AlertState::Open, "silence must NEVER resolve an active incident");
        assert!(stale_det.alert.observation_stale);
        assert!(stale_det.alert.observation_stale_ms.is_some());
        assert_eq!(stale_det.events[0].seq, 2);
        assert_eq!(stale_det.events[0].event_kind, AlertEventKind::StaleMarked);
        assert!(!stale_det.events[0].notify_eligible);

        // Fresh observation arrives -> clears `observation_stale` and emits `stale_cleared`!
        let fresh_ts = world.now_ms();
        evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_open.clone(),
                config: stale_cfg_open,
                observation: MonitorObservation {
                    observed_at_ms: fresh_ts,
                    observation_key: Some("open-stale-fresh-2".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low still failing".to_owned(),
                        detail: BTreeMap::new(),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            fresh_ts,
        )
        .await
        .expect("fresh sample clears stale");
        let cleared_det_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{stale_alert_id}"), Some(&sa_fresh), None)
            .await;
        assert_eq!(cleared_det_r.status, 200);
        let cleared_det: AlertDetailResponse = serde_json::from_slice(&cleared_det_r.body).expect("cleared_det");
        assert!(!cleared_det.alert.observation_stale);
        assert_eq!(cleared_det.events[0].seq, 3);
        assert_eq!(cleared_det.events[0].event_kind, AlertEventKind::StaleCleared);

        // Verify Case C: archived tenant's alert was NOT touched by the sweep.
        let arch_det_r = world
            .call("GET", &format!("/api/v1/tenants/{archived_tenant}/alerts/{arch_alert_id}"), Some(&sa_fresh), None)
            .await;
        assert_eq!(arch_det_r.status, 200);
        let arch_det: AlertDetailResponse = serde_json::from_slice(&arch_det_r.body).expect("arch_det");
        assert!(!arch_det.alert.observation_stale);
        assert_eq!(arch_det.events.len(), 1);

        // Case D: Candidate mode NEVER runs `StaleMonitorSweeper` (`TM-56`).
        let cand_cfg = config(&world.database.web_url(), 1);
        let (cand_log, _) = Log::captured();
        let cand_bounds = Bounds { stale_monitor_sweep_interval: Duration::from_millis(20), ..quick_bounds() };
        let cand = start_candidate(&cand_cfg, cand_bounds, cand_log).await.expect("candidate starts");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            cand.state.0.stale_monitors.sweeps_completed(),
            0,
            "candidate mode must not run stale monitor sweep"
        );
        assert!(cand.stop().await);

        owned.stop().await;
    });
}

#[test]
fn pr_51_pr_160_al_18_al_20_duplicate_identity_alert_through_agent_channel_and_http_api() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { channel_duplicate_ping_timeout: Duration::from_millis(250), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("dup-sa", true).await;
        let tech = world.operator("dup-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Dup Key Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (device, key) = enroll_device(world, &sa_s, &tenant, "Dup Site", 0x77).await;
        let site_id = {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}"), Some(&sa_s), None).await;
            let d: ownrmm_proto::api::DeviceInfo = serde_json::from_slice(&r.body).expect("device");
            d.site_id
        };
        let agent_addr = world.server.running.agent;

        // Connect C1, then replace with C2 using the same device key; C1 answers Ping -> live_pong duplicate_identity alert.
        let mut c1 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w1 = c1.authenticate(&device, &key, world.now_ms()).await;
        c1.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        c1.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(c1.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        let mut c2 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w2 = c2.authenticate(&device, &key, world.now_ms()).await;
        assert_ne!(w1.session_id, w2.session_id);

        let ping_payload = match c1.recv().await {
            ClientWsEvent::Ping(p) => p,
            other => panic!("expected Ping on C1, got {other:?}"),
        };
        c1.send_pong(&ping_payload).await;
        let bye = c1.recv_server_frame().await;
        assert_eq!(bye.frame, ServerFrame::Bye(Bye { reason: ByeReason::Replaced, retry_after_s: 0 }));
        assert_eq!(c1.expect_close(close::REPLACED).await, "replaced");
        drop(c1);
        until("C1 teardown finished", || world.state().0.channels.superseded_count() == 0).await;

        // Verify the duplicate_identity alert via fleet alerts, tenant alerts, and alert detail HTTP APIs!
        let fleet_r = world.call("GET", "/api/v1/fleet/alerts?kind=duplicate_identity", Some(&sa_s), None).await;
        assert_eq!(fleet_r.status, 200, "{}", fleet_r.text());
        let fleet_page: AlertListResponse = serde_json::from_slice(&fleet_r.body).expect("fleet_page");
        assert_eq!(fleet_page.alerts.len(), 1);
        let summary = &fleet_page.alerts[0];
        assert_eq!(summary.kind, "duplicate_identity");
        assert_eq!(summary.severity, AlertSeverity::High);
        assert_eq!(summary.state, AlertState::Open);
        assert_eq!(summary.effective_status, AlertEffectiveStatus::Open);
        assert_eq!(summary.site_id, Some(site_id.clone()));
        assert_eq!(summary.device_id, Some(device.clone()));
        assert_eq!(summary.occurrences, 1);
        assert_eq!(summary.last_event_seq, 1);
        assert_eq!(summary.last_event_id, Some(alert_event_id(&tenant, &summary.id, 1)));

        let tech_s = world.session(&tech).await;
        let det_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{}", summary.id), Some(&tech_s), None).await;
        assert_eq!(det_r.status, 200, "{}", det_r.text());
        let det: AlertDetailResponse = serde_json::from_slice(&det_r.body).expect("det");
        assert_eq!(det.detail["trigger"], "live_pong");
        assert_eq!(det.events.len(), 1);
        assert_eq!(det.events[0].id, alert_event_id(&tenant, &summary.id, 1));
        assert_eq!(det.events[0].event_kind, AlertEventKind::Opened);
        assert!(det.events[0].notify_eligible);

        // Technician acknowledges the duplicate_identity alert via HTTP API (`AL-18`, `AL-20`).
        let ack_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{}/acknowledge", summary.id),
                Some(&tech_s),
                Some(r#"{"note":"Investigating cloned VM key"}"#),
            )
            .await;
        assert_eq!(ack_r.status, 200, "{}", ack_r.text());
        let acked: AcknowledgeAlertResponse = serde_json::from_slice(&ack_r.body).expect("acked");
        assert_eq!(acked.alert.state, AlertState::Acknowledged);
        assert_eq!(acked.event.seq, 2);
        assert_eq!(acked.event.id, alert_event_id(&tenant, &summary.id, 2));

        let audit = world.tenant_audit(&tenant, &admin).await;
        assert!(audit.iter().any(|e| e.entry.action == "duplicate_identity"));
        assert!(audit.iter().any(|e| e.entry.action == "alert.acknowledge"));

        drop(c2);
        owned.stop().await;
    });
}
