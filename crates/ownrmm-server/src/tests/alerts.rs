//! Real-socket integration tests for `P2.6c` Session 2: operator alert API routes, shared monitor
//! evaluation/commit helper, `x_due_stale_monitors` background worker, concurrent ack-vs-recovery races,
//! reopening, restart/replay stability, and `duplicate_identity` alerts through the HTTP API
//! (`docs/spec/alerting.md`, `AL-1` to `AL-20`; `docs/spec/multi-tenancy.md`, `MT-65`, `MT-72`, `MT-94`,
//! `MT-95`, `MT-131` to `MT-134`; `docs/security.md`, sections 6 and 14).

mod handover;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::cross_tenant::{self, Presence};
use ownrmm_db::{AlertEventWrite, AlertTransitionWrite, Hold, Role, SiteOfflineMemberUpsert, TenantScope};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_policy::monitor::{EvalOutcome, MonitorEval, MonitorObservation, MonitorPolicyConfig};
use ownrmm_proto::alert::{
    AlertActorKind, AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorPhase,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{
    AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, CreatedEnrollmentToken, DeviceSummary, SiteInfo,
    SiteOfflineMembersPage,
};
use ownrmm_proto::channel::{
    AgentFrame, Bye, ByeReason, Disk, ErrorFrame, Heartbeat, SUBPROTOCOL_V1, ServerFrame, close,
};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::json::Value;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json as sjson;
use tokio::sync::{Notify, oneshot};

use super::authority::{ACKNOWLEDGEMENT_LOCKS_ALERT, until_waiting_at};
use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::client::{PATIENCE, Payload};
use super::world::{World, actions, detail_of};
use super::*;
use crate::entropy::new_id;
use crate::monitor_worker::{MonitorCommitResult, MonitorEvalRequest, MonitorEventActor, evaluate_and_commit_monitor};
use crate::serve::start_candidate;

// MT-131: Stage 1 delivery can also wait on app.alerts. Identify the specific monitor lock
// in ownrmm-db/src/alerts.rs so fan-out can neither satisfy the wait nor hide it.
const UPDATE_LOCKS_ALERT: &str = "WHERE tenant_id = $1 AND id = $2 AND state <> 'resolved'";
const RESOLVE_LOCKS_ALERT: &str = "SELECT kind, state, last_event_seq, delivery_watermark_seq";
const SITE_OFFLINE_LOCKS_ALERT: &str = "detail->>'offline_device_count'";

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
            notify_after_ms: None,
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
            opened_or_reopened_seq: 0,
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
            notify_after_ms: None,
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

        until_waiting_at(&world.db, RESOLVE_LOCKS_ALERT).await;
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

        until_waiting_at(&world.db, ACKNOWLEDGEMENT_LOCKS_ALERT).await;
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
        let bounds = Bounds {
            channel_duplicate_ping_timeout: Duration::from_millis(250),
            // AL-29.2: long enough that only the alert's own wake-up can reach the delivery worker.
            delivery_sweep_interval: Duration::from_secs(3600),
            ..roomy_bounds()
        };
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
        let passes = world.delivery_passes();
        c1.send_pong(&ping_payload).await;
        let bye = c1.recv_server_frame().await;
        assert_eq!(bye.frame, ServerFrame::Bye(Bye { reason: ByeReason::Replaced, retry_after_s: 0 }));
        assert_eq!(c1.expect_close(close::REPLACED).await, "replaced");
        drop(c1);
        until("C1 teardown finished", || world.state().0.channels.superseded_count() == 0).await;

        // AL-29.2: the write wakes the fan-out. It does not wait for the sweep, during which a route made after
        // the alert would still have been sent it.
        world.until_delivery_woken(passes, "duplicate_identity").await;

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

async fn enroll_devices_in_site(
    world: &World,
    cookie: &str,
    tenant: &Id,
    site_id: &Id,
    count: usize,
    seed_base: u8,
) -> Vec<(Id, SigningKey)> {
    let tok_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/enrollment-tokens"),
            Some(cookie),
            Some(&sjson!({ "site_id": site_id.as_str(), "lifetime_s": 3600, "max_uses": count }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "create multi-use token: {}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("CreatedEnrollmentToken");
    let token = EnrollmentToken::parse(&created.token).expect("valid token");

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let mut seed = [seed_base; 32];
        seed[0] = seed_base.wrapping_add(u8::try_from(idx).expect("idx fits u8"));
        seed[31] = u8::try_from(idx).expect("idx fits u8");
        let key = SigningKey::from_seed(KeyFamily::Device, &seed);
        let facts = EnrollFacts {
            audience: AGENT_ORIGIN.to_owned(),
            hostname: format!("site-node-{seed_base:02x}-{idx:02}"),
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
        assert_eq!(reply.status, 200, "enroll #{idx}: {}", reply.text());
        let enrolled = EnrollResponse::decode(&reply.body).expect("EnrollResponse");
        out.push((enrolled.device_id, key));
    }
    out
}

async fn flush_presence_rows(world: &World, rows: &[Presence]) {
    let epoch = world.state().0.presence.epoch().expect("active server holds presence epoch");
    let updated = cross_tenant::presence_flush(&world.db, epoch, rows).await.expect("presence_flush");
    assert_eq!(updated, u64::try_from(rows.len()).expect("len fits u64"));
}

/// The device as the API reads it from PostgreSQL, not from the server's memory.
async fn stored_device(world: &World, cookie: &str, tenant: &Id, device: &Id) -> ownrmm_proto::api::DeviceInfo {
    let reply = world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "device: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("DeviceInfo")
}

async fn trigger_site_offline_sweep(world: &World) {
    let before = world.state().0.site_offline.sweeps_completed();
    world.state().0.site_offline.request_sweep();
    until("site offline sweep completed", || world.state().0.site_offline.sweeps_completed() > before).await;
}

fn assert_observation_only_wording(title: &str, detail: &serde_json::Value) {
    assert!(
        title.contains("lost connectivity"),
        "device_offline title must describe observed loss of connectivity (AL-17.4): {title}"
    );
    assert_eq!(detail["observation"], "loss_of_connectivity");
    let combined = format!("{} {}", title.to_ascii_lowercase(), detail.to_string().to_ascii_lowercase());
    for forbidden in [
        "power",
        "isp",
        "internet",
        "router",
        "switch",
        "network",
        "outage",
        "crash",
        "reboot",
        "unplugged",
        "hardware",
        "firewall",
        "modem",
    ] {
        assert!(
            !combined.contains(forbidden),
            "AL-17.4 violation: site-offline wording must never speculate ({forbidden:?}) in {combined}"
        );
    }
}

#[test]
fn al_17_p2_6c_site_grouped_device_offline_ten_drop_nine_restore_tenth_restore_and_observation_wording() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        // Start wall clock 120 s behind real time so the 2 sign-ins (+30 s each) stay <= real PG `now()`,
        // allowing us to align `t0` with real PG `now()` monotonically before driving `x_due_offline_sites`.
        world.wall().set_ms(crate::entropy::Clock::unix_ms().saturating_sub(120_000));

        let admin = world.operator("site-off-sa", true).await;
        let tech = world.operator("site-off-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Clinic North").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let site = create_site(world, &sa_s, &tenant, "Main Office").await;
        let tech_s = world.session(&tech).await;

        // Enroll 11 devices in one site: 10 monitored devices + 1 never-connected device (`last_seen_at IS NULL`,
        // which AL-17.1 must exclude from both monitored_device_count and offline drops).
        let devices = enroll_devices_in_site(world, &sa_s, &tenant, &site.id, 11, 0x40).await;
        let monitored = &devices[0..10];
        let never_connected_id = &devices[10].0;

        // Align stopped server wall clock with real time and wait 5 ms so PostgreSQL `now() >= t0`.
        let t0 = crate::entropy::Clock::unix_ms();
        world.wall().set_ms(t0);
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Step 1: Drop 1 of 10 monitored devices past 180 s while 9 remain freshly seen.
        let mut initial_presence = Vec::with_capacity(10);
        initial_presence.push(Presence {
            tenant: tenant.clone(),
            device: monitored[0].0.clone(),
            seen_ms: t0.saturating_sub(200_000),
            connected: false,
        });
        for (dev_id, _) in &monitored[1..10] {
            initial_presence.push(Presence {
                tenant: tenant.clone(),
                device: dev_id.clone(),
                seen_ms: t0.saturating_sub(10_000),
                connected: true,
            });
        }
        flush_presence_rows(world, &initial_presence).await;
        trigger_site_offline_sweep(world).await;

        let expected_dedup = format!("device_offline:site:{}", site.id);
        let expected_alert_id = alert_incident_id(&tenant, &expected_dedup, 1);

        let list_1_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=device_offline"), Some(&tech_s), None)
            .await;
        assert_eq!(list_1_r.status, 200, "{}", list_1_r.text());
        let list_1: AlertListResponse = serde_json::from_slice(&list_1_r.body).expect("list_1");
        assert_eq!(list_1.alerts.len(), 1);
        assert_eq!(list_1.alerts[0].id, expected_alert_id);
        assert_eq!(list_1.alerts[0].state, AlertState::Open);
        assert_eq!(list_1.alerts[0].severity, AlertSeverity::Warning);
        assert_eq!(list_1.alerts[0].title, "1 device lost connectivity at site");
        assert_eq!(list_1.alerts[0].site_id, Some(site.id.clone()));
        assert_eq!(list_1.alerts[0].device_id, None);
        assert_eq!(list_1.alerts[0].offline_member_count, 1);

        // Coalescing hold window (60 s): `notify_due_at = t0 + 60_000` is in the future, so `x_due_alert_delivery`
        // must NOT fire yet (`AL-17.2`).
        let due_early = cross_tenant::due_alert_delivery(&world.db, 10).await.expect("due_alert_delivery early");
        assert!(!due_early.iter().any(|c| c.id == expected_alert_id), "coalescing window must hold first notice 60 s");

        // Step 2: 20 seconds later (still inside the 60 s coalescing window), the other 9 monitored devices also drop!
        // All 10 must group into the SAME site incident with ONE notify_eligible event and all 10 inspectable.
        world.wall().advance_ms(20_000);
        let drop_rest: Vec<Presence> = monitored[1..10]
            .iter()
            .map(|(dev_id, _)| Presence {
                tenant: tenant.clone(),
                device: dev_id.clone(),
                seen_ms: t0.saturating_sub(190_000),
                connected: false,
            })
            .collect();
        flush_presence_rows(world, &drop_rest).await;
        trigger_site_offline_sweep(world).await;

        let list_10_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=device_offline"), Some(&tech_s), None)
            .await;
        assert_eq!(list_10_r.status, 200);
        let list_10: AlertListResponse = serde_json::from_slice(&list_10_r.body).expect("list_10");
        assert_eq!(list_10.alerts.len(), 1, "10 dropped devices in one site must produce exactly 1 site incident");
        assert_eq!(list_10.alerts[0].id, expected_alert_id);
        assert_eq!(list_10.alerts[0].severity, AlertSeverity::High);
        assert_eq!(list_10.alerts[0].title, "10 devices lost connectivity at site");
        assert_eq!(list_10.alerts[0].offline_member_count, 10);

        let det_10_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}"), Some(&tech_s), None)
            .await;
        assert_eq!(det_10_r.status, 200, "{}", det_10_r.text());
        let det_10: AlertDetailResponse = serde_json::from_slice(&det_10_r.body).expect("det_10");
        assert_observation_only_wording(&det_10.alert.title, &det_10.detail);
        assert_eq!(det_10.detail["monitored_device_count"], 10, "never-connected 11th device must not be counted");
        assert_eq!(det_10.detail["offline_device_count"], 10);
        assert_eq!(det_10.detail["first_offline_at_ms"], sjson!(t0));
        assert_eq!(det_10.detail["threshold_ms"], 180_000);
        assert_eq!(det_10.detail["site_id"], site.id.as_str());
        assert_eq!(det_10.events.len(), 2);
        assert_eq!(det_10.events[0].seq, 2);
        assert_eq!(det_10.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
        assert!(!det_10.events[0].notify_eligible, "group update inside coalescing window must not duplicate notice");
        assert_eq!(det_10.events[1].seq, 1);
        assert_eq!(det_10.events[1].event_kind, AlertEventKind::Opened);
        assert!(det_10.events[1].notify_eligible);
        assert_eq!(det_10.events.iter().filter(|e| e.notify_eligible).count(), 1);

        // Walk paginated `/members` (limit=4 with `%3A` cursor) and confirm all 10 monitored devices are inspectable
        // while the never-connected 11th device is absent.
        let mut seen_member_ids = BTreeSet::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0u32;
        loop {
            let url = match &cursor {
                None => format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members?limit=4&active_only=true"),
                Some(c) => format!(
                    "/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members?limit=4&active_only=true&after={}",
                    c.replace(':', "%3A")
                ),
            };
            let r = world.call("GET", &url, Some(&tech_s), None).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let page: SiteOfflineMembersPage = serde_json::from_slice(&r.body).expect("members page");
            pages += 1;
            for m in &page.members {
                assert_eq!(m.site_id, site.id);
                assert_eq!(m.recovered_ms, None);
                assert_eq!(m.drop_count, 1);
                assert!(m.hostname.as_deref().is_some_and(|h| h.starts_with("site-node-")));
                assert!(seen_member_ids.insert(m.device_id.clone()));
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(pages, 3);
        let expected_10_ids: BTreeSet<Id> = monitored.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(seen_member_ids, expected_10_ids);
        assert!(!seen_member_ids.contains(never_connected_id));

        // Step 3: Advance past the 60 s coalescing window (`t2 = t0 + 70_000`) and restore 9 of the 10 devices.
        // The incident must stay OPEN with the remaining 1 offline device visibly inspectable!
        world.wall().advance_ms(50_000);
        let t2 = world.now_ms();
        let remaining_id = monitored[9].0.clone();
        let restore_9: Vec<Presence> = monitored[0..9]
            .iter()
            .map(|(dev_id, _)| Presence {
                tenant: tenant.clone(),
                device: dev_id.clone(),
                seen_ms: t2,
                connected: true,
            })
            .collect();
        flush_presence_rows(world, &restore_9).await;
        trigger_site_offline_sweep(world).await;

        let det_1_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}"), Some(&tech_s), None)
            .await;
        assert_eq!(det_1_r.status, 200, "{}", det_1_r.text());
        let det_1: AlertDetailResponse = serde_json::from_slice(&det_1_r.body).expect("det_1");
        assert_eq!(det_1.alert.state, AlertState::Open, "restoring 9 of 10 must keep the site incident open");
        assert_eq!(det_1.alert.resolved_ms, None);
        assert_eq!(det_1.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_1.alert.title, "1 device lost connectivity at site");
        assert_eq!(det_1.alert.offline_member_count, 1);
        assert_eq!(det_1.detail["offline_device_count"], 1);
        assert_eq!(det_1.detail["sample_device_ids"], sjson!([remaining_id.as_str()]));
        assert_observation_only_wording(&det_1.alert.title, &det_1.detail);
        assert_eq!(det_1.events[0].seq, 3);
        assert_eq!(det_1.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
        assert!(!det_1.events[0].notify_eligible);

        let active_1_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members?active_only=true"),
                Some(&tech_s),
                None,
            )
            .await;
        assert_eq!(active_1_r.status, 200);
        let active_1: SiteOfflineMembersPage = serde_json::from_slice(&active_1_r.body).expect("active_1");
        assert_eq!(active_1.members.len(), 1);
        assert_eq!(active_1.members[0].device_id, remaining_id);
        assert_eq!(active_1.members[0].recovered_ms, None);

        let all_10_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members"), Some(&tech_s), None)
            .await;
        assert_eq!(all_10_r.status, 200);
        let all_10: SiteOfflineMembersPage = serde_json::from_slice(&all_10_r.body).expect("all_10");
        assert_eq!(all_10.members.len(), 10);
        assert_eq!(all_10.members[0].device_id, remaining_id, "active member sorts first");
        assert_eq!(all_10.members[0].recovered_ms, None);
        assert!(all_10.members[1..].iter().all(|m| m.recovered_ms == Some(t2)));

        // Step 4: Simultaneous drop + recovery in the same sweep tick (monitored[1] re-drops while monitored[9]
        // recovers) exercises the two-step `Place::SiteOfflineMember` split and `ON CONFLICT` `drop_count` bump.
        world.wall().advance_ms(5_000);
        let t3 = world.now_ms();
        let (redrop_id, redrop_key) = (&monitored[1].0, &monitored[1].1);
        flush_presence_rows(
            world,
            &[
                Presence {
                    tenant: tenant.clone(),
                    device: redrop_id.clone(),
                    seen_ms: t0.saturating_sub(200_000),
                    connected: false,
                },
                Presence { tenant: tenant.clone(), device: remaining_id.clone(), seen_ms: t3, connected: true },
            ],
        )
        .await;
        trigger_site_offline_sweep(world).await;

        let active_swap_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members?active_only=true"),
                Some(&tech_s),
                None,
            )
            .await;
        assert_eq!(active_swap_r.status, 200);
        let active_swap: SiteOfflineMembersPage = serde_json::from_slice(&active_swap_r.body).expect("active_swap");
        assert_eq!(active_swap.members.len(), 1);
        assert_eq!(active_swap.members[0].device_id, *redrop_id);
        assert_eq!(active_swap.members[0].drop_count, 2, "re-drop inside open incident increments drop_count");
        assert_eq!(active_swap.members[0].recovered_ms, None);

        // Step 5: Restore the 10th (last remaining) offline device via a REAL agent WebSocket reconnect +
        // Heartbeat -> PresenceTracker::flush -> SiteOfflineSweeper -> incident resolves cleanly!
        world.wall().advance_ms(5_000);
        let t4 = world.now_ms();
        let before = stored_device(world, &tech_s, &tenant, redrop_id).await;
        assert_eq!((before.connected, before.last_seen_ms), (false, Some(t0.saturating_sub(200_000))));
        let mut ws = TestWsClient::connect(world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(redrop_id, redrop_key, t4).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(t4))).await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        let flush_rep = world
            .state()
            .0
            .presence
            .flush_once(&world.db, world.state().0.clock.monotonic_ms())
            .await
            .expect("presence flush after reconnect");
        // The server's own flusher may have saved the reconnect already, and this flush then finds nothing due. It
        // waits for a flush under way, so by now the row is stored either way. No write may be dropped.
        assert_eq!(flush_rep.updated, u64::try_from(flush_rep.attempted).expect("attempted fits u64"));
        let after = stored_device(world, &tech_s, &tenant, redrop_id).await;
        assert_eq!((after.connected, after.last_seen_ms), (true, Some(t4)), "the reconnect must be stored");

        trigger_site_offline_sweep(world).await;

        let det_res_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}"), Some(&tech_s), None)
            .await;
        assert_eq!(det_res_r.status, 200, "{}", det_res_r.text());
        let det_res: AlertDetailResponse = serde_json::from_slice(&det_res_r.body).expect("det_res");
        assert_eq!(det_res.alert.state, AlertState::Resolved, "restoring 10th device must resolve the site incident");
        assert_eq!(det_res.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_res.alert.offline_member_count, 0);
        assert_eq!(det_res.events[0].event_kind, AlertEventKind::Recovered);
        assert!(det_res.events[0].notify_eligible, "recovery past 60 s coalescing window schedules recovery notice");

        let active_0_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members?active_only=true"),
                Some(&tech_s),
                None,
            )
            .await;
        assert_eq!(active_0_r.status, 200);
        let active_0: SiteOfflineMembersPage = serde_json::from_slice(&active_0_r.body).expect("active_0");
        assert!(active_0.members.is_empty());

        let all_final_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_alert_id}/members"), Some(&tech_s), None)
            .await;
        assert_eq!(all_final_r.status, 200);
        let all_final: SiteOfflineMembersPage = serde_json::from_slice(&all_final_r.body).expect("all_final");
        assert_eq!(all_final.members.len(), 10);
        assert!(all_final.members.iter().all(|m| m.recovered_ms.is_some()));

        // Verify `AL-17.3`: `device_offline` monitor_states keeps `stale_due_at = NULL` (never marked stale).
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let rec = tx.lock_monitor_state_by_key(&expected_dedup).await.expect("lock ms").expect("ms");
            assert_eq!(rec.phase, MonitorPhase::Healthy);
            assert_eq!(rec.stale_due_at_ms, None);
            let _ = tx.rollback().await;
        }

        drop(ws);
        owned.stop().await;
    });
}

#[test]
fn al_17_mt_132_site_offline_exact_threshold_boundaries_coalesced_away_multi_tenant_revoke_move_and_candidate_isolation()
 {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        // Start wall clock 180 s behind real time so the 4 sign-ins (+30 s each = +120 s) stay <= real PG `now()`,
        // allowing us to align `t_now` monotonically with real PG `now()` while keeping `sa_fresh` step-up < 5 min.
        world.wall().set_ms(crate::entropy::Clock::unix_ms().saturating_sub(180_000));

        let admin = world.operator("so-bound-sa", true).await;
        let ta_x = world.operator("so-bound-tax", false).await;
        let ta_y = world.operator("so-bound-tay", false).await;
        let sa_s = world.session(&admin).await;

        let tenant_x = world.tenant(&sa_s, "Boundary Tenant X").await;
        let tenant_y = world.tenant(&sa_s, "Boundary Tenant Y").await;
        let tenant_arch = world.tenant(&sa_s, "Archived Offline Tenant").await;
        world.give(&tenant_x, &admin, &ta_x, Role::TenantAdmin).await;
        world.give(&tenant_y, &admin, &ta_y, Role::TenantAdmin).await;

        let site_below = create_site(world, &sa_s, &tenant_x, "Site 179999ms").await;
        let site_exact = create_site(world, &sa_s, &tenant_x, "Site 180000ms").await;
        let site_above = create_site(world, &sa_s, &tenant_x, "Site 180001ms").await;
        let site_revoke = create_site(world, &sa_s, &tenant_x, "Site Revoke").await;
        let site_move_from = create_site(world, &sa_s, &tenant_x, "Site Move From").await;
        let site_move_to = create_site(world, &sa_s, &tenant_x, "Site Move To").await;
        let site_y = create_site(world, &sa_s, &tenant_y, "Tenant Y HQ").await;
        let site_arch = create_site(world, &sa_s, &tenant_arch, "Archived Site").await;

        let dev_below =
            enroll_devices_in_site(world, &sa_s, &tenant_x, &site_below.id, 1, 0x80).await.pop().expect("d").0;
        let dev_exact =
            enroll_devices_in_site(world, &sa_s, &tenant_x, &site_exact.id, 1, 0x81).await.pop().expect("d").0;
        let dev_above =
            enroll_devices_in_site(world, &sa_s, &tenant_x, &site_above.id, 1, 0x82).await.pop().expect("d").0;
        let dev_revoke =
            enroll_devices_in_site(world, &sa_s, &tenant_x, &site_revoke.id, 1, 0x83).await.pop().expect("d").0;
        let dev_move =
            enroll_devices_in_site(world, &sa_s, &tenant_x, &site_move_from.id, 1, 0x84).await.pop().expect("d").0;
        let dev_y = enroll_devices_in_site(world, &sa_s, &tenant_y, &site_y.id, 1, 0x85).await.pop().expect("d").0;
        let dev_arch =
            enroll_devices_in_site(world, &sa_s, &tenant_arch, &site_arch.id, 1, 0x86).await.pop().expect("d").0;

        let ta_x_s = world.session(&ta_x).await;
        let ta_y_s = world.session(&ta_y).await;
        let sa_fresh = world.session(&admin).await;

        // Align stopped server wall clock with real time and wait 5 ms so PostgreSQL `now() >= t_now`.
        let t_now = crate::entropy::Clock::unix_ms();
        world.wall().set_ms(t_now);
        tokio::time::sleep(Duration::from_millis(5)).await;

        flush_presence_rows(
            world,
            &[
                Presence {
                    tenant: tenant_x.clone(),
                    device: dev_below.clone(),
                    seen_ms: t_now.saturating_sub(179_999),
                    connected: false,
                },
                Presence {
                    tenant: tenant_x.clone(),
                    device: dev_exact.clone(),
                    seen_ms: t_now.saturating_sub(180_000),
                    connected: false,
                },
                Presence {
                    tenant: tenant_x.clone(),
                    device: dev_above.clone(),
                    seen_ms: t_now.saturating_sub(180_001),
                    connected: false,
                },
                Presence {
                    tenant: tenant_x.clone(),
                    device: dev_revoke.clone(),
                    seen_ms: t_now.saturating_sub(200_000),
                    connected: false,
                },
                Presence {
                    tenant: tenant_x.clone(),
                    device: dev_move.clone(),
                    seen_ms: t_now.saturating_sub(200_000),
                    connected: false,
                },
                Presence {
                    tenant: tenant_y.clone(),
                    device: dev_y.clone(),
                    seen_ms: t_now.saturating_sub(180_000),
                    connected: false,
                },
                Presence {
                    tenant: tenant_arch.clone(),
                    device: dev_arch.clone(),
                    seen_ms: t_now.saturating_sub(200_000),
                    connected: false,
                },
            ],
        )
        .await;

        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_fresh), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_arch: {}", arch_r.text());

        // 1. Exact threshold ±1 ms (`179_999` online, `180_000` offline, `180_001` offline) + multi-tenant isolation.
        trigger_site_offline_sweep(world).await;

        let x_below_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_x}/alerts?site_id={}&kind=device_offline", site_below.id),
                Some(&ta_x_s),
                None,
            )
            .await;
        assert_eq!(x_below_r.status, 200);
        let x_below: AlertListResponse = serde_json::from_slice(&x_below_r.body).expect("x_below");
        assert!(x_below.alerts.is_empty(), "179_999 ms elapsed must remain online (0 alerts)");

        let alert_exact_id = alert_incident_id(&tenant_x, &format!("device_offline:site:{}", site_exact.id), 1);
        let alert_above_id = alert_incident_id(&tenant_x, &format!("device_offline:site:{}", site_above.id), 1);
        let alert_revoke_id = alert_incident_id(&tenant_x, &format!("device_offline:site:{}", site_revoke.id), 1);
        let alert_move_id = alert_incident_id(&tenant_x, &format!("device_offline:site:{}", site_move_from.id), 1);
        let alert_y_id = alert_incident_id(&tenant_y, &format!("device_offline:site:{}", site_y.id), 1);

        for (label, tid, aid, cookie) in [
            ("180_000 ms exact", &tenant_x, &alert_exact_id, &ta_x_s),
            ("180_001 ms above", &tenant_x, &alert_above_id, &ta_x_s),
            ("revoke site", &tenant_x, &alert_revoke_id, &ta_x_s),
            ("move site", &tenant_x, &alert_move_id, &ta_x_s),
            ("tenant Y simultaneous", &tenant_y, &alert_y_id, &ta_y_s),
        ] {
            let r = world.call("GET", &format!("/api/v1/tenants/{tid}/alerts/{aid}"), Some(cookie), None).await;
            assert_eq!(r.status, 200, "{label}: {}", r.text());
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("det");
            assert_eq!(det.alert.state, AlertState::Open, "{label}");
            assert_eq!(det.alert.offline_member_count, 1, "{label}");
            assert_observation_only_wording(&det.alert.title, &det.detail);
        }

        // Archived tenant must have ZERO alerts created by the sweep.
        let arch_list_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant_arch}/alerts"), Some(&sa_fresh), None).await;
        assert_eq!(arch_list_r.status, 200);
        let arch_list: AlertListResponse = serde_json::from_slice(&arch_list_r.body).expect("arch_list");
        assert!(arch_list.alerts.is_empty(), "archived tenant must not receive device_offline alerts");

        // Multi-tenant isolation: Tenant X and Tenant Y received strictly distinct incidents and cannot see each other.
        assert_ne!(alert_exact_id, alert_y_id);
        let x_fleet_r = world.call("GET", "/api/v1/fleet/alerts?kind=device_offline", Some(&ta_x_s), None).await;
        assert_eq!(x_fleet_r.status, 200);
        let x_fleet: AlertListResponse = serde_json::from_slice(&x_fleet_r.body).expect("x_fleet");
        assert_eq!(x_fleet.alerts.len(), 4);
        assert!(x_fleet.alerts.iter().all(|a| a.tenant_id == tenant_x));

        let y_fleet_r = world.call("GET", "/api/v1/fleet/alerts?kind=device_offline", Some(&ta_y_s), None).await;
        assert_eq!(y_fleet_r.status, 200);
        let y_fleet: AlertListResponse = serde_json::from_slice(&y_fleet_r.body).expect("y_fleet");
        assert_eq!(y_fleet.alerts.len(), 1);
        assert_eq!(y_fleet.alerts[0].id, alert_y_id);
        assert_eq!(y_fleet.alerts[0].tenant_id, tenant_y);

        let x_reads_y = world
            .call("GET", &format!("/api/v1/tenants/{tenant_y}/alerts/{alert_y_id}/members"), Some(&ta_x_s), None)
            .await;
        assert_eq!((x_reads_y.status, error_code(&x_reads_y).as_str()), (404, "not_found"));
        let y_reads_x = world
            .call("GET", &format!("/api/v1/tenants/{tenant_x}/alerts/{alert_exact_id}/members"), Some(&ta_y_s), None)
            .await;
        assert_eq!((y_reads_x.status, error_code(&y_reads_x).as_str()), (404, "not_found"));

        // 2. Exact 60 s coalescing window ±1 ms (`59_999 ms` coalesced-away vs `60_000 ms` notified, `AL-17.2`).
        world.wall().advance_ms(59_999);
        let t_59999 = world.now_ms();
        flush_presence_rows(
            world,
            &[Presence { tenant: tenant_x.clone(), device: dev_exact.clone(), seen_ms: t_59999, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(world).await;

        let det_coalesced_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_x}/alerts/{alert_exact_id}"), Some(&ta_x_s), None)
            .await;
        assert_eq!(det_coalesced_r.status, 200);
        let det_coalesced: AlertDetailResponse = serde_json::from_slice(&det_coalesced_r.body).expect("det_coalesced");
        assert_eq!(det_coalesced.alert.state, AlertState::Resolved);
        assert_eq!(det_coalesced.events[0].event_kind, AlertEventKind::Recovered);
        assert!(
            !det_coalesced.events[0].notify_eligible && det_coalesced.events[0].suppressed,
            "recovery at 59_999 ms (inside 60 s hold) must be coalesced away"
        );
        // Verify `x_due_alert_delivery` never claims the coalesced-away alert.
        let due_after_coalesce = cross_tenant::due_alert_delivery(&world.db, 10).await.expect("due_alert_delivery");
        assert!(!due_after_coalesce.iter().any(|c| c.id == alert_exact_id));

        // 1 ms later (exact `t_now + 60_000`): recovery is NOT coalesced away (`notify_eligible = true`).
        world.wall().advance_ms(1);
        let t_60000 = world.now_ms();
        flush_presence_rows(
            world,
            &[Presence { tenant: tenant_x.clone(), device: dev_above.clone(), seen_ms: t_60000, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(world).await;

        let det_notified_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_x}/alerts/{alert_above_id}"), Some(&ta_x_s), None)
            .await;
        assert_eq!(det_notified_r.status, 200);
        let det_notified: AlertDetailResponse = serde_json::from_slice(&det_notified_r.body).expect("det_notified");
        assert_eq!(det_notified.alert.state, AlertState::Resolved);
        assert_eq!(det_notified.events[0].event_kind, AlertEventKind::Recovered);
        assert!(
            det_notified.events[0].notify_eligible && !det_notified.events[0].suppressed,
            "recovery at exact 60_000 ms must schedule recovery notice"
        );

        // 3. Revoking or moving the last offline device at a site automatically wakes `SiteOfflineSweeper` and
        //    resolves the site incident (`AL-17.2`, `MT-131.4`).
        let sweeps_before_revoke = world.state().0.site_offline.sweeps_completed();
        let rev_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_x}/devices/{dev_revoke}/revoke"),
                Some(&sa_fresh),
                Some("{}"),
            )
            .await;
        assert_eq!(rev_r.status, 200, "revoke dev_revoke: {}", rev_r.text());
        until("post-revoke site offline sweep", || {
            world.state().0.site_offline.sweeps_completed() > sweeps_before_revoke
        })
        .await;
        let det_rev_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_x}/alerts/{alert_revoke_id}"), Some(&ta_x_s), None)
            .await;
        assert_eq!(det_rev_r.status, 200);
        let det_rev: AlertDetailResponse = serde_json::from_slice(&det_rev_r.body).expect("det_rev");
        assert_eq!(
            det_rev.alert.state,
            AlertState::Resolved,
            "revoking last offline device must resolve site incident"
        );

        let sweeps_before_move = world.state().0.site_offline.sweeps_completed();
        let move_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_x}/devices/{dev_move}/placement"),
                Some(&sa_fresh),
                Some(
                    &sjson!({
                        "site_id": site_move_to.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(move_r.status, 200, "move dev_move: {}", move_r.text());
        until("post-move site offline sweep", || world.state().0.site_offline.sweeps_completed() > sweeps_before_move)
            .await;
        let det_move_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant_x}/alerts/{alert_move_id}"), Some(&ta_x_s), None).await;
        assert_eq!(det_move_r.status, 200);
        let det_move: AlertDetailResponse = serde_json::from_slice(&det_move_r.body).expect("det_move");
        assert_eq!(
            det_move.alert.state,
            AlertState::Resolved,
            "moving last offline device must resolve old site incident"
        );

        // 4. Candidate mode (`ServerMode::Candidate`, `TM-56`) NEVER runs `SiteOfflineSweeper`.
        let cand_cfg = config(&world.database.web_url(), 1);
        let (cand_log, _) = Log::captured();
        let cand_bounds = Bounds { site_offline_sweep_interval: Duration::from_millis(20), ..quick_bounds() };
        let cand = start_candidate(&cand_cfg, cand_bounds, cand_log).await.expect("candidate starts");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(cand.state.0.site_offline.sweeps_completed(), 0, "candidate mode must not run site offline sweep");
        assert!(cand.stop().await);

        owned.stop().await;
    });
}

fn disk_heartbeat(time_ms: u64, disks: Vec<Disk>) -> Heartbeat {
    Heartbeat {
        time_ms,
        uptime_s: 3_600,
        cpu_permille: 150,
        mem_total_kib: 16 * 1024 * 1024,
        mem_used_kib: 4 * 1024 * 1024,
        disks,
        policy_sha256: None,
        pending_reboot: false,
        jobs_running: 0,
    }
}

async fn send_disk_heartbeat_and_wait(
    world: &World,
    device_id: &Id,
    key: &SigningKey,
    features: &[&str],
    at_ms: u64,
    disks: Vec<Disk>,
    expect_processed: bool,
) {
    world.wall().set_ms(at_ms);
    let processed_before = world.state().0.heartbeat_monitors.stats().processed;
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.70", SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device_id, key, at_ms).await;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
    until("disk heartbeat hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    ws.send_agent_frame(2, None, AgentFrame::Heartbeat(disk_heartbeat(at_ms, disks))).await;
    let ack = ws.recv_server_frame().await;
    assert!(matches!(ack.frame, ServerFrame::HeartbeatAck(a) if a.server_time_ms == at_ms));
    drop(ws);
    until("disk heartbeat client disconnected cleanly", || {
        world.state().0.channels.connection_info(device_id).is_none()
    })
    .await;
    if expect_processed {
        until("disk_space heartbeat processed", || {
            world.state().0.heartbeat_monitors.stats().processed > processed_before
        })
        .await;
    }
}

/// P2.6c Session 5 (`AL-3`, `AL-4`, `AL-5`, `AL-6`, `AL-7`, `AL-9`, `AL-10`, `PR-60`, `PR-149`):
/// Real agent WebSocket + operator HTTP API proof of the `disk_space` monitor at pinned production `AL-10`
/// defaults (`warning <= 100‰`, `critical <= 50‰`, debounce 3 samples / 120 s, recovery 2 samples / 60 s,
/// reopen 30 m, flap 4 transitions in 30 m / clear 15 m):
/// - Exact threshold ±1 permille (`10_001` healthy, `10_000` warning, `9_999` warning, `5_001` warning,
///   `5_000` critical, `4_999` critical) with severity escalation/de-escalation without duplicate `opened` events.
/// - Exact debounce (`119_999` ms stays debouncing, `120_000` ms opens) and recovery (`59_999` ms stays open,
///   `60_000` ms resolves) boundaries.
/// - Reopen in place inside `reopen_window_ms`, flap suppression on 4th transition, operator acknowledgement
///   preserving flap suppression (`AL-5`), flap clearing at exact `900_000` ms (preserving ack), new epoch
///   at `reopen_window_ms + 1`, and server restart + exact heartbeat replay with stable `alert_id` / `event_id`.
#[test]
fn al_10_p2_6c_disk_space_exact_thresholds_debounce_escalation_recovery_reopen_flap_and_restart_replay() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("disk-sa", true).await;
        let tech = world.operator("disk-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Disk Space Clinic").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_s = world.session(&tech).await;

        let (device, key) = enroll_device(world, &sa_s, &tenant, "Main Office", 0x51).await;
        let mount = "C:\\";
        let dedup_key = format!("disk_space:{device}:{}", alert_dedup_hash(mount));
        let expected_e1 = alert_incident_id(&tenant, &dedup_key, 1);
        let expected_e2 = alert_incident_id(&tenant, &dedup_key, 2);
        let one_disk = |free_kib: u64| vec![Disk { mount: mount.to_owned(), total_kib: 100_000, free_kib }];
        // Test with an old-peer feature list (`features: []`, `PR-149`) to prove core heartbeat compatibility.
        let features: &[&str] = &[];

        let mut ts = world.now_ms();

        // 1. Healthy exact boundary + 1 (`10_001 / 100_000` = 10.001% free) across 3 heartbeats:
        //    ZERO alerts and ZERO idle `monitor_states` rows created.
        for _ in 0..3 {
            send_disk_heartbeat_and_wait(world, &device, &key, features, ts, one_disk(10_001), true).await;
            ts += 60_000;
        }
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=disk_space"), Some(&sa_s), None).await;
            assert_eq!(r.status, 200);
            let list: AlertListResponse = serde_json::from_slice(&r.body).expect("alert list");
            assert!(list.alerts.is_empty(), "10_001/100_000 must stay healthy with 0 alerts");

            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            assert!(
                tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").is_none(),
                "untouched healthy volume must not allocate an idle monitor_states row"
            );
            let _ = tx.rollback().await;
        }

        // 2. Exact warning boundary (`10_000 / 100_000` = 10.000% free) + exact debounce boundary
        //    (`debounce_samples = 3`, `debounce_ms = 120_000`):
        let t_fail_start = ts;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_fail_start, one_disk(10_000), true).await;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_fail_start + 60_000, one_disk(10_000), true)
            .await;
        // Sample 3 at `debounce_ms - 1` (`119_999` ms): still debouncing!
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_fail_start + 119_999, one_disk(10_000), true)
            .await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=disk_space"), Some(&sa_s), None).await;
            let list: AlertListResponse = serde_json::from_slice(&r.body).expect("debouncing list");
            assert!(list.alerts.is_empty(), "119_999 ms (< 120_000 ms) must stay debouncing");
        }
        // Sample 4 at exact `debounce_ms` (`120_000` ms): OPENS `Warning` incident epoch 1!
        let t_open = t_fail_start + 120_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_open, one_disk(10_000), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            assert_eq!(r.status, 200, "exact 120_000 ms warning must open incident: {}", r.text());
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("opened detail");
            assert_eq!(det.alert.id, expected_e1);
            assert_eq!(det.alert.kind, "disk_space");
            assert_eq!(det.alert.severity, AlertSeverity::Warning);
            assert_eq!(det.alert.state, AlertState::Open);
            assert_eq!(det.alert.effective_status, AlertEffectiveStatus::Open);
            assert_eq!(det.alert.title, "Low disk space");
            assert_eq!(det.alert.occurrences, 1);
            assert_eq!(det.alert.last_event_seq, 1);
            assert_eq!(det.alert.last_event_id, Some(alert_event_id(&tenant, &expected_e1, 1)));
            assert_eq!(det.events.len(), 1);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Opened);
            assert_eq!(det.events[0].actor_kind, AlertActorKind::Device);
            assert_eq!(det.events[0].actor_id, Some(device.clone()));
            assert!(det.events[0].notify_eligible);
            assert_eq!(det.detail.get("mount").and_then(serde_json::Value::as_str), Some("C:\\"));
            assert_eq!(det.detail.get("free_kib").and_then(serde_json::Value::as_u64), Some(10_000));
            assert_eq!(det.detail.get("total_kib").and_then(serde_json::Value::as_u64), Some(100_000));
            assert_eq!(det.detail.get("free_permille").and_then(serde_json::Value::as_u64), Some(100));
            assert_eq!(det.detail.get("threshold_permille").and_then(serde_json::Value::as_u64), Some(100));
        }

        // 3. Threshold ±1 permille progression while open: `9_999` (warning), `5_001` (warning),
        //    `5_000` (exact critical -> escalates!), `4_999` (critical), `9_999` (de-escalates to warning),
        //    all deduplicated onto the SAME incident with ZERO duplicate `opened` events (`AL-10`).
        ts = t_open + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, ts, one_disk(9_999), true).await;
        ts += 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, ts, one_disk(5_001), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("5_001 detail");
            assert_eq!(det.alert.severity, AlertSeverity::Warning, "5_001/100_000 must stay Warning");
            assert_eq!(det.alert.occurrences, 3);
            assert_eq!(det.events.len(), 1);
        }
        ts += 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, ts, one_disk(5_000), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("5_000 detail");
            assert_eq!(det.alert.severity, AlertSeverity::Critical, "exact 5_000/100_000 must escalate to Critical");
            assert_eq!(det.alert.title, "Critically low disk space");
            assert_eq!(det.alert.occurrences, 4);
            assert_eq!(det.events.len(), 1, "severity escalation must not emit duplicate opened event");
            assert_eq!(det.detail.get("free_permille").and_then(serde_json::Value::as_u64), Some(50));
            assert_eq!(det.detail.get("threshold_permille").and_then(serde_json::Value::as_u64), Some(50));
        }
        ts += 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, ts, one_disk(4_999), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("4_999 detail");
            assert_eq!(det.alert.severity, AlertSeverity::Critical);
            assert_eq!(det.alert.occurrences, 5);
        }
        ts += 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, ts, one_disk(9_999), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("de-escalated detail");
            assert_eq!(det.alert.severity, AlertSeverity::Warning);
            assert_eq!(det.alert.title, "Low disk space");
            assert_eq!(det.alert.occurrences, 6);
        }

        // 4. Exact recovery debounce (`recovery_samples = 2`, `recovery_ms = 60_000`):
        let t_rec_start = ts + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_rec_start, one_disk(10_001), true).await;
        // Sample 2 at `recovery_ms - 1` (`59_999` ms): still recovering (`open`)!
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_rec_start + 59_999, one_disk(10_001), true)
            .await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("59_999 recovery");
            assert_eq!(det.alert.state, AlertState::Open, "59_999 ms (< 60_000 ms) must not resolve yet");
        }
        // Sample 3 at exact `recovery_ms` (`60_000` ms): resolves! (Transition #2)
        let t_resolved_1 = t_rec_start + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_resolved_1, one_disk(10_001), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("resolved 1");
            assert_eq!(det.alert.state, AlertState::Resolved);
            assert_eq!(det.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            assert_eq!(det.alert.last_event_seq, 2);
            assert_eq!(det.events[0].seq, 2);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Recovered);
            assert_eq!(det.events[0].id, alert_event_id(&tenant, &expected_e1, 2));
            assert!(det.events[0].notify_eligible);
        }

        // 5. Reopen in place inside `reopen_window_ms` (`1_800_000` ms) -> Transition #3 (`seq = 3`, `reopened`).
        let t_reopen_start = t_resolved_1 + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_reopen_start, one_disk(8_000), true).await;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_reopen_start + 60_000, one_disk(8_000), true)
            .await;
        let t_reopened = t_reopen_start + 120_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_reopened, one_disk(8_000), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("reopened detail");
            assert_eq!(det.alert.id, expected_e1, "reopen inside window must keep the same incident ID");
            assert_eq!(det.alert.state, AlertState::Open);
            assert_eq!(det.alert.reopen_count, 1);
            assert!(!det.alert.flapping);
            assert_eq!(det.events[0].seq, 3);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Reopened);
            assert_eq!(det.events[0].id, alert_event_id(&tenant, &expected_e1, 3));
        }

        // 6. Attempt recovery inside `flap_window_ms` (`1_800_000` ms) -> 4th transition triggers FLAP SUPPRESSION (`AL-7.2`)!
        let t_flap_rec = t_reopened + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_flap_rec, one_disk(20_000), true).await;
        let t_flapping = t_flap_rec + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_flapping, one_disk(20_000), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("flapping detail");
            assert_eq!(det.alert.state, AlertState::Open, "4th transition must suppress resolution");
            assert!(det.alert.flapping);
            assert_eq!(det.alert.effective_status, AlertEffectiveStatus::Suppressed);
            assert_eq!(det.events[0].seq, 4);
            assert_eq!(det.events[0].event_kind, AlertEventKind::FlappingSuppressed);
            assert!(det.events[0].flapping);
            assert!(det.events[0].suppressed);
            assert!(det.events[0].notify_eligible);
        }

        // 7. Operator acknowledges the flapping incident through HTTP API (`AL-5`, `AL-9`):
        //    `state -> acknowledged`, `flapping = true` preserved, `alert.acknowledge` audited!
        let ack_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}/acknowledge"),
                Some(&tech_s),
                Some(r#"{"note":"Investigating disk churn"}"#),
            )
            .await;
        assert_eq!(ack_r.status, 200, "ack while flapping: {}", ack_r.text());
        let ack_body: AcknowledgeAlertResponse = serde_json::from_slice(&ack_r.body).expect("ack body");
        assert_eq!(ack_body.alert.state, AlertState::Acknowledged);
        assert!(ack_body.alert.flapping, "acknowledging must preserve flap suppression");
        assert_eq!(ack_body.alert.effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(ack_body.event.seq, 5);
        assert_eq!(ack_body.event.event_kind, AlertEventKind::Acknowledged);

        // 8. Polarity flip while flapping resets `flap_stable_since`, then steady healthy heartbeats every
        //    60 s for exact `flap_clear_ms` (`900_000` ms) clear flapping and resolve cleanly, preserving ack!
        let t_flip_fail = t_flapping + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_flip_fail, one_disk(4_000), true).await;
        let t_stable_start = t_flip_fail + 60_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_stable_start, one_disk(30_000), true).await;
        // Keep feeding fresh healthy samples every 60 s up to `t_stable_start + 840_000` (14 min), then test
        // `flap_clear_ms - 1` (`899_999` ms) stays flapping before exact `900_000` ms clears!
        for step in 1..=14u64 {
            send_disk_heartbeat_and_wait(
                world,
                &device,
                &key,
                features,
                t_stable_start + step * 60_000,
                one_disk(30_000),
                true,
            )
            .await;
        }
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_stable_start + 899_999, one_disk(30_000), true)
            .await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("899_999 flap");
            assert!(det.alert.flapping, "899_999 ms (< 900_000 ms) must stay flapping");
            assert_eq!(det.alert.state, AlertState::Acknowledged);
        }
        let t_flap_cleared = t_stable_start + 900_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_flap_cleared, one_disk(30_000), true).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e1}"), Some(&sa_s), None).await;
            let det: AlertDetailResponse = serde_json::from_slice(&r.body).expect("flap cleared");
            assert_eq!(det.alert.state, AlertState::Resolved);
            assert!(!det.alert.flapping);
            assert_eq!(det.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            assert_eq!(det.alert.acknowledged_by, Some(tech.id.clone()));
            assert_eq!(det.acknowledged_note.as_deref(), Some("Investigating disk churn"));
            assert_eq!(det.events[0].seq, 7);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Recovered);
            assert!(det.events[0].notify_eligible);
            assert_eq!(det.events[1].seq, 6);
            assert_eq!(det.events[1].event_kind, AlertEventKind::FlapCleared);
            assert!(!det.events[1].notify_eligible);
        }

        // 9. Fail past `reopen_window_ms + 1` (`1_800_001` ms) -> opens NEW incident epoch 2 (`expected_e2`),
        //    then RESTART SERVER and replay the exact same heartbeat timestamp + an older timestamp ->
        //    idempotent no-op with bit-for-bit identical `alert_id` and `last_event_id` (`AL-4`)!
        let t_e2_start = t_flap_cleared + 1_800_001;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_e2_start, one_disk(3_000), true).await;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_e2_start + 60_000, one_disk(3_000), true).await;
        let t_e2_open = t_e2_start + 120_000;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_e2_open, one_disk(3_000), true).await;
        let e2_ev1 = alert_event_id(&tenant, &expected_e2, 1);

        let owned = owned.restart_with_builtins(roomy_bounds(), DefenderBuiltins::v1()).await;
        let world = &owned;
        world.wall().stop();
        // Refresh session after > 30 min of simulated wall clock advance.
        world.wall().set_ms(t_e2_open);
        let sa_after = world.session(&admin).await;

        // Replay exact `t_e2_open` heartbeat (`hb:<t_e2_open>`) and an older heartbeat (`t_e2_open - 1_000`).
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_e2_open, one_disk(3_000), true).await;
        send_disk_heartbeat_and_wait(world, &device, &key, features, t_e2_open - 1_000, one_disk(3_000), true).await;
        assert!(
            world.state().0.heartbeat_monitors.stats().ignored >= 2,
            "replayed and out-of-order disk heartbeats must be ignored idempotently"
        );

        // Advance wall back to `sa_after` time for HTTP inspection.
        world.wall().set_ms(t_e2_open + 30_000);
        let det_e2_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{expected_e2}"), Some(&sa_after), None).await;
        assert_eq!(det_e2_r.status, 200, "epoch 2 alert after restart: {}", det_e2_r.text());
        let det_e2: AlertDetailResponse = serde_json::from_slice(&det_e2_r.body).expect("det_e2");
        assert_eq!(det_e2.alert.id, expected_e2);
        assert_eq!(det_e2.alert.severity, AlertSeverity::Critical);
        assert_eq!(det_e2.alert.occurrences, 1, "replayed heartbeats must not bump occurrences");
        assert_eq!(det_e2.alert.last_event_seq, 1);
        assert_eq!(det_e2.alert.last_event_id, Some(e2_ev1.clone()));
        assert_eq!(det_e2.events.len(), 1);
        assert_eq!(det_e2.events[0].id, e2_ev1);

        // Only the 1 explicit operator acknowledgement wrote an alert audit entry (zero for monitor evaluations).
        let t_aud = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(t_aud.iter().filter(|e| e.entry.action == "alert.acknowledge").count(), 1);

        owned.stop().await;
    });
}

/// P2.6c Session 5 (`AL-2`, `AL-3`, `AL-8`, `AL-9`, `AL-10`, `PR-59`, `PR-61`, `PR-63`, `MT-7`, `MT-124`,
/// `MT-131`, `TM-56`, `Q-50`, `Q-108`):
/// - Multi-volume independence on one device, duplicate-mount worst-ratio collapse, `free_kib > total_kib`
///   clamping, empty/zero-byte/NUL-mount ignoring, untrusted mount string hygiene (`AL-2`/`AL-3`).
/// - Missing/disappearing volumes: an open volume (`E:\`) omitted from later heartbeats is marked
///   `observation_stale = true` by `StaleMonitorSweeper` (NEVER falsely resolved per `Q-50`), a debouncing
///   disappearing volume (`H:\`) resets to healthy with 0 alerts, and `E:\` clears stale + recovers when it returns.
/// - Operator acknowledgement through HTTP API (role gating, foreign tenant 404, independent sibling volumes),
///   live device site move updating `site_id`, `PR-59` too-frequent heartbeat rejection, archived-tenant and
///   revoked-device exclusion, device liveness independence + bounded queue overflow under a stalled monitor
///   worker, and candidate-mode isolation.
#[test]
fn al_2_al_3_al_8_al_10_p2_6c_disk_space_multi_volume_disappearing_normalization_ack_archived_revoked_and_liveness() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            channel_heartbeat_interval_s: 60,
            presence_batch_interval: Duration::from_millis(40),
            presence_flush_interval: Duration::from_millis(40),
            heartbeat_monitor_queue_max: 3,
            heartbeat_monitor_batch_max: 2,
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.wall().stop();

        // Anchor initial timestamps 10 minutes before real PG `now()` so disappearing volumes' `stale_due_at`
        // falls strictly <= PG `now()` once we step forward to `real_now` without sleeping (`AL-8`).
        let real_now = world.now_ms();
        let t_init = real_now.saturating_sub(600_000);
        world.wall().set_ms(t_init);

        let admin = world.operator("disk2-sa", true).await;
        let tech_a = world.operator("disk2-tech", false).await;
        let auditor_a = world.operator("disk2-aud", false).await;
        let outsider_b = world.operator("disk2-out", false).await;

        let sa_s = world.session(&admin).await;
        let tenant_a = world.tenant(&sa_s, "Disk Multi Tenant A").await;
        let tenant_b = world.tenant(&sa_s, "Disk Multi Tenant B").await;
        let tenant_arch = world.tenant(&sa_s, "Disk Archived Tenant").await;

        world.give(&tenant_a, &admin, &tech_a, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor_a, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider_b, Role::TenantAdmin).await;

        let tech_s = world.session(&tech_a).await;
        let aud_s = world.session(&auditor_a).await;
        let out_s = world.session(&outsider_b).await;

        let (dev_a, key_a) = enroll_device(world, &sa_s, &tenant_a, "Site Alpha", 0x61).await;
        let (dev_rev, key_rev) = enroll_device(world, &sa_s, &tenant_a, "Site Gamma", 0x62).await;
        let (dev_arch, key_arch) = enroll_device(world, &sa_s, &tenant_arch, "Arch Site", 0x63).await;
        let site_beta = create_site(world, &sa_s, &tenant_a, "Site Beta").await;

        let untrusted_mount = "M:\\<script>alert(1)</script>\"'&";
        let id_for = |mount: &str| {
            let dk = format!("disk_space:{dev_a}:{}", alert_dedup_hash(mount));
            alert_incident_id(&tenant_a, &dk, 1)
        };
        let alert_c = id_for("C:\\");
        let alert_e = id_for("E:\\");
        let alert_f = id_for("F:\\");
        let alert_m = id_for(untrusted_mount);
        let dedup_h = format!("disk_space:{dev_a}:{}", alert_dedup_hash("H:\\"));

        // 1. Send 3 multi-volume heartbeats at `t0`, `t0 + 60_000`, `t0 + 120_000` (all >= 200 s before PG `now()`).
        let t0 = world.now_ms();
        let make_multi_disks = |include_e: bool, include_h: bool| {
            let mut disks = vec![
                Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 4_000 }, // critical
                Disk { mount: "D:\\".to_owned(), total_kib: 100_000, free_kib: 50_000 }, // healthy
                // Duplicate mount F:\: healthy 80% + critical 3% -> worst ratio (3%) must win!
                Disk { mount: "F:\\".to_owned(), total_kib: 100_000, free_kib: 80_000 },
                Disk { mount: "F:\\".to_owned(), total_kib: 100_000, free_kib: 3_000 },
                // Clamped free_kib > total_kib -> healthy!
                Disk { mount: "G:\\".to_owned(), total_kib: 100_000, free_kib: 250_000 },
                // Ignored invalid/hostile entries (`AL-2`, `AL-10`): empty, zero-byte, and NUL-bearing mount.
                Disk { mount: String::new(), total_kib: 100_000, free_kib: 0 },
                Disk { mount: "Z:\\".to_owned(), total_kib: 0, free_kib: 0 },
                Disk { mount: "X:\\\0nul-mount".to_owned(), total_kib: 100_000, free_kib: 0 },
                // Untrusted HTML/script mount string -> safe ASCII dedup_key, plain detail.mount, fixed title.
                Disk { mount: untrusted_mount.to_owned(), total_kib: 100_000, free_kib: 4_000 },
            ];
            if include_e {
                disks.push(Disk { mount: "E:\\".to_owned(), total_kib: 100_000, free_kib: 8_000 }); // warning
            }
            if include_h {
                disks.push(Disk { mount: "H:\\".to_owned(), total_kib: 100_000, free_kib: 5_000 }); // debouncing only
            }
            disks
        };

        send_disk_heartbeat_and_wait(
            world,
            &dev_a,
            &key_a,
            &[START_GRANT_FEATURE],
            t0,
            make_multi_disks(true, false),
            true,
        )
        .await;
        send_disk_heartbeat_and_wait(
            world,
            &dev_a,
            &key_a,
            &[START_GRANT_FEATURE],
            t0 + 60_000,
            make_multi_disks(true, false),
            true,
        )
        .await;
        send_disk_heartbeat_and_wait(
            world,
            &dev_a,
            &key_a,
            &[START_GRANT_FEATURE],
            t0 + 120_000,
            make_multi_disks(true, true),
            true,
        )
        .await;

        // Exactly 4 independent alerts opened (`C:\`, `E:\`, `F:\`, `M:\<script>...`); 0 for D, G, "", Z, X\0, H.
        let list_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts?kind=disk_space"), Some(&tech_s), None).await;
        assert_eq!(list_r.status, 200);
        let list: AlertListResponse = serde_json::from_slice(&list_r.body).expect("multi-volume list");
        assert_eq!(list.alerts.len(), 4, "expected exactly 4 independent volume alerts");
        let ids: BTreeSet<Id> = list.alerts.iter().map(|a| a.id.clone()).collect();
        assert_eq!(ids, BTreeSet::from([alert_c.clone(), alert_e.clone(), alert_f.clone(), alert_m.clone()]));

        // Verify duplicate-mount collapse (`F:\` = 30‰ Critical) and untrusted mount hygiene (`M:\...`).
        let det_f: AlertDetailResponse = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_f}"), Some(&tech_s), None).await.body,
        )
        .expect("det_f");
        assert_eq!(det_f.alert.severity, AlertSeverity::Critical);
        assert_eq!(det_f.detail.get("free_permille").and_then(serde_json::Value::as_u64), Some(30));

        let det_m: AlertDetailResponse = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_m}"), Some(&tech_s), None).await.body,
        )
        .expect("det_m");
        assert_eq!(det_m.alert.title, "Critically low disk space", "title must never embed untrusted endpoint text");
        assert_eq!(det_m.detail.get("mount").and_then(serde_json::Value::as_str), Some(untrusted_mount));

        // 2. Role-gated operator acknowledgement on `C:\` only (sibling volumes stay `open`):
        let aud_ack = world
            .call("POST", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_c}/acknowledge"), Some(&aud_s), Some("{}"))
            .await;
        assert_eq!(aud_ack.status, 403, "auditor cannot acknowledge alert");
        let out_ack = world
            .call("POST", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_c}/acknowledge"), Some(&out_s), Some("{}"))
            .await;
        assert_eq!(out_ack.status, 404, "foreign tenant gets 404");
        let tech_ack = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_c}/acknowledge"),
                Some(&tech_s),
                Some(r#"{"note":"Cleaning C drive"}"#),
            )
            .await;
        assert_eq!(tech_ack.status, 200, "technician acknowledges C drive: {}", tech_ack.text());

        // 3. Disappearing volumes (`E:\` open, `H:\` debouncing):
        //    Step wall clock to `real_now` and send a fresh heartbeat omitting `E:\` and `H:\`!
        send_disk_heartbeat_and_wait(
            world,
            &dev_a,
            &key_a,
            &[START_GRANT_FEATURE],
            real_now,
            make_multi_disks(false, false),
            true,
        )
        .await;

        // Trigger live `StaleMonitorSweeper` (`x_due_stale_monitors`):
        let sweeps_before = world.state().0.stale_monitors.sweeps_completed();
        world.state().0.stale_monitors.request_sweep();
        until("stale sweep processed disappearing volumes", || {
            world.state().0.stale_monitors.sweeps_completed() > sweeps_before
        })
        .await;

        // `E:\` is marked `observation_stale = true` with `stale_marked`, NEVER falsely resolved (`Q-50`).
        let det_e_stale: AlertDetailResponse = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_e}"), Some(&tech_s), None).await.body,
        )
        .expect("det_e_stale");
        assert_eq!(det_e_stale.alert.state, AlertState::Open);
        assert!(det_e_stale.alert.observation_stale, "disappearing open volume must be marked stale");
        assert_eq!(det_e_stale.events[0].event_kind, AlertEventKind::StaleMarked);

        // `H:\` (debouncing) reset cleanly to healthy with 0 alerts opened.
        {
            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let h_rec = tx.lock_monitor_state_by_key(&dedup_h).await.expect("lock h").expect("h existed");
            assert_eq!(h_rec.phase, MonitorPhase::Healthy);
            assert_eq!(h_rec.consecutive_fail, 0);
            assert_eq!(h_rec.alert_id, None);
            assert_eq!(h_rec.stale_due_at_ms, None);
            let _ = tx.rollback().await;
        }

        // `C:\` (acknowledged) and `F:\` (open) stayed fresh (`observation_stale = false`).
        let det_c_fresh: AlertDetailResponse = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_c}"), Some(&tech_s), None).await.body,
        )
        .expect("det_c_fresh");
        assert_eq!(det_c_fresh.alert.state, AlertState::Acknowledged);
        assert!(!det_c_fresh.alert.observation_stale);

        // When `E:\` reappears healthy (2 samples, 60 s), it clears `observation_stale` and resolves cleanly!
        let e_healthy = vec![Disk { mount: "E:\\".to_owned(), total_kib: 100_000, free_kib: 40_000 }];
        send_disk_heartbeat_and_wait(
            world,
            &dev_a,
            &key_a,
            &[START_GRANT_FEATURE],
            real_now + 1_000,
            e_healthy.clone(),
            true,
        )
        .await;
        let det_e_cleared: AlertDetailResponse = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_e}"), Some(&tech_s), None).await.body,
        )
        .expect("det_e_cleared");
        assert!(!det_e_cleared.alert.observation_stale);
        assert_eq!(det_e_cleared.events[0].event_kind, AlertEventKind::StaleCleared);

        send_disk_heartbeat_and_wait(world, &dev_a, &key_a, &[START_GRANT_FEATURE], real_now + 61_000, e_healthy, true)
            .await;
        let det_e_rec: AlertDetailResponse = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_e}"), Some(&tech_s), None).await.body,
        )
        .expect("det_e_rec");
        assert_eq!(det_e_rec.alert.state, AlertState::Resolved);
        assert_eq!(det_e_rec.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        // 4. Device site move updates `site_id` on newly opened `disk_space` alerts (`MT-131.3`):
        let sa_fresh = world.session(&admin).await;
        let move_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}/placement"),
                Some(&sa_fresh),
                Some(
                    &sjson!({
                        "site_id": site_beta.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(move_r.status, 200, "move dev_a to Site Beta: {}", move_r.text());
        let t_moved = world.now_ms() + 1_000;
        let n_disk = vec![Disk { mount: "N:\\".to_owned(), total_kib: 100_000, free_kib: 2_000 }];
        send_disk_heartbeat_and_wait(world, &dev_a, &key_a, &[START_GRANT_FEATURE], t_moved, n_disk.clone(), true)
            .await;
        send_disk_heartbeat_and_wait(
            world,
            &dev_a,
            &key_a,
            &[START_GRANT_FEATURE],
            t_moved + 60_000,
            n_disk.clone(),
            true,
        )
        .await;
        send_disk_heartbeat_and_wait(world, &dev_a, &key_a, &[START_GRANT_FEATURE], t_moved + 120_000, n_disk, true)
            .await;
        let alert_n = id_for("N:\\");
        let det_n: AlertDetailResponse = serde_json::from_slice(
            &world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_n}"), Some(&sa_fresh), None)
                .await
                .body,
        )
        .expect("det_n");
        assert_eq!(det_n.alert.site_id, Some(site_beta.id.clone()), "new alert must carry live site_id after move");

        // 5. `PR-59` too-frequent heartbeat rejected on same connection -> 0 monitor items enqueued!
        {
            let now_pr59 = world.now_ms() + 1_000;
            world.wall().set_ms(now_pr59);
            let enq_before = world.state().0.heartbeat_monitors.stats().enqueued;
            let mut ws =
                TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.71", SUBPROTOCOL_V1).await;
            let _w = ws.authenticate(&dev_a, &key_a, now_pr59).await;
            ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
            until("pr59 hello", || world.state().0.channels.connection_info(&dev_a).is_some_and(|i| i.hello_received))
                .await;
            let hb =
                disk_heartbeat(now_pr59, vec![Disk { mount: "D:\\".to_owned(), total_kib: 100_000, free_kib: 50_000 }]);
            ws.send_agent_frame(2, None, AgentFrame::Heartbeat(hb.clone())).await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            assert_eq!(world.state().0.heartbeat_monitors.stats().enqueued, enq_before + 1);

            // Second heartbeat immediately (< 30 s PR-59 half-interval) -> error `invalid`, 0 enqueued!
            ws.send_agent_frame(3, None, AgentFrame::Heartbeat(hb)).await;
            let err = ws.recv_server_frame().await;
            assert!(matches!(err.frame, ServerFrame::Error(e) if e.code == ErrorFrame::INVALID));
            assert_eq!(world.state().0.heartbeat_monitors.stats().enqueued, enq_before + 1);
            drop(ws);
            until("pr59 disconnected", || world.state().0.channels.connection_info(&dev_a).is_none()).await;
            until("pr59 drained", || world.state().0.heartbeat_monitors.pending_len() == 0).await;
        }

        // 6. Archived-tenant and revoked-device exclusion (`MT-7`, `PR-110`, `MT-131`):
        //    Hold the monitor flush gate, enqueue failing heartbeats for `dev_arch` and `dev_rev`,
        //    archive `tenant_arch` and revoke `dev_rev`, then release the gate -> SkippedInactive, 0 alerts!
        {
            let t_inact = world.now_ms() + 1_000;
            world.wall().set_ms(t_inact);
            let held = world.state().0.heartbeat_monitors.hold_flush_gate_for_test().await;
            let skipped_before = world.state().0.heartbeat_monitors.stats().skipped_inactive;
            let fail_disk = vec![Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 1_000 }];

            // Send live WebSocket heartbeats from both devices while flush gate is held.
            for (d, k, ip) in [(&dev_arch, &key_arch, "198.51.100.72"), (&dev_rev, &key_rev, "198.51.100.73")] {
                let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), ip, SUBPROTOCOL_V1).await;
                let _w = ws.authenticate(d, k, t_inact).await;
                ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
                until("inactive device hello", || {
                    world.state().0.channels.connection_info(d).is_some_and(|i| i.hello_received)
                })
                .await;
                ws.send_agent_frame(2, None, AgentFrame::Heartbeat(disk_heartbeat(t_inact, fail_disk.clone()))).await;
                assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
                drop(ws);
                until("inactive device disconnected", || world.state().0.channels.connection_info(d).is_none()).await;
            }
            assert_eq!(world.state().0.heartbeat_monitors.pending_len(), 2);

            let sa_step = world.session(&admin).await;
            let arch_r =
                world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step), Some("{}")).await;
            assert_eq!(arch_r.status, 200, "archive tenant_arch: {}", arch_r.text());
            let rev_r = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/devices/{dev_rev}/revoke"),
                    Some(&sa_step),
                    Some("{}"),
                )
                .await;
            assert_eq!(rev_r.status, 200, "revoke dev_rev: {}", rev_r.text());

            drop(held);
            until("inactive queued heartbeats drained", || {
                world.state().0.heartbeat_monitors.pending_len() == 0
                    && world.state().0.heartbeat_monitors.stats().skipped_inactive >= skipped_before + 2
            })
            .await;

            // Confirm zero `disk_space` alerts created in `tenant_arch` or for `dev_rev`.
            let arch_alerts: AlertListResponse = serde_json::from_slice(
                &world
                    .call("GET", &format!("/api/v1/tenants/{tenant_arch}/alerts?kind=disk_space"), Some(&sa_step), None)
                    .await
                    .body,
            )
            .expect("arch alerts");
            assert!(arch_alerts.alerts.is_empty(), "archived tenant must get 0 disk_space alerts");

            let rev_alerts: AlertListResponse = serde_json::from_slice(
                &world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{tenant_a}/alerts?kind=disk_space&device_id={dev_rev}"),
                        Some(&sa_step),
                        None,
                    )
                    .await
                    .body,
            )
            .expect("rev alerts");
            assert!(rev_alerts.alerts.is_empty(), "revoked device must get 0 zombie disk_space alerts");
        }

        // 7. Device liveness independence & bounded queue overflow under a stalled monitor worker
        //    (`PR-61`, `PR-63`, `MT-124`, `Q-108`):
        {
            let t_stall = world.now_ms() + 1_000;
            world.wall().set_ms(t_stall);
            let held = world.state().0.heartbeat_monitors.hold_flush_gate_for_test().await;

            let mut ws =
                TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.74", SUBPROTOCOL_V1).await;
            let _w = ws.authenticate(&dev_a, &key_a, t_stall).await;
            ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
            until("liveness hello", || {
                world.state().0.channels.connection_info(&dev_a).is_some_and(|i| i.hello_received)
            })
            .await;

            let ack_start = Instant::now();
            ws.send_agent_frame(
                2,
                None,
                AgentFrame::Heartbeat(disk_heartbeat(
                    t_stall,
                    vec![Disk { mount: "Q:\\secret-stall-vol".to_owned(), total_kib: 100_000, free_kib: 50_000 }],
                )),
            )
            .await;
            let ack = ws.recv_server_frame().await;
            assert!(matches!(ack.frame, ServerFrame::HeartbeatAck(a) if a.server_time_ms == t_stall));
            assert!(
                ack_start.elapsed() < Duration::from_secs(2),
                "heartbeat.ack must never block on stalled monitor worker (took {:?})",
                ack_start.elapsed()
            );

            // Overflow `heartbeat_monitor_queue_max = 3` while stalled.
            for idx in 1..=4u64 {
                world.state().0.heartbeat_monitors.enqueue_disk_heartbeat(
                    tenant_a.clone(),
                    dev_a.clone(),
                    t_stall + idx,
                    &[Disk { mount: "Q:\\secret-stall-vol".to_owned(), total_kib: 100_000, free_kib: 50_000 }],
                    world.state().0.clock.monotonic_ms(),
                    &world.state().0.log,
                );
            }
            assert_eq!(world.state().0.heartbeat_monitors.pending_len(), 3);
            assert!(world.state().0.heartbeat_monitors.stats().dropped_overflow >= 2);

            // `PresenceTracker` flushes independently -> HTTP API reports `dev_a` ALIVE while monitor queue stalls!
            let alive_deadline = Instant::now() + Duration::from_secs(3);
            let mut seen_alive = false;
            while Instant::now() < alive_deadline {
                let r = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices"), Some(&sa_fresh), None).await;
                if r.status == 200 {
                    let page: ownrmm_proto::api::Page<DeviceSummary> =
                        serde_json::from_slice(&r.body).expect("devices page");
                    if page
                        .items
                        .iter()
                        .any(|d| d.id == dev_a && d.connected && d.last_seen_ms.is_some_and(|m| m >= t_stall))
                    {
                        seen_alive = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(seen_alive, "device must stay alive in API while monitor worker is stalled and overflowing");

            // Release stalled monitor gate -> queued items drain cleanly!
            drop(held);
            until("stalled monitor queue drained", || world.state().0.heartbeat_monitors.pending_len() == 0).await;
            drop(ws);
        }

        // Verify zero untrusted endpoint mount text ever leaked into server logs (`AL-2`).
        let server_logs = world.server.log.lines();
        assert!(
            !server_logs
                .iter()
                .any(|l| l.contains("<script>") || l.contains("secret-stall-vol") || l.contains("nul-mount")),
            "server logs must never contain endpoint mount strings"
        );
        assert!(
            server_logs.iter().any(|l| l.contains("\"event\":\"heartbeat_monitor_observations_dropped\"")),
            "queue overflow must log heartbeat_monitor_observations_dropped"
        );

        // 8. Candidate mode (`ServerMode::Candidate`, `TM-56`) NEVER runs `run_heartbeat_monitors`.
        let cand_cfg = config(&world.database.web_url(), 1);
        let (cand_log, _) = Log::captured();
        let cand = start_candidate(&cand_cfg, quick_bounds(), cand_log).await.expect("candidate starts");
        cand.state.0.heartbeat_monitors.enqueue_disk_heartbeat(
            tenant_a.clone(),
            dev_a.clone(),
            world.now_ms(),
            &[Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 1_000 }],
            1,
            &cand.state.0.log,
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(cand.state.0.heartbeat_monitors.stats().processed, 0, "candidate must not process monitor queue");
        assert_eq!(cand.state.0.heartbeat_monitors.pending_len(), 1);
        assert!(cand.stop().await);

        owned.stop().await;
    });
}

async fn monitor_route(world: &World, cookie: &str, tenant: &Id, name: &str, minimum: &str, enabled: bool) -> Id {
    let body = sjson!({
        "name": name, "min_severity": minimum, "enabled": enabled,
        "config": { "channel": "webhook", "url": format!("https://tickets.example.com/{name}") }
    });
    let body = String::from_utf8(ownrmm_proto::json::encode(&body, 4096).expect("route")).expect("utf8");
    let reply = world.call("POST", &format!("/api/v1/tenants/{tenant}/alert-routes"), Some(cookie), Some(&body)).await;
    assert_eq!(reply.status, 201);
    ownrmm_proto::json::decode::<ownrmm_proto::api::AlertRouteInfo>(&reply.body, 1024 * 1024).expect("route").id
}

async fn monitor_detail(world: &World, cookie: &str, url: &str) -> AlertDetailResponse {
    let reply = world.call("GET", url, Some(cookie), None).await;
    assert_eq!(reply.status, 200);
    ownrmm_proto::json::decode(&reply.body, 1024 * 1024).expect("alert detail")
}

async fn site_schedule(world: &World, scope: &TenantScope, dedup: &str) -> (u64, Option<u64>) {
    let mut tx = scope.begin(&world.db).await.expect("monitor read");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
    let record = tx.lock_monitor_state_by_key(dedup).await.expect("monitor").expect("site");
    tx.commit().await.expect("release monitor");
    (record.alert_delivery_watermark_seq, record.alert_notify_due_at_ms)
}

// AL-17.2, AL-29.2, AL-30.2. A real sweep evaluates persisted presence and the original
// event is sent to each matching route once, even when site_group_updated changed its severity.
async fn site_notice(first: usize, at_due: usize, kind: AlertEventKind, routes: &[&str]) {
    use crate::delivery::run_delivery_sweep_once;
    use ownrmm_proto::alert::{AlertDeliveryStatus, alert_delivery_id};
    use ownrmm_proto::api::AlertDeliveryListResponse;

    let Some(world) = World::start(roomy_bounds()).await else { return };
    let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
    let (_stop, rx) = tokio::sync::watch::channel(false);
    // Keep both the deadline and the five-second clock-skew lease behind PostgreSQL.
    let t0 = u64::try_from(world.database.clock_ms().await).expect("database clock") - 100_000;
    world.wall().set_ms(t0 - 60_000);
    let admin = world.operator("site-route", true).await;
    let cookie = world.session(&admin).await;
    let tenant = world.tenant(&cookie, "Site notifications").await;
    let other = world.tenant(&cookie, "Other tenant").await;
    monitor_route(&world, &cookie, &other, "foreign", "warning", true).await;
    monitor_route(&world, &cookie, &tenant, "disabled", "warning", false).await;
    monitor_route(&world, &cookie, &tenant, "critical", "critical", true).await;
    let mut route_ids = BTreeMap::new();
    for &name in routes {
        route_ids.insert(name, monitor_route(&world, &cookie, &tenant, name, name, true).await);
    }
    let site = create_site(&world, &cookie, &tenant, "Main").await;
    let devices = enroll_devices_in_site(&world, &cookie, &tenant, &site.id, 11, 0x40).await;
    let dedup = format!("device_offline:site:{}", site.id);
    let incident = alert_incident_id(&tenant, &dedup, 1);
    let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
    let url = format!("/api/v1/tenants/{tenant}/alerts/{incident}");
    let presence = |i: usize, seen_ms| Presence {
        tenant: tenant.clone(),
        device: devices[i].0.clone(),
        seen_ms,
        connected: false,
    };
    let reconnect = |i| Presence { connected: true, ..presence(i, world.now_ms()) };
    let seq = if kind == AlertEventKind::Reopened {
        // A short earlier loss at the same site resolves before its deadline.
        world.wall().set_ms(t0 - 20_000);
        flush_presence_rows(&world, &[presence(10, t0 - 200_000)]).await;
        trigger_site_offline_sweep(&world).await;
        assert_eq!(monitor_detail(&world, &cookie, &url).await.alert.state, AlertState::Open);
        world.wall().set_ms(t0 - 10_000);
        flush_presence_rows(&world, &[reconnect(10)]).await;
        trigger_site_offline_sweep(&world).await;
        assert_eq!(monitor_detail(&world, &cookie, &url).await.alert.state, AlertState::Resolved);
        3
    } else {
        1
    };

    world.wall().set_ms(t0);
    // Devices joining the group age naturally past 180 seconds, twenty seconds after the first.
    let initial: Vec<_> = (0..10)
        .map(|i| {
            if i < first {
                presence(i, t0 - 180_000)
            } else if i < at_due {
                presence(i, t0 - 160_000)
            } else {
                reconnect(i)
            }
        })
        .collect();
    flush_presence_rows(&world, &initial).await;
    trigger_site_offline_sweep(&world).await;
    let opening = monitor_detail(&world, &cookie, &url).await.events.remove(0);
    assert_eq!(opening.event_kind, kind);
    assert_eq!(opening.id, alert_event_id(&tenant, &incident, seq));
    assert_eq!(opening.occurred_ms, t0);
    assert_eq!(opening.severity, if first == 1 { AlertSeverity::Warning } else { AlertSeverity::High });
    assert!(opening.notify_eligible);
    world.wall().advance_ms(20_000);
    if first > at_due {
        flush_presence_rows(&world, &(at_due..first).map(reconnect).collect::<Vec<_>>()).await;
    }
    trigger_site_offline_sweep(&world).await;
    let current = monitor_detail(&world, &cookie, &url).await;
    let severity = if at_due == 1 { AlertSeverity::Warning } else { AlertSeverity::High };
    assert_eq!(current.alert.severity, severity);
    assert_eq!(
        current.alert.title,
        if at_due == 1 { "1 device lost connectivity at site" } else { "10 devices lost connectivity at site" }
    );
    assert_eq!(current.detail["monitored_device_count"], if seq == 1 { 10 } else { 11 });
    if first != at_due {
        assert_eq!(current.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
        assert!(!current.events[0].notify_eligible);
    }
    let ids: BTreeSet<_> = devices[..at_due].iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(
        current
            .offline_members
            .iter()
            .filter(|m| m.recovered_ms.is_none())
            .map(|m| m.device_id.clone())
            .collect::<BTreeSet<_>>(),
        ids
    );
    let held = site_schedule(&world, &scope, &dedup).await;
    assert_eq!(held.1, Some(t0 + 60_000));
    assert!(held.0 < seq);
    world.wall().set_ms(t0 + 59_999);
    let early = run_delivery_sweep_once(world.state(), &rx).await;
    assert_eq!((early.alerts_claimed, early.deliveries_queued, early.attempts_claimed), (1, 0, 0));
    assert!(receiver.take().is_empty());
    assert_eq!(site_schedule(&world, &scope, &dedup).await, held);
    world.wall().advance_ms(1);
    let due = run_delivery_sweep_once(world.state(), &rx).await;
    let notices = receiver.take();
    assert_eq!(site_schedule(&world, &scope, &dedup).await, (current.alert.last_event_seq, None));
    assert_eq!(due.alerts_claimed, 1);
    assert_eq!(due.deliveries_queued, due.delivered);
    assert_eq!(
        (due.attempts_claimed, due.queue_overflows, due.permanent_failures, due.retried),
        (due.delivered, 0, 0, 0)
    );
    assert_eq!(due.delivered, u64::try_from(notices.len()).expect("count"));
    let reply = world.call("GET", &format!("{url}/deliveries"), Some(&cookie), None).await;
    assert_eq!(reply.status, 200);
    let page: AlertDeliveryListResponse = ownrmm_proto::json::decode(&reply.body, 1024 * 1024).expect("deliveries");
    assert_eq!(page.deliveries.len(), notices.len());
    for (path, body) in &notices {
        let route = &route_ids[&path[1..]];
        assert!(page.deliveries.iter().any(|d| d.id == alert_delivery_id(&tenant, &opening.id, route)
            && d.alert_event_id == opening.id
            && d.alert_route_id == *route
            && d.status == AlertDeliveryStatus::Delivered
            && d.attempt_count == 1));
        assert_eq!(body["test"], false);
        assert_eq!(body["tenant_id"], tenant.as_str());
        assert_eq!(body["incident_id"], incident.as_str());
        assert_eq!(body["event_id"], opening.id.as_str());
        assert_eq!(body["event_kind"], kind.as_str());
        assert_eq!(body["event_seq"], seq);
        assert_eq!(body["occurred_ms"], t0);
        assert_eq!(body["severity"], severity.as_str());
        assert_eq!(body["state"], "open");
        assert_eq!(body["title"], current.alert.title);
        assert_eq!(body["detail"], current.detail);
        assert_eq!(body["detail"]["offline_device_count"], at_due);
        assert_eq!(body["detail"]["sample_device_ids"], sjson!(ids));
        assert_observation_only_wording(body["title"].as_str().expect("title"), &body["detail"]);
    }
    assert_eq!(run_delivery_sweep_once(world.state(), &rx).await, crate::delivery::DeliverySweepReport::default());
    assert!(receiver.take().is_empty());
    let received: Vec<_> = notices.iter().map(|(path, _)| &path[1..]).collect();
    let expected: Vec<_> = route_ids.keys().copied().filter(|&name| name == "warning" || at_due == 10).collect();
    // A wrong opening must still reach teardown and the route assertion below.
    if at_due == 10 && routes.len() == 1 && received == expected {
        receiver.assert_single_ticket(&tenant, &incident, "open", opening.seq);
        world.wall().advance_ms(10_000);
        flush_presence_rows(&world, &(1..10).map(reconnect).collect::<Vec<_>>()).await;
        trigger_site_offline_sweep(&world).await;
        let partial = monitor_detail(&world, &cookie, &url).await;
        assert_eq!(partial.alert.state, AlertState::Open);
        assert_eq!(partial.alert.severity, AlertSeverity::Warning);
        assert_eq!(partial.alert.offline_member_count, 1);
        assert_eq!(partial.detail["sample_device_ids"], sjson!([devices[0].0]));
        assert_eq!(partial.offline_members.len(), 10);
        assert_eq!(partial.offline_members.iter().filter(|m| m.recovered_ms.is_some()).count(), 9);
        assert_eq!(partial.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
        assert!(!partial.events[0].notify_eligible);
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await, crate::delivery::DeliverySweepReport::default());
        assert!(receiver.take().is_empty());
        world.wall().advance_ms(10_000);
        flush_presence_rows(&world, &[reconnect(0)]).await;
        trigger_site_offline_sweep(&world).await;
        let resolved = monitor_detail(&world, &cookie, &url).await;
        assert_eq!(resolved.alert.state, AlertState::Resolved);
        assert_eq!(resolved.alert.offline_member_count, 0);
        let recovery = &resolved.events[0];
        assert_eq!(recovery.event_kind, AlertEventKind::Recovered);
        assert!(recovery.notify_eligible);
        assert_eq!(recovery.severity, AlertSeverity::Warning);
        let report = run_delivery_sweep_once(world.state(), &rx).await;
        let receipts = receiver.take();
        assert_eq!(report.alerts_claimed, 1);
        assert_eq!(report.deliveries_queued, report.delivered);
        assert_eq!(report.delivered, u64::try_from(receipts.len()).expect("count"));
        let reply = world.call("GET", &format!("{url}/deliveries"), Some(&cookie), None).await;
        world.stop().await;

        // AL-17.2, Q-257: the unchanged route that received the opening closes the ticket even below High.
        assert_eq!(reply.status, 200);
        let page: AlertDeliveryListResponse = ownrmm_proto::json::decode(&reply.body, 1024 * 1024).expect("deliveries");
        assert_eq!(
            receipts.len(),
            1,
            "one recovery for the route that received the grouped opening ({} queued, {} delivery rows total)",
            report.deliveries_queued,
            page.deliveries.len()
        );
        assert_eq!(receipts[0].0, format!("/{}", routes[0]));
        assert_eq!(receipts[0].0, notices[0].0);
        let body = &receipts[0].1;
        assert_eq!(body["test"], false);
        assert_eq!(body["tenant_id"], tenant.as_str());
        assert_eq!(body["incident_id"], incident.as_str());
        assert_eq!(body["event_id"], recovery.id.as_str());
        assert_eq!(body["event_seq"], recovery.seq);
        assert_eq!(body["event_kind"], "recovered");
        assert_eq!(body["occurred_ms"], recovery.occurred_ms);
        assert_eq!(body["severity"], "warning");
        assert_eq!(body["state"], "resolved");
        receiver.assert_single_ticket(&tenant, &incident, "closed", recovery.seq);
        assert_eq!(page.deliveries.len(), 2);
        let route = &route_ids[routes[0]];
        assert!(page.deliveries.iter().any(|d| d.id == alert_delivery_id(&tenant, &recovery.id, route)
            && d.alert_event_id == recovery.id
            && d.alert_route_id == *route
            && d.status == AlertDeliveryStatus::Delivered
            && d.attempt_count == 1));
    } else {
        world.stop().await;
    }
    assert_eq!(received, expected, "site routes at the original deadline");
}

#[test]
fn al_17_routing_opening_grows_to_high() {
    ownrmm_db::testing::run(site_notice(1, 10, AlertEventKind::Opened, &["warning", "high"]));
}

#[test]
fn al_17_routing_opening_falls_to_warning() {
    ownrmm_db::testing::run(site_notice(10, 1, AlertEventKind::Opened, &["warning", "high"]));
}

#[test]
fn al_17_routing_reopening_grows_to_high() {
    ownrmm_db::testing::run(site_notice(1, 10, AlertEventKind::Reopened, &["warning", "high"]));
}

#[test]
fn al_17_routing_reopening_falls_to_warning() {
    ownrmm_db::testing::run(site_notice(10, 1, AlertEventKind::Reopened, &["warning", "high"]));
}

#[test]
fn al_17_routing_steady_warning() {
    ownrmm_db::testing::run(site_notice(1, 1, AlertEventKind::Opened, &["warning", "high"]));
}

#[test]
fn al_17_routing_steady_high() {
    ownrmm_db::testing::run(site_notice(10, 10, AlertEventKind::Opened, &["high"]));
}

#[test]
fn al_17_routing_ten_join_one_notification_then_partial_and_full_recovery() {
    ownrmm_db::testing::run(site_notice(1, 10, AlertEventKind::Opened, &["warning"]));
}

#[test]
fn al_17_routing_high_only_grows() {
    ownrmm_db::testing::run(site_notice(1, 10, AlertEventKind::Opened, &["high"]));
}

#[test]
fn al_17_routing_high_only_falls() {
    ownrmm_db::testing::run(site_notice(10, 1, AlertEventKind::Opened, &["high"]));
}

#[test]
fn al_17_routing_disk_opening_keeps_event_severity() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        world.wall().set_ms(u64::try_from(world.database.clock_ms().await).expect("clock") - 80_000);
        let admin = world.operator("disk-route", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Disk notifications").await;
        for name in ["warning", "high"] {
            monitor_route(&world, &cookie, &tenant, name, name, true).await;
        }
        let (device, _) = enroll_device(&world, &cookie, &tenant, "Disk Site", 0x34).await;
        let key = format!("disk_space:{device}:low");
        let incident = alert_incident_id(&tenant, &key, 1);
        for severity in [AlertSeverity::Warning, AlertSeverity::High] {
            let now = world.now_ms();
            let request = MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: None,
                kind: "disk_space".to_owned(),
                dedup_key: key.clone(),
                config: fast_monitor_config(60_000, 300_000),
                observation: MonitorObservation {
                    observed_at_ms: now,
                    observation_key: Some(severity.as_str().to_owned()),
                    verdict: MonitorEval::Failing {
                        severity,
                        title: "Disk low".to_owned(),
                        detail: BTreeMap::from([("level".to_owned(), Value::Str(severity.as_str().to_owned()))]),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            };
            evaluate_and_commit_monitor(world.state(), &tenant, &request, now).await.expect("disk observation");
            world.wall().advance_ms(1_000);
        }
        let url = format!("/api/v1/tenants/{tenant}/alerts/{incident}");
        assert_eq!(monitor_detail(&world, &cookie, &url).await.alert.severity, AlertSeverity::High);
        let report = crate::delivery::run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((report.deliveries_queued, report.delivered), (1, 1));
        let notices = receiver.take();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].0, "/warning");
        assert_eq!(notices[0].1["event_id"], alert_event_id(&tenant, &incident, 1).as_str());
        assert_eq!(notices[0].1["severity"], "warning");
        assert_eq!(notices[0].1["detail"]["level"], "warning");
        world.stop().await;
    });
}

#[test]
fn al_17_routing_retry_after_fanout_keeps_identity_and_uses_current_group() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let t0 = u64::try_from(world.database.clock_ms().await).expect("clock") - 100_000;
        world.wall().set_ms(t0 - 60_000);
        let admin = world.operator("site-retry", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Site retry").await;
        monitor_route(&world, &cookie, &tenant, "warning", "warning", true).await;
        let site = create_site(&world, &cookie, &tenant, "Main").await;
        let devices = enroll_devices_in_site(&world, &cookie, &tenant, &site.id, 3, 0x51).await;
        let incident = alert_incident_id(&tenant, &format!("device_offline:site:{}", site.id), 1);
        let presence = |i: usize, connected| Presence {
            tenant: tenant.clone(),
            device: devices[i].0.clone(),
            seen_ms: if connected { world.now_ms() } else { t0 - 180_000 },
            connected,
        };
        world.wall().set_ms(t0);
        flush_presence_rows(&world, &[presence(0, false), presence(1, false), presence(2, false)]).await;
        trigger_site_offline_sweep(&world).await;
        world.wall().advance_ms(60_000);
        receiver.fail_once("/warning");
        let first = crate::delivery::run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((first.deliveries_queued, first.retried), (1, 1));
        let initial = receiver.take();
        assert_eq!(initial.len(), 1);
        let opening = &initial[0].1;
        assert_eq!(opening["event_id"], alert_event_id(&tenant, &incident, 1).as_str());
        assert_eq!(opening["severity"], "high");
        assert_eq!(opening["detail"]["offline_device_count"], 3);
        world.wall().advance_ms(1_000);
        flush_presence_rows(&world, &[presence(1, true), presence(2, true)]).await;
        trigger_site_offline_sweep(&world).await;
        world.database.make_alert_retry_due().await;
        let retry = crate::delivery::run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((retry.deliveries_queued, retry.delivered), (0, 1));
        let retried = receiver.take();
        assert_eq!(retried.len(), 1);
        let body = &retried[0].1;
        for field in
            ["event_id", "incident_id", "tenant_id", "event_seq", "event_kind", "occurred_ms", "state", "flapping"]
        {
            assert_eq!(body[field], opening[field]);
        }
        assert_eq!(body["severity"], "warning");
        assert_eq!(body["title"], "1 device lost connectivity at site");
        assert_eq!(body["detail"]["offline_device_count"], 1);
        world.stop().await;
    });
}

// AL-17.2, AL-29.2. The 60-second hold has already elapsed for these delivery tests.
async fn grouped_opening_due(world: &World, cookie: &str, tenant: &Id, admin: &Id) -> Id {
    let site = create_site(world, cookie, tenant, "Main").await;
    seed_open_alert(
        world,
        admin,
        tenant,
        SeedAlert {
            site_id: Some(site.id.clone()),
            device_id: None,
            kind: "device_offline",
            dedup_key: &format!("device_offline:site:{}", site.id),
            severity: AlertSeverity::High,
            title: "3 devices lost connectivity at site",
            flapping: false,
            opened_ms: world.now_ms(),
        },
    )
    .await
}

#[test]
fn q_257_al_29_only_unchanged_successful_routes_keep_the_exception() {
    use crate::delivery::{run_delivery_sweep_once, run_fanout_pass};
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        world.wall().set_ms(u64::try_from(world.database.clock_ms().await).expect("clock") - 100_000);
        let admin = world.operator("group-routes", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Grouped routes").await;
        let mut urls = BTreeMap::new();
        for name in ["keep", "edit", "disabled", "restored", "queued", "retry", "reject", "ordinary"] {
            let min = if name == "ordinary" { "warning" } else { "high" };
            let route = monitor_route(&world, &cookie, &tenant, name, min, true).await;
            urls.insert(name, format!("/api/v1/tenants/{tenant}/alert-routes/{route}"));
        }
        let incident = grouped_opening_due(&world, &cookie, &tenant, &admin.id).await;
        receiver.reject_once("/reject", 400);
        let sent = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((sent.deliveries_queued, sent.delivered, sent.permanent_failures), (8, 7, 1));
        assert_eq!(receiver.take().len(), 8);
        let audit = world.tenant_audit(&tenant, &admin).await.len();
        assert_eq!(world.call("DELETE", &urls["keep"], Some(&cookie), None).await.status, 409);
        let change = r#"{"config":{"channel":"webhook","url":"https://tickets.example.com/new"}}"#;
        // All effective changes and reversals use the same timestamp as the successful opening.
        let now = world.now_ms();
        for (name, body) in [
            ("keep", r#"{"enabled":true}"#),
            ("edit", change),
            ("disabled", r#"{"enabled":false}"#),
            ("restored", r#"{"enabled":false}"#),
            ("restored", r#"{"enabled":true}"#),
        ] {
            assert_eq!(world.call("PATCH", &urls[name], Some(&cookie), Some(body)).await.status, 200);
        }
        assert_eq!(world.now_ms(), now);
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), audit + 4);
        monitor_route(&world, &cookie, &tenant, "late-high", "high", true).await;
        monitor_route(&world, &cookie, &tenant, "late-warning", "warning", true).await;
        resolve_seeded_alert(&world, &admin.id, &tenant, &incident, now).await;
        assert_eq!(run_fanout_pass(&world.state().0, &rx).await, (1, 5, 0));
        assert_eq!(world.call("PATCH", &urls["queued"], Some(&cookie), Some(change)).await.status, 200);
        receiver.reject_once("/retry", 429);
        let pass = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((pass.delivered, pass.cancelled, pass.retried), (3, 1, 1));
        let notices = receiver.take();
        assert_eq!(
            notices.iter().map(|p| p.0.as_str()).collect::<Vec<_>>(),
            ["/keep", "/late-warning", "/ordinary", "/retry"]
        );
        assert!(notices.iter().all(|(_, body)| body["event_id"] == alert_event_id(&tenant, &incident, 2).as_str()));
        assert_eq!(world.call("PATCH", &urls["retry"], Some(&cookie), Some(change)).await.status, 200);
        world.database.make_alert_retry_due().await;
        let last = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((last.delivered, last.cancelled), (0, 1));
        assert!(receiver.take().is_empty());
        world.stop().await;
    });
}

#[test]
fn q_257_al_29_late_opening_success_uses_its_actual_route_and_one_queue_slot() {
    use crate::delivery::{run_delivery_sweep_once, run_fanout_pass};
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.delivery_queue_per_tenant = 1;
        let Some(world) = World::start(bounds).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        world.wall().set_ms(u64::try_from(world.database.clock_ms().await).expect("clock") - 100_000);
        let admin = world.operator("late-open", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Late opening").await;
        let route = monitor_route(&world, &cookie, &tenant, "first", "high", true).await;
        let incident = grouped_opening_due(&world, &cookie, &tenant, &admin.id).await;
        receiver.reject_once("/first", 429);
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await.retried, 1);
        assert_eq!(receiver.take()[0].0, "/first");
        let edit = r#"{"config":{"channel":"webhook","url":"https://tickets.example.com/second"}}"#;
        let url = format!("/api/v1/tenants/{tenant}/alert-routes/{route}");
        assert_eq!(world.call("PATCH", &url, Some(&cookie), Some(edit)).await.status, 200);
        resolve_seeded_alert(&world, &admin.id, &tenant, &incident, world.now_ms()).await;
        assert_eq!(run_fanout_pass(&world.state().0, &rx).await, (1, 0, 0));
        world.database.make_alert_retry_due().await;
        let late = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((late.delivered, late.deliveries_queued, late.queue_overflows), (1, 1, 0));
        let receipt = receiver.take();
        assert_eq!(receipt.len(), 1);
        assert_eq!(receipt[0].0, "/second");
        receiver.assert_single_ticket(&tenant, &incident, "open", 1);
        receiver.fail_once("/second");
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await.retried, 1);
        let first = receiver.take();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, "/second");
        assert_eq!(first[0].1["event_id"], alert_event_id(&tenant, &incident, 2).as_str());
        receiver.assert_single_ticket(&tenant, &incident, "closed", 2);
        world.database.make_alert_retry_due().await;
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await.delivered, 1);
        assert_eq!(receiver.take(), first);
        receiver.assert_single_ticket(&tenant, &incident, "closed", 2);
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await, crate::delivery::DeliverySweepReport::default());
        world.stop().await;
    });
}

#[test]
fn al_1_al_8_al_9_mt_131_concurrent_ack_vs_stale_monitor_sweep_update_active() {
    use crate::monitor_worker::run_stale_monitor_sweep_once;
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        world.wall().stop();
        world.state().0.delivery.set_paused(true);

        let admin = world.operator("stale-ack-sa", true).await;
        let tech = world.operator("stale-ack-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Stale Ack Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (device, _) = enroll_device(world, &sa_s, &tenant, "Stale Site", 0x61).await;
        let site_id = stored_device(world, &sa_s, &tenant, &device).await.site_id;
        let tech_s = world.session(&tech).await;

        let pg_now_ms = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        let past_ts = pg_now_ms.saturating_sub(300_000);
        let stale_cfg = fast_monitor_config(60_000, 60_000);
        let dedup = format!("disk_space:{device}:stale_ack_race");
        let open_res = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id),
                kind: "disk_space".to_owned(),
                dedup_key: dedup,
                config: stale_cfg,
                observation: MonitorObservation {
                    observed_at_ms: past_ts,
                    observation_key: Some("stale-ack-open".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low before stale race".to_owned(),
                        detail: BTreeMap::from([("mount".to_owned(), Value::Str("C:".to_owned()))]),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device),
                last_detail_override: None,
            },
            past_ts,
        )
        .await
        .expect("open alert");
        let alert_id = match open_res {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(id), .. } => id,
            other => panic!("expected opened alert, got {other:?}"),
        };

        // Stage 1 can claim the opening before the ACK but reach its alert lock after it.
        let state = world.state().clone();
        let due = cross_tenant::due_alert_delivery(&state.0.db, 1).await.expect("claim opening");
        assert_eq!(due.len(), 1);
        let claim = due.into_iter().next().expect("one claim");
        assert_eq!(claim.tenant, tenant);
        assert_eq!(claim.id, alert_id);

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
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack before stale sweep"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_task = tokio::spawn(async move { client::send(op_addr, &ack_req).await });
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ack entered commit hook");

        // Reproduce both waits on the same row. Fan-out alone must not release the ACK.
        let fanout = tokio::spawn(async move {
            let scope = TenantScope::for_claimed(&claim).expect("fan-out scope");
            let mut tx = scope.begin(&state.0.db).await.expect("fan-out transaction");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let bounds = &state.0.bounds;
            tx.fanout_alert_deliveries(
                &claim.id,
                state.0.wall.now_ms(),
                bounds.delivery_max_attempts,
                bounds.delivery_queue_per_tenant,
            )
            .await
            .expect("fan-out");
            tx.commit().await.expect("fan-out commit");
        });
        until_waiting_at(&world.db, "a.delivery_watermark_seq,").await;
        assert_eq!(ownrmm_db::testing::waiting_at(&world.db, UPDATE_LOCKS_ALERT).await, 0);

        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let state_c = world.state().clone();
        let sweep_task = tokio::spawn(async move { run_stale_monitor_sweep_once(&state_c.0, &stop_rx).await });

        until_waiting_at(&world.db, UPDATE_LOCKS_ALERT).await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_tx.send(());

        let ack_reply = ack_task.await.expect("ack join");
        let sweep_report = sweep_task.await.expect("sweep join").expect("sweep ok");
        fanout.await.expect("fan-out join");
        assert_eq!(ack_reply.status, 200, "ack won: {}", ack_reply.text());
        assert_eq!(sweep_report.errors, 0, "stale_marked UpdateActive must not collide with concurrent ACK");
        assert_eq!(sweep_report.marked_stale, 1);

        let det_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(&sa_s), None).await;
        assert_eq!(det_r.status, 200);
        let det: AlertDetailResponse = serde_json::from_slice(&det_r.body).expect("det");
        assert_eq!(det.alert.state, AlertState::Acknowledged);
        assert!(det.alert.observation_stale);
        assert_eq!(det.alert.last_event_seq, 3);
        let events: Vec<(u64, AlertEventKind, AlertState, Id)> =
            det.events.iter().map(|e| (e.seq, e.event_kind, e.state_after, e.id.clone())).collect();
        assert_eq!(
            events,
            vec![
                (3, AlertEventKind::StaleMarked, AlertState::Acknowledged, alert_event_id(&tenant, &alert_id, 3)),
                (2, AlertEventKind::Acknowledged, AlertState::Acknowledged, alert_event_id(&tenant, &alert_id, 2)),
                (1, AlertEventKind::Opened, AlertState::Open, alert_event_id(&tenant, &alert_id, 1)),
            ]
        );

        owned.stop().await;
    });
}

#[test]
fn al_1_al_4_al_8_al_9_mt_131_concurrent_ack_vs_heartbeat_queue_and_fresh_update_active() {
    use crate::monitor_worker::{HeartbeatMonitorIngester, run_stale_monitor_sweep_once};
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        // Start wall clock well before PG `now()` and move strictly forward so TOTP steps never collide
        // and both stale sweeps see `stale_due_at <= PG now()`.
        let pg_now_ms = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        world.wall().set_ms(pg_now_ms.saturating_sub(420_000));

        let admin = world.operator("hb-ack-sa", true).await;
        let tech = world.operator("hb-ack-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "HB Ack Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (device, _) = enroll_device(world, &sa_s, &tenant, "HB Site", 0x62).await;
        let site_id = stored_device(world, &sa_s, &tenant, &device).await.site_id;

        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        // Seed Part B's 3 disk debounce samples while wall clock is still at `pg_now - ~360s .. -240s`
        // so `stale_due_at = ts_3 + 132_000 <= PG now()` once we advance to `pg_now`.
        let ingester = HeartbeatMonitorIngester::new(8, 8);
        let low_disk = vec![Disk { mount: "C:".to_owned(), total_kib: 100_000_000, free_kib: 2_000_000 }];
        let hb_seed_start = world.now_ms();
        for delta in [0u64, 60_000, 120_000] {
            let ts = hb_seed_start + delta;
            world.wall().set_ms(ts);
            assert!(ingester.enqueue_disk_heartbeat(
                tenant.clone(),
                device.clone(),
                ts,
                &low_disk,
                1,
                &world.state().0.log,
            ));
            let rep = ingester.flush_once(world.state()).await.expect("seed hb flush");
            assert_eq!(rep.dropped_errors, 0);
            assert_eq!(rep.evaluations_applied, 1);
        }

        // Seed Part A's alert at the same past timestamp (`stale_due_at = past_ts + 60_000 <= PG now()`).
        let past_ts = world.now_ms();
        let stale_cfg = fast_monitor_config(60_000, 60_000);
        let dedup_a = format!("disk_space:{device}:fresh_ack_a");
        let open_a = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_a.clone(),
                config: stale_cfg,
                observation: MonitorObservation {
                    observed_at_ms: past_ts,
                    observation_key: Some("fresh-a-open".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low A".to_owned(),
                        detail: BTreeMap::from([("mount".to_owned(), Value::Str("D:".to_owned()))]),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            past_ts,
        )
        .await
        .expect("open A");
        let alert_a = match open_a {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(id), .. } => id,
            other => panic!("expected alert A, got {other:?}"),
        };

        // Advance wall clock forward past `pg_now_ms` so BOTH alerts are stale and fresh sessions are valid.
        world.wall().set_ms(pg_now_ms.saturating_add(10_000));
        let sa_s = world.session(&admin).await;
        let tech_s = world.session(&tech).await;
        let now_ms = world.now_ms();

        // Mark both alerts stale (`seq=2`).
        let sw = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("mark both stale");
        assert_eq!((sw.errors, sw.marked_stale), (0, 2));

        // Part A: `evaluate_and_commit_monitor` (`stale_cleared` `UpdateActive`) racing behind ACK.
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
        let ack_a_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_a}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack before stale_cleared"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_a_task = tokio::spawn(async move { client::send(op_addr, &ack_a_req).await });
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ack A entered commit hook");

        let state_c = world.state().clone();
        let tenant_c = tenant.clone();
        let dev_c = device.clone();
        let site_c = site_id.clone();
        let eval_a_task = tokio::spawn(async move {
            evaluate_and_commit_monitor(
                &state_c,
                &tenant_c,
                &MonitorEvalRequest {
                    device_id: Some(dev_c.clone()),
                    site_id: Some(site_c),
                    kind: "disk_space".to_owned(),
                    dedup_key: dedup_a,
                    config: stale_cfg,
                    observation: MonitorObservation {
                        observed_at_ms: now_ms,
                        observation_key: Some("fresh-a-2".to_owned()),
                        verdict: MonitorEval::Failing {
                            severity: AlertSeverity::High,
                            title: "Disk low A still failing".to_owned(),
                            detail: BTreeMap::from([("mount".to_owned(), Value::Str("D:".to_owned()))]),
                            owners_digest: None,
                        },
                    },
                    actor: MonitorEventActor::Device(dev_c),
                    last_detail_override: None,
                },
                now_ms,
            )
            .await
        });

        until_waiting_at(&world.db, UPDATE_LOCKS_ALERT).await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_tx.send(());

        let ack_a_reply = ack_a_task.await.expect("ack A join");
        let eval_a_res = eval_a_task.await.expect("eval A join").expect("fresh UpdateActive succeeded");
        assert_eq!(ack_a_reply.status, 200, "ack A: {}", ack_a_reply.text());
        let expected_ev4 = alert_event_id(&tenant, &alert_a, 4);
        match eval_a_res {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, event_ids, .. } => {
                assert_eq!(event_ids, vec![expected_ev4.clone()], "must return persisted renumbered event_ids");
            }
            other => panic!("expected Applied with persisted event_ids, got {other:?}"),
        }
        let det_a_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_a}"), Some(&sa_s), None).await;
        let det_a: AlertDetailResponse = serde_json::from_slice(&det_a_r.body).expect("det_a");
        assert_eq!(det_a.alert.state, AlertState::Acknowledged);
        assert!(!det_a.alert.observation_stale);
        assert_eq!(det_a.alert.last_event_seq, 4);
        assert_eq!(det_a.events[0].seq, 4);
        assert_eq!(det_a.events[0].id, expected_ev4);
        assert_eq!(det_a.events[0].event_kind, AlertEventKind::StaleCleared);
        assert_eq!(det_a.events[0].state_after, AlertState::Acknowledged);

        // Part B: `HeartbeatMonitorIngester::flush_once` clearing `observation_stale` behind concurrent ACK
        //         must never hit unique-key Conflict or permanently drop the heartbeat item.
        let open_list_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts?state=open"), Some(&sa_s), None).await;
        assert_eq!(open_list_r.status, 200);
        let open_list: AlertListResponse = serde_json::from_slice(&open_list_r.body).expect("open list");
        assert_eq!(open_list.alerts.len(), 1, "heartbeat disk alert must be the sole remaining open alert");
        let alert_b = open_list.alerts[0].id.clone();

        assert!(ingester.enqueue_disk_heartbeat(
            tenant.clone(),
            device.clone(),
            now_ms,
            &low_disk,
            2,
            &world.state().0.log,
        ));

        let entered_b = Arc::new(Notify::new());
        let (release_b_tx, release_b_rx) = oneshot::channel::<()>();
        let release_b_rx = Arc::new(tokio::sync::Mutex::new(Some(release_b_rx)));
        {
            let entered_c = entered_b.clone();
            let release_c = release_b_rx.clone();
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

        let ack_b_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_b}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack before heartbeat flush"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_b_task = tokio::spawn(async move { client::send(op_addr, &ack_b_req).await });
        tokio::time::timeout(PATIENCE, entered_b.notified()).await.expect("ack B entered commit hook");

        let state_b = world.state().clone();
        let ingester_c = ingester.clone();
        let flush_task = tokio::spawn(async move { ingester_c.flush_once(&state_b).await });

        until_waiting_at(&world.db, UPDATE_LOCKS_ALERT).await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_b_tx.send(());

        let ack_b_reply = ack_b_task.await.expect("ack B join");
        let flush_rep = flush_task.await.expect("flush join").expect("flush ok");
        assert_eq!(ack_b_reply.status, 200, "ack B: {}", ack_b_reply.text());
        assert_eq!(flush_rep.dropped_errors, 0, "HeartbeatMonitorIngester must not drop item on concurrent ACK");
        assert_eq!(flush_rep.heartbeats_processed, 1);
        assert_eq!(flush_rep.evaluations_applied, 1);

        let det_b_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_b}"), Some(&sa_s), None).await;
        let det_b: AlertDetailResponse = serde_json::from_slice(&det_b_r.body).expect("det_b");
        assert_eq!(det_b.alert.state, AlertState::Acknowledged);
        assert!(!det_b.alert.observation_stale);
        assert_eq!(det_b.alert.last_event_seq, 4);
        assert_eq!(det_b.events[0].seq, 4);
        assert_eq!(det_b.events[0].id, alert_event_id(&tenant, &alert_b, 4));
        assert_eq!(det_b.events[0].event_kind, AlertEventKind::StaleCleared);
        assert_eq!(det_b.events[0].state_after, AlertState::Acknowledged);

        owned.stop().await;
    });
}

#[test]
fn al_1_al_9_al_17_mt_131_concurrent_ack_vs_site_offline_update_active() {
    use crate::monitor_worker::run_site_offline_sweep_once;
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        world.wall().set_ms(crate::entropy::Clock::unix_ms().saturating_sub(120_000));

        let admin = world.operator("site-ack-sa", true).await;
        let tech = world.operator("site-ack-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Site Ack Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let site = create_site(world, &sa_s, &tenant, "Branch A").await;
        let tech_s = world.session(&tech).await;

        let devices = enroll_devices_in_site(world, &sa_s, &tenant, &site.id, 2, 0x63).await;
        let t0 = crate::entropy::Clock::unix_ms();
        world.wall().set_ms(t0);
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Device 0 goes offline; Device 1 stays online -> opens site alert at seq=1.
        flush_presence_rows(
            world,
            &[
                Presence {
                    tenant: tenant.clone(),
                    device: devices[0].0.clone(),
                    seen_ms: t0.saturating_sub(200_000),
                    connected: false,
                },
                Presence {
                    tenant: tenant.clone(),
                    device: devices[1].0.clone(),
                    seen_ms: t0.saturating_sub(5_000),
                    connected: true,
                },
            ],
        )
        .await;
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let sw1 = run_site_offline_sweep_once(&world.state().0, &stop_rx).await.expect("site sweep 1");
        assert_eq!((sw1.errors, sw1.opened), (0, 1));
        let alert_id = alert_incident_id(&tenant, &format!("device_offline:site:{}", site.id), 1);

        // Device 1 also goes offline -> next sweep emits `site_group_updated` (`UpdateActive`).
        flush_presence_rows(
            world,
            &[Presence {
                tenant: tenant.clone(),
                device: devices[1].0.clone(),
                seen_ms: t0.saturating_sub(200_000),
                connected: false,
            }],
        )
        .await;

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
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack before second device drops"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_task = tokio::spawn(async move { client::send(op_addr, &ack_req).await });
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ack entered commit hook");

        let state_c = world.state().clone();
        let sweep_task = tokio::spawn(async move { run_site_offline_sweep_once(&state_c.0, &stop_rx).await });

        until_waiting_at(&world.db, SITE_OFFLINE_LOCKS_ALERT).await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_tx.send(());

        let ack_reply = ack_task.await.expect("ack join");
        let sw2 = sweep_task.await.expect("sweep 2 join").expect("sweep 2 ok");
        assert_eq!(ack_reply.status, 200, "ack: {}", ack_reply.text());
        assert_eq!(sw2.errors, 0, "site_group_updated UpdateActive must not collide with concurrent ACK");
        assert_eq!(sw2.updated, 1);

        let det_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(&sa_s), None).await;
        let det: AlertDetailResponse = serde_json::from_slice(&det_r.body).expect("det");
        assert_eq!(det.alert.state, AlertState::Acknowledged);
        assert_eq!(det.alert.offline_member_count, 2);
        assert_eq!(det.alert.last_event_seq, 3);
        let events: Vec<(u64, AlertEventKind, AlertState, Id)> =
            det.events.iter().map(|e| (e.seq, e.event_kind, e.state_after, e.id.clone())).collect();
        assert_eq!(
            events,
            vec![
                (3, AlertEventKind::SiteGroupUpdated, AlertState::Acknowledged, alert_event_id(&tenant, &alert_id, 3)),
                (2, AlertEventKind::Acknowledged, AlertState::Acknowledged, alert_event_id(&tenant, &alert_id, 2)),
                (1, AlertEventKind::Opened, AlertState::Open, alert_event_id(&tenant, &alert_id, 1)),
            ]
        );

        owned.stop().await;
    });
}

#[test]
fn al_1_al_4_al_9_mt_131_concurrent_ack_vs_resolve_returns_persisted_event_ids() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("res-id-sa", true).await;
        let tech = world.operator("res-id-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Resolve ID Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (device, _) = enroll_device(world, &sa_s, &tenant, "Resolve Site", 0x64).await;
        let site_id = stored_device(world, &sa_s, &tenant, &device).await.site_id;
        let tech_s = world.session(&tech).await;

        let cfg = fast_monitor_config(1_800_000, 300_000);
        let dedup = format!("disk_space:{device}:resolve_event_ids");
        let t0 = world.now_ms();
        let open = evaluate_and_commit_monitor(
            world.state(),
            &tenant,
            &MonitorEvalRequest {
                device_id: Some(device.clone()),
                site_id: Some(site_id.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup.clone(),
                config: cfg,
                observation: MonitorObservation {
                    observed_at_ms: t0,
                    observation_key: Some("res-id-open".to_owned()),
                    verdict: MonitorEval::Failing {
                        severity: AlertSeverity::High,
                        title: "Disk low for resolve ID test".to_owned(),
                        detail: BTreeMap::from([("mount".to_owned(), Value::Str("E:".to_owned()))]),
                        owners_digest: None,
                    },
                },
                actor: MonitorEventActor::Device(device.clone()),
                last_detail_override: None,
            },
            t0,
        )
        .await
        .expect("open");
        let alert_id = match open {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, alert_id: Some(id), .. } => id,
            other => panic!("expected open alert, got {other:?}"),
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
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack before resolve"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_task = tokio::spawn(async move { client::send(op_addr, &ack_req).await });
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ack entered commit hook");

        let state_c = world.state().clone();
        let tenant_c = tenant.clone();
        let dev_c = device.clone();
        let site_c = site_id.clone();
        let rec_task = tokio::spawn(async move {
            evaluate_and_commit_monitor(
                &state_c,
                &tenant_c,
                &MonitorEvalRequest {
                    device_id: Some(dev_c.clone()),
                    site_id: Some(site_c),
                    kind: "disk_space".to_owned(),
                    dedup_key: dedup,
                    config: cfg,
                    observation: MonitorObservation {
                        observed_at_ms: t0 + 1_000,
                        observation_key: Some("res-id-ok".to_owned()),
                        verdict: MonitorEval::Healthy,
                    },
                    actor: MonitorEventActor::Device(dev_c),
                    last_detail_override: None,
                },
                t0 + 1_000,
            )
            .await
        });

        until_waiting_at(&world.db, RESOLVE_LOCKS_ALERT).await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_tx.send(());

        let ack_reply = ack_task.await.expect("ack join");
        let rec_res = rec_task.await.expect("rec join").expect("resolve ok");
        assert_eq!(ack_reply.status, 200, "ack: {}", ack_reply.text());
        let expected_ev3 = alert_event_id(&tenant, &alert_id, 3);
        match rec_res {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, event_ids, .. } => {
                assert_eq!(
                    event_ids,
                    vec![expected_ev3.clone()],
                    "Resolve must return persisted renumbered event_ids (seq=3, not stale seq=2)"
                );
            }
            other => panic!("expected Applied with persisted event_ids, got {other:?}"),
        }

        let det_r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(&sa_s), None).await;
        let det: AlertDetailResponse = serde_json::from_slice(&det_r.body).expect("det");
        assert_eq!(det.alert.state, AlertState::Resolved);
        assert_eq!(det.alert.last_event_seq, 3);
        assert_eq!(det.events[0].id, expected_ev3);

        owned.stop().await;
    });
}

#[test]
fn al_6_3_al_17_2_al_29_2_f239_undrained_recovery_delivers_while_reopen_holds_coalesce() {
    use crate::delivery::run_delivery_sweep_once;
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let t_pg = u64::try_from(world.database.clock_ms().await).expect("clock");
        let t1 = t_pg - 160_000;
        world.wall().set_ms(t1 - 60_000);
        let admin = world.operator("f239-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "F239 Clinic").await;
        let _route = monitor_route(&world, &cookie, &tenant, "warning", "warning", true).await;
        let site = create_site(&world, &cookie, &tenant, "Main").await;
        let devices = enroll_devices_in_site(&world, &cookie, &tenant, &site.id, 1, 0x71).await;
        let dev = devices[0].0.clone();
        let dedup = format!("device_offline:site:{}", site.id);
        let incident = alert_incident_id(&tenant, &dedup, 1);
        let url = format!("/api/v1/tenants/{tenant}/alerts/{incident}");

        // Episode 1: open at t1 (`t_pg - 160s`), deliver seq 1 at `t1 + 60s` (`t_pg - 100s`).
        world.wall().set_ms(t1);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t1 - 180_000, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        world.wall().set_ms(t1 + 60_000);
        let r1 = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(r1.delivered, 1);
        let notices1 = receiver.take();
        assert_eq!(notices1.len(), 1);
        assert_eq!(notices1[0].1["event_kind"], "opened");
        assert_eq!(notices1[0].1["event_seq"], 1);

        // Episode 1 recovers at `t1 + 80s` (`t_pg - 80s`, seq 2), WITHOUT draining delivery yet!
        let t1_rec = t1 + 80_000;
        world.wall().set_ms(t1_rec);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t1_rec, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        assert_eq!(monitor_detail(&world, &cookie, &url).await.alert.state, AlertState::Resolved);

        // Episode 2 reopens at `t2 = t1_rec + 10s` (`t_pg - 70s`, seq 3, `notify_after = t2 + 60s = t_pg - 10s`).
        let t2 = t1_rec + 10_000;
        world.wall().set_ms(t2);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t2 - 180_000, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        assert_eq!(monitor_detail(&world, &cookie, &url).await.alert.state, AlertState::Open);

        // Fan-out at `t2 + 10s` (`t_pg - 60s`, < `t2 + 60s`): MUST deliver seq 2 (`recovered`) on time while HOLDING seq 3 (`reopened`)!
        world.wall().set_ms(t2 + 10_000);
        let r2 = run_delivery_sweep_once(world.state(), &rx).await;
        let notices2 = receiver.take();
        assert_eq!(
            (r2.delivered, notices2.len()),
            (1, 1),
            "fanout at T2+10s must deliver only Episode 1 recovered (seq 2) and hold Episode 2 reopened (seq 3), got: {notices2:?}"
        );
        assert_eq!(notices2[0].1["event_kind"], "recovered");
        assert_eq!(notices2[0].1["event_seq"], 2);

        // Fan-out at `t2 + 60s` (`t_pg - 10s`): MUST now deliver seq 3 (`reopened`).
        world.wall().set_ms(t2 + 60_000);
        let r3 = run_delivery_sweep_once(world.state(), &rx).await;
        let notices3 = receiver.take();
        assert_eq!((r3.delivered, notices3.len()), (1, 1));
        assert_eq!(notices3[0].1["event_kind"], "reopened");
        assert_eq!(notices3[0].1["event_seq"], 3);

        world.stop().await;
    });
}

#[test]
fn al_17_2_mt_132_2_h05_02_revoke_shrinks_open_site_incident_to_one_warning_device() {
    use crate::delivery::run_delivery_sweep_once;
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let t0 = u64::try_from(world.database.clock_ms().await).expect("clock") - 100_000;
        world.wall().set_ms(t0 - 60_000);
        let admin = world.operator("h05-02-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "H05-02 Clinic").await;
        let _route = monitor_route(&world, &cookie, &tenant, "warning", "warning", true).await;
        let site = create_site(&world, &cookie, &tenant, "Branch").await;
        let devices = enroll_devices_in_site(&world, &cookie, &tenant, &site.id, 2, 0x82).await;
        let dev_a = devices[0].0.clone();
        let dev_b = devices[1].0.clone();
        let dedup = format!("device_offline:site:{}", site.id);
        let incident = alert_incident_id(&tenant, &dedup, 1);
        let url = format!("/api/v1/tenants/{tenant}/alerts/{incident}");

        // Both A and B drop offline -> 2-device High site alert opens (held 60s).
        world.wall().set_ms(t0);
        flush_presence_rows(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_a.clone(), seen_ms: t0 - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_b.clone(), seen_ms: t0 - 180_000, connected: false },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        let opened = monitor_detail(&world, &cookie, &url).await;
        assert_eq!(opened.alert.severity, AlertSeverity::High);
        assert_eq!(opened.detail["offline_device_count"], 2);

        // Revoke B inside the 60s window -> B's site_offline_members row closes synchronously.
        world.wall().set_ms(t0 + 20_000);
        let rev_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_b}/revoke"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!(rev_r.status, 200, "revoke B: {}", rev_r.text());

        // Trigger site-offline sweep: x_due_offline_sites Condition 3(b) MUST claim the site and downgrade alert to 1-device Warning!
        trigger_site_offline_sweep(&world).await;
        let shrunk = monitor_detail(&world, &cookie, &url).await;
        assert_eq!(shrunk.alert.state, AlertState::Open);
        assert_eq!(
            shrunk.alert.severity,
            AlertSeverity::Warning,
            "open site alert must downgrade to warning after revoking 1 of 2 offline devices"
        );
        assert_eq!(shrunk.alert.title, "1 device lost connectivity at site");
        assert_eq!(shrunk.detail["offline_device_count"], 1);
        assert_eq!(shrunk.detail["sample_device_ids"], sjson!([dev_a.as_str()]));
        assert_eq!(shrunk.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
        assert!(!shrunk.events[0].notify_eligible);

        // At t0 + 60s, outbound delivery must carry Warning + 1-device detail.
        world.wall().set_ms(t0 + 60_000);
        let del = run_delivery_sweep_once(world.state(), &rx).await;
        let notices = receiver.take();
        assert_eq!((del.delivered, notices.len()), (1, 1));
        assert_eq!(notices[0].1["severity"], "warning");
        assert_eq!(notices[0].1["detail"]["offline_device_count"], 1);
        assert_eq!(notices[0].1["detail"]["sample_device_ids"], sjson!([dev_a.as_str()]));

        world.stop().await;
    });
}

#[test]
fn mt_131_4_h05_05_site_move_closes_membership_and_clears_both_site_leases_synchronously() {
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.site_offline_sweep_interval = Duration::from_secs(3_600);
        let Some(world) = World::start(bounds).await else { return };
        let pg_now = u64::try_from(world.database.clock_ms().await).expect("clock");
        let t0 = pg_now - 200_000;
        world.wall().set_ms(t0);
        let admin = world.operator("h05-05-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "H05-05 Clinic").await;
        let site_a = create_site(&world, &cookie, &tenant, "Site Alpha").await;
        let site_b = create_site(&world, &cookie, &tenant, "Site Beta").await;
        // Order destination site BEFORE source site by UUID so `x_due_offline_sites` (`ORDER BY s.id ASC`)
        // reconciles the destination site FIRST — proving `PUT .../placement` closed B's `site_offline_members`
        // row synchronously BEFORE the sweep (otherwise destination insert would hit 23505!).
        let (site2, site1) = if site_a.id.as_str() < site_b.id.as_str() { (site_a, site_b) } else { (site_b, site_a) };
        let devices = enroll_devices_in_site(&world, &cookie, &tenant, &site1.id, 2, 0x93).await;
        let dev_a = devices[0].0.clone();
        let dev_b = devices[1].0.clone();
        let dedup1 = format!("device_offline:site:{}", site1.id);
        let dedup2 = format!("device_offline:site:{}", site2.id);
        let incident1 = alert_incident_id(&tenant, &dedup1, 1);
        let incident2 = alert_incident_id(&tenant, &dedup2, 1);

        // Both A and B drop offline in Site 1.
        flush_presence_rows(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_a.clone(), seen_ms: t0 - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_b.clone(), seen_ms: t0 - 180_000, connected: false },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // Place active leases on BOTH Site 1 and Site 2 before moving B.
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        {
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let mut sites = vec![site1.id.clone(), site2.id.clone()];
            sites.sort_by(|a, b| a.as_str().cmp(b.as_str()));
            for sid in sites {
                assert!(tx.lock_site_for_offline_check(&sid, Some(pg_now + 300_000)).await.expect("lease"));
            }
            tx.commit().await.expect("commit lease");
        }

        // Move B from Site 1 to Site 2.
        let move_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_b}/placement"),
                Some(&cookie),
                Some(
                    &sjson!({
                        "site_id": site2.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(move_r.status, 200, "move B: {}", move_r.text());

        let url1 = format!("/api/v1/tenants/{tenant}/alerts/{incident1}");
        let url2 = format!("/api/v1/tenants/{tenant}/alerts/{incident2}");
        trigger_site_offline_sweep(&world).await;
        let det1 = monitor_detail(&world, &cookie, &url1).await;
        assert_eq!(det1.alert.state, AlertState::Open);
        assert_eq!(det1.alert.severity, AlertSeverity::Warning, "Site 1 must downgrade to 1-device warning");
        assert_eq!(det1.detail["offline_device_count"], 1);
        assert_eq!(det1.detail["sample_device_ids"], sjson!([dev_a.as_str()]));
        assert_eq!(det1.events[0].event_kind, AlertEventKind::SiteGroupUpdated);

        let det2 = monitor_detail(&world, &cookie, &url2).await;
        assert_eq!(
            det2.alert.state,
            AlertState::Open,
            "Site 2 must open for moved offline device B despite prior lease"
        );
        assert_eq!(det2.detail["offline_device_count"], 1);
        assert_eq!(det2.detail["sample_device_ids"], sjson!([dev_b.as_str()]));

        world.stop().await;
    });
}

#[test]
fn al_17_2_f106_end_to_end_reopened_outage_coalesces_away_at_30s_and_delivers_at_60s() {
    use crate::delivery::run_delivery_sweep_once;
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let t_pg = u64::try_from(world.database.clock_ms().await).expect("clock");
        // Episode 1 opens at `t1 = t_pg - 1_900_000` (> 30 min ago so `t1` ages out of `flap_window_ms`
        // before Episode 2 recovers), recovers at `t1_rec = t_pg - 1_750_000` (inside `reopen_window_ms`
        // of `t2 = t_pg - 100_000`).
        let t1 = t_pg - 1_900_000;
        let t1_rec = t_pg - 1_750_000;
        let t2 = t_pg - 100_000;
        world.wall().set_ms(t1 - 60_000);
        let admin = world.operator("f106-e2e-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "F106 E2E Clinic").await;
        let _route = monitor_route(&world, &cookie, &tenant, "warning", "warning", true).await;
        let site_fast = create_site(&world, &cookie, &tenant, "Fast Site").await;
        let site_exact = create_site(&world, &cookie, &tenant, "Exact Site").await;
        let dev_fast = enroll_devices_in_site(&world, &cookie, &tenant, &site_fast.id, 1, 0xa1).await[0].0.clone();
        let dev_exact = enroll_devices_in_site(&world, &cookie, &tenant, &site_exact.id, 1, 0xa2).await[0].0.clone();
        let inc_fast = alert_incident_id(&tenant, &format!("device_offline:site:{}", site_fast.id), 1);
        let inc_exact = alert_incident_id(&tenant, &format!("device_offline:site:{}", site_exact.id), 1);

        // Episode 1 open and deliver both sites.
        world.wall().set_ms(t1);
        flush_presence_rows(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_fast.clone(), seen_ms: t1 - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_exact.clone(), seen_ms: t1 - 180_000, connected: false },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        world.wall().set_ms(t1 + 60_000);
        let r1 = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(r1.delivered, 2);
        let _ = receiver.take();

        // Episode 1 recover both sites (`seen_ms = t_pg` so PG Condition 2 sees them online).
        world.wall().set_ms(t1_rec);
        flush_presence_rows(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_fast.clone(), seen_ms: t_pg, connected: true },
                Presence { tenant: tenant.clone(), device: dev_exact.clone(), seen_ms: t_pg, connected: true },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        let r_rec1 = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(r_rec1.delivered, 2);
        let _ = receiver.take();

        // Episode 2 reopen both sites at `t2` (delivery_watermark_seq == 2, reopened is seq 3).
        world.wall().set_ms(t2);
        flush_presence_rows(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_fast.clone(), seen_ms: t2 - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_exact.clone(), seen_ms: t2 - 180_000, connected: false },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // `site_fast` recovers at `t2 + 30s` -> MUST coalesce away (`suppressed = true, notify_eligible = false`, 0 deliveries).
        world.wall().set_ms(t2 + 30_000);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_fast.clone(), seen_ms: t_pg, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        let det_fast = monitor_detail(&world, &cookie, &format!("/api/v1/tenants/{tenant}/alerts/{inc_fast}")).await;
        assert_eq!(det_fast.alert.state, AlertState::Resolved);
        assert_eq!(det_fast.events[0].event_kind, AlertEventKind::Recovered);
        assert!(det_fast.events[0].suppressed && !det_fast.events[0].notify_eligible);

        // `site_exact` recovers at `t2 + 60s` -> MUST NOT coalesce away (`notify_eligible = true`, delivers reopened + recovered).
        world.wall().set_ms(t2 + 60_000);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_exact.clone(), seen_ms: t_pg, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        let det_exact = monitor_detail(&world, &cookie, &format!("/api/v1/tenants/{tenant}/alerts/{inc_exact}")).await;
        assert_eq!(det_exact.alert.state, AlertState::Resolved);
        assert_eq!(det_exact.events[0].event_kind, AlertEventKind::Recovered);
        assert!(!det_exact.events[0].suppressed && det_exact.events[0].notify_eligible);

        let r_final = run_delivery_sweep_once(world.state(), &rx).await;
        let notices = receiver.take();
        assert_eq!(r_final.delivered, 2, "only site_exact reopened+recovered must deliver; site_fast coalesced away");
        assert!(notices.iter().all(|(_, body)| body["incident_id"] == inc_exact.as_str()));

        world.stop().await;
    });
}

#[test]
fn al_6_3_al_17_2_al_29_2_f239_coalesced_reopen_preserves_undrained_recovery() {
    use crate::delivery::run_delivery_sweep_once;
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let t_pg = u64::try_from(world.database.clock_ms().await).expect("clock");
        let t1 = t_pg - 1_900_000;
        let t1_rec = t_pg - 1_750_000;
        let t2 = t_pg - 100_000;
        world.wall().set_ms(t1 - 60_000);
        let admin = world.operator("f239-b-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "F239B Clinic").await;
        let _route = monitor_route(&world, &cookie, &tenant, "warning", "warning", true).await;
        let site = create_site(&world, &cookie, &tenant, "Branch").await;
        let dev = enroll_devices_in_site(&world, &cookie, &tenant, &site.id, 1, 0xb1).await[0].0.clone();
        let dedup = format!("device_offline:site:{}", site.id);
        let inc = alert_incident_id(&tenant, &dedup, 1);
        let url = format!("/api/v1/tenants/{tenant}/alerts/{inc}");
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");

        // Episode 1 opens and delivers seq 1 (`delivery_watermark_seq = 1`).
        world.wall().set_ms(t1);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t1 - 180_000, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        world.wall().set_ms(t1 + 60_000);
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await.delivered, 1);
        let _ = receiver.take();

        // Episode 1 recovers at `t1_rec` (seq 2, NOT drained yet!).
        world.wall().set_ms(t1_rec);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t_pg, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // Episode 2 reopens at `t2` (seq 3, `notify_after = t2 + 60s`), then recovers at `t2 + 30s` (seq 4,
        // coalesced away) BEFORE seq 2 drains!
        world.wall().set_ms(t2);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t2 - 180_000, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        world.wall().set_ms(t2 + 30_000);
        flush_presence_rows(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev.clone(), seen_ms: t_pg, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        let det = monitor_detail(&world, &cookie, &url).await;
        assert_eq!(det.alert.state, AlertState::Resolved);
        assert_eq!(det.events[0].seq, 4);
        assert!(det.events[0].suppressed && !det.events[0].notify_eligible);

        // Now fan-out runs: MUST deliver ONLY seq 2 (`recovered`) because `delivery_watermark_seq` was NOT
        // advanced past undrained seq 2 and `notify_due_at` stayed scheduled for seq 2, while skipping coalesced
        // seq 3 & seq 4 and advancing watermark to 4 (so a second sweep claims 0 alerts)!
        let r = run_delivery_sweep_once(world.state(), &rx).await;
        let notices = receiver.take();
        assert_eq!((r.delivered, notices.len()), (1, 1));
        assert_eq!(notices[0].1["event_kind"], "recovered");
        assert_eq!(notices[0].1["event_seq"], 2);
        let r_none = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!((r_none.alerts_claimed, r_none.delivered), (0, 0));
        let _ = scope;

        world.stop().await;
    });
}
