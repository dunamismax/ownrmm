//! Database-level tests for outbound alert delivery persistence, lock ordering, queue bounds,
//! expired-lease guards, permanent-failure visibility, and cross-tenant sweep isolation
//! (`P2.6d`; `AL-28`, `AL-29`, `MT-135` to `MT-137`).

use ownrmm_proto::alert::{
    AlertActorKind, AlertChannel, AlertDeliveryStatus, AlertEventKind, AlertSeverity, AlertState, alert_event_id,
};

use super::{ADMIN, T0, fixture_id, id, new_id, two_tenants};
use crate::credentials::{SealedPlace, SealingKeys};
use crate::cross_tenant::{Claimed, due_alert_delivery, due_alert_delivery_attempts};
use crate::testing::run;
use crate::{
    AlertDeliveryTransition, AlertEventWrite, AlertRouteSecretMutation, AlertTransitionWrite, CommitAlertDeliveryInput,
    CommitAlertDeliveryOutcome, CreatedAlertRoute, Db, DeletedAlertRoute, ErrorKind, Hold, NewAlertRoute,
    QUEUE_OVERFLOW_ERROR_CODE, TenantScope, UpdateAlertRouteInput, UpdatedAlertRoute,
};

fn tenant_scope(tenant: &ownrmm_proto::encoding::Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope")
}

#[test]
fn mt_135_mt_136_mt_137_fanout_queue_cap_guarded_commits_and_archive_cancellation() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("connect web");
        let tenant1 = id(&fixture_id(1, 1));
        let site1 = id(&fixture_id(1, 2));
        let device1 = id(&fixture_id(1, 6));
        let actor = id(ADMIN);

        // Disable seeded ntfy route and create two explicit webhook routes with different min_severity
        // to prove integer severity ranking (`info < warning < high < critical`, not alphabetical!).
        let seeded_route = id(&fixture_id(1, 0x15));
        let route_warn = new_id(101);
        let route_crit = new_id(102);
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            assert!(tx.set_alert_route_enabled(&seeded_route, false, T0).await.expect("disable seeded"));
            tx.create_alert_route(&NewAlertRoute {
                id: route_warn.clone(),
                name: "ops-warning".to_owned(),
                channel: AlertChannel::Webhook,
                min_severity: AlertSeverity::Warning,
                enabled: true,
                config_json: r#"{"url":"https://hooks.example.test/warn"}"#.to_owned(),
                secret_sealed: None,
                updated_ms: T0,
            })
            .await
            .expect("create warn route");
            tx.create_alert_route(&NewAlertRoute {
                id: route_crit.clone(),
                name: "ops-critical".to_owned(),
                channel: AlertChannel::Webhook,
                min_severity: AlertSeverity::Critical,
                enabled: true,
                config_json: r#"{"url":"https://hooks.example.test/crit"}"#.to_owned(),
                secret_sealed: None,
                updated_ms: T0,
            })
            .await
            .expect("create crit route");
            tx.commit().await.expect("commit");
        }

        // Open a `high`-severity alert with a past `notify_due_at` so `x_due_alert_delivery` claims it.
        // `warning` (rank 1 <= high rank 2) MUST match, while `critical` (rank 3 > high rank 2) MUST NOT match
        // (alphabetical text comparison `'critical' <= 'high'` would have matched wrongly!).
        let alert_id = new_id(103);
        let event_id = alert_event_id(&tenant1, &alert_id, 1);
        let past_ms = 1_700_000_000_000u64;
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: Some(device1.clone()),
                    site_id: Some(site1.clone()),
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:{device1}:test_delivery"),
                    severity: AlertSeverity::High,
                    title: "Disk low".to_owned(),
                    detail_json: r#"{"free_kib":4096}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(past_ms),
                },
                &[AlertEventWrite {
                    id: event_id.clone(),
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"free_kib":4096}"#.to_owned(),
                    occurred_ms: past_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                past_ms,
            )
            .await
            .expect("open alert");
            tx.commit().await.expect("commit");
        }

        let claimed_alerts = due_alert_delivery(&db, 50).await.expect("due_alert_delivery");
        assert!(claimed_alerts.iter().any(|c| c.tenant == tenant1 && c.id == alert_id));

        // Stage 1 fan-out with queue_limit = 10 -> exactly 1 pending delivery (route_warn only).
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let out = tx.fanout_alert_deliveries(&alert_id, past_ms, 5, 10).await.expect("fanout");
            assert!(!out.skipped_not_due);
            assert!(!out.deferred_clock_skew);
            assert_eq!(out.queued, 1);
            assert!(out.overflow_failures.is_empty());
            tx.commit().await.expect("commit");
        }

        // Stage 2 cross-tenant attempt sweep claims the newly created delivery row.
        let claimed_deliveries = due_alert_delivery_attempts(&db, 50).await.expect("due attempts");
        let delivery = claimed_deliveries.iter().find(|c| c.tenant == tenant1 && c.id != id(&fixture_id(1, 0x20)));
        let delivery_id = delivery.expect("claimed new delivery").id.clone();

        // Load snapshot in read-only tx.
        let snap = {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin_read(&db).await.expect("begin_read");
            let snap = tx.load_alert_delivery_snapshot(&delivery_id).await.expect("load").expect("present");
            tx.commit().await.expect("commit read");
            snap
        };
        assert_eq!(snap.alert_route_id, route_warn);
        assert_eq!(snap.attempt_count, 0);
        assert_eq!(snap.status, AlertDeliveryStatus::Pending);

        // Stage 3: commit permanent failure, then simulate an expired-lease duplicate worker committing again.
        let commit_input = CommitAlertDeliveryInput {
            delivery_id: delivery_id.clone(),
            alert_id: alert_id.clone(),
            alert_route_id: route_warn.clone(),
            expected_attempt_count: 0,
            expected_rate_limit_deferrals: 0,
            now_ms: past_ms + 1_000,
            transition: AlertDeliveryTransition::PermanentFailure {
                http_status: None,
                error_code: "destination_blocked",
                error_summary: "outbound destination address is not allowed",
                consume_attempt: true,
                increment_rate_deferral: false,
            },
        };
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let res = tx.commit_alert_delivery_outcome(&commit_input).await.expect("commit outcome");
            assert_eq!(res, CommitAlertDeliveryOutcome::Applied { attempt_count: 1 });
            tx.commit().await.expect("commit");
        }
        // Duplicate Stage 3 must be a strict no-op (no double increment!).
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let res = tx.commit_alert_delivery_outcome(&commit_input).await.expect("duplicate commit");
            assert_eq!(res, CommitAlertDeliveryOutcome::StaleOrInactive);
            tx.commit().await.expect("commit");
        }

        // Verify permanent failure visibility on delivery, route, and alert — exact count = 1.
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin_read(&db).await.expect("begin_read");
            let list = tx.list_alert_deliveries(&alert_id, 20).await.expect("list");
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].status, AlertDeliveryStatus::PermanentFailure);
            assert_eq!(list[0].last_error_code.as_deref(), Some("destination_blocked"));
            let health = tx.get_alert_route_health(&route_warn).await.expect("health").expect("route");
            assert_eq!(health.permanent_failure_count, 1);
            assert_eq!(health.consecutive_failures, 1);
            assert_eq!(health.last_delivery_status.as_deref(), Some("permanent_failure"));
            assert_eq!(tx.alert_permanent_failure_count(&alert_id).await.expect("count"), Some(1));
            tx.commit().await.expect("commit");
        }

        // Test queue cap = 0 -> immediate visible `queue_overflow` permanent failure on both route and alert.
        let alert2_id = new_id(104);
        let event2_id = alert_event_id(&tenant1, &alert2_id, 1);
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert2_id.clone(),
                    device_id: Some(device1.clone()),
                    site_id: Some(site1.clone()),
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:{device1}:overflow"),
                    severity: AlertSeverity::Critical,
                    title: "Disk critical".to_owned(),
                    detail_json: r#"{"free_kib":128}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(past_ms),
                },
                &[AlertEventWrite {
                    id: event2_id,
                    alert_id: alert2_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"free_kib":128}"#.to_owned(),
                    occurred_ms: past_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                past_ms,
            )
            .await
            .expect("open alert 2");
            tx.commit().await.expect("commit");
        }
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let out = tx.fanout_alert_deliveries(&alert2_id, past_ms, 5, 0).await.expect("overflow fanout");
            assert_eq!(out.queued, 0);
            assert_eq!(out.overflow_failures.len(), 2, "both warn and crit routes hit queue cap");
            assert_eq!(tx.alert_permanent_failure_count(&alert2_id).await.expect("count"), Some(2));
            let list = tx.list_alert_deliveries(&alert2_id, 10).await.expect("list");
            assert_eq!(list.len(), 2);
            assert!(list.iter().all(|d| d.last_error_code.as_deref() == Some(QUEUE_OVERFLOW_ERROR_CODE)));
            tx.commit().await.expect("commit");
        }

        // Archiving tenant1 must cancel its seeded pending delivery (`MT-136.3`) and hide it from sweeps (`MT-137`).
        // Sync the fixture's audit_chain_heads row to the seeded audit_events row (seq = 1) before archiving.
        sqlx::query(
            "UPDATE app.audit_chain_heads
             SET seq = 1, head_hash = decode(repeat('1f', 32), 'hex')
             WHERE tenant_id = $1::uuid",
        )
        .bind(tenant1.as_str())
        .execute(&mut admin)
        .await
        .expect("sync fixture chain head");
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            let archived = tx.archive_tenant(&actor, T0 + 10_000).await.expect("archive");
            assert!(matches!(archived, crate::ArchiveOutcome::Archived(_)));
            tx.commit().await.expect("commit archive");
        }
        let seeded_status: String = sqlx::query_scalar("SELECT status FROM app.alert_deliveries WHERE id = $1::uuid")
            .bind(fixture_id(1, 0x20))
            .fetch_one(&mut admin)
            .await
            .expect("read seeded delivery status");
        assert_eq!(seeded_status, "cancelled");
        let after_archive = due_alert_delivery_attempts(&db, 100).await.expect("sweep after archive");
        assert!(after_archive.iter().all(|c| c.tenant != tenant1), "archived tenant must not be claimed");

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_138_al_33_alert_route_crud_lock_order_in_use_refusal_and_deliveries_listing() {
    run(async {
        let Some((database, admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("connect web");
        let tenant1 = id(&fixture_id(1, 1));
        let tenant2 = id(&fixture_id(2, 1));
        let keys = SealingKeys::parse(&format!("1:{}", "42".repeat(32))).expect("sealing keys");

        let route_a = new_id(201);
        let route_b = new_id(202);
        let route_c = new_id(203);

        // Lock-order guard: create/lock/delete refuse Hold::Shared on Tenant (`MT-95`, `MT-138.2`).
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock shared"), Some(false));
            let err = tx
                .create_alert_route_checked(
                    &NewAlertRoute {
                        id: route_a.clone(),
                        name: "Alpha".to_owned(),
                        channel: AlertChannel::Webhook,
                        min_severity: AlertSeverity::Warning,
                        enabled: true,
                        config_json: r#"{"url":"https://hooks.example.com/a"}"#.to_owned(),
                        secret_sealed: None,
                        updated_ms: T0,
                    },
                    100,
                )
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::LockOrder);
            assert_eq!(tx.lock_alert_route(&route_a).await.unwrap_err().kind(), ErrorKind::LockOrder);
            assert_eq!(tx.delete_alert_route(&route_a).await.unwrap_err().kind(), ErrorKind::LockOrder);
            tx.rollback().await;
        }

        // Create two routes (one sealed, one unsealed), enforce duplicate name & max_routes cap.
        let sealed_initial = keys
            .seal(SealedPlace::AlertRouteSecret, &route_a, [7u8; 24], br#"{"signing_secret":"initial-secret"}"#)
            .expect("seal initial");
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            let created_a = tx
                .create_alert_route_checked(
                    &NewAlertRoute {
                        id: route_a.clone(),
                        name: "Alpha Webhook".to_owned(),
                        channel: AlertChannel::Webhook,
                        min_severity: AlertSeverity::Warning,
                        enabled: true,
                        config_json: r#"{"url":"https://hooks.example.com/a"}"#.to_owned(),
                        secret_sealed: Some(sealed_initial.clone()),
                        updated_ms: T0,
                    },
                    100,
                )
                .await
                .expect("create A");
            let CreatedAlertRoute::Created(rec_a) = created_a else {
                panic!("expected Created, got {created_a:?}");
            };
            assert!(rec_a.has_secret);
            assert_eq!(rec_a.channel, AlertChannel::Webhook);

            // Duplicate name -> DuplicateName
            let dup = tx
                .create_alert_route_checked(
                    &NewAlertRoute {
                        id: route_b.clone(),
                        name: "Alpha Webhook".to_owned(),
                        channel: AlertChannel::Webhook,
                        min_severity: AlertSeverity::High,
                        enabled: true,
                        config_json: r#"{"url":"https://hooks.example.com/b"}"#.to_owned(),
                        secret_sealed: None,
                        updated_ms: T0,
                    },
                    100,
                )
                .await
                .expect("dup");
            assert_eq!(dup, CreatedAlertRoute::DuplicateName);

            // Cap reached (seeded route + route_a = 2 -> max_routes = 2 refuses route_b)
            let capped = tx
                .create_alert_route_checked(
                    &NewAlertRoute {
                        id: route_b.clone(),
                        name: "Beta Webhook".to_owned(),
                        channel: AlertChannel::Webhook,
                        min_severity: AlertSeverity::High,
                        enabled: true,
                        config_json: r#"{"url":"https://hooks.example.com/b"}"#.to_owned(),
                        secret_sealed: None,
                        updated_ms: T0,
                    },
                    2,
                )
                .await
                .expect("cap");
            assert_eq!(capped, CreatedAlertRoute::LimitReached);

            // With higher cap, route_b creates cleanly.
            let created_b = tx
                .create_alert_route_checked(
                    &NewAlertRoute {
                        id: route_b.clone(),
                        name: "Beta Webhook".to_owned(),
                        channel: AlertChannel::Webhook,
                        min_severity: AlertSeverity::High,
                        enabled: false,
                        config_json: r#"{"url":"https://hooks.example.com/b"}"#.to_owned(),
                        secret_sealed: None,
                        updated_ms: T0 + 1,
                    },
                    100,
                )
                .await
                .expect("create B");
            assert!(matches!(created_b, CreatedAlertRoute::Created(_)));
            tx.commit().await.expect("commit creates");
        }

        // Exact-page-size pagination (`limit + 1` -> has_more = false on final page) & cross-tenant isolation.
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin_read(&db).await.expect("begin_read");
            let (page1, more1) = tx.list_alert_routes(None, 2).await.expect("page 1");
            assert_eq!(page1.len(), 2);
            assert!(more1, "3 total routes -> page of 2 has_more = true");
            let last_name = page1.last().expect("last").name.clone();
            let (page2, more2) = tx.list_alert_routes(Some(&last_name), 2).await.expect("page 2");
            assert_eq!(page2.len(), 1);
            assert!(!more2, "final page has_more = false");

            let (exact_all, more_exact) = tx.list_alert_routes(None, 3).await.expect("exact 3");
            assert_eq!(exact_all.len(), 3);
            assert!(!more_exact, "exact page size 3 of 3 must return has_more = false");

            let test_target = tx.get_alert_route_for_test(&route_a).await.expect("test target").expect("exists");
            let opened = keys
                .open(SealedPlace::AlertRouteSecret, &route_a, test_target.secret_sealed.as_ref().expect("sealed"))
                .expect("open sealed");
            assert_eq!(opened, br#"{"signing_secret":"initial-secret"}"#);
            tx.commit().await.expect("commit read");
        }
        {
            // Tenant 2 cannot see Tenant 1's route.
            let scope2 = tenant_scope(&tenant2);
            let mut tx2 = scope2.begin_read(&db).await.expect("begin_read t2");
            assert_eq!(tx2.get_alert_route(&route_a).await.expect("get foreign"), None);
            assert_eq!(tx2.get_alert_route_for_test(&route_a).await.expect("test foreign"), None);
            tx2.commit().await.expect("commit t2");
        }

        // PATCH update: rename collision -> DuplicateName; secret replace -> Clear -> verified; delete unreferenced -> Deleted;
        // delete referenced seeded route (referenced by seeded alert_deliveries) -> InUse (`MT-16`, `AL-30.3`).
        let sealed_rotated = keys
            .seal(SealedPlace::AlertRouteSecret, &route_a, [9u8; 24], br#"{"signing_secret":"rotated-secret"}"#)
            .expect("seal rotated");
        let seeded_route = id(&fixture_id(1, 0x15));
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin update");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            let locked = tx.lock_alert_route(&route_a).await.expect("lock route").expect("found");
            assert_eq!(locked.name, "Alpha Webhook");

            let dup_rename = tx
                .apply_alert_route_update(&UpdateAlertRouteInput {
                    route_id: route_a.clone(),
                    name: "Beta Webhook".to_owned(),
                    min_severity: AlertSeverity::Warning,
                    enabled: true,
                    config_json: r#"{"url":"https://hooks.example.com/a"}"#.to_owned(),
                    secret: AlertRouteSecretMutation::Keep,
                    updated_ms: T0 + 2,
                })
                .await
                .expect("dup rename");
            assert_eq!(dup_rename, UpdatedAlertRoute::DuplicateName);

            let updated = tx
                .apply_alert_route_update(&UpdateAlertRouteInput {
                    route_id: route_a.clone(),
                    name: "Alpha Renamed".to_owned(),
                    min_severity: AlertSeverity::Critical,
                    enabled: false,
                    config_json: r#"{"url":"https://hooks.example.com/a2"}"#.to_owned(),
                    secret: AlertRouteSecretMutation::Replace(sealed_rotated),
                    updated_ms: T0 + 3,
                })
                .await
                .expect("update route");
            let UpdatedAlertRoute::Updated(rec) = updated else {
                panic!("expected Updated, got {updated:?}");
            };
            assert_eq!(rec.name, "Alpha Renamed");
            assert_eq!(rec.min_severity, AlertSeverity::Critical);
            assert!(!rec.enabled);
            assert!(rec.has_secret);

            let cleared = tx
                .apply_alert_route_update(&UpdateAlertRouteInput {
                    route_id: route_a.clone(),
                    name: "Alpha Renamed".to_owned(),
                    min_severity: AlertSeverity::Critical,
                    enabled: false,
                    config_json: r#"{"url":"https://hooks.example.com/a2"}"#.to_owned(),
                    secret: AlertRouteSecretMutation::Clear,
                    updated_ms: T0 + 4,
                })
                .await
                .expect("clear secret");
            let UpdatedAlertRoute::Updated(rec_cleared) = cleared else {
                panic!("expected Updated after clear");
            };
            assert!(!rec_cleared.has_secret);

            // Deleting route_b (unreferenced) succeeds.
            let del_b = tx.delete_alert_route(&route_b).await.expect("delete B");
            assert_eq!(
                del_b,
                DeletedAlertRoute::Deleted {
                    id: route_b.clone(),
                    name: "Beta Webhook".to_owned(),
                    channel: AlertChannel::Webhook,
                }
            );
            // Deleting missing route_c returns NotFound.
            assert_eq!(tx.delete_alert_route(&route_c).await.expect("delete C"), DeletedAlertRoute::NotFound);
            // Deleting seeded_route (referenced by seeded alert_deliveries) returns InUse (`MT-16`, `AL-30.3`).
            assert_eq!(tx.delete_alert_route(&seeded_route).await.expect("delete seeded"), DeletedAlertRoute::InUse);
            tx.commit().await.expect("commit updates/deletes");
        }

        // Delivery listing for alert verifies alert existence (`404` -> None), joins route name/channel, and computes truncated.
        let seeded_alert = id(&fixture_id(1, 0x14));
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin_read(&db).await.expect("begin_read deliveries");
            assert_eq!(tx.list_alert_deliveries_for_alert(&route_c, 50).await.expect("missing alert"), None);
            let page = tx
                .list_alert_deliveries_for_alert(&seeded_alert, 50)
                .await
                .expect("seeded alert deliveries")
                .expect("alert exists");
            assert_eq!(page.deliveries.len(), 1);
            assert!(!page.truncated);
            assert_eq!(page.deliveries[0].channel, AlertChannel::Ntfy);
            assert!(!page.deliveries[0].route_name.is_empty());
            tx.commit().await.expect("commit deliveries read");
        }

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

// MT-135.5, MT-136.3. Multiple cycles under the same incident can be fanned out
// together before any of their opening attempts complete.
#[test]
fn q_257_mt_136_late_receipts_bind_one_cycle_and_preserve_the_outcome_guard() {
    use ownrmm_proto::alert::alert_delivery_id;
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("connect");
        let tenant = id(&fixture_id(1, 1));
        let site = id(&fixture_id(1, 2));
        let route = id(&fixture_id(1, 0x15));
        let scope = tenant_scope(&tenant);
        // Pick a deterministic incident that exercises both delivery key orders.
        let alert = (300..400)
            .map(new_id)
            .find(|a| {
                let key = |seq| alert_delivery_id(&tenant, &alert_event_id(&tenant, a, seq), &route);
                key(1) < key(2) && key(3) > key(4)
            })
            .expect("opposite orders");
        let event = |seq| alert_event_id(&tenant, &alert, seq);
        let delivery = |seq| alert_delivery_id(&tenant, &event(seq), &route);
        sqlx::query("UPDATE app.alert_routes SET enabled=true, min_severity='high' WHERE id=$1::uuid")
            .bind(route.as_str())
            .execute(&mut admin)
            .await
            .expect("route");
        sqlx::query(
            "INSERT INTO app.alerts
                (id, tenant_id, site_id, kind, severity, dedup_key, title, opened_at, last_seen_at)
             VALUES ($1::uuid, $2::uuid, $3::uuid, 'device_offline', 'high', 'device_offline:site:test',
                     'Offline', now(), now())",
        )
        .bind(alert.as_str())
        .bind(tenant.as_str())
        .bind(site.as_str())
        .execute(&mut admin)
        .await
        .expect("incident");
        // Fan out openings 1, 3, and 5 first, then record suppressed recovery 6 before committing 5's
        // delivery receipt so `AL-29.2`'s coalesced-away skip does not suppress opening 5 while still
        // proving `Q-257` `late_recovery` ignores suppressed recovery 6. In the next batch, 7 is a
        // suppressed reopening and 8 an eligible recovery; even though 5 was delivered, only 9 queues.
        for (batch, openings) in [(1..=5, &[1, 3, 5][..]), (7..=10, &[9][..])] {
            let end = *batch.end();
            for seq in batch {
                let opening = seq % 2 == 1;
                let kind = match seq {
                    1 => "opened",
                    _ if opening => "reopened",
                    _ => "recovered",
                };
                let suppressed = seq == 7;
                sqlx::query(
                    "INSERT INTO app.alert_events
                        (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind,
                         occurred_at, notify_eligible, suppressed)
                     VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, 'system', now(), $8, $9)",
                )
                .bind(event(seq).as_str())
                .bind(tenant.as_str())
                .bind(alert.as_str())
                .bind(i64::try_from(seq).expect("seq"))
                .bind(kind)
                .bind(if opening { "open" } else { "resolved" })
                .bind(if opening { "high" } else { "warning" })
                .bind(!suppressed)
                .bind(suppressed)
                .execute(&mut admin)
                .await
                .expect("event");
            }
            sqlx::query(
                "UPDATE app.alerts SET last_event_seq = $2, last_event_id = $3::uuid,
                         notify_due_at = now() WHERE id = $1::uuid",
            )
            .bind(alert.as_str())
            .bind(i64::try_from(end).expect("seq"))
            .bind(event(end).as_str())
            .execute(&mut admin)
            .await
            .expect("new cycle");
            let now = u64::try_from(database.clock_ms().await).expect("clock");
            let mut tx = scope.begin(&db).await.expect("begin");
            tx.lock_tenant(Hold::Shared).await.expect("tenant");
            let out = tx.fanout_alert_deliveries(&alert, now, 5, 4).await.expect("fanout");
            assert_eq!(out.queued, u32::try_from(openings.len()).expect("batch"));
            assert!(out.overflow_failures.is_empty());
            tx.commit().await.expect("commit");
            if end == 5 {
                sqlx::query(
                    "INSERT INTO app.alert_events
                        (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind,
                         occurred_at, notify_eligible, suppressed)
                     VALUES ($1::uuid, $2::uuid, $3::uuid, 6, 'recovered', 'resolved', 'warning',
                             'system', now(), false, true)",
                )
                .bind(event(6).as_str())
                .bind(tenant.as_str())
                .bind(alert.as_str())
                .execute(&mut admin)
                .await
                .expect("suppressed recovery 6");
                sqlx::query(
                    "UPDATE app.alerts SET last_event_seq = 6, last_event_id = $2::uuid,
                             delivery_watermark_seq = 6 WHERE id = $1::uuid",
                )
                .bind(alert.as_str())
                .bind(event(6).as_str())
                .execute(&mut admin)
                .await
                .expect("advance to 6");
            }
            for &seq in openings {
                let mut read = scope.begin_read(&db).await.expect("read");
                let snap = read.load_alert_delivery_snapshot(&delivery(seq)).await.expect("snapshot").expect("opening");
                read.commit().await.expect("commit");
                if seq == 9 {
                    // The destination changed during the send, after the snapshot.
                    for enabled in [false, true] {
                        let mut edit = scope.begin(&db).await.expect("edit");
                        edit.lock_tenant(Hold::Shared).await.expect("tenant");
                        assert!(edit.set_alert_route_enabled(&route, enabled, now).await.expect("enabled"));
                        edit.commit().await.expect("commit");
                    }
                }
                let change = CommitAlertDeliveryInput {
                    delivery_id: snap.delivery_id,
                    alert_id: alert.clone(),
                    alert_route_id: route.clone(),
                    expected_attempt_count: 0,
                    expected_rate_limit_deferrals: 0,
                    now_ms: now,
                    transition: AlertDeliveryTransition::Delivered {
                        http_status: Some(200),
                        opening: Some(crate::GroupedOpening {
                            event_id: event(seq),
                            route_revision: snap.route_revision,
                            max_attempts: 5,
                            // One pending row for this tenant was seeded by two_tenants.
                            queue_limit: if seq == 3 { 3 } else { 4 },
                        }),
                    },
                };
                for pass in 0..3 {
                    let mut tx = scope.begin(&db).await.expect("begin");
                    tx.lock_tenant(Hold::Shared).await.expect("tenant");
                    let outcome = tx.commit_alert_delivery_outcome(&change).await.expect("record receipt");
                    let expected = match pass {
                        2 => CommitAlertDeliveryOutcome::StaleOrInactive,
                        _ if seq <= 3 => CommitAlertDeliveryOutcome::AppliedWithRecovery {
                            delivery_id: delivery(seq + 1),
                            overflow: seq == 3,
                        },
                        _ => CommitAlertDeliveryOutcome::Applied { attempt_count: 1 },
                    };
                    assert_eq!(outcome, expected);
                    if pass == 0 {
                        let _ = tx.rollback().await;
                    } else {
                        tx.commit().await.expect("commit");
                    }
                }
            }
        }
        let mut tx = scope.begin_read(&db).await.expect("read");
        let rows = tx.list_alert_deliveries(&alert, 20).await.expect("list");
        assert_eq!(rows.len(), 6);
        assert_eq!(rows.iter().filter(|d| d.status == AlertDeliveryStatus::Delivered).count(), 4);
        assert!(rows.iter().any(|d| d.id == delivery(2) && d.status == AlertDeliveryStatus::Pending));
        assert!(
            rows.iter().any(|d| d.id == delivery(4) && d.last_error_code.as_deref() == Some(QUEUE_OVERFLOW_ERROR_CODE))
        );
        assert_eq!(tx.alert_permanent_failure_count(&alert).await.expect("failures"), Some(1));
        assert_eq!(tx.get_alert_route_health(&route).await.expect("health").expect("route").permanent_failure_count, 1);
        tx.commit().await.expect("commit");
        let revisions: (i64, i64) = sqlx::query_as(
            "SELECT r.route_revision,d.group_route_revision
            FROM app.alert_deliveries d JOIN app.alert_routes r ON r.tenant_id=d.tenant_id AND r.id=d.alert_route_id
            WHERE d.id=$1::uuid",
        )
        .bind(delivery(9).as_str())
        .fetch_one(&mut admin)
        .await
        .expect("revisions");
        assert_eq!(revisions, (3, 1));
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn al_29_2_al_17_2_f239_seq_prefix_split_holds_later_event_behind_notify_after_and_resolve_defense_in_depth() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = crate::Db::connect(&database.web_url(), 2).await.expect("connect web");
        let tenant1 = id(&fixture_id(1, 1));
        let site1 = id(&fixture_id(1, 2));
        let alert_id = new_id(0xd1);
        let route_id = new_id(0xd2);

        let now_ms: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM now()) * 1000)::bigint")
            .fetch_one(&mut admin)
            .await
            .expect("now_ms");
        let t1 = u64::try_from(now_ms - 180_000).expect("t1");
        let t2 = u64::try_from(now_ms - 90_000).expect("t2");
        let t2_hold = t2 + 60_000;

        // Disable fixture routes so only our single test route receives deliveries.
        sqlx::query("UPDATE app.alert_routes SET enabled = false WHERE tenant_id = $1::uuid")
            .bind(tenant1.as_str())
            .execute(&mut admin)
            .await
            .expect("disable fixture routes");
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            tx.create_alert_route(&NewAlertRoute {
                id: route_id.clone(),
                name: "f239-ops".to_owned(),
                channel: AlertChannel::Webhook,
                min_severity: AlertSeverity::Warning,
                enabled: true,
                config_json: r#"{"url":"https://ops.example.test/hook"}"#.to_owned(),
                secret_sealed: None,
                updated_ms: t1,
            })
            .await
            .expect("create route");
            tx.commit().await.expect("commit");
        }

        // Open episode 1 (seq 1), deliver it (`delivery_watermark_seq = 1`), recover (seq 2), deliver it (`wm = 2`),
        // then reopen episode 2 at `t2` (seq 3, `notify_after = t2 + 60s`), and enter flapping at `t2 + 30s`
        // (seq 4, `flapping_suppressed`, `notify_after = NULL`, `notify_due_at = t2 + 30s`!).
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: None,
                    site_id: Some(site1.clone()),
                    kind: "device_offline".to_owned(),
                    dedup_key: format!("device_offline:site:{site1}"),
                    severity: AlertSeverity::Warning,
                    title: "1 device lost connectivity at site".to_owned(),
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(t1),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 1),
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Warning,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    occurred_ms: t1,
                    notify_eligible: true,
                    notify_after_ms: Some(t1),
                }],
                t1,
            )
            .await
            .expect("open");
            let out1 = tx.fanout_alert_deliveries(&alert_id, t1, 5, 100).await.expect("fanout 1");
            assert_eq!(out1.queued, 1);
            tx.commit().await.expect("commit 1");
        }
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_id.clone(),
                    reason: ownrmm_proto::alert::AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(t1 + 60_000),
                    clear_notify: false,
                    delivery_watermark_seq: 1,
                    opened_or_reopened_seq: 1,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 2),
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
                    occurred_ms: t1 + 60_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                t1 + 60_000,
            )
            .await
            .expect("resolve 1");
            let out2 = tx.fanout_alert_deliveries(&alert_id, t1 + 60_000, 5, 100).await.expect("fanout 2");
            assert_eq!(out2.queued, 1);
            tx.commit().await.expect("commit 2");
        }
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Reopen {
                    alert_id: alert_id.clone(),
                    severity: AlertSeverity::Warning,
                    title: "1 device lost connectivity at site".to_owned(),
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(t2_hold),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 3),
                    alert_id: alert_id.clone(),
                    seq: 3,
                    event_kind: AlertEventKind::Reopened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Warning,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    occurred_ms: t2,
                    notify_eligible: true,
                    notify_after_ms: Some(t2_hold),
                }],
                t2,
            )
            .await
            .expect("reopen 2");
            tx.apply_alert_transition(
                &AlertTransitionWrite::UpdateActive {
                    alert_id: alert_id.clone(),
                    severity: AlertSeverity::Warning,
                    title: None,
                    detail_json: None,
                    bump_occurrences: false,
                    bump_version: true,
                    flapping: true,
                    flapping_since_ms: Some(t2 + 30_000),
                    observation_stale: false,
                    observation_stale_at_ms: None,
                    schedule_notify_at_ms: Some(t2 + 30_000),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 4),
                    alert_id: alert_id.clone(),
                    seq: 4,
                    event_kind: AlertEventKind::FlappingSuppressed,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Warning,
                    flapping: true,
                    suppressed: true,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"transitions_in_window":4}"#.to_owned(),
                    occurred_ms: t2 + 30_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                t2 + 30_000,
            )
            .await
            .expect("flap during hold");
            tx.commit().await.expect("commit 3");
        }
        // Force `notify_due_at = t2 + 30_000` (simulating an earlier wake) and call fanout at `t2 + 30_000`:
        // Strict `seq`-prefix split MUST split at idx = 0 (seq 3 held until `t2_hold`), fan out 0 rows,
        // NOT drop seq 3 behind seq 4, keep watermark = 2, and set `notify_due_at = t2_hold`!
        sqlx::query(
            "UPDATE app.alerts SET notify_due_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1::uuid",
        )
        .bind(alert_id.as_str())
        .bind(i64::try_from(t2 + 30_000).expect("ms"))
        .execute(&mut admin)
        .await
        .expect("set notify_due_at");
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let out = tx.fanout_alert_deliveries(&alert_id, t2 + 30_000, 5, 100).await.expect("fanout held");
            assert_eq!(out.queued, 0, "seq-prefix split must not skip held seq 3 to deliver seq 4");
            tx.commit().await.expect("commit held");
        }
        let wm_due: (i64, Option<i64>) = sqlx::query_as(
            "SELECT delivery_watermark_seq, (extract(epoch FROM notify_due_at) * 1000)::bigint
             FROM app.alerts WHERE id = $1::uuid",
        )
        .bind(alert_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("check wm_due");
        assert_eq!(wm_due, (2, Some(i64::try_from(t2_hold).expect("hold"))));

        // At `t2_hold`, fanout delivers BOTH seq 3 and seq 4 in order and advances watermark to 4!
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let out = tx.fanout_alert_deliveries(&alert_id, t2_hold, 5, 100).await.expect("fanout due");
            assert_eq!(out.queued, 2, "both seq 3 (reopened) and seq 4 (flapping_suppressed) must fan out");
            tx.commit().await.expect("commit due");
        }

        // Defense in depth: Resolve with `clear_notify = true` AFTER `delivery_watermark_seq >= opened_or_reopened_seq`
        // MUST NOT suppress the recovery event or clear `notify_due_at`.
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_id.clone(),
                    reason: ownrmm_proto::alert::AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: None,
                    clear_notify: true,
                    delivery_watermark_seq: 5,
                    opened_or_reopened_seq: 3,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 5),
                    alert_id: alert_id.clone(),
                    seq: 5,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::Warning,
                    flapping: false,
                    suppressed: true,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"resolved_reason":"recovered"}"#.to_owned(),
                    occurred_ms: t2_hold + 1_000,
                    notify_eligible: false,
                    notify_after_ms: None,
                }],
                t2_hold + 1_000,
            )
            .await
            .expect("defense-in-depth resolve");
            tx.commit().await.expect("commit resolve");
        }
        let ev5: (bool, bool) = sqlx::query_as(
            "SELECT suppressed, notify_eligible FROM app.alert_events WHERE alert_id = $1::uuid AND seq = 5",
        )
        .bind(alert_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("ev5");
        assert_eq!(ev5, (false, true), "already-fanned-out opening must never allow coalesced-away suppression");

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn al_21_wu_99_maintenance_silence_check_stage_1_flapping_and_archive() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("connect web");
        let tenant1 = id(&fixture_id(1, 1));
        let site1 = id(&fixture_id(1, 2));
        let actor = id(ADMIN);

        // 1. DB CHECK constraint forbids `maintenance_silenced_until` on non-`device_offline` alerts (`AL-21.1`).
        let sec_alert = new_id(191);
        let check_err = sqlx::query(
            "INSERT INTO app.alerts
                 (id, tenant_id, site_id, kind, severity, dedup_key, state, title, detail,
                  occurrences, opened_at, last_seen_at, maintenance_silenced_until)
             VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender_off', 'high', 'defender_off:chk', 'open',
                     'Defender off', '{}'::jsonb, 1, now(), now(), now() + interval '1 hour')",
        )
        .bind(sec_alert.as_str())
        .bind(tenant1.as_str())
        .bind(site1.as_str())
        .execute(&mut admin)
        .await
        .expect_err("non-device_offline alert must fail maintenance_silenced_until CHECK");
        assert_eq!(super::sqlstate(&check_err), "23514");

        // 2. Disable seeded route, add one webhook route, and create a device_offline alert with:
        //    Episode 1 opened (seq 1, drained), Episode 1 recovered (seq 2, UNDRAINED at t1_rec),
        //    and Episode 2 reopened (seq 3, notify_after = t2 + 60s, maintenance_silenced_until = t2 + 2h).
        let seeded_route = id(&fixture_id(1, 0x15));
        let route_id = new_id(192);
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            assert!(tx.set_alert_route_enabled(&seeded_route, false, T0).await.expect("disable seeded"));
            tx.create_alert_route(&NewAlertRoute {
                id: route_id.clone(),
                name: "ops-wu99".to_owned(),
                channel: AlertChannel::Webhook,
                min_severity: AlertSeverity::Warning,
                enabled: true,
                config_json: r#"{"url":"https://hooks.example.test/wu99"}"#.to_owned(),
                secret_sealed: None,
                updated_ms: T0,
            })
            .await
            .expect("create route");
            tx.commit().await.expect("commit route");
        }

        let alert_id = ownrmm_proto::alert::alert_incident_id(&tenant1, &format!("device_offline:site:{site1}"), 1);
        let t1 = 1_700_000_000_000u64;
        let t1_rec = t1 + 120_000;
        let t2 = t1 + 240_000;
        let t2_coal = t2 + 60_000;
        let t2_sil = t2 + 7_200_000;
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: None,
                    site_id: Some(site1.clone()),
                    kind: "device_offline".to_owned(),
                    dedup_key: format!("device_offline:site:{site1}"),
                    severity: AlertSeverity::Warning,
                    title: "1 device lost connectivity at site".to_owned(),
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(t1),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 1),
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Warning,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    occurred_ms: t1,
                    notify_eligible: true,
                    notify_after_ms: Some(t1),
                }],
                t1,
            )
            .await
            .expect("open ep1");
            tx.fanout_alert_deliveries(&alert_id, t1, 5, 100).await.expect("drain ep1 open");
            tx.commit().await.expect("commit ep1 open");
        }
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_id.clone(),
                    reason: ownrmm_proto::alert::AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(t1_rec),
                    clear_notify: false,
                    delivery_watermark_seq: 1,
                    opened_or_reopened_seq: 1,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 2),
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
                    occurred_ms: t1_rec,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                t1_rec,
            )
            .await
            .expect("resolve ep1");
            tx.commit().await.expect("commit ep1 rec");
        }
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Reopen {
                    alert_id: alert_id.clone(),
                    severity: AlertSeverity::Warning,
                    title: "1 device lost connectivity at site".to_owned(),
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(t2_coal),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 3),
                    alert_id: alert_id.clone(),
                    seq: 3,
                    event_kind: AlertEventKind::Reopened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Warning,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"offline_device_count":1}"#.to_owned(),
                    occurred_ms: t2,
                    notify_eligible: true,
                    notify_after_ms: Some(t2_coal),
                }],
                t2,
            )
            .await
            .expect("reopen ep2");
            let due = tx
                .update_site_offline_maintenance_silence(&alert_id, Some(t2_sil), Some(t2_coal), 3, t2)
                .await
                .expect("set silence");
            assert_eq!(due, Some(t1_rec), "earlier undrained seq 2 must remain due immediately");
            tx.commit().await.expect("commit ep2 reopen");
        }

        // Stage 1 at `t2 + 120s` (past 60s coalesce, inside 2h silence): MUST drain ONLY seq 2,
        // keep watermark = 2, set notify_due_at = t2_sil, and preserve maintenance_silenced_until = t2_sil!
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let out = tx.fanout_alert_deliveries(&alert_id, t2 + 120_000, 5, 100).await.expect("fanout mid");
            assert_eq!(out.queued, 1, "only earlier undrained seq 2 may fan out during silence");
            tx.commit().await.expect("commit mid");
        }
        let state_mid: (i64, Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT delivery_watermark_seq,
                    (extract(epoch FROM notify_due_at) * 1000)::bigint,
                    (extract(epoch FROM maintenance_silenced_until) * 1000)::bigint
             FROM app.alerts WHERE id = $1::uuid",
        )
        .bind(alert_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("state_mid");
        assert_eq!(
            state_mid,
            (2, Some(i64::try_from(t2_sil).expect("sil")), Some(i64::try_from(t2_sil).expect("sil")))
        );

        // 3. C-1: Entering flapping (`UpdateActive { flapping: true, schedule_notify_at_ms: Some(t2 + 300_000) }`)
        //    MUST clear `maintenance_silenced_until = NULL`, pull `notify_due_at` earlier via LEAST, and clear lease!
        let t_flap = t2 + 300_000;
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::UpdateActive {
                    alert_id: alert_id.clone(),
                    severity: AlertSeverity::Warning,
                    title: None,
                    detail_json: None,
                    bump_occurrences: false,
                    bump_version: true,
                    flapping: true,
                    flapping_since_ms: Some(t_flap),
                    observation_stale: false,
                    observation_stale_at_ms: None,
                    schedule_notify_at_ms: Some(t_flap),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant1, &alert_id, 4),
                    alert_id: alert_id.clone(),
                    seq: 4,
                    event_kind: AlertEventKind::FlappingSuppressed,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Warning,
                    flapping: true,
                    suppressed: true,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"transitions_in_window":4}"#.to_owned(),
                    occurred_ms: t_flap,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                t_flap,
            )
            .await
            .expect("enter flapping");
            tx.commit().await.expect("commit flapping");
        }
        let state_flap: (Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT (extract(epoch FROM notify_due_at) * 1000)::bigint,
                    (extract(epoch FROM maintenance_silenced_until) * 1000)::bigint
             FROM app.alerts WHERE id = $1::uuid",
        )
        .bind(alert_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("state_flap");
        assert_eq!(
            state_flap,
            (Some(i64::try_from(t_flap).expect("flap")), None),
            "AL-7.2 flapping must clear maintenance_silenced_until and pull notify_due_at earlier"
        );

        // 4. `archive_tenant` clears `maintenance_silenced_until = NULL` (`AL-21.6`).
        sqlx::query(
            "UPDATE app.alerts SET maintenance_silenced_until = now() + interval '2 hours' WHERE id = $1::uuid",
        )
        .bind(alert_id.as_str())
        .execute(&mut admin)
        .await
        .expect("seed silence for archive");
        sqlx::query(
            "UPDATE app.audit_chain_heads
             SET seq = 1, head_hash = decode(repeat('1f', 32), 'hex')
             WHERE tenant_id = $1::uuid",
        )
        .bind(tenant1.as_str())
        .execute(&mut admin)
        .await
        .expect("sync fixture chain head");
        {
            let scope = tenant_scope(&tenant1);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            let _ = tx.archive_tenant(&actor, t_flap + 1_000).await.expect("archive");
            tx.commit().await.expect("commit archive");
        }
        let after_archive: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM app.alerts WHERE tenant_id = $1::uuid AND maintenance_silenced_until IS NOT NULL",
        )
        .bind(tenant1.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("after_archive");
        assert_eq!(after_archive, 0, "archive_tenant must clear maintenance_silenced_until");

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}
