//! Database-level tests for outbound alert delivery persistence, lock ordering, queue bounds,
//! expired-lease guards, permanent-failure visibility, and cross-tenant sweep isolation
//! (`P2.6d`; `AL-28`, `AL-29`, `MT-135` to `MT-137`).

use ownrmm_proto::alert::{
    AlertActorKind, AlertChannel, AlertDeliveryStatus, AlertEventKind, AlertSeverity, AlertState, alert_event_id,
};

use super::{ADMIN, T0, fixture_id, id, new_id, two_tenants};
use crate::cross_tenant::{Claimed, due_alert_delivery, due_alert_delivery_attempts};
use crate::testing::run;
use crate::{
    AlertDeliveryTransition, AlertEventWrite, AlertTransitionWrite, CommitAlertDeliveryInput,
    CommitAlertDeliveryOutcome, Db, Hold, NewAlertRoute, QUEUE_OVERFLOW_ERROR_CODE, TenantScope,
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
    });
}
