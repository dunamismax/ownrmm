//! Incident tracking, monitor state machine persistence, concurrent ack-vs-recovery locking,
//! replay-stable deterministic event IDs, duplicate-key & Defender findings, site-grouped device-offline
//! tracking, cross-tenant sweeps/views, and query plan checks (`P2.6c`; `AL-1` to `AL-21`, `MT-130` to `MT-134`).

use std::time::{Duration, Instant};

use ownrmm_proto::alert::{
    AlertActorKind, AlertCursor, AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState,
    MonitorPhase, SiteOfflineMemberCursor, alert_event_id, alert_incident_id,
};
use ownrmm_proto::encoding::Id;
use sqlx::Row;

use super::{ADMIN, ADMIN_SESSION, T0, count, fixture_id, id, must, new_id, two_tenants};
use crate::cross_tenant::{
    Claimed, Presence, SaAlertsQuery, due_alert_delivery, due_offline_sites, due_stale_monitors, presence_flush,
    take_presence_epoch,
};
use crate::platform::PlatformTx;
use crate::testing::{run, waiting_for_a_lock};
use crate::{
    AcknowledgeOutcome, AlertEventWrite, AlertTransitionWrite, Db, DeletedSite, DuplicateIdentityEvent,
    DuplicateTrigger, ErrorKind, Hold, MonitorStateWrite, RevokedDevice, SiteOfflineMemberUpsert, SuperAdminView,
    TenantAlertFilter, TenantScope,
};

async fn until_waiting(db: &Db, expected: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await != expected {
        assert!(began.elapsed() < Duration::from_secs(20), "{expected} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn tech(tenant: u8) -> Id {
    id(&fixture_id(tenant, 0x40))
}

fn scope_for(tenant: &Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope")
}

#[test]
fn al_4_al_6_monitor_lifecycle_dedup_flap_reopen_stale_and_replay_stability() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let tenant = id(&fixture_id(1, 1));
        let site = id(&fixture_id(1, 2));
        let device = id(&fixture_id(1, 6));
        let dedup_key = format!("disk_space:{device}:C:");

        // Deterministic IDs survive fresh Db pools and replays (AL-4).
        let incident_1 = alert_incident_id(&tenant, &dedup_key, 1);
        assert_eq!(incident_1, alert_incident_id(&tenant, &dedup_key, 1));
        let ev1 = alert_event_id(&tenant, &incident_1, 1);
        let ev2 = alert_event_id(&tenant, &incident_1, 2);
        let ev3 = alert_event_id(&tenant, &incident_1, 3);
        let ev4 = alert_event_id(&tenant, &incident_1, 4);
        let ev5 = alert_event_id(&tenant, &incident_1, 5);
        let ev6 = alert_event_id(&tenant, &incident_1, 6);

        let scope = scope_for(&tenant);

        // 1. Debounce first failing observation (no alert row yet, stale_due_at set).
        let mut tx = scope.begin(&db).await.expect("begin debounce");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        assert!(tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock empty").is_none());
        let ms_id = new_id(100);
        tx.save_monitor_state(
            &MonitorStateWrite {
                id: ms_id.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                phase: MonitorPhase::Debouncing,
                incident_epoch: 0,
                alert_id: None,
                last_resolved_alert_id: None,
                last_resolved_at_ms: None,
                last_resolved_reason: None,
                consecutive_fail: 1,
                first_fail_at_ms: Some(T0),
                consecutive_ok: 0,
                first_ok_at_ms: None,
                flapping: false,
                flapping_since_ms: None,
                flap_stable_since_ms: None,
                flap_transitions_ms: Vec::new(),
                last_observed_at_ms: Some(T0),
                last_observation_key: Some("obs-1".to_owned()),
                last_sample_failing: Some(true),
                last_severity: Some(AlertSeverity::Warning),
                last_detail_json: r#"{"volume":"C:","free_pct":9}"#.to_owned(),
                last_owners_digest: None,
                stale_due_at_ms: Some(T0 + 60_000),
                lease_until_ms: None,
                updated_at_ms: T0,
            },
            false,
        )
        .await
        .expect("save debouncing");
        tx.commit().await.expect("commit debounce");

        // 2. Open incident on confirmed debounce (epoch 1, seq 1, notify_due_at set).
        let t_open = T0 + 300_000;
        let mut tx = scope.begin(&db).await.expect("begin open");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let loaded = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("ms exists");
        assert_eq!(loaded.phase, MonitorPhase::Debouncing);
        assert_eq!(loaded.consecutive_fail, 1);

        tx.apply_alert_transition(
            &AlertTransitionWrite::Open {
                alert_id: incident_1.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                severity: AlertSeverity::Warning,
                title: "Low disk space on C: (9% free)".to_owned(),
                detail_json: r#"{"volume":"C:","free_pct":9}"#.to_owned(),
                flapping: false,
                flapping_since_ms: None,
                notify_due_at_ms: Some(t_open),
            },
            &[AlertEventWrite {
                id: ev1.clone(),
                alert_id: incident_1.clone(),
                seq: 1,
                event_kind: AlertEventKind::Opened,
                state_after: AlertState::Open,
                severity: AlertSeverity::Warning,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"volume":"C:","free_pct":9}"#.to_owned(),
                occurred_ms: t_open,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            t_open,
        )
        .await
        .expect("open alert");
        tx.save_monitor_state(
            &MonitorStateWrite {
                id: loaded.id.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                phase: MonitorPhase::Open,
                incident_epoch: 1,
                alert_id: Some(incident_1.clone()),
                last_resolved_alert_id: None,
                last_resolved_at_ms: None,
                last_resolved_reason: None,
                consecutive_fail: 0,
                first_fail_at_ms: None,
                consecutive_ok: 0,
                first_ok_at_ms: None,
                flapping: false,
                flapping_since_ms: None,
                flap_stable_since_ms: None,
                flap_transitions_ms: vec![t_open],
                last_observed_at_ms: Some(t_open),
                last_observation_key: Some("obs-2".to_owned()),
                last_sample_failing: Some(true),
                last_severity: Some(AlertSeverity::Warning),
                last_detail_json: r#"{"volume":"C:","free_pct":9}"#.to_owned(),
                last_owners_digest: None,
                stale_due_at_ms: Some(t_open + 1_800_000),
                lease_until_ms: None,
                updated_at_ms: t_open,
            },
            true,
        )
        .await
        .expect("save open");
        tx.commit().await.expect("commit open");

        // 3. Deduplicated failing observation escalates severity & marks flapping -> suppressed effective status.
        let t_flap = t_open + 60_000;
        let mut tx = scope.begin(&db).await.expect("begin flap");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let loaded = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("ms");
        assert_eq!(loaded.alert_id.as_ref(), Some(&incident_1));
        assert_eq!(loaded.alert_last_event_seq, 1);

        tx.apply_alert_transition(
            &AlertTransitionWrite::UpdateActive {
                alert_id: incident_1.clone(),
                severity: AlertSeverity::Critical,
                title: Some("Low disk space on C: (4% free)".to_owned()),
                detail_json: Some(r#"{"volume":"C:","free_pct":4}"#.to_owned()),
                bump_occurrences: true,
                bump_version: true,
                flapping: true,
                flapping_since_ms: Some(t_flap),
                observation_stale: false,
                observation_stale_at_ms: None,
                schedule_notify_at_ms: Some(t_flap),
            },
            &[AlertEventWrite {
                id: ev2.clone(),
                alert_id: incident_1.clone(),
                seq: 2,
                event_kind: AlertEventKind::FlappingSuppressed,
                state_after: AlertState::Open,
                severity: AlertSeverity::Critical,
                flapping: true,
                suppressed: true,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"transitions":4}"#.to_owned(),
                occurred_ms: t_flap,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            t_flap,
        )
        .await
        .expect("flap alert");
        tx.save_monitor_state(
            &MonitorStateWrite {
                id: loaded.id.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                phase: MonitorPhase::Open,
                incident_epoch: 1,
                alert_id: Some(incident_1.clone()),
                last_resolved_alert_id: None,
                last_resolved_at_ms: None,
                last_resolved_reason: None,
                consecutive_fail: 0,
                first_fail_at_ms: None,
                consecutive_ok: 0,
                first_ok_at_ms: None,
                flapping: true,
                flapping_since_ms: Some(t_flap),
                flap_stable_since_ms: Some(t_flap),
                flap_transitions_ms: vec![t_open, t_flap],
                last_observed_at_ms: Some(t_flap),
                last_observation_key: Some("obs-3".to_owned()),
                last_sample_failing: Some(true),
                last_severity: Some(AlertSeverity::Critical),
                last_detail_json: r#"{"volume":"C:","free_pct":4}"#.to_owned(),
                last_owners_digest: None,
                // Place stale_due_at in the past relative to wall-clock `now()` so x_due_stale_monitors claims it!
                stale_due_at_ms: Some(1_000),
                lease_until_ms: None,
                updated_at_ms: t_flap,
            },
            true,
        )
        .await
        .expect("save flapping");
        tx.commit().await.expect("commit flap");

        // 4. x_due_stale_monitors claims the monitor; marking stale sets observation_stale = true without resolving!
        let claimed = due_stale_monitors(&db, 10).await.expect("due_stale_monitors");
        assert!(claimed.iter().any(|c| c.tenant == tenant && c.id == ms_id));
        // Second call respects the 5-minute lease.
        let claimed_again = due_stale_monitors(&db, 10).await.expect("due_stale_monitors 2");
        assert!(!claimed_again.iter().any(|c| c.id == ms_id));

        let t_stale = t_flap + 2_000_000;
        let mut tx = scope.begin(&db).await.expect("begin stale");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let loaded = tx.lock_monitor_state_by_id(&ms_id).await.expect("lock by id").expect("ms");
        tx.apply_alert_transition(
            &AlertTransitionWrite::UpdateActive {
                alert_id: incident_1.clone(),
                severity: AlertSeverity::Critical,
                title: None,
                detail_json: None,
                bump_occurrences: false,
                bump_version: true,
                flapping: true,
                flapping_since_ms: Some(t_flap),
                observation_stale: true,
                observation_stale_at_ms: Some(t_stale),
                schedule_notify_at_ms: None,
            },
            &[AlertEventWrite {
                id: ev3.clone(),
                alert_id: incident_1.clone(),
                seq: 3,
                event_kind: AlertEventKind::StaleMarked,
                state_after: AlertState::Open,
                severity: AlertSeverity::Critical,
                flapping: true,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"stale_after_ms":1800000}"#.to_owned(),
                occurred_ms: t_stale,
                notify_eligible: false,
                notify_after_ms: None,
            }],
            t_stale,
        )
        .await
        .expect("mark stale");
        tx.save_monitor_state(
            &MonitorStateWrite {
                id: loaded.id.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                phase: MonitorPhase::Open,
                incident_epoch: 1,
                alert_id: Some(incident_1.clone()),
                last_resolved_alert_id: None,
                last_resolved_at_ms: None,
                last_resolved_reason: None,
                consecutive_fail: 0,
                first_fail_at_ms: None,
                consecutive_ok: 0,
                first_ok_at_ms: None,
                flapping: true,
                flapping_since_ms: Some(t_flap),
                flap_stable_since_ms: Some(t_flap),
                flap_transitions_ms: vec![t_open, t_flap],
                last_observed_at_ms: Some(t_flap),
                last_observation_key: Some("obs-3".to_owned()),
                last_sample_failing: Some(true),
                last_severity: Some(AlertSeverity::Critical),
                last_detail_json: r#"{"volume":"C:","free_pct":4}"#.to_owned(),
                last_owners_digest: None,
                stale_due_at_ms: None,
                lease_until_ms: None,
                updated_at_ms: t_stale,
            },
            true,
        )
        .await
        .expect("save stale");
        tx.commit().await.expect("commit stale");

        // 5. Recovery clears flapping & stale and resolves the incident (seq 4).
        let t_rec = t_stale + 60_000;
        let mut tx = scope.begin(&db).await.expect("begin resolve");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let loaded = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("ms");
        assert!(loaded.alert_observation_stale);
        tx.apply_alert_transition(
            &AlertTransitionWrite::Resolve {
                alert_id: incident_1.clone(),
                reason: AlertResolvedReason::Recovered,
                schedule_notify_at_ms: Some(t_rec),
                clear_notify: false,
                delivery_watermark_seq: 0,
                opened_or_reopened_seq: 0,
            },
            &[AlertEventWrite {
                id: ev4.clone(),
                alert_id: incident_1.clone(),
                seq: 4,
                event_kind: AlertEventKind::Recovered,
                state_after: AlertState::Resolved,
                severity: AlertSeverity::Critical,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"free_pct":25}"#.to_owned(),
                occurred_ms: t_rec,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            t_rec,
        )
        .await
        .expect("resolve alert");
        tx.save_monitor_state(
            &MonitorStateWrite {
                id: loaded.id.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                phase: MonitorPhase::Healthy,
                incident_epoch: 1,
                alert_id: None,
                last_resolved_alert_id: Some(incident_1.clone()),
                last_resolved_at_ms: Some(t_rec),
                last_resolved_reason: Some(AlertResolvedReason::Recovered),
                consecutive_fail: 0,
                first_fail_at_ms: None,
                consecutive_ok: 0,
                first_ok_at_ms: None,
                flapping: false,
                flapping_since_ms: None,
                flap_stable_since_ms: None,
                flap_transitions_ms: vec![t_open, t_flap, t_rec],
                last_observed_at_ms: Some(t_rec),
                last_observation_key: Some("obs-4".to_owned()),
                last_sample_failing: Some(false),
                last_severity: Some(AlertSeverity::Critical),
                last_detail_json: r#"{"free_pct":25}"#.to_owned(),
                last_owners_digest: None,
                stale_due_at_ms: None,
                lease_until_ms: None,
                updated_at_ms: t_rec,
            },
            true,
        )
        .await
        .expect("save healthy");
        tx.commit().await.expect("commit resolve");

        // 6. Reopen in place within reopen window (same alert_id, reopen_count = 1, seq 5, cleared ack).
        let t_reopen = t_rec + 300_000;
        let mut tx = scope.begin(&db).await.expect("begin reopen");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let loaded = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("ms");
        assert_eq!(loaded.last_resolved_alert_id.as_ref(), Some(&incident_1));
        assert_eq!(loaded.last_resolved_event_seq, 4);

        tx.apply_alert_transition(
            &AlertTransitionWrite::Reopen {
                alert_id: incident_1.clone(),
                severity: AlertSeverity::Warning,
                title: "Low disk space on C: (8% free)".to_owned(),
                detail_json: r#"{"volume":"C:","free_pct":8}"#.to_owned(),
                flapping: false,
                flapping_since_ms: None,
                notify_due_at_ms: Some(t_reopen),
            },
            &[AlertEventWrite {
                id: ev5.clone(),
                alert_id: incident_1.clone(),
                seq: 5,
                event_kind: AlertEventKind::Reopened,
                state_after: AlertState::Open,
                severity: AlertSeverity::Warning,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"reopen_count":1}"#.to_owned(),
                occurred_ms: t_reopen,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            t_reopen,
        )
        .await
        .expect("reopen alert");
        tx.save_monitor_state(
            &MonitorStateWrite {
                id: loaded.id.clone(),
                device_id: Some(device.clone()),
                site_id: Some(site.clone()),
                kind: "disk_space".to_owned(),
                dedup_key: dedup_key.clone(),
                phase: MonitorPhase::Open,
                incident_epoch: 1,
                alert_id: Some(incident_1.clone()),
                last_resolved_alert_id: None,
                last_resolved_at_ms: None,
                last_resolved_reason: None,
                consecutive_fail: 0,
                first_fail_at_ms: None,
                consecutive_ok: 0,
                first_ok_at_ms: None,
                flapping: false,
                flapping_since_ms: None,
                flap_stable_since_ms: None,
                flap_transitions_ms: vec![t_open, t_flap, t_rec, t_reopen],
                last_observed_at_ms: Some(t_reopen),
                last_observation_key: Some("obs-5".to_owned()),
                last_sample_failing: Some(true),
                last_severity: Some(AlertSeverity::Warning),
                last_detail_json: r#"{"volume":"C:","free_pct":8}"#.to_owned(),
                last_owners_digest: None,
                stale_due_at_ms: Some(t_reopen + 1_800_000),
                lease_until_ms: None,
                updated_at_ms: t_reopen,
            },
            true,
        )
        .await
        .expect("save reopened");
        tx.commit().await.expect("commit reopen");

        // 7. Reconnect with a fresh Db pool ("server restart") and verify exact event IDs & detail!
        drop(db);
        let db2 = database.connect(4).await;
        let scope2 = scope_for(&tenant);
        let mut rtx = scope2.begin_read(&db2).await.expect("begin read");
        let detail = rtx.alert_detail(&incident_1).await.expect("alert_detail").expect("incident exists");
        assert_eq!(detail.alert.id, incident_1);
        assert_eq!(detail.alert.state, AlertState::Open);
        assert_eq!(detail.alert.reopen_count, 1);
        assert_eq!(detail.alert.occurrences, 3);
        assert_eq!(detail.alert.last_event_seq, 5);
        assert_eq!(detail.alert.last_event_id.as_ref(), Some(&ev5));
        assert_eq!(detail.events.len(), 5);
        // Events returned newest-first (seq 5..=1) with deterministic replay-stable UUIDs.
        assert_eq!(detail.events[0].id, ev5);
        assert_eq!(detail.events[0].event_kind, AlertEventKind::Reopened);
        assert_eq!(detail.events[1].id, ev4);
        assert_eq!(detail.events[2].id, ev3);
        assert_eq!(detail.events[3].id, ev2);
        assert_eq!(detail.events[4].id, ev1);
        assert_ne!(ev6, ev5);

        // Tenant 2 cannot see tenant 1's incident.
        let other_scope = scope_for(&id(&fixture_id(2, 1)));
        let mut other_rtx = other_scope.begin_read(&db2).await.expect("tenant 2 read");
        assert!(other_rtx.alert_detail(&incident_1).await.expect("tenant 2 detail").is_none());

        drop((rtx, other_rtx, db2));
        database.destroy().await;
    });
}

#[test]
fn al_9_mt_131_concurrent_ack_vs_recovery_race_both_interleavings() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let tenant = id(&fixture_id(1, 1));
        let site = id(&fixture_id(1, 2));
        let device = id(&fixture_id(1, 6));
        let operator = tech(1);

        // Helper to seed one open alert for each race interleaving.
        let seed_open = |db: Db, tenant: Id, site: Id, device: Id, alert_id: Id, dedup_key: String| async move {
            let scope = scope_for(&tenant);
            let mut tx = scope.begin(&db).await.expect("seed open tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            let ev1 = alert_event_id(&tenant, &alert_id, 1);
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: Some(device.clone()),
                    site_id: Some(site.clone()),
                    kind: "service_state".to_owned(),
                    dedup_key,
                    severity: AlertSeverity::High,
                    title: "Service stopped".to_owned(),
                    detail_json: r#"{"service":"Spooler"}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(T0),
                },
                &[AlertEventWrite {
                    id: ev1,
                    alert_id,
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"service":"Spooler"}"#.to_owned(),
                    occurred_ms: T0,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                T0,
            )
            .await
            .expect("open");
            tx.commit().await.expect("commit seed");
        };

        // --- Interleaving A: Ack acquires FOR NO KEY UPDATE on app.alerts first, recovery waits ---
        let alert_a = alert_incident_id(&tenant, "race:a", 1);
        seed_open(db.clone(), tenant.clone(), site.clone(), device.clone(), alert_a.clone(), "race:a".to_owned()).await;

        let scope = scope_for(&tenant);
        let mut ack_tx = scope.begin(&db).await.expect("ack tx");
        ack_tx.lock_tenant(Hold::Shared).await.expect("ack lock tenant");
        let ack_out = ack_tx
            .acknowledge_alert(&operator, &alert_a, Some("Investigating Spooler"), T0 + 1_000)
            .await
            .expect("ack first");
        let AcknowledgeOutcome::Acknowledged(ack_resp) = ack_out else {
            panic!("expected Acknowledged, got {ack_out:?}");
        };
        assert_eq!(ack_resp.alert.state, AlertState::Acknowledged);
        assert_eq!(ack_resp.event.seq, 2);

        // Concurrent recovery attempts to resolve while ack_tx holds FOR NO KEY UPDATE on app.alerts.
        let db_rec = db.clone();
        let tenant_rec = tenant.clone();
        let alert_a_rec = alert_a.clone();
        let rec_task = tokio::spawn(async move {
            let scope = scope_for(&tenant_rec);
            let mut tx = scope.begin(&db_rec).await.expect("rec tx");
            tx.lock_tenant(Hold::Shared).await.expect("rec lock tenant");
            // Intentionally pass stale seq=2 (as if recovery read before ack); apply_alert_transition MUST
            // renumber strictly above the locked row's live last_event_seq (seq=2 -> seq=3)!
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_a_rec.clone(),
                    reason: AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(T0 + 2_000),
                    clear_notify: false,
                    delivery_watermark_seq: 0,
                    opened_or_reopened_seq: 0,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant_rec, &alert_a_rec, 2),
                    alert_id: alert_a_rec.clone(),
                    seq: 2,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"service":"Spooler","running":true}"#.to_owned(),
                    occurred_ms: T0 + 2_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                T0 + 2_000,
            )
            .await
            .expect("resolve after ack");
            tx.commit().await.expect("commit resolve");
        });

        until_waiting(&db, 1).await;
        ack_tx.commit().await.expect("commit ack");
        rec_task.await.expect("rec_task join");

        let mut rtx = scope.begin_read(&db).await.expect("read a");
        let detail_a = rtx.alert_detail(&alert_a).await.expect("detail a").expect("exists a");
        assert_eq!(detail_a.alert.state, AlertState::Resolved);
        assert_eq!(detail_a.alert.acknowledged_by.as_ref(), Some(&operator));
        assert_eq!(detail_a.acknowledged_note.as_deref(), Some("Investigating Spooler"));
        assert_eq!(detail_a.alert.last_event_seq, 3);
        assert_eq!(detail_a.events.len(), 3);
        assert_eq!(detail_a.events[0].event_kind, AlertEventKind::Recovered);
        assert_eq!(detail_a.events[0].seq, 3);
        assert_eq!(detail_a.events[0].id, alert_event_id(&tenant, &alert_a, 3));
        assert_eq!(detail_a.events[1].event_kind, AlertEventKind::Acknowledged);
        assert_eq!(detail_a.events[1].seq, 2);
        drop(rtx);

        let ack_audits_a = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.audit_events WHERE tenant_id = '{tenant}' AND action = 'alert.acknowledge'"
            ),
        )
        .await;
        assert_eq!(ack_audits_a, 1);

        // --- Interleaving B: Recovery acquires FOR NO KEY UPDATE on app.alerts first, ack waits ---
        let alert_b = alert_incident_id(&tenant, "race:b", 1);
        seed_open(db.clone(), tenant.clone(), site.clone(), device.clone(), alert_b.clone(), "race:b".to_owned()).await;

        let mut rec_tx = scope.begin(&db).await.expect("rec b tx");
        rec_tx.lock_tenant(Hold::Shared).await.expect("rec b lock tenant");
        rec_tx
            .apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_b.clone(),
                    reason: AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(T0 + 3_000),
                    clear_notify: false,
                    delivery_watermark_seq: 0,
                    opened_or_reopened_seq: 0,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant, &alert_b, 2),
                    alert_id: alert_b.clone(),
                    seq: 2,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"service":"Spooler","running":true}"#.to_owned(),
                    occurred_ms: T0 + 3_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                T0 + 3_000,
            )
            .await
            .expect("resolve b");

        let db_ack = db.clone();
        let tenant_ack = tenant.clone();
        let alert_b_ack = alert_b.clone();
        let op_ack = operator.clone();
        let ack_task = tokio::spawn(async move {
            let scope = scope_for(&tenant_ack);
            let mut tx = scope.begin(&db_ack).await.expect("ack b tx");
            tx.lock_tenant(Hold::Shared).await.expect("ack b lock tenant");
            let out =
                tx.acknowledge_alert(&op_ack, &alert_b_ack, Some("Too late"), T0 + 4_000).await.expect("ack b result");
            tx.commit().await.expect("commit ack b");
            out
        });

        until_waiting(&db, 1).await;
        rec_tx.commit().await.expect("commit rec b");
        let ack_b_out = ack_task.await.expect("ack_task join");
        match ack_b_out {
            AcknowledgeOutcome::AlreadyResolved(summary) => {
                assert_eq!(summary.state, AlertState::Resolved);
                assert_eq!(summary.acknowledged_by, None);
            }
            other => panic!("expected AlreadyResolved, got {other:?}"),
        }

        // Zero extra events and zero extra audit entries written for alert_b!
        let ack_audits_after_b = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.audit_events WHERE tenant_id = '{tenant}' AND action = 'alert.acknowledge'"
            ),
        )
        .await;
        assert_eq!(ack_audits_after_b, 1, "losing ack must write zero alert.acknowledge audit rows");

        let mut rtx = scope.begin_read(&db).await.expect("read b");
        let detail_b = rtx.alert_detail(&alert_b).await.expect("detail b").expect("exists b");
        assert_eq!(detail_b.events.len(), 2);
        assert_eq!(detail_b.acknowledged_note, None);

        drop((rtx, db));
        database.destroy().await;
    });
}

#[test]
fn al_17_mt_132_site_grouped_device_offline_ten_drop_nine_restore_revoke_and_archive() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let tenant = id(&fixture_id(1, 1));
        let site_1 = id(&fixture_id(1, 2));
        let token = id(&fixture_id(1, 5));
        let scope = scope_for(&tenant);

        // Create 10 active devices at site_1.
        let mut devices = Vec::with_capacity(10);
        for i in 0..10u32 {
            let dev_id = new_id(200 + i);
            must(
                &mut admin,
                &format!(
                    "INSERT INTO app.devices (id, tenant_id, site_id, enrollment_token_id, enrolled_at, hostname, os_family, arch, agent_version)
                     VALUES ('{dev_id}', '{tenant}', '{site_1}', '{token}', now(), 'clinic-ws-{i:02}', 'windows', 'x86_64', '0.1.0')"
                ),
            )
            .await;
            devices.push(dev_id);
        }

        // Mark all 10 devices last_seen 5 minutes ago (past the 180s offline threshold relative to PG now()).
        let old_ms: i64 =
            sqlx::query_scalar("SELECT (extract(epoch FROM (now() - interval '5 minutes')) * 1000)::bigint")
                .fetch_one(&mut admin)
                .await
                .expect("old_ms");
        let old_u64 = u64::try_from(old_ms).expect("positive ms");
        let epoch = take_presence_epoch(&db).await.expect("take presence epoch");
        let batch: Vec<Presence> = devices
            .iter()
            .map(|d| Presence { tenant: tenant.clone(), device: d.clone(), seen_ms: old_u64, connected: false })
            .collect();
        assert_eq!(presence_flush(&db, epoch, &batch).await.expect("flush offline"), 10);

        // x_due_offline_sites claims site_1 once!
        let claimed = due_offline_sites(&db, 10).await.expect("due_offline_sites");
        assert!(claimed.iter().any(|c| c.tenant == tenant && c.id == site_1));
        // Second call sees site_offline_lease_until held.
        let claimed_2 = due_offline_sites(&db, 10).await.expect("due_offline_sites 2");
        assert!(!claimed_2.iter().any(|c| c.id == site_1));

        // Evaluate site_1 and open ONE site-level device_offline incident with 10 site_offline_members.
        let dedup_key = format!("device_offline:{site_1}");
        let site_alert_id = alert_incident_id(&tenant, &dedup_key, 1);
        let t_now = old_u64 + 300_000;
        let mut tx = scope.begin(&db).await.expect("begin site open");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        assert!(tx.lock_site_for_offline_check(&site_1, None).await.expect("lock site"));
        let (site_devs, _active_members) = tx.list_site_devices_for_offline(&site_1).await.expect("list site devs");
        assert!(site_devs.len() >= 10);

        tx.apply_alert_transition(
            &AlertTransitionWrite::Open {
                alert_id: site_alert_id.clone(),
                device_id: None,
                site_id: Some(site_1.clone()),
                kind: "device_offline".to_owned(),
                dedup_key: dedup_key.clone(),
                severity: AlertSeverity::High,
                title: "10 devices offline at hq".to_owned(),
                detail_json: r#"{"offline_count":10,"site_name":"hq"}"#.to_owned(),
                flapping: false,
                flapping_since_ms: None,
                notify_due_at_ms: Some(1_000),
            },
            &[AlertEventWrite {
                id: alert_event_id(&tenant, &site_alert_id, 1),
                alert_id: site_alert_id.clone(),
                seq: 1,
                event_kind: AlertEventKind::Opened,
                state_after: AlertState::Open,
                severity: AlertSeverity::High,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"offline_count":10}"#.to_owned(),
                occurred_ms: t_now,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            t_now,
        )
        .await
        .expect("open site alert");

        let upserts: Vec<SiteOfflineMemberUpsert> = devices
            .iter()
            .enumerate()
            .map(|(idx, d)| SiteOfflineMemberUpsert {
                row_id: new_id(400 + u32::try_from(idx).expect("idx")),
                device_id: d.clone(),
                last_seen_ms: old_u64,
            })
            .collect();
        tx.upsert_site_offline_members(&site_alert_id, &site_1, &upserts, t_now).await.expect("upsert 10 members");
        tx.commit().await.expect("commit site open");

        // Exactly ONE notification claim for the site incident (not 10!).
        let deliveries = due_alert_delivery(&db, 50).await.expect("due_alert_delivery");
        let site_claims: Vec<_> = deliveries.iter().filter(|c| c.id == site_alert_id).collect();
        assert_eq!(site_claims.len(), 1);

        // Verify paginated member listing returns all 10 offline devices across pages of size 4.
        let mut rtx = scope.begin_read(&db).await.expect("read members");
        let mut seen_members = Vec::new();
        let mut cursor: Option<SiteOfflineMemberCursor> = None;
        loop {
            let page = rtx
                .list_site_offline_members(&site_alert_id, true, cursor.as_ref(), 4)
                .await
                .expect("members page")
                .expect("alert exists");
            seen_members.extend(page.members);
            match page.next_cursor {
                Some(raw) => cursor = Some(SiteOfflineMemberCursor::parse(&raw).expect("valid cursor")),
                None => break,
            }
        }
        assert_eq!(seen_members.len(), 10);
        drop(rtx);

        // Restore 9 of the 10 devices -> incident stays OPEN with 1 active member left!
        let fresh_ms: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM now()) * 1000)::bigint")
            .fetch_one(&mut admin)
            .await
            .expect("fresh_ms");
        let fresh_u64 = u64::try_from(fresh_ms).expect("fresh positive");
        let recover_9: Vec<Presence> = devices[..9]
            .iter()
            .map(|d| Presence { tenant: tenant.clone(), device: d.clone(), seen_ms: fresh_u64, connected: true })
            .collect();
        assert_eq!(presence_flush(&db, epoch, &recover_9).await.expect("flush 9 online"), 9);

        // Sweep wakes up again because 9 active members now have last_seen_at > now() - 180s!
        let claimed_rec = due_offline_sites(&db, 10).await.expect("due_offline_sites rec");
        assert!(claimed_rec.iter().any(|c| c.id == site_1));

        let mut tx = scope.begin(&db).await.expect("begin partial recover");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        tx.lock_site_for_offline_check(&site_1, None).await.expect("lock site");
        tx.apply_alert_transition(
            &AlertTransitionWrite::UpdateActive {
                alert_id: site_alert_id.clone(),
                severity: AlertSeverity::High,
                title: Some("1 device offline at hq".to_owned()),
                detail_json: Some(r#"{"offline_count":1,"site_name":"hq"}"#.to_owned()),
                bump_occurrences: false,
                bump_version: true,
                flapping: false,
                flapping_since_ms: None,
                observation_stale: false,
                observation_stale_at_ms: None,
                schedule_notify_at_ms: None,
            },
            &[AlertEventWrite {
                id: alert_event_id(&tenant, &site_alert_id, 2),
                alert_id: site_alert_id.clone(),
                seq: 2,
                event_kind: AlertEventKind::SiteGroupUpdated,
                state_after: AlertState::Open,
                severity: AlertSeverity::High,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"recovered":9,"remaining":1}"#.to_owned(),
                occurred_ms: fresh_u64,
                notify_eligible: false,
                notify_after_ms: None,
            }],
            fresh_u64,
        )
        .await
        .expect("update site alert");
        tx.mark_site_offline_members_recovered(&site_alert_id, &devices[..9], fresh_u64)
            .await
            .expect("recover 9 members");
        tx.commit().await.expect("commit partial");

        let mut rtx = scope.begin_read(&db).await.expect("read partial");
        let detail = rtx.alert_detail(&site_alert_id).await.expect("detail").expect("exists");
        assert_eq!(detail.alert.state, AlertState::Open);
        assert_eq!(detail.alert.offline_member_count, 1);
        let active_page = rtx
            .list_site_offline_members(&site_alert_id, true, None, 50)
            .await
            .expect("active members")
            .expect("exists");
        assert_eq!(active_page.members.len(), 1);
        assert_eq!(active_page.members[0].device_id, devices[9]);
        drop(rtx);

        // Revoking the 10th device closes its active site_offline_members row and resolves its own device alerts!
        let dev10 = devices[9].clone();
        let mut tx = scope.begin(&db).await.expect("begin dev10 alert");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let dup = tx
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: alert_incident_id(&tenant, &format!("duplicate_identity:{dev10}"), 1),
                device_id: dev10.clone(),
                trigger: DuplicateTrigger::LivePong,
                replacements_in_window: 1,
                new_session_id: new_id(701),
                previous_session_id: new_id(700),
                now_ms: fresh_u64,
            })
            .await
            .expect("record dup")
            .expect("device exists");
        assert!(dup.opened);
        tx.commit().await.expect("commit dup");

        let mut tx = scope.begin(&db).await.expect("begin revoke");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        let revoked = tx.revoke_device(&dev10, fresh_u64 + 1_000).await.expect("revoke");
        assert!(matches!(revoked, RevokedDevice::Revoked { .. }));
        tx.commit().await.expect("commit revoke");

        // Confirm dev10's duplicate_identity alert resolved with device_revoked AND its offline member closed!
        let mut rtx = scope.begin_read(&db).await.expect("read after revoke");
        let dup_detail = rtx.alert_detail(&dup.alert_id).await.expect("dup detail").expect("exists");
        assert_eq!(dup_detail.alert.state, AlertState::Resolved);
        assert_eq!(dup_detail.alert.resolved_reason, Some(AlertResolvedReason::DeviceRevoked));
        assert_eq!(dup_detail.alert.site_id.as_ref(), Some(&site_1));
        assert_eq!(dup_detail.events.len(), 2);
        assert_eq!(dup_detail.events[0].event_kind, AlertEventKind::Resolved);
        assert_eq!(dup_detail.events[1].event_kind, AlertEventKind::Opened);

        let active_after_revoke = rtx
            .list_site_offline_members(&site_alert_id, true, None, 50)
            .await
            .expect("active after revoke")
            .expect("exists");
        assert!(active_after_revoke.members.is_empty());
        drop(rtx);

        // Site deletion is refused (InUse) while alerts/monitor_states reference site_1.
        let mut tx = scope.begin(&db).await.expect("begin delete site");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant exclusive");
        let del = tx.delete_site(&site_1).await.expect("delete site");
        assert_eq!(del, DeletedSite::InUse);
        drop(tx);

        // Archiving tenant 1 clears notify_due_at, monitor_states.stale_due_at/lease_until, and site leases!
        let mut tx = scope.begin(&db).await.expect("begin archive");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant exclusive");
        tx.archive_tenant(&id(ADMIN), fresh_u64 + 3_000).await.expect("archive");
        tx.commit().await.expect("commit archive");

        let remaining_schedules = count(
            &mut admin,
            &format!(
                "SELECT (SELECT count(*) FROM app.alerts WHERE tenant_id = '{tenant}' AND (notify_due_at IS NOT NULL OR lease_until IS NOT NULL))
                      + (SELECT count(*) FROM app.monitor_states WHERE tenant_id = '{tenant}' AND (stale_due_at IS NOT NULL OR lease_until IS NOT NULL))
                      + (SELECT count(*) FROM app.sites WHERE tenant_id = '{tenant}' AND site_offline_lease_until IS NOT NULL)"
            ),
        )
        .await;
        assert_eq!(remaining_schedules, 0, "archive_tenant must clear every alert/monitor/site schedule and lease");

        drop(db);
        database.destroy().await;
    });
}

#[test]
fn mt_133_mt_134_sa_list_alerts_scope_audit_pagination_and_defender_findings() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let t1 = id(&fixture_id(1, 1));
        let s1 = id(&fixture_id(1, 2));
        let d1 = id(&fixture_id(1, 6));
        let _t2 = id(&fixture_id(2, 1));
        let s2 = id(&fixture_id(2, 2));
        let d2 = id(&fixture_id(2, 6));

        // Create Defender unauthorized-exclusion (DF-56) and managed-elsewhere (DF-41) incidents in tenant 1.
        let scope1 = scope_for(&t1);
        let unauth_id = alert_incident_id(&t1, &format!("defender_unauthorized_exclusion:{d1}"), 1);
        let managed_id = alert_incident_id(&t1, &format!("defender_managed_elsewhere:{d1}"), 1);
        let mut tx = scope1.begin(&db).await.expect("begin defender alerts");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        tx.apply_alert_transition(
            &AlertTransitionWrite::Open {
                alert_id: unauth_id.clone(),
                device_id: Some(d1.clone()),
                site_id: Some(s1.clone()),
                kind: "defender_unauthorized_exclusion".to_owned(),
                dedup_key: format!("defender_unauthorized_exclusion:{d1}"),
                severity: AlertSeverity::Critical,
                title: "Unauthorized Defender exclusions detected".to_owned(),
                detail_json: r#"{"paths":["C:\\Temp\\bad"]}"#.to_owned(),
                flapping: false,
                flapping_since_ms: None,
                notify_due_at_ms: Some(T0 + 10_000),
            },
            &[AlertEventWrite {
                id: alert_event_id(&t1, &unauth_id, 1),
                alert_id: unauth_id.clone(),
                seq: 1,
                event_kind: AlertEventKind::Opened,
                state_after: AlertState::Open,
                severity: AlertSeverity::Critical,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"paths":["C:\\Temp\\bad"]}"#.to_owned(),
                occurred_ms: T0 + 10_000,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            T0 + 10_000,
        )
        .await
        .expect("open unauth exclusion");
        tx.commit().await.expect("commit unauth exclusion");

        let mut tx = scope1.begin(&db).await.expect("begin managed elsewhere");
        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
        tx.apply_alert_transition(
            &AlertTransitionWrite::Open {
                alert_id: managed_id.clone(),
                device_id: Some(d1.clone()),
                site_id: Some(s1.clone()),
                kind: "defender_managed_elsewhere".to_owned(),
                dedup_key: format!("defender_managed_elsewhere:{d1}"),
                severity: AlertSeverity::Warning,
                title: "Defender settings managed by Group Policy".to_owned(),
                detail_json: r#"{"owners":["gpo"]}"#.to_owned(),
                flapping: false,
                flapping_since_ms: None,
                notify_due_at_ms: Some(T0 + 20_000),
            },
            &[AlertEventWrite {
                id: alert_event_id(&t1, &managed_id, 1),
                alert_id: managed_id.clone(),
                seq: 1,
                event_kind: AlertEventKind::Opened,
                state_after: AlertState::Open,
                severity: AlertSeverity::Warning,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"owners":["gpo"]}"#.to_owned(),
                occurred_ms: T0 + 20_000,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            T0 + 20_000,
        )
        .await
        .expect("open managed elsewhere");
        // Emit DF-41 authority_changed event on managed_id.
        tx.apply_alert_transition(
            &AlertTransitionWrite::UpdateActive {
                alert_id: managed_id.clone(),
                severity: AlertSeverity::Warning,
                title: Some("Defender settings managed by Group Policy, Intune".to_owned()),
                detail_json: Some(r#"{"owners":["gpo","intune"]}"#.to_owned()),
                bump_occurrences: true,
                bump_version: true,
                flapping: false,
                flapping_since_ms: None,
                observation_stale: false,
                observation_stale_at_ms: None,
                schedule_notify_at_ms: Some(T0 + 30_000),
            },
            &[AlertEventWrite {
                id: alert_event_id(&t1, &managed_id, 2),
                alert_id: managed_id.clone(),
                seq: 2,
                event_kind: AlertEventKind::AuthorityChanged,
                state_after: AlertState::Open,
                severity: AlertSeverity::Warning,
                flapping: false,
                suppressed: false,
                actor_kind: AlertActorKind::System,
                actor_id: None,
                detail_json: r#"{"owners":["gpo","intune"]}"#.to_owned(),
                occurred_ms: T0 + 30_000,
                notify_eligible: true,
                notify_after_ms: None,
            }],
            T0 + 30_000,
        )
        .await
        .expect("authority changed");
        tx.commit().await.expect("commit defender alerts");

        let sa_view = SuperAdminView { operator: id(ADMIN), session: id(ADMIN_SESSION) };

        // 1. Mismatched tenant + site returns Ok(None) (P0002) and writes ZERO sa_view_uses (MT-94, MT-133)!
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx bad scope");
        ptx.lock_actor(&sa_view.operator, &sa_view.session).await.expect("lock actor");
        let missing = ptx
            .sa_list_alerts(
                &sa_view,
                &SaAlertsQuery { tenant_id: Some(&t1), site_id: Some(&s2), limit: 50, ..Default::default() },
                T0 + 40_000,
            )
            .await
            .expect("bad scope result");
        assert!(missing.is_none());
        ptx.commit().await.expect("commit bad scope");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sa_view_uses").await, 0);

        // 2. Non-super_admin is refused with 42501 / Denied!
        let tech_id = tech(1);
        let tech_sess = new_id(901);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at)
                 VALUES ('{tech_sess}', '{tech_id}', decode(repeat('91', 32), 'hex'), now(), now() + interval '1 day')"
            ),
        )
        .await;
        let tech_view = SuperAdminView { operator: tech_id.clone(), session: tech_sess.clone() };
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx non-sa");
        ptx.lock_actor(&tech_id, &tech_sess).await.expect("lock tech");
        let denied = ptx
            .sa_list_alerts(&tech_view, &SaAlertsQuery { limit: 10, ..Default::default() }, T0 + 40_000)
            .await
            .expect_err("non-super-admin must be denied");
        assert_eq!(denied.kind(), ErrorKind::Denied);
        drop(ptx);

        // 3. Valid fleet call succeeds, records ONE sa_view_uses row, and paginates with keyset cursor!
        let mut all_ids = Vec::new();
        let mut cursor: Option<AlertCursor> = None;
        let mut expected_total = 0u64;
        for step in 0..10u64 {
            let mut ptx = PlatformTx::begin(&db).await.expect("ptx page");
            ptx.lock_actor(&sa_view.operator, &sa_view.session).await.expect("lock sa");
            let page = ptx
                .sa_list_alerts(
                    &sa_view,
                    &SaAlertsQuery { after: cursor.as_ref(), limit: 2, ..Default::default() },
                    T0 + 50_000 + step * 1_000,
                )
                .await
                .expect("sa page")
                .expect("valid scope");
            ptx.commit().await.expect("commit sa page");
            expected_total =
                page.totals.open + page.totals.acknowledged + page.totals.suppressed + page.totals.resolved;
            all_ids.extend(page.alerts.into_iter().map(|a| a.id));
            match page.next_cursor {
                Some(raw) => cursor = Some(AlertCursor::parse(&raw).expect("valid alert cursor")),
                None => break,
            }
        }
        // Fixture has 1 alert in tenant 1 + 1 in tenant 2 + 2 new Defender alerts = 4 total!
        assert_eq!(expected_total, 4);
        assert_eq!(all_ids.len(), 4);
        assert!(all_ids.contains(&unauth_id));
        assert!(all_ids.contains(&managed_id));
        // Hourly deduplication: only 1 sa_view_uses row for view = 'alerts'.
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sa_view_uses WHERE view = 'alerts'").await, 1);

        // 4. Tenant-scoped list_alerts with kind/status filters matches exact totals.
        let mut rtx = scope1.begin_read(&db).await.expect("tenant list");
        let list = rtx
            .list_alerts(&TenantAlertFilter {
                site_id: Some(&s1),
                device_id: Some(&d1),
                status: Some(AlertEffectiveStatus::Open),
                limit: 50,
                ..Default::default()
            })
            .await
            .expect("list_alerts");
        assert_eq!(list.alerts.len(), 3); // fixture open alert + 2 Defender alerts
        assert_eq!(list.totals.open, 3);
        assert_eq!(list.totals.resolved, 0);
        assert_eq!(list.next_cursor, None);
        // Foreign device returns empty.
        let foreign = rtx
            .list_alerts(&TenantAlertFilter { device_id: Some(&d2), limit: 50, ..Default::default() })
            .await
            .expect("foreign device filter");
        assert!(foreign.alerts.is_empty());

        drop((rtx, db));
        database.destroy().await;
    });
}

#[test]
fn mt_134_alert_query_plans_use_expected_indexes() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let t1 = fixture_id(1, 1);
        let s1 = fixture_id(1, 2);
        let d1 = fixture_id(1, 6);
        let a1 = fixture_id(1, 0x14);
        let t2 = fixture_id(2, 1);
        let s2 = fixture_id(2, 2);
        let d2 = fixture_id(2, 6);
        // Seed multi-tenant cardinality (500 alerts in tenant 1 + 500 in tenant 2, 300 events, 300 site-offline
        // members) so PG selects the real indexes naturally without planner overrides.
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.alerts
                     (id, tenant_id, site_id, device_id, kind, severity, state, dedup_key, title,
                      opened_at, last_seen_at, resolved_at, resolved_reason)
                 SELECT ('00000001-1111-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        '{t1}', '{s1}', '{d1}', 'disk_space', 'warning', 'resolved',
                        'disk_space:bulk:' || g, 'Bulk alert ' || g,
                        now() - (g || ' seconds')::interval,
                        now() - (g || ' seconds')::interval,
                        now() - (g || ' seconds')::interval,
                        'recovered'
                 FROM generate_series(1, 500) AS g;
                 INSERT INTO app.alerts
                     (id, tenant_id, site_id, device_id, kind, severity, state, dedup_key, title,
                      opened_at, last_seen_at, resolved_at, resolved_reason)
                 SELECT ('00000002-1111-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        '{t2}', '{s2}', '{d2}', 'disk_space', 'warning', 'resolved',
                        'disk_space:bulk:' || g, 'Bulk alert ' || g,
                        now() - (g || ' seconds')::interval,
                        now() - (g || ' seconds')::interval,
                        now() - (g || ' seconds')::interval,
                        'recovered'
                 FROM generate_series(1, 500) AS g;
                 INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
                 SELECT ('00000001-2222-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        '{t1}', '{a1}', g + 1, 'site_group_updated', 'open', 'warning', 'system',
                        now() + (g || ' seconds')::interval
                 FROM generate_series(1, 300) AS g;
                 INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname)
                 SELECT ('00000001-3333-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        '{t1}', '{s1}', now(), 'bulk-ws-' || g
                 FROM generate_series(1, 300) AS g;
                 INSERT INTO app.site_offline_members
                     (id, tenant_id, alert_id, site_id, device_id, offline_since, last_seen_at, recovered_at, drop_count)
                 SELECT ('00000001-4444-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        '{t1}', '{a1}', '{s1}',
                        ('00000001-3333-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid,
                        now() - (g || ' seconds')::interval,
                        now() - (g || ' seconds')::interval,
                        CASE WHEN g <= 150 THEN NULL ELSE now() END,
                        1
                 FROM generate_series(1, 300) AS g;"
            ),
        )
        .await;
        must(&mut admin, "ANALYZE app.alerts, app.alert_events, app.site_offline_members").await;
        for (label, expected_index, sql) in [
            (
                "alerts_tenant_opened_id",
                "alerts_tenant_opened_id",
                format!(
                    "EXPLAIN (ANALYZE, BUFFERS)
                     SELECT id FROM app.alerts
                     WHERE tenant_id = '{t1}'
                     ORDER BY opened_at DESC, id DESC
                     LIMIT 50"
                ),
            ),
            (
                "alert_events_tenant_alert_seq",
                "alert_events_alert_seq_key",
                format!(
                    "EXPLAIN (ANALYZE, BUFFERS)
                     SELECT id FROM app.alert_events
                     WHERE tenant_id = '{t1}' AND alert_id = '{a1}'
                     ORDER BY seq DESC
                     LIMIT 100"
                ),
            ),
            (
                "site_offline_members_tenant_alert_active",
                "site_offline_members_tenant_alert_active",
                format!(
                    "EXPLAIN (ANALYZE, BUFFERS)
                     SELECT device_id FROM app.site_offline_members
                     WHERE tenant_id = '{t1}' AND alert_id = '{a1}'
                     ORDER BY (recovered_at IS NOT NULL) ASC, offline_since DESC, device_id ASC
                     LIMIT 50"
                ),
            ),
        ] {
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(&mut admin).await.expect(label);
            assert!(!rows.is_empty(), "{label} plan empty");
            let plan =
                rows.iter().map(|r| r.try_get::<String, _>(0).expect("plan line")).collect::<Vec<_>>().join("\n");
            eprintln!("=== {label} ===\n{plan}");
            assert!(plan.contains(expected_index), "{label} did not use expected index `{expected_index}`:\n{plan}");
        }

        database.destroy().await;
    });
}

#[test]
fn al_1_al_4_al_8_al_9_mt_131_concurrent_ack_vs_update_active_renumbers_and_preserves_ack() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let tenant = id(&fixture_id(1, 1));
        let site = id(&fixture_id(1, 2));
        let device = id(&fixture_id(1, 6));
        let operator = tech(1);

        let seed_open = |db: Db, tenant: Id, site: Id, device: Id, alert_id: Id, dedup_key: String| async move {
            let scope = scope_for(&tenant);
            let mut tx = scope.begin(&db).await.expect("seed open tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            let ev1 = alert_event_id(&tenant, &alert_id, 1);
            let persisted = tx
                .apply_alert_transition(
                    &AlertTransitionWrite::Open {
                        alert_id: alert_id.clone(),
                        device_id: Some(device.clone()),
                        site_id: Some(site.clone()),
                        kind: "disk_space".to_owned(),
                        dedup_key,
                        severity: AlertSeverity::High,
                        title: "Disk low".to_owned(),
                        detail_json: r#"{"mount":"C:"}"#.to_owned(),
                        flapping: false,
                        flapping_since_ms: None,
                        notify_due_at_ms: Some(T0),
                    },
                    &[AlertEventWrite {
                        id: ev1.clone(),
                        alert_id,
                        seq: 1,
                        event_kind: AlertEventKind::Opened,
                        state_after: AlertState::Open,
                        severity: AlertSeverity::High,
                        flapping: false,
                        suppressed: false,
                        actor_kind: AlertActorKind::System,
                        actor_id: None,
                        detail_json: r#"{"mount":"C:"}"#.to_owned(),
                        occurred_ms: T0,
                        notify_eligible: true,
                        notify_after_ms: None,
                    }],
                    T0,
                )
                .await
                .expect("open");
            assert_eq!(persisted, vec![ev1]);
            tx.commit().await.expect("commit seed");
        };

        // Case 1: Single-event `UpdateActive` (`stale_marked`) racing behind concurrent `acknowledge_alert`.
        let alert_a = alert_incident_id(&tenant, "race:update_active_a", 1);
        seed_open(
            db.clone(),
            tenant.clone(),
            site.clone(),
            device.clone(),
            alert_a.clone(),
            "race:update_active_a".to_owned(),
        )
        .await;

        let scope = scope_for(&tenant);
        let mut ack_tx = scope.begin(&db).await.expect("ack tx");
        ack_tx.lock_tenant(Hold::Shared).await.expect("ack lock tenant");
        let AcknowledgeOutcome::Acknowledged(ack_resp) = ack_tx
            .acknowledge_alert(&operator, &alert_a, Some("Ack before stale_marked"), T0 + 1_000)
            .await
            .expect("ack first")
        else {
            panic!("expected Acknowledged");
        };
        assert_eq!(ack_resp.event.seq, 2);

        let db_u = db.clone();
        let tenant_u = tenant.clone();
        let alert_u = alert_a.clone();
        let update_task = tokio::spawn(async move {
            let scope = scope_for(&tenant_u);
            let mut tx = scope.begin(&db_u).await.expect("update tx");
            tx.lock_tenant(Hold::Shared).await.expect("update lock tenant");
            // Stale pre-ACK snapshot passed seq=2 and state_after=Open.
            let persisted = tx
                .apply_alert_transition(
                    &AlertTransitionWrite::UpdateActive {
                        alert_id: alert_u.clone(),
                        severity: AlertSeverity::High,
                        title: None,
                        detail_json: None,
                        bump_occurrences: false,
                        bump_version: true,
                        flapping: false,
                        flapping_since_ms: None,
                        observation_stale: true,
                        observation_stale_at_ms: Some(T0 + 2_000),
                        schedule_notify_at_ms: None,
                    },
                    &[AlertEventWrite {
                        id: alert_event_id(&tenant_u, &alert_u, 2),
                        alert_id: alert_u.clone(),
                        seq: 2,
                        event_kind: AlertEventKind::StaleMarked,
                        state_after: AlertState::Open,
                        severity: AlertSeverity::High,
                        flapping: false,
                        suppressed: true,
                        actor_kind: AlertActorKind::System,
                        actor_id: None,
                        detail_json: r#"{"stale_after_ms":300000}"#.to_owned(),
                        occurred_ms: T0 + 2_000,
                        notify_eligible: false,
                        notify_after_ms: None,
                    }],
                    T0 + 2_000,
                )
                .await
                .expect("update_active after ack must renumber cleanly");
            tx.commit().await.expect("commit update_active");
            persisted
        });

        until_waiting(&db, 1).await;
        ack_tx.commit().await.expect("commit ack");
        let persisted_a = update_task.await.expect("update_task join");
        assert_eq!(persisted_a, vec![alert_event_id(&tenant, &alert_a, 3)]);

        let mut rtx = scope.begin_read(&db).await.expect("read a");
        let detail_a = rtx.alert_detail(&alert_a).await.expect("detail a").expect("exists a");
        assert_eq!(detail_a.alert.state, AlertState::Acknowledged);
        assert_eq!(detail_a.alert.acknowledged_by.as_ref(), Some(&operator));
        assert!(detail_a.alert.observation_stale);
        assert_eq!(detail_a.alert.last_event_seq, 3);
        assert_eq!(detail_a.alert.last_event_id, Some(alert_event_id(&tenant, &alert_a, 3)));
        assert_eq!(detail_a.events.len(), 3);
        assert_eq!(detail_a.events[0].seq, 3);
        assert_eq!(detail_a.events[0].id, alert_event_id(&tenant, &alert_a, 3));
        assert_eq!(detail_a.events[0].event_kind, AlertEventKind::StaleMarked);
        assert_eq!(detail_a.events[0].state_after, AlertState::Acknowledged);
        assert_eq!(detail_a.events[1].seq, 2);
        assert_eq!(detail_a.events[1].event_kind, AlertEventKind::Acknowledged);
        assert_eq!(detail_a.events[1].state_after, AlertState::Acknowledged);
        drop(rtx);

        // Case 2: Multi-event `UpdateActive` (`stale_cleared` + `flap_cleared`) behind concurrent ACK.
        let alert_b = alert_incident_id(&tenant, "race:update_active_b", 1);
        seed_open(
            db.clone(),
            tenant.clone(),
            site.clone(),
            device.clone(),
            alert_b.clone(),
            "race:update_active_b".to_owned(),
        )
        .await;

        let mut ack_b = scope.begin(&db).await.expect("ack b");
        ack_b.lock_tenant(Hold::Shared).await.expect("ack b lock");
        let AcknowledgeOutcome::Acknowledged(_) = ack_b
            .acknowledge_alert(&operator, &alert_b, Some("Ack before multi-event"), T0 + 3_000)
            .await
            .expect("ack b")
        else {
            panic!("expected Acknowledged b");
        };

        let db_b = db.clone();
        let tenant_b = tenant.clone();
        let alert_b_c = alert_b.clone();
        let device_b = device.clone();
        let multi_task = tokio::spawn(async move {
            let scope = scope_for(&tenant_b);
            let mut tx = scope.begin(&db_b).await.expect("multi tx");
            tx.lock_tenant(Hold::Shared).await.expect("multi lock");
            let persisted = tx
                .apply_alert_transition(
                    &AlertTransitionWrite::UpdateActive {
                        alert_id: alert_b_c.clone(),
                        severity: AlertSeverity::High,
                        title: None,
                        detail_json: None,
                        bump_occurrences: true,
                        bump_version: true,
                        flapping: false,
                        flapping_since_ms: None,
                        observation_stale: false,
                        observation_stale_at_ms: None,
                        schedule_notify_at_ms: None,
                    },
                    &[
                        AlertEventWrite {
                            id: alert_event_id(&tenant_b, &alert_b_c, 2),
                            alert_id: alert_b_c.clone(),
                            seq: 2,
                            event_kind: AlertEventKind::StaleCleared,
                            state_after: AlertState::Open,
                            severity: AlertSeverity::High,
                            flapping: false,
                            suppressed: true,
                            actor_kind: AlertActorKind::Device,
                            actor_id: Some(device_b.clone()),
                            detail_json: r#"{}"#.to_owned(),
                            occurred_ms: T0 + 4_000,
                            notify_eligible: false,
                            notify_after_ms: None,
                        },
                        AlertEventWrite {
                            id: alert_event_id(&tenant_b, &alert_b_c, 3),
                            alert_id: alert_b_c.clone(),
                            seq: 3,
                            event_kind: AlertEventKind::FlapCleared,
                            state_after: AlertState::Open,
                            severity: AlertSeverity::High,
                            flapping: false,
                            suppressed: false,
                            actor_kind: AlertActorKind::Device,
                            actor_id: Some(device_b),
                            detail_json: r#"{}"#.to_owned(),
                            occurred_ms: T0 + 4_000,
                            notify_eligible: true,
                            notify_after_ms: None,
                        },
                    ],
                    T0 + 4_000,
                )
                .await
                .expect("multi update_active");
            tx.commit().await.expect("commit multi");
            persisted
        });

        until_waiting(&db, 1).await;
        ack_b.commit().await.expect("commit ack b");
        let persisted_b = multi_task.await.expect("multi join");
        assert_eq!(persisted_b, vec![alert_event_id(&tenant, &alert_b, 3), alert_event_id(&tenant, &alert_b, 4)]);

        let mut rtx_b = scope.begin_read(&db).await.expect("read b");
        let detail_b = rtx_b.alert_detail(&alert_b).await.expect("detail b").expect("exists b");
        assert_eq!(detail_b.alert.state, AlertState::Acknowledged);
        assert_eq!(detail_b.alert.last_event_seq, 4);
        assert_eq!(detail_b.alert.last_event_id, Some(alert_event_id(&tenant, &alert_b, 4)));
        assert_eq!(detail_b.events.len(), 4);
        assert_eq!(detail_b.events[0].seq, 4);
        assert_eq!(detail_b.events[0].id, alert_event_id(&tenant, &alert_b, 4));
        assert_eq!(detail_b.events[0].event_kind, AlertEventKind::FlapCleared);
        assert_eq!(detail_b.events[0].state_after, AlertState::Acknowledged);
        assert_eq!(detail_b.events[1].seq, 3);
        assert_eq!(detail_b.events[1].id, alert_event_id(&tenant, &alert_b, 3));
        assert_eq!(detail_b.events[1].event_kind, AlertEventKind::StaleCleared);
        assert_eq!(detail_b.events[1].state_after, AlertState::Acknowledged);
        drop(rtx_b);

        // Case 3: Empty-event `UpdateActive` behind concurrent ACK preserves `last_event_seq=2` & `Acknowledged`.
        let alert_c = alert_incident_id(&tenant, "race:update_active_c", 1);
        seed_open(
            db.clone(),
            tenant.clone(),
            site.clone(),
            device.clone(),
            alert_c.clone(),
            "race:update_active_c".to_owned(),
        )
        .await;
        let mut ack_c = scope.begin(&db).await.expect("ack c");
        ack_c.lock_tenant(Hold::Shared).await.expect("ack c lock");
        let AcknowledgeOutcome::Acknowledged(_) =
            ack_c.acknowledge_alert(&operator, &alert_c, None, T0 + 5_000).await.expect("ack c")
        else {
            panic!("expected Acknowledged c");
        };
        let db_c = db.clone();
        let tenant_c = tenant.clone();
        let alert_c_c = alert_c.clone();
        let empty_task = tokio::spawn(async move {
            let scope = scope_for(&tenant_c);
            let mut tx = scope.begin(&db_c).await.expect("empty tx");
            tx.lock_tenant(Hold::Shared).await.expect("empty lock");
            let persisted = tx
                .apply_alert_transition(
                    &AlertTransitionWrite::UpdateActive {
                        alert_id: alert_c_c,
                        severity: AlertSeverity::Critical,
                        title: Some("Disk critical".to_owned()),
                        detail_json: Some(r#"{"mount":"C:","free_pct":1}"#.to_owned()),
                        bump_occurrences: true,
                        bump_version: true,
                        flapping: false,
                        flapping_since_ms: None,
                        observation_stale: false,
                        observation_stale_at_ms: None,
                        schedule_notify_at_ms: None,
                    },
                    &[],
                    T0 + 6_000,
                )
                .await
                .expect("empty update_active");
            tx.commit().await.expect("commit empty");
            persisted
        });
        until_waiting(&db, 1).await;
        ack_c.commit().await.expect("commit ack c");
        let persisted_c = empty_task.await.expect("empty join");
        assert!(persisted_c.is_empty());

        let mut rtx_c = scope.begin_read(&db).await.expect("read c");
        let detail_c = rtx_c.alert_detail(&alert_c).await.expect("detail c").expect("exists c");
        assert_eq!(detail_c.alert.state, AlertState::Acknowledged);
        assert_eq!(detail_c.alert.severity, AlertSeverity::Critical);
        assert_eq!(detail_c.alert.last_event_seq, 2);
        assert_eq!(detail_c.alert.last_event_id, Some(alert_event_id(&tenant, &alert_c, 2)));
        assert_eq!(detail_c.events.len(), 2);
        drop(rtx_c);

        // Case 4: `Resolve` under concurrent ACK returns renumbered `[ev3]`, and a duplicate `Resolve`
        // on the already-resolved alert returns `[]`.
        let mut res_tx = scope.begin(&db).await.expect("res tx");
        res_tx.lock_tenant(Hold::Shared).await.expect("res lock");
        let persisted_res = res_tx
            .apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_c.clone(),
                    reason: AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(T0 + 7_000),
                    clear_notify: false,
                    delivery_watermark_seq: 0,
                    opened_or_reopened_seq: 0,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant, &alert_c, 2),
                    alert_id: alert_c.clone(),
                    seq: 2,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{}"#.to_owned(),
                    occurred_ms: T0 + 7_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                T0 + 7_000,
            )
            .await
            .expect("resolve c");
        assert_eq!(persisted_res, vec![alert_event_id(&tenant, &alert_c, 3)]);
        let dup_res = res_tx
            .apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_c.clone(),
                    reason: AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(T0 + 8_000),
                    clear_notify: false,
                    delivery_watermark_seq: 0,
                    opened_or_reopened_seq: 0,
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant, &alert_c, 4),
                    alert_id: alert_c.clone(),
                    seq: 4,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{}"#.to_owned(),
                    occurred_ms: T0 + 8_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                T0 + 8_000,
            )
            .await
            .expect("duplicate resolve c");
        assert!(dup_res.is_empty());
        res_tx.commit().await.expect("commit res c");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_131_4_mt_132_2_h05_02_h05_05_placement_and_revoke_clear_multi_site_leases_and_claim_count_divergence() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = crate::Db::connect(&database.web_url(), 2).await.expect("connect web");
        let tenant = id(&fixture_id(1, 1));
        let site1 = new_id(0xe0);
        let site2 = new_id(0xe1);
        let site3 = new_id(0xe2);
        let dev_a = new_id(0xe9);
        let dev_b = new_id(0xe3);
        let dev_c = new_id(0xe4);
        let alert1 = new_id(0xe5);

        let now_ms: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM now()) * 1000)::bigint")
            .fetch_one(&mut admin)
            .await
            .expect("now_ms");
        let t_now = u64::try_from(now_ms).expect("now");
        let stale_seen = t_now - 300_000;

        // Seed fresh Site 1, Site 2, Site 3, Device A & B (in Site 1), Device C (in Site 3).
        sqlx::query(
            "INSERT INTO app.sites (id, tenant_id, name, created_at)
             VALUES ($1::uuid, $4::uuid, 'Site One H05', now()),
                    ($2::uuid, $4::uuid, 'Site Two H05', now()),
                    ($3::uuid, $4::uuid, 'Site Three H05', now())",
        )
        .bind(site1.as_str())
        .bind(site2.as_str())
        .bind(site3.as_str())
        .bind(tenant.as_str())
        .execute(&mut admin)
        .await
        .expect("seed sites");
        sqlx::query(
            "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, last_seen_at, connected, hostname, os_family, arch, agent_version)
             VALUES
                 ($1::uuid, $4::uuid, $5::uuid, now() - interval '1 hour', now() - interval '300 seconds', false, 'ws-a', 'windows', 'x86_64', '0.1.0'),
                 ($2::uuid, $4::uuid, $5::uuid, now() - interval '1 hour', now() - interval '300 seconds', false, 'ws-b', 'windows', 'x86_64', '0.1.0'),
                 ($3::uuid, $4::uuid, $6::uuid, now() - interval '1 hour', now() - interval '300 seconds', false, 'ws-c', 'windows', 'x86_64', '0.1.0')",
        )
        .bind(dev_a.as_str())
        .bind(dev_b.as_str())
        .bind(dev_c.as_str())
        .bind(tenant.as_str())
        .bind(site1.as_str())
        .bind(site3.as_str())
        .execute(&mut admin)
        .await
        .expect("seed devices");

        // Open a 2-device alert on Site 1 with active members A and B, and set active leases on ALL 3 sites.
        {
            let scope = scope_for(&tenant);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert1.clone(),
                    device_id: None,
                    site_id: Some(site1.clone()),
                    kind: "device_offline".to_owned(),
                    dedup_key: format!("device_offline:site:{site1}"),
                    severity: AlertSeverity::High,
                    title: "2 devices lost connectivity at site".to_owned(),
                    detail_json: r#"{"offline_device_count":2}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(t_now + 60_000),
                },
                &[AlertEventWrite {
                    id: alert_event_id(&tenant, &alert1, 1),
                    alert_id: alert1.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"offline_device_count":2}"#.to_owned(),
                    occurred_ms: t_now,
                    notify_eligible: true,
                    notify_after_ms: Some(t_now + 60_000),
                }],
                t_now,
            )
            .await
            .expect("open alert1");
            tx.upsert_site_offline_members(
                &alert1,
                &site1,
                &[
                    SiteOfflineMemberUpsert {
                        row_id: new_id(0xe6),
                        device_id: dev_a.clone(),
                        last_seen_ms: stale_seen,
                    },
                    SiteOfflineMemberUpsert {
                        row_id: new_id(0xe7),
                        device_id: dev_b.clone(),
                        last_seen_ms: stale_seen,
                    },
                ],
                t_now,
            )
            .await
            .expect("upsert members");
            tx.commit().await.expect("commit");
        }
        sqlx::query(
            "UPDATE app.sites SET site_offline_lease_until = now() + interval '5 minutes' WHERE tenant_id = $1::uuid",
        )
        .bind(tenant.as_str())
        .execute(&mut admin)
        .await
        .expect("lease all sites");

        // 1. H05-05: Move B from Site 1 to Site 2 + synchronous `close_device_site_offline_membership` BEFORE any sweep!
        {
            let scope = scope_for(&tenant);
            let mut tx = scope.begin(&db).await.expect("begin move");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
            let _ = tx.lock_device_for_placement(&dev_b).await.expect("lock dev_b").expect("exists");
            tx.update_device_placement(&dev_b, &site2, ownrmm_proto::api::DeviceRing::Standard, &[])
                .await
                .expect("update placement");
            let closed = tx.close_device_site_offline_membership(&dev_b, t_now).await.expect("close membership");
            assert_eq!(closed, 1);
            tx.commit().await.expect("commit move");
        }

        // BEFORE any sweep runs: B's `site_offline_members` row is already closed (`recovered_at IS NOT NULL`),
        // BOTH Site 1 and Site 2 have `site_offline_lease_until IS NULL` (Site 3 still leased), and
        // `due_offline_sites` immediately claims BOTH Site 1 (Condition 3b count divergence: "2" <> "1") and Site 2 (Condition 1)!
        let b_active: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM app.site_offline_members WHERE device_id = $1::uuid AND recovered_at IS NULL",
        )
        .bind(dev_b.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("b_active");
        assert_eq!(b_active, 0, "B's membership must already be closed before sweep");

        let leases: (bool, bool, bool) = sqlx::query_as(
            "SELECT
                 (SELECT site_offline_lease_until IS NULL FROM app.sites WHERE id = $1::uuid),
                 (SELECT site_offline_lease_until IS NULL FROM app.sites WHERE id = $2::uuid),
                 (SELECT site_offline_lease_until IS NOT NULL FROM app.sites WHERE id = $3::uuid)",
        )
        .bind(site1.as_str())
        .bind(site2.as_str())
        .bind(site3.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("leases");
        assert_eq!(leases, (true, true, true), "both old Site 1 and new Site 2 leases must be cleared synchronously");

        let claimed = due_offline_sites(&db, 20).await.expect("due_offline_sites");
        assert!(
            claimed.iter().any(|c| c.tenant == tenant && c.id == site1),
            "Site 1 must be claimed via Condition 3(b) count divergence: {claimed:?}"
        );
        assert!(
            claimed.iter().any(|c| c.tenant == tenant && c.id == site2),
            "Site 2 must be claimed via Condition 1 for moved offline device B: {claimed:?}"
        );

        // 2. `revoke_device` multi-site lease parity (`MT-131.4`): give dev_c (in Site 3) a stale active member
        // row in Site 1, lease BOTH Site 1 and Site 3, and verify `revoke_device(&dev_c)` clears BOTH leases!
        sqlx::query(
            "INSERT INTO app.site_offline_members (id, tenant_id, alert_id, site_id, device_id, offline_since, last_seen_at, drop_count)
             VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, now() - interval '1 minute', now() - interval '5 minutes', 1)",
        )
        .bind(new_id(0xe8).as_str())
        .bind(tenant.as_str())
        .bind(alert1.as_str())
        .bind(site1.as_str())
        .bind(dev_c.as_str())
        .execute(&mut admin)
        .await
        .expect("seed stale member for dev_c in site1");
        sqlx::query(
            "UPDATE app.sites SET site_offline_lease_until = now() + interval '5 minutes' WHERE tenant_id = $1::uuid",
        )
        .bind(tenant.as_str())
        .execute(&mut admin)
        .await
        .expect("re-lease sites");

        {
            let scope = scope_for(&tenant);
            let mut tx = scope.begin(&db).await.expect("begin revoke");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let _ = tx.revoke_device(&dev_c, t_now + 1_000).await.expect("revoke dev_c");
            tx.commit().await.expect("commit revoke");
        }
        let rev_leases: (bool, bool, bool) = sqlx::query_as(
            "SELECT
                 (SELECT site_offline_lease_until IS NULL FROM app.sites WHERE id = $1::uuid),
                 (SELECT site_offline_lease_until IS NOT NULL FROM app.sites WHERE id = $2::uuid),
                 (SELECT site_offline_lease_until IS NULL FROM app.sites WHERE id = $3::uuid)",
        )
        .bind(site1.as_str())
        .bind(site2.as_str())
        .bind(site3.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("rev_leases");
        assert_eq!(
            rev_leases,
            (true, true, true),
            "revoke_device must clear leases on both d.site_id (Site 3) and active member site (Site 1)"
        );

        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}
