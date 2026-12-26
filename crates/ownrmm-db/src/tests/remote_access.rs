//! PostgreSQL 18 integration tests for `P2.6` Session 1 remote-access policy & observation storage
//! (`MT-143`, `MT-144`, `MT-145`, `PR-188`, `PR-189`, `PR-190`).

use ownrmm_proto::alert::{AlertKind, MonitorPhase};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::remote_access::{
    ObservedProcesses, ObservedRustDeskState, RemoteAccessReport, RustDeskConfigSource, RustDeskObservationStatus,
    RustDeskRelayConfig,
};
use sqlx::Connection;

use super::{T0, fixture_id, id, new_id, sqlstate, two_tenants, web};
use crate::cross_tenant::Claimed;
use crate::testing::run;
use crate::{
    ErrorKind, Hold, MonitorStateWrite, RecordRemoteAccessObservationInput, RecordRemoteAccessObservationOutcome,
    TenantScope, UpdatedTenantRemoteAccessPolicy,
};

fn scope_for(tenant: &Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope")
}

fn sample_relay() -> RustDeskRelayConfig {
    RustDeskRelayConfig {
        host: "relay.clinic.example".to_owned(),
        port: 21116,
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
    }
}

fn sample_report(report_id_n: u32, sequence: u64, collected_at_ms: u64) -> RemoteAccessReport {
    RemoteAccessReport {
        report_id: new_id(report_id_n),
        sequence,
        collected_at_ms,
        time_source: InventoryTimeSource::ServerEstimate,
        processes: ObservedProcesses {
            status: ObservationStatus::Ok,
            executables: vec!["anydesk.exe".to_owned(), "rustdesk.exe".to_owned()],
        },
        rustdesk: ObservedRustDeskState {
            status: RustDeskObservationStatus::Configured,
            server_host: Some("relay.clinic.example".to_owned()),
            server_port: Some(21116),
            relay_host: Some("relay.clinic.example".to_owned()),
            public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned()),
            config_source: Some(RustDeskConfigSource::LocalService),
            client_id: Some("123456789".to_owned()),
            service_version: Some("1.3.8".to_owned()),
            service_state: None,
            client_id_problem: None,
        },
    }
}

#[test]
fn mt_143_mt_145_tenant_remote_access_policy_defaults_updates_noop_clear_and_rls_isolation() {
    run(async {
        let Some((database, admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;

        let t1 = id(&fixture_id(1, 1));
        let t2 = id(&fixture_id(2, 1));

        let scope1 = scope_for(&t1);
        let scope2 = scope_for(&t2);

        // 1. Default state: empty allowlist, no RustDesk relay configured.
        let mut r1 = scope1.begin_read(&db).await.expect("read t1");
        let initial = r1.tenant_remote_access_policy().await.expect("policy").expect("settings row");
        assert!(initial.allowed_products.is_empty());
        assert_eq!(initial.rustdesk_relay, None);
        drop(r1);

        // 2. Update allowlist + RustDesk relay (host normalized to lowercase, products sorted).
        let mut tx1 = scope1.begin(&db).await.expect("begin t1");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let relay_upper = RustDeskRelayConfig {
            host: "RELAY.Clinic.Example.".to_owned(),
            port: 21116,
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        };
        let allowed = vec!["teamviewer".to_owned(), "anydesk".to_owned()];
        let updated = tx1
            .update_tenant_remote_access_policy(&allowed, Some(&relay_upper), T0 + 1_000)
            .await
            .expect("update policy");
        let UpdatedTenantRemoteAccessPolicy::Updated { policy, changed_fields } = updated else {
            panic!("expected Updated, got {updated:?}");
        };
        assert_eq!(policy.allowed_products, vec!["anydesk".to_owned(), "teamviewer".to_owned()]);
        assert_eq!(policy.rustdesk_relay, Some(sample_relay()));
        assert_eq!(policy.updated_ms, T0 + 1_000);
        assert_eq!(
            changed_fields,
            vec!["allowed_products", "rustdesk_relay_host", "rustdesk_relay_port", "rustdesk_relay_public_key"]
        );
        tx1.commit().await.expect("commit t1");

        // 3. Re-applying identical effective values is a no-op (`Unchanged`) and preserves `updated_ms`.
        let mut tx1 = scope1.begin(&db).await.expect("begin t1 noop");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let unchanged = tx1
            .update_tenant_remote_access_policy(
                &["anydesk".to_owned(), "teamviewer".to_owned()],
                Some(&sample_relay()),
                T0 + 2_000,
            )
            .await
            .expect("noop policy");
        let UpdatedTenantRemoteAccessPolicy::Unchanged(kept) = unchanged else {
            panic!("expected Unchanged, got {unchanged:?}");
        };
        assert_eq!(kept.updated_ms, T0 + 1_000);
        tx1.commit().await.expect("commit noop");

        // 4. Key-only rotation reports only `rustdesk_relay_public_key`.
        let mut tx1 = scope1.begin(&db).await.expect("begin t1 key rotate");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let rotated = RustDeskRelayConfig {
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_owned(),
            ..sample_relay()
        };
        let key_update = tx1
            .update_tenant_remote_access_policy(
                &["anydesk".to_owned(), "teamviewer".to_owned()],
                Some(&rotated),
                T0 + 3_000,
            )
            .await
            .expect("rotate key");
        let UpdatedTenantRemoteAccessPolicy::Updated { changed_fields, .. } = key_update else {
            panic!("expected Updated on key rotate");
        };
        assert_eq!(changed_fields, vec!["rustdesk_relay_public_key"]);
        tx1.commit().await.expect("commit key rotate");

        // 5. Tenant 2 remains isolated and untouched (RLS).
        let mut r2 = scope2.begin_read(&db).await.expect("read t2");
        let t2_policy = r2.tenant_remote_access_policy().await.expect("t2 policy").expect("t2 row");
        assert!(t2_policy.allowed_products.is_empty());
        assert_eq!(t2_policy.rustdesk_relay, None);
        drop(r2);

        // 6. Clearing relay to None resets all three columns cleanly.
        let mut tx1 = scope1.begin(&db).await.expect("begin t1 clear");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let cleared = tx1.update_tenant_remote_access_policy(&[], None, T0 + 4_000).await.expect("clear relay");
        let UpdatedTenantRemoteAccessPolicy::Updated { policy, changed_fields } = cleared else {
            panic!("expected Updated on clear");
        };
        assert!(policy.allowed_products.is_empty());
        assert_eq!(policy.rustdesk_relay, None);
        assert_eq!(
            changed_fields,
            vec!["allowed_products", "rustdesk_relay_host", "rustdesk_relay_port", "rustdesk_relay_public_key"]
        );
        tx1.commit().await.expect("commit clear");

        // 7. Tenant lock is required by `MT-95` / `MT-144.2`.
        let mut tx_nolock = scope1.begin(&db).await.expect("begin nolock");
        let err = tx_nolock
            .update_tenant_remote_access_policy(&["anydesk".to_owned()], None, T0 + 5_000)
            .await
            .expect_err("must require Tenant lock");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        tx_nolock.rollback().await;

        let _ = admin.close().await;
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_143_check_constraints_reject_invalid_relay_tuples_and_observation_states() {
    run(async {
        let Some((database, admin)) = two_tenants().await else { return };
        let t1 = fixture_id(1, 1);
        let d1 = fixture_id(1, 6);
        let mut conn = web(&database).await;

        let bad_settings_sqls = [
            // Incomplete relay tuple (host without port/key).
            format!("UPDATE app.tenant_settings SET rustdesk_relay_host = 'relay.example' WHERE tenant_id = '{t1}'"),
            // Uppercase host rejected by CHECK.
            format!(
                "UPDATE app.tenant_settings SET rustdesk_relay_host = 'RELAY.example', rustdesk_relay_port = 21116, rustdesk_relay_public_key = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' WHERE tenant_id = '{t1}'"
            ),
            // Port 0 rejected by CHECK.
            format!(
                "UPDATE app.tenant_settings SET rustdesk_relay_host = 'relay.example', rustdesk_relay_port = 0, rustdesk_relay_public_key = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' WHERE tenant_id = '{t1}'"
            ),
            // Invalid public key rejected by CHECK (whitespace/disallowed char and empty string).
            format!(
                "UPDATE app.tenant_settings SET rustdesk_relay_host = 'relay.example', rustdesk_relay_port = 21116, rustdesk_relay_public_key = 'bad key!' WHERE tenant_id = '{t1}'"
            ),
            format!(
                "UPDATE app.tenant_settings SET rustdesk_relay_host = 'relay.example', rustdesk_relay_port = 21116, rustdesk_relay_public_key = '' WHERE tenant_id = '{t1}'"
            ),
            // > 64 allowlist items rejected by CHECK.
            format!(
                "UPDATE app.tenant_settings SET remote_access_allowed_products = (SELECT array_agg('p_' || g::text) FROM generate_series(1, 65) g) WHERE tenant_id = '{t1}'"
            ),
        ];
        for sql in &bad_settings_sqls {
            let err = super::in_tenant(&mut conn, Some(&t1), sql)
                .await
                .expect_err(&format!("expected CHECK failure for: {sql}"));
            assert_eq!(sqlstate(&err), "23514", "expected check_violation for: {sql}");
        }

        let bad_obs_sqls = [
            // `configured` without server_host or public_key.
            format!(
                "UPDATE app.device_remote_access_observations SET rustdesk_status = 'configured', rustdesk_server_host = NULL, rustdesk_public_key = NULL WHERE tenant_id = '{t1}' AND device_id = '{d1}'"
            ),
            // `not_installed` with client_id or config_source present.
            format!(
                "UPDATE app.device_remote_access_observations SET rustdesk_status = 'not_installed', rustdesk_client_id = '123456' WHERE tenant_id = '{t1}' AND device_id = '{d1}'"
            ),
            format!(
                "UPDATE app.device_remote_access_observations SET rustdesk_status = 'not_installed', rustdesk_config_source = 'local_service' WHERE tenant_id = '{t1}' AND device_id = '{d1}'"
            ),
            // `access_denied` processes with non-empty running_processes.
            format!(
                "UPDATE app.device_remote_access_observations SET processes_status = 'access_denied', running_processes = ARRAY['anydesk.exe'] WHERE tenant_id = '{t1}' AND device_id = '{d1}'"
            ),
        ];
        for sql in &bad_obs_sqls {
            let err = super::in_tenant(&mut conn, Some(&t1), sql)
                .await
                .expect_err(&format!("expected CHECK failure for: {sql}"));
            assert_eq!(sqlstate(&err), "23514", "expected check_violation for: {sql}");
        }

        let _ = conn.close().await;
        let _ = admin.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_144_pr_189_record_observation_idempotency_upsert_lock_order_and_device_guards() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;

        let t1 = id(&fixture_id(1, 1));
        let s1 = id(&fixture_id(1, 2));
        let d1 = id(&fixture_id(1, 6));
        let scope1 = scope_for(&t1);

        // Delete the fixture observation row so we test fresh insert with server-generated `id`.
        super::must(
            &mut admin,
            &format!(
                "DELETE FROM app.device_remote_access_observations WHERE tenant_id = '{}' AND device_id = '{}'",
                t1.as_str(),
                d1.as_str()
            ),
        )
        .await;

        // 1. Fresh insert succeeds and preserves server-generated `row_id`.
        let row_id_1 = new_id(101);
        let report_1 = sample_report(201, 1, T0 + 10_000);
        let mut tx = scope1.begin(&db).await.expect("begin insert");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let outcome = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &row_id_1,
                device_id: &d1,
                report: &report_1,
                now_ms: T0 + 10_500,
            })
            .await
            .expect("record 1");
        let RecordRemoteAccessObservationOutcome::Stored(obs1) = outcome else {
            panic!("expected Stored, got {outcome:?}");
        };
        assert_eq!(obs1.id, row_id_1);
        assert_eq!(obs1.report_id, report_1.report_id);
        assert_eq!(obs1.sequence, 1);
        assert_eq!(obs1.collected_at_ms, T0 + 10_000);
        assert_eq!(obs1.received_at_ms, T0 + 10_500);
        assert_eq!(obs1.rustdesk.status, RustDeskObservationStatus::Configured);

        // Verify `MT-144.2` / `PR-189.5`: `MonitorState` can be written in the same transaction
        // immediately after `record_device_remote_access_observation` (place 13 order).
        let state_id = new_id(301);
        let dedup = format!("unapproved_remote_access:{}", d1.as_str());
        let saved_state_id = tx
            .save_monitor_state(
                &MonitorStateWrite {
                    id: state_id.clone(),
                    device_id: Some(d1.clone()),
                    site_id: Some(s1.clone()),
                    kind: AlertKind::UnapprovedRemoteAccess.as_str().to_owned(),
                    dedup_key: dedup.clone(),
                    phase: MonitorPhase::Healthy,
                    incident_epoch: 0,
                    alert_id: None,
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
                    flap_transitions_ms: Vec::new(),
                    last_observed_at_ms: Some(T0 + 10_500),
                    last_observation_key: Some(report_1.report_id.as_str().to_owned()),
                    last_sample_failing: Some(false),
                    last_severity: None,
                    last_detail_json: "{}".to_owned(),
                    last_owners_digest: None,
                    stale_due_at_ms: None,
                    lease_until_ms: None,
                    updated_at_ms: T0 + 10_500,
                },
                false,
            )
            .await
            .expect("MonitorState after DeviceRemoteAccessObservation must obey MT-95 order");
        assert_eq!(saved_state_id, state_id);
        tx.commit().await.expect("commit 1");

        // 2. Exact `report_id` replay returns `Duplicate` and preserves `received_at_ms`.
        let mut tx = scope1.begin(&db).await.expect("begin dup");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let dup = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &new_id(102),
                device_id: &d1,
                report: &report_1,
                now_ms: T0 + 20_000,
            })
            .await
            .expect("record dup");
        assert_eq!(dup, RecordRemoteAccessObservationOutcome::Duplicate);
        tx.commit().await.expect("commit dup");

        // 3. Subsequent report updates the row in place, preserving original `id`.
        let report_2 = sample_report(202, 2, T0 + 30_000);
        let mut tx = scope1.begin(&db).await.expect("begin update");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let updated = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &new_id(103),
                device_id: &d1,
                report: &report_2,
                now_ms: T0 + 30_500,
            })
            .await
            .expect("record 2");
        let RecordRemoteAccessObservationOutcome::Stored(obs2) = updated else {
            panic!("expected Stored on update, got {updated:?}");
        };
        assert_eq!(obs2.id, row_id_1, "in-place upsert must preserve row id");
        assert_eq!(obs2.report_id, report_2.report_id);
        assert_eq!(obs2.sequence, 2);
        tx.commit().await.expect("commit 2");

        // `MT-270`: a server of before that was put back in place knows nothing of the problem and leaves it beside its ID.
        super::must(
            &mut admin,
            &format!(
                "UPDATE app.device_remote_access_observations
                 SET rustdesk_client_id = '123456789', rustdesk_client_id_problem = 'no_answer'
                 WHERE tenant_id = '{}' AND device_id = '{}'",
                t1.as_str(),
                d1.as_str()
            ),
        )
        .await;
        let mut r = scope1.begin_read(&db).await.expect("read both");
        let both = r.device_remote_access_observation(&d1).await.expect("a row").expect("a row");
        assert_eq!((both.rustdesk.client_id.as_deref(), both.rustdesk.client_id_problem), (Some("123456789"), None));
        assert!(both.rustdesk.validate().is_ok());
        drop(r);

        // 4. Reverse lock order (`MonitorState` before `DeviceRemoteAccessObservation`) fails `LockOrder`.
        let mut tx_bad = scope1.begin(&db).await.expect("begin bad order");
        assert_eq!(tx_bad.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let _ = tx_bad.lock_monitor_state_by_id(&state_id).await.expect("lock monitor state first");
        let report_3 = sample_report(203, 3, T0 + 40_000);
        let err = tx_bad
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &new_id(104),
                device_id: &d1,
                report: &report_3,
                now_ms: T0 + 40_500,
            })
            .await
            .expect_err("Device/DeviceRemoteAccessObservation after MonitorState must fail LockOrder");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        tx_bad.rollback().await;

        // 5. `list_active_device_ids_page` includes active device, excludes `agent_removed` and `revoked`.
        let mut r = scope1.begin_read(&db).await.expect("read active");
        let page = r.list_active_device_ids_page(None, 50).await.expect("page");
        assert_eq!(page, vec![d1.clone()]);
        drop(r);

        // Mark `agent_removed_at`: observation is refused with `DeviceAgentRemoved` and excluded from page.
        super::must(
            &mut admin,
            &format!(
                "UPDATE app.devices SET agent_removed_at = now() WHERE tenant_id = '{}' AND id = '{}'",
                t1.as_str(),
                d1.as_str()
            ),
        )
        .await;
        let mut tx = scope1.begin(&db).await.expect("begin agent_removed");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let removed_out = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &new_id(105),
                device_id: &d1,
                report: &report_3,
                now_ms: T0 + 50_000,
            })
            .await
            .expect("agent_removed outcome");
        assert_eq!(removed_out, RecordRemoteAccessObservationOutcome::DeviceAgentRemoved);
        tx.commit().await.expect("commit agent_removed");

        let mut r = scope1.begin_read(&db).await.expect("read after removed");
        assert!(r.list_active_device_ids_page(None, 50).await.expect("page empty").is_empty());
        drop(r);

        // Mark `revoked_at`: refused with `DeviceRevoked`.
        super::must(
            &mut admin,
            &format!(
                "UPDATE app.devices SET agent_removed_at = NULL, revoked_at = now() WHERE tenant_id = '{}' AND id = '{}'",
                t1.as_str(),
                d1.as_str()
            ),
        )
        .await;
        let mut tx = scope1.begin(&db).await.expect("begin revoked");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let revoked_out = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &new_id(106),
                device_id: &d1,
                report: &report_3,
                now_ms: T0 + 60_000,
            })
            .await
            .expect("revoked outcome");
        assert_eq!(revoked_out, RecordRemoteAccessObservationOutcome::DeviceRevoked);
        tx.commit().await.expect("commit revoked");

        // Archive tenant: refused with `ArchivedTenant`.
        database.archive_tenant(&t1, T0 + 65_000).await;
        let mut tx = scope1.begin(&db).await.expect("begin archived");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(true));
        let arch_out = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &new_id(107),
                device_id: &d1,
                report: &report_3,
                now_ms: T0 + 70_000,
            })
            .await
            .expect("archived outcome");
        assert_eq!(arch_out, RecordRemoteAccessObservationOutcome::ArchivedTenant);
        tx.commit().await.expect("commit archived");

        let _ = admin.close().await;
        db.close().await;
        database.destroy().await;
    });
}
