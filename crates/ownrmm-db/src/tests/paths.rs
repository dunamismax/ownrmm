//! The paths that run before or across tenants do what their rule says and no more: MT-77.

use ownrmm_proto::audit::AuditChain;

use super::{ADMIN, ADMIN_SESSION, T0, count, exec, fixture_id, id, must, new_id, seed_tenant, text, two_tenants};
use crate::cross_tenant::{self, Presence};
use crate::maintenance;
use crate::testing::run;
use crate::{CreatedSite, ErrorKind, Hold, PlatformTx, Role, SITES_PER_TENANT, SuperAdminView, TenantScope};

#[test]
fn mt_37_an_operator_opens_only_tenants_they_hold_a_role_in() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let (tenant_1, tenant_2) = (id(&fixture_id(1, 1)), id(&fixture_id(2, 1)));
        let tech_1 = id(&fixture_id(1, 0x40));
        // Tech 1 is also an auditor in tenant 2.
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.operator_tenant_roles (id, tenant_id, operator_id, role, granted_by, granted_at)
                 VALUES ('{}', '{tenant_2}', '{tech_1}', 'auditor', '{ADMIN}', now())",
                fixture_id(2, 0x41)
            ),
        )
        .await;

        let held = cross_tenant::operator_tenants(&db, &tech_1).await.expect("the lookup");
        assert_eq!(
            held.iter().map(|held| (held.tenant.clone(), held.name.as_str(), held.role)).collect::<Vec<_>>(),
            [(tenant_1.clone(), "tenant 1", Role::Technician), (tenant_2.clone(), "tenant 2", Role::Auditor)]
        );
        // In each tenant, that tenant's role and never the highest of them (MT-5).
        let scope = TenantScope::for_operator(&db, &tech_1, &tenant_2).await.expect("the lookup").expect("a role");
        assert_eq!((scope.role(), scope.is_read_only()), (Some(Role::Auditor), false));
        let scope = TenantScope::for_operator(&db, &tech_1, &tenant_1).await.expect("the lookup").expect("a role");
        assert_eq!(scope.role(), Some(Role::Technician));

        // No role, no tenant: tech 2 in tenant 1, an operator nobody knows, a tenant that does not exist.
        let tech_2 = id(&fixture_id(2, 0x40));
        assert_eq!(TenantScope::for_operator(&db, &tech_2, &tenant_1).await.expect("the lookup"), None);
        assert_eq!(TenantScope::for_operator(&db, &new_id(1), &tenant_1).await.expect("the lookup"), None);
        assert_eq!(TenantScope::for_operator(&db, &tech_1, &new_id(2)).await.expect("the lookup"), None);

        // A super_admin opens any tenant that exists, as a super_admin, and holds no role row at all (MT-66).
        let admin_id = id(ADMIN);
        assert_eq!(cross_tenant::operator_tenants(&db, &admin_id).await.expect("the lookup"), []);
        let scope =
            TenantScope::for_operator(&db, &admin_id, &tenant_2).await.expect("the lookup").expect("any tenant");
        assert_eq!((scope.role(), scope.is_read_only()), (Some(Role::SuperAdmin), false));
        assert_eq!(TenantScope::for_operator(&db, &admin_id, &new_id(2)).await.expect("the lookup"), None);

        // An archived tenant: its role rows stay and are ignored; only a super_admin opens it, and only to
        // read (MT-7).
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant_2}'")).await;
        let held = cross_tenant::operator_tenants(&db, &tech_1).await.expect("the lookup");
        assert_eq!(held.iter().map(|held| &held.tenant).collect::<Vec<_>>(), [&tenant_1]);
        assert_eq!(TenantScope::for_operator(&db, &tech_1, &tenant_2).await.expect("the lookup"), None);
        let scope = TenantScope::for_operator(&db, &admin_id, &tenant_2).await.expect("the lookup").expect("to read");
        assert!(scope.is_read_only());
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert!(tx.tenant().await.expect("a read").expect("the tenant").archived);
        let refused = tx.lock_tenant(Hold::Exclusive).await.expect_err("a write lock on an archived tenant");
        assert_eq!(refused.sqlstate(), Some("25006"), "{refused}");
        drop(tx);

        // A disabled operator gets nothing, on the next request (MT-37).
        must(&mut admin, &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{tech_1}'")).await;
        assert_eq!(cross_tenant::operator_tenants(&db, &tech_1).await.expect("the lookup"), []);
        assert_eq!(TenantScope::for_operator(&db, &tech_1, &tenant_1).await.expect("the lookup"), None);
        must(&mut admin, &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{ADMIN}'")).await;
        assert_eq!(TenantScope::for_operator(&db, &admin_id, &tenant_1).await.expect("the lookup"), None);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_38_mt_39_a_token_and_a_device_are_found_before_the_tenant_is_known() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let (tenant_1, tenant_2) = (id(&fixture_id(1, 1)), id(&fixture_id(2, 1)));

        // The fixture's token hashes are 0x15 and 0x25, repeated.
        let scope = TenantScope::for_enrollment_token(&db, &[0x15; 32]).await.expect("the lookup").expect("tenant 1");
        assert_eq!((scope.tenant(), scope.role(), scope.is_read_only()), (&tenant_1, None, false));
        let scope = TenantScope::for_enrollment_token(&db, &[0x25; 32]).await.expect("the lookup").expect("tenant 2");
        assert_eq!(scope.tenant(), &tenant_2);
        assert_eq!(TenantScope::for_enrollment_token(&db, &[0x35; 32]).await.expect("the lookup"), None);

        let scope = TenantScope::for_device(&db, &id(&fixture_id(2, 6))).await.expect("the lookup").expect("tenant 2");
        assert_eq!(scope.tenant(), &tenant_2);
        assert_eq!(TenantScope::for_device(&db, &new_id(1)).await.expect("the lookup"), None);
        // A site's identifier is not a device's: the function answers for devices alone.
        assert_eq!(TenantScope::for_device(&db, &id(&fixture_id(2, 2))).await.expect("the lookup"), None);

        // The lookup gives the tenant and nothing else, and inside the scope the row is this tenant's own.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let device = tx.device(&id(&fixture_id(2, 6))).await.expect("a read").expect("the device");
        assert_eq!((device.public_key, device.revoked, device.ring.as_str()), ([0x27; 32], false, "standard"));
        assert_eq!(device.hostname.as_deref(), Some("pc-2"));
        drop(tx);

        // An archived tenant is skipped by enrollment-token lookup, while device lookup returns a read-only
        // scope so the handshake can verify the device's key and close with 4403 (MT-7, MT-38, MT-39, PR-49).
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant_2}'")).await;
        assert_eq!(TenantScope::for_enrollment_token(&db, &[0x25; 32]).await.expect("the lookup"), None);
        let archived_scope = TenantScope::for_device(&db, &id(&fixture_id(2, 6)))
            .await
            .expect("the lookup")
            .expect("archived device scope");
        assert_eq!((archived_scope.tenant(), archived_scope.is_read_only()), (&tenant_2, true));
        let mut rtx = archived_scope.begin_read(&db).await.expect("a read transaction");
        let handshake =
            rtx.device_for_handshake(&id(&fixture_id(2, 6))).await.expect("handshake read").expect("the device");
        assert_eq!((handshake.public_key, handshake.tenant_archived), ([0x27; 32], true));
        drop(rtx);
        let mut wtx = archived_scope.begin(&db).await.expect("read-only transaction");
        let refused = wtx.lock_tenant(Hold::Exclusive).await.expect_err("write lock on archived device scope");
        assert_eq!(refused.sqlstate(), Some("25006"), "{refused}");
        drop(wtx);
        let active_scope = TenantScope::for_device(&db, &id(&fixture_id(1, 6)))
            .await
            .expect("the lookup")
            .expect("active device scope");
        assert!(!active_scope.is_read_only());

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_38_a_public_key_enrolls_once_in_the_whole_instance() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let device = |n: u32, tenant: u8, key: [u8; 32]| crate::NewDevice {
            id: new_id(n),
            site: id(&fixture_id(tenant, 2)),
            public_key: key,
            enrollment_token: Some(id(&fixture_id(tenant, 5))),
            enrolled_ms: T0,
            hostname: None,
            os_family: None,
            os_version: None,
            arch: None,
            agent_version: None,
        };
        let scope_1 = TenantScope::for_enrollment_token(&db, &[0x15; 32]).await.expect("the lookup").expect("tenant 1");
        let scope_2 = TenantScope::for_enrollment_token(&db, &[0x25; 32]).await.expect("the lookup").expect("tenant 2");

        let mut tx = scope_1.begin(&db).await.expect("a transaction");
        assert!(tx.insert_device(&device(1, 1, [0xab; 32])).await.expect("a new key"));
        tx.commit().await.expect("a commit");

        // The same key again, in the same tenant and in another: no row, no error, and the transaction lives
        // on to record the refusal (MT-38, MT-90).
        for (n, tenant, scope) in [(2, 1, &scope_1), (3, 2, &scope_2)] {
            let mut tx = scope.begin(&db).await.expect("a transaction");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
            assert!(!tx.insert_device(&device(n, tenant, [0xab; 32])).await.expect("no error for a taken key"));
            assert_eq!(tx.device(&new_id(n)).await.expect("the transaction is still usable"), None);
            assert!(matches!(
                tx.create_site(&new_id(10 + n), "written after the refusal", T0, SITES_PER_TENANT)
                    .await
                    .expect("a later statement"),
                CreatedSite::Created(_)
            ));
            tx.commit().await.expect("a commit");
        }
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.devices").await, 3);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.device_keys").await, 3);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_40_presence_touches_three_columns_of_the_pairs_it_was_given() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let (tenant_1, tenant_2) = (id(&fixture_id(1, 1)), id(&fixture_id(2, 1)));
        let (device_1, device_2) = (id(&fixture_id(1, 6)), id(&fixture_id(2, 6)));
        let before = text(&mut admin, "SELECT string_agg(md5(d::text), ',' ORDER BY id) FROM app.devices AS d").await;

        let epoch = cross_tenant::take_presence_epoch(&db).await.expect("an epoch");
        assert_eq!(epoch, 1);
        let batch = [
            Presence { tenant: tenant_1.clone(), device: device_1.clone(), seen_ms: T0 + 1_500, connected: true },
            // A pair that matches nothing: tenant 1 with tenant 2's device. It updates nothing.
            Presence { tenant: tenant_1.clone(), device: device_2.clone(), seen_ms: T0 + 9_000, connected: true },
            // A device nobody knows: no row is created.
            Presence { tenant: tenant_2.clone(), device: new_id(1), seen_ms: T0, connected: true },
        ];
        assert_eq!(cross_tenant::presence_flush(&db, epoch, &batch).await.expect("a flush"), 1);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.devices").await, 2);
        let seen = text(
            &mut admin,
            &format!(
                "SELECT (extract(epoch FROM last_seen_at) * 1000)::bigint::text || ' ' || connected || ' ' || presence_epoch
                 FROM app.devices WHERE id = '{device_1}'"
            ),
        )
        .await;
        assert_eq!(seen, format!("{} true 1", T0 + 1_500));
        let untouched = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.devices WHERE id = '{device_2}' AND last_seen_at IS NULL AND NOT connected"
            ),
        )
        .await;
        assert_eq!(untouched, 1);
        // Nothing but the three columns changed, on any device.
        must(&mut admin, "UPDATE app.devices SET last_seen_at = NULL, connected = false, presence_epoch = 0").await;
        let after = text(&mut admin, "SELECT string_agg(md5(d::text), ',' ORDER BY id) FROM app.devices AS d").await;
        assert_eq!(before, after);

        // The last entry for a device wins, and an empty batch is nothing.
        let batch = [
            Presence { tenant: tenant_2.clone(), device: device_2.clone(), seen_ms: T0, connected: true },
            Presence { tenant: tenant_2.clone(), device: device_2.clone(), seen_ms: T0 + 60_000, connected: false },
        ];
        assert_eq!(cross_tenant::presence_flush(&db, epoch, &batch).await.expect("a flush"), 1);
        assert_eq!(cross_tenant::presence_flush(&db, epoch, &[]).await.expect("a flush"), 0);
        let connected =
            count(&mut admin, &format!("SELECT count(*) FROM app.devices WHERE id = '{device_2}' AND connected")).await;
        assert_eq!(connected, 0);

        // A server that died leaves no device looking connected: the next start takes a new epoch, and a
        // stale flush with the old epoch updates nothing (MT-40, MT-103).
        let online = Presence { tenant: tenant_1, device: device_1.clone(), seen_ms: T0 + 2_000, connected: true };
        cross_tenant::presence_flush(&db, epoch, std::slice::from_ref(&online)).await.expect("a flush");
        let connected = |fleet: Vec<cross_tenant::FleetDevice>| {
            fleet.into_iter().filter(|device| device.connected).map(|device| device.device).collect::<Vec<_>>()
        };
        let read_fleet = || async {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            let session =
                tx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("the locks").expect("live session");
            let view = SuperAdminView::from_locked_session(&session).expect("a view");
            let fleet = tx.sa_devices(&view, true, None, 200, T0).await.expect("the fleet");
            tx.commit().await.expect("a commit");
            fleet
        };
        assert_eq!(connected(read_fleet().await), [device_1]);
        assert_eq!(cross_tenant::take_presence_epoch(&db).await.expect("an epoch"), 2);
        // Replaying the stale epoch-1 flush changes no row.
        assert_eq!(cross_tenant::presence_flush(&db, epoch, std::slice::from_ref(&online)).await.expect("stale"), 0);
        assert_eq!(connected(read_fleet().await), []);

        // The function itself refuses arrays of different lengths.
        let mut web = super::web(&database).await;
        let uneven = exec(
            &mut web,
            &format!("SELECT app.x_presence_flush(1, ARRAY['{tenant_2}']::uuid[], '{{}}'::uuid[], '{{}}'::timestamptz[], '{{}}'::boolean[])"),
        )
        .await
        .expect_err("uneven arrays");
        assert_eq!(super::sqlstate(&uneven), "22023");

        db.close().await;
        database.destroy().await;
    });
}

/// `SR-011`, `MT-35`, `MT-40`: `app.x_presence_flush` must reject 2D arrays (which bypass `array_length(..., 1)`)
/// and `p_epoch IS NULL` with SQLSTATE `22023`.
#[test]
fn sr_011_mt_35_mt_40_x_presence_flush_rejects_2d_arrays_and_null_epoch() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let mut web = super::web(&database).await;

        let two_d_over_cap = exec(
            &mut web,
            "SELECT app.x_presence_flush(
                 1,
                 array_fill('00000000-0000-0000-0000-000000000001'::uuid, ARRAY[5000, 2]),
                 array_fill('00000000-0000-0000-0000-000000000002'::uuid, ARRAY[5000, 2]),
                 array_fill(now(), ARRAY[5000, 2]),
                 array_fill(true, ARRAY[5000, 2])
             )",
        )
        .await
        .expect_err("2D arrays exceeding 5000 elements must be refused");
        assert_eq!(super::sqlstate(&two_d_over_cap), "22023");

        let two_d_small = exec(
            &mut web,
            "SELECT app.x_presence_flush(
                 1,
                 array_fill('00000000-0000-0000-0000-000000000001'::uuid, ARRAY[2, 2]),
                 array_fill('00000000-0000-0000-0000-000000000002'::uuid, ARRAY[2, 2]),
                 array_fill(now(), ARRAY[2, 2]),
                 array_fill(true, ARRAY[2, 2])
             )",
        )
        .await
        .expect_err("any 2D array must be refused");
        assert_eq!(super::sqlstate(&two_d_small), "22023");

        let null_epoch = exec(
            &mut web,
            "SELECT app.x_presence_flush(
                 NULL,
                 ARRAY['00000000-0000-0000-0000-000000000001'::uuid],
                 ARRAY['00000000-0000-0000-0000-000000000002'::uuid],
                 ARRAY[now()],
                 ARRAY[true]
             )",
        )
        .await
        .expect_err("NULL epoch must be refused");
        assert_eq!(super::sqlstate(&null_epoch), "22023");

        database.destroy().await;
    });
}

// Also MT-93: the limit holds, and the lease is what a second worker respects.
#[test]
fn mt_41_a_sweep_claims_with_a_lease_that_expires_and_skips_archived_tenants() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        seed_tenant(&mut admin, 3).await;
        let db = database.connect(2).await;
        let job = |tenant: u8| id(&fixture_id(tenant, 0x0b));
        let pairs = |claimed: Vec<cross_tenant::Claimed>| {
            let mut pairs: Vec<_> = claimed.into_iter().map(|claimed| (claimed.tenant, claimed.id)).collect();
            pairs.sort();
            pairs
        };

        // Nothing is due while the fixture's jobs have a day to run.
        assert_eq!(cross_tenant::due_job_expiry(&db, 500).await.expect("a sweep"), []);
        // All three expire; tenant 3 is archived, so its job is left alone (MT-7).
        must(&mut admin, "DELETE FROM app.audit_events").await;
        must(
            &mut admin,
            "UPDATE app.jobs SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'",
        )
        .await;
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{}'", fixture_id(3, 1)))
            .await;

        // The limit is kept, and a claimed row is not claimed again while its lease runs.
        let first = cross_tenant::due_job_expiry(&db, 1).await.expect("a sweep");
        assert_eq!(first.len(), 1);
        let second = cross_tenant::due_job_expiry(&db, 500).await.expect("a sweep");
        assert_eq!(second.len(), 1);
        let mut all = first.clone();
        all.extend(second);
        let expected = vec![(id(&fixture_id(1, 1)), job(1)), (id(&fixture_id(2, 1)), job(2))];
        assert_eq!(pairs(all), expected);
        assert_eq!(cross_tenant::due_job_expiry(&db, 500).await.expect("a sweep"), []);
        assert_eq!(cross_tenant::due_job_expiry(&db, 0).await.expect("a sweep"), []);

        // A worker that died: its lease runs out and the rows are claimed again.
        must(&mut admin, "UPDATE app.jobs SET lease_until = now() - interval '1 second' WHERE lease_until IS NOT NULL")
            .await;
        let again = cross_tenant::due_job_expiry(&db, 500).await.expect("a sweep");
        assert_eq!(pairs(again.clone()), expected);

        // Each pair is handled in its own tenant's scope, and handling one twice changes nothing.
        let now_ms = T0 * 2;
        for claimed in again.iter().chain(&again) {
            let scope = TenantScope::for_claimed(claimed).expect("a scope");
            let mut tx = scope.begin(&db).await.expect("a transaction");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
            let first_time =
                tx.job(&claimed.id).await.expect("a read").expect("the job").state == crate::JobState::Queued;
            assert_eq!(tx.expire_job(&claimed.id, now_ms).await.expect("an expiry"), first_time);
            tx.commit().await.expect("a commit");
        }
        let states = text(&mut admin, "SELECT string_agg(state, ',' ORDER BY tenant_id) FROM app.jobs").await;
        assert_eq!(states, "expired,expired,queued");
        assert_eq!(cross_tenant::due_job_expiry(&db, 500).await.expect("a sweep"), []);

        // A job that has not expired by the worker's clock is not ended, whatever the claim said.
        must(&mut admin, "UPDATE app.jobs SET state = 'queued', finished_at = NULL").await;
        let scope = TenantScope::for_claimed(again.first().expect("a pair")).expect("a scope");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
        assert!(!tx.expire_job(&again.first().expect("a pair").id, 1).await.expect("an expiry"));
        drop(tx);

        // Alerts waiting to be sent are claimed the same way.
        assert_eq!(cross_tenant::due_alert_delivery(&db, 500).await.expect("a sweep"), []);
        must(&mut admin, "UPDATE app.alerts SET notify_due_at = now() - interval '1 minute'").await;
        let alerts = cross_tenant::due_alert_delivery(&db, 500).await.expect("a sweep");
        assert_eq!(
            pairs(alerts),
            vec![(id(&fixture_id(1, 1)), id(&fixture_id(1, 0x14))), (id(&fixture_id(2, 1)), id(&fixture_id(2, 0x14)))]
        );
        assert_eq!(cross_tenant::due_alert_delivery(&db, 500).await.expect("a sweep"), []);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_86_a_device_is_due_when_its_policy_is_missing_or_older_than_its_sources() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        seed_tenant(&mut admin, 3).await;
        let db = database.connect(2).await;
        let device = |tenant: u8| (id(&fixture_id(tenant, 1)), id(&fixture_id(tenant, 6)));
        let due = || async {
            let mut pairs: Vec<_> = cross_tenant::due_recompile(&db, 500)
                .await
                .expect("a sweep")
                .into_iter()
                .map(|claimed| (claimed.tenant, claimed.id))
                .collect();
            pairs.sort();
            // Let the next call see them again.
            pairs
        };
        let release = "UPDATE app.devices SET policy_lease_until = NULL";

        // Every fixture device holds a policy compiled from the current versions: none is due.
        assert_eq!(due().await, []);

        // A device with no compiled policy is due.
        must(&mut admin, &format!("DELETE FROM app.compiled_policies WHERE tenant_id = '{}'", fixture_id(2, 1))).await;
        assert_eq!(due().await, [device(2)]);
        assert_eq!(due().await, [], "it is leased now");
        must(&mut admin, release).await;

        // A change at the global level makes every device due, with no statement that names them all.
        must(&mut admin, "UPDATE app.platform_state SET global_policy_version = 1").await;
        assert_eq!(due().await, [device(1), device(2), device(3)]);
        must(&mut admin, release).await;
        must(&mut admin, "UPDATE app.compiled_policies SET global_policy_version = 1").await;
        assert_eq!(due().await, [device(2)]);
        must(&mut admin, release).await;

        // So does a release that changes the built-in values.
        must(&mut admin, "UPDATE app.platform_state SET builtin_policy_version = 4").await;
        assert_eq!(due().await, [device(1), device(2), device(3)]);
        must(&mut admin, release).await;

        // A revoked device and an archived tenant's device are not compiled for.
        must(&mut admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", fixture_id(1, 6))).await;
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{}'", fixture_id(3, 1)))
            .await;
        assert_eq!(due().await, [device(2)]);

        db.close().await;
        database.destroy().await;
    });
}

// Also MT-94: one audit entry for each session, view and hour, and none for a refused call.
#[test]
fn mt_44_views_across_tenants_are_for_a_super_admin_and_are_audited_once_an_hour() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        seed_tenant(&mut admin, 3).await;
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{}'", fixture_id(3, 1)))
            .await;
        must(&mut admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", fixture_id(2, 6))).await;
        let db = database.connect(2).await;
        let admin_id = id(ADMIN);
        let session = id(ADMIN_SESSION);
        let platform_entries = "SELECT count(*) FROM app.platform_audit_events";

        // Someone who is not a super_admin gets no view at all, with their own session or anyone's.
        let tech = id(&fixture_id(1, 0x40));
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at)
                 VALUES ('{}', '{tech}', decode(repeat('b1', 32), 'hex'), now(), now() + interval '1 day')",
                fixture_id(1, 0x42)
            ),
        )
        .await;
        let tech_session = id(&fixture_id(1, 0x42));
        assert_eq!(SuperAdminView::for_session(&db, &tech, &tech_session).await.expect("the lookup"), None);
        assert_eq!(SuperAdminView::for_session(&db, &tech, &session).await.expect("the lookup"), None);
        assert_eq!(SuperAdminView::for_session(&db, &admin_id, &tech_session).await.expect("the lookup"), None);

        let view = SuperAdminView::for_session(&db, &admin_id, &session).await.expect("the lookup").expect("a view");
        assert_eq!((view.operator(), view.session()), (&admin_id, &session));

        // Calling sa_tenants or sa_devices without locking actor + session is refused with LockOrder (MT-95).
        let mut unlocked = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(unlocked.sa_tenants(&view, None, 200, T0).await.expect_err("unlocked").kind(), ErrorKind::LockOrder);
        assert_eq!(
            unlocked.sa_devices(&view, false, None, 200, T0).await.expect_err("unlocked").kind(),
            ErrorKind::LockOrder
        );
        drop(unlocked);

        let sa_tenants_tx = |after: Option<&ownrmm_proto::encoding::Id>, limit: u32, now_ms: u64| {
            let (db, view, admin_id, session) = (db.clone(), view.clone(), admin_id.clone(), session.clone());
            let after = after.cloned();
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let _ = tx.lock_actor(&admin_id, &session).await.expect("the locks");
                let rows = tx.sa_tenants(&view, after.as_ref(), limit, now_ms).await?;
                tx.commit().await?;
                Ok::<_, crate::Error>(rows)
            }
        };
        let sa_devices_tx =
            |include_revoked: bool, after: Option<&ownrmm_proto::encoding::Id>, limit: u32, now_ms: u64| {
                let (db, view, admin_id, session) = (db.clone(), view.clone(), admin_id.clone(), session.clone());
                let after = after.cloned();
                async move {
                    let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                    let _ = tx.lock_actor(&admin_id, &session).await.expect("the locks");
                    let rows = tx.sa_devices(&view, include_revoked, after.as_ref(), limit, now_ms).await?;
                    tx.commit().await?;
                    Ok::<_, crate::Error>(rows)
                }
            };

        // Every tenant, archived ones marked, with its counts.
        let tenants = sa_tenants_tx(None, 200, T0).await.expect("the tenants");
        let summary: Vec<_> =
            tenants.iter().map(|t| (t.name.as_str(), t.archived, t.sites, t.devices, t.signed_script_mode)).collect();
        assert_eq!(
            summary,
            [("tenant 1", false, 1, 1, false), ("tenant 2", false, 1, 0, false), ("tenant 3", true, 1, 1, false)]
        );
        // Paginated by UUID cursor alone: unknown UUID returns empty (MT-103).
        let first = sa_tenants_tx(None, 1, T0).await.expect("a page");
        let last = first.first().expect("a row");
        let second = sa_tenants_tx(Some(&last.tenant), 1, T0).await.expect("a page");
        assert_eq!(second.first().map(|t| t.name.as_str()), Some("tenant 2"));
        assert_eq!(sa_tenants_tx(Some(&new_id(99)), 10, T0).await.expect("unknown cursor"), []);

        // One fleet table over the tenants that are not archived: include_revoked=false hides tenant 2's
        // revoked device; include_revoked=true includes it (MT-103).
        let active_fleet = sa_devices_tx(false, None, 200, T0).await.expect("active fleet");
        let active_rows: Vec<_> =
            active_fleet.iter().map(|d| (d.tenant_name.as_str(), d.hostname.as_deref(), d.revoked)).collect();
        assert_eq!(active_rows, [("tenant 1", Some("pc-1"), false)]);
        let fleet = sa_devices_tx(true, None, 200, T0).await.expect("the fleet");
        let rows: Vec<_> = fleet.iter().map(|d| (d.tenant_name.as_str(), d.hostname.as_deref(), d.revoked)).collect();
        assert_eq!(rows, [("tenant 1", Some("pc-1"), false), ("tenant 2", Some("pc-2"), true)]);
        let after = fleet.first().map(|device| device.device.clone()).expect("a device");
        assert_eq!(sa_devices_tx(true, Some(&after), 200, T0).await.expect("a page").len(), 1);

        // Seven calls, two views, one hour: two entries in the platform's chain, not seven (MT-45).
        assert_eq!(count(&mut admin, platform_entries).await, 2);
        let entry = text(
            &mut admin,
            "SELECT string_agg(action || ' ' || actor_kind || ' ' || actor_id || ' ' || target_id || ' ' || (detail ->> 'view'), ';' ORDER BY seq)
             FROM app.platform_audit_events",
        )
        .await;
        assert_eq!(
            entry,
            format!(
                "super_admin.view operator {ADMIN} {ADMIN_SESSION} tenants;super_admin.view operator {ADMIN} {ADMIN_SESSION} devices"
            )
        );
        // The next hour is recorded again; so would another session be.
        sa_tenants_tx(None, 1, T0 + 3_600_000).await.expect("the tenants");
        sa_tenants_tx(None, 1, T0 + 3_700_000).await.expect("the tenants");
        assert_eq!(count(&mut admin, platform_entries).await, 3);

        // An operator who stops being a super_admin, or is disabled, is refused by the database itself, with
        // the view they already hold, and nothing is recorded.
        for change in ["is_super_admin = false", "is_super_admin = true, disabled_at = now()"] {
            must(&mut admin, &format!("UPDATE app.operators SET {change} WHERE id = '{ADMIN}'")).await;
            let refused = sa_tenants_tx(None, 200, T0 + 7_200_000).await.expect_err("no longer");
            assert_eq!(refused.kind(), ErrorKind::Denied);
            let refused = sa_devices_tx(false, None, 200, T0 + 7_200_000).await.expect_err("no longer");
            assert_eq!(refused.kind(), ErrorKind::Denied);
        }
        assert_eq!(count(&mut admin, platform_entries).await, 3);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sa_view_uses").await, 3);

        // The platform's chain verifies, and so does every tenant's fixture chain's absence of one: the
        // fixture rows are not real entries, so only the platform's report is looked at here.
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("a verifier");
        let platform =
            reports.iter().find(|report| report.chain == AuditChain::Platform).expect("the platform's chain");
        assert_eq!((platform.entries, platform.problem), (3, None));

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_43_a_tenant_is_created_inside_its_own_scope_with_the_first_entry_of_its_chain() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let admin_id = id(ADMIN);
        let view =
            SuperAdminView::for_session(&db, &admin_id, &id(ADMIN_SESSION)).await.expect("the lookup").expect("a view");
        let tenant = new_id(7);

        let scope = TenantScope::for_new_tenant(&view, &tenant).expect("a scope");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.tenant().await.expect("a read"), None);
        tx.create_tenant("Clinic", true, &admin_id, T0).await.expect("a tenant");
        assert!(matches!(
            tx.create_site(&new_id(8), "Main Street", T0, SITES_PER_TENANT).await.expect("a site"),
            CreatedSite::Created(_)
        ));
        tx.commit().await.expect("a commit");

        let mut tx = scope.begin(&db).await.expect("a transaction");
        let created = tx.tenant().await.expect("a read").expect("the tenant");
        assert_eq!(
            (created.name.as_str(), created.created_ms, created.archived, created.signed_script_mode),
            ("Clinic", T0, false, true)
        );
        assert_eq!(tx.sites(None, 10).await.expect("the sites").len(), 1);
        let entries = tx.audit_entries(0, 10).await.expect("the chain");
        assert_eq!(entries.len(), 1);
        let first = entries.first().expect("the first entry");
        assert_eq!((first.entry.seq, first.entry.action.as_str(), first.entry.time_ms), (1, "tenant.create", T0));
        assert_eq!(first.entry.chain, AuditChain::Tenant(tenant.clone()));
        assert_eq!(tx.audit_head().await.expect("the head"), Some(crate::ChainHead { seq: 1, hash: first.entry_hash }));
        drop(tx);

        // The platform's chain records it too, and the settings row came with it.
        let platform = text(&mut admin, "SELECT action || ' ' || target_id FROM app.platform_audit_events").await;
        assert_eq!(platform, format!("tenant.create {tenant}"));
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.tenant_settings WHERE tenant_id = '{tenant}'")).await,
            1
        );

        // Creating it again is refused, and leaves nothing: no second entry in either chain.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(
            tx.create_tenant("Clinic again", true, &admin_id, T0).await.expect_err("taken").kind(),
            ErrorKind::Unique
        );
        drop(tx);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.platform_audit_events").await, 1);

        // Both new chains verify end to end.
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("a verifier");
        for chain in [AuditChain::Platform, AuditChain::Tenant(tenant)] {
            let report = reports.iter().find(|report| report.chain == chain).expect("a report");
            assert_eq!((report.entries, report.problem), (1, None), "{chain:?}");
        }

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_84_partitions_are_made_ahead_and_dropped_past_their_retention() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let owner = format!("{}_owner", database.name());
        let partitions = "SELECT count(*) FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhparent
                          JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_namespace n ON n.oid = p.relnamespace
                          WHERE n.nspname = 'app' AND c.relkind = 'r'";

        // The migration already made them, so a second call changes nothing.
        let made = count(&mut admin, partitions).await;
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("a roll"), 0);
        assert_eq!(count(&mut admin, partitions).await, made);

        // Old partitions, as a server that has run for a while has them: 20 days and 15 months back are past
        // their retention (Q-12); 10 days and 12 months back are inside it.
        let old = "SELECT format(
                'CREATE TABLE app.%I PARTITION OF app.metric_samples FOR VALUES FROM (%L) TO (%L);
                 CREATE TABLE app.%I PARTITION OF app.metric_rollups FOR VALUES FROM (%L) TO (%L);',
                'metric_samples_' || to_char(day, 'YYYYMMDD'), day::timestamp AT TIME ZONE 'UTC',
                (day + 1)::timestamp AT TIME ZONE 'UTC',
                'metric_rollups_' || to_char(month, 'YYYYMM'), month::timestamp AT TIME ZONE 'UTC',
                (month + interval '1 month')::timestamp AT TIME ZONE 'UTC')
            FROM (SELECT (now() AT TIME ZONE 'UTC')::date - $1::integer AS day,
                         (date_trunc('month', now() AT TIME ZONE 'UTC') - make_interval(months => $2::integer))::date AS month) AS d";
        for (days, months) in [(20, 15), (10, 12)] {
            let statements: String =
                sqlx::query_scalar(old).bind(days).bind(months).fetch_one(&mut admin).await.expect("the statements");
            must(&mut admin, &format!("SET ROLE {owner}; {statements} RESET ROLE;")).await;
        }
        assert_eq!(count(&mut admin, partitions).await, made + 4);

        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("a roll"), 2);
        assert_eq!(count(&mut admin, partitions).await, made + 2);
        let kept = count(
            &mut admin,
            "SELECT count(*) FROM pg_class WHERE relname IN (
                 'metric_samples_' || to_char((now() AT TIME ZONE 'UTC')::date - 10, 'YYYYMMDD'),
                 'metric_rollups_' || to_char(date_trunc('month', now() AT TIME ZONE 'UTC') - interval '12 months', 'YYYYMM'))",
        )
        .await;
        assert_eq!(kept, 2, "what is inside its retention stays");

        // A partition the function made: a row for today goes in through the parent, in the tenant's scope.
        let scope = TenantScope::for_device(&db, &id(&fixture_id(1, 6))).await.expect("the lookup").expect("tenant 1");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let written = sqlx::query(
            "INSERT INTO app.metric_samples
                 (id, tenant_id, device_id, sampled_at, cpu_per_mille, memory_used_bytes, memory_total_bytes,
                  disk_used_bytes, disk_total_bytes)
             VALUES ($1::uuid, $2::uuid, $3::uuid, now() + interval '2 days', 1, 1, 2, 1, 2)",
        )
        .bind(new_id(1).as_str())
        .bind(fixture_id(1, 1))
        .bind(fixture_id(1, 6))
        .execute(&mut *tx.tx)
        .await
        .expect("a sample two days ahead has a partition waiting");
        assert_eq!(written.rows_affected(), 1);
        drop(tx);

        db.close().await;
        database.destroy().await;
    });
}
