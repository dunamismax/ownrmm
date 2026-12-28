//! What a device's policy is compiled from (`MT-114`, `MT-186`).

use std::time::Duration;

use ownrmm_proto::policy::{DEFENDER_FAMILY, UpdateDecision, UpdateKey, WINDOWS_UPDATE_FAMILY};

use super::{ADMIN, T0, exec, fixture_id, id, must, new_id, two_tenants};
use crate::cross_tenant::Claimed;
use crate::testing::run;
use crate::{Hold, NewDecision, POLICY_FAMILIES, PolicyTarget, TenantScope};

/// `MT-186`, item 3: the version of the `global` level and what is there come from one statement. The row with the version is
/// held while a decision is made, so a reader that had read the decisions first would come back with the new version and
/// without the decision, and the sweep would never compile the device again.
#[test]
fn mt_186_the_global_version_is_never_newer_than_what_is_read_with_it() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.global_update_decisions").await;
        let db = database.connect(3).await;
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope");
        let mut tx = scope.begin(&db).await.expect("begin");
        let before = tx.load_global_policies(&POLICY_FAMILIES).await.expect("read");
        assert!(before.decisions.is_empty());
        // Its share of the table would keep the writer out.
        let _ = tx.rollback().await;
        let mut tx = scope.begin(&db).await.expect("begin");

        let mut writer = database.connect_as_superuser(true).await;
        must(&mut writer, "BEGIN").await;
        must(&mut writer, "LOCK TABLE app.platform_state IN ACCESS EXCLUSIVE MODE").await;
        let reader = tokio::spawn(async move { tx.load_global_policies(&POLICY_FAMILIES).await.expect("read") });
        let waiting = "SELECT count(*) FROM pg_locks WHERE NOT granted AND relation = 'app.platform_state'::regclass";
        let give_up = tokio::time::Instant::now() + Duration::from_secs(30);
        while super::count(&mut admin, waiting).await == 0 {
            assert!(tokio::time::Instant::now() < give_up, "the reader never came to the row");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let decision = format!(
            "INSERT INTO app.global_update_decisions (id, update_key, decision, locked, reason, version, decided_by, decided_at)
             VALUES (gen_random_uuid(), 'kb:5031234', 'hold', true, 'A test', 1, '{ADMIN}', now())"
        );
        must(&mut writer, &decision).await;
        must(&mut writer, "UPDATE app.platform_state SET global_policy_version = global_policy_version + 1").await;
        must(&mut writer, "COMMIT").await;

        let read = reader.await.expect("the reader");
        assert_eq!(read.global_policy_version, before.global_policy_version + 1);
        assert_eq!(read.decisions.len(), 1, "a new version without its decision");
        db.close().await;
        database.destroy().await;
    });
}

/// `MT-186`, item 1, `TM-24`: a device's rows are its own tenant's, for its own place, and of the families that its agent takes.
#[test]
fn mt_186_a_device_is_read_with_what_applies_to_it_and_nothing_else() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        for table in ["update_decisions", "policy_assignments", "device_tags"] {
            must(&mut admin, &format!("DELETE FROM app.{table}")).await;
        }
        let db = database.connect(3).await;
        let by = id(ADMIN);
        let mut serial = 500;
        for n in [1, 2] {
            let tenant = id(&fixture_id(n, 1));
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope");
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
            let device = PolicyTarget::Device(id(&fixture_id(n, 6)));
            let targets = [PolicyTarget::Tenant, PolicyTarget::Tag(id(&fixture_id(n, 3))), device];
            let mut assignments = Vec::new();
            for family in POLICY_FAMILIES {
                for target in &targets {
                    serial += 2;
                    let (policy, assigned) = (new_id(serial), new_id(serial + 1));
                    let name = format!("{family} {serial}");
                    tx.create_policy(&policy, family, &name, "{}", &by, T0).await.expect("a policy");
                    assignments.push((policy, assigned, family, target));
                }
            }
            for (policy, assigned, family, target) in &assignments {
                tx.assign_policy(assigned, policy, family, target, &by, T0).await.expect("assigned");
            }
            for (key, target) in (1..).zip(&targets) {
                serial += 1;
                let (new, key) = (new_id(serial), UpdateKey::Kb(key));
                let decision = UpdateDecision::Hold;
                let new =
                    NewDecision { id: &new, key: &key, decision, locked: false, reason: "A test", by: &by, now_ms: T0 };
                tx.set_update_decision(target, &new, 10).await.expect("a decision");
            }
            tx.commit().await.expect("commit");
        }
        let device = id(&fixture_id(1, 6));
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope");
        for (schemas, tagged, policies, decisions) in [
            (r#"{"defender": 1}"#, false, 2, 0),
            (r#"{"defender": 1, "windows_update": 1}"#, false, 4, 2),
            (r#"{"defender": 1, "windows_update": 1}"#, true, 6, 3),
            (r#"{}"#, true, 3, 0),
        ] {
            must(&mut admin, &format!("UPDATE app.devices SET policy_schemas = '{schemas}' WHERE id = '{device}'"))
                .await;
            must(&mut admin, "DELETE FROM app.device_tags").await;
            if tagged {
                let (of, tag) = (fixture_id(1, 1), fixture_id(1, 3));
                let sql = format!(
                    "INSERT INTO app.device_tags (id, tenant_id, device_id, tag_id)
                     VALUES (gen_random_uuid(), '{of}', '{device}', '{tag}')"
                );
                exec(&mut admin, &sql).await.expect("a tag");
            }
            let mut tx = scope.begin(&db).await.expect("begin");
            let read = tx.load_device_policy_cascade(&device).await.expect("read").expect("a device");
            assert_eq!(read.tenant.assignments.len(), policies, "{schemas} {tagged}");
            assert_eq!(read.tenant.policies.len(), policies);
            assert_eq!(read.tenant.decisions.len(), decisions);
            assert_eq!(read.tenant.tags.len(), usize::from(tagged));
            let takes_updates = schemas.contains(WINDOWS_UPDATE_FAMILY);
            assert!(read.tenant.policies.values().all(|p| takes_updates || p.family == DEFENDER_FAMILY));
            // What the whole tenant has is what the device could get, and nothing of the other tenant.
            let (_, all) = tx.load_tenant_policies().await.expect("read");
            assert_eq!((all.assignments.len(), all.decisions.len()), (6, 3));
            assert!(read.tenant.policies.iter().all(|(id, policy)| all.policies.get(id) == Some(policy)));
            assert!(read.tenant.decisions.iter().all(|made| all.decisions.contains(made)));
            // A foreign device is not there.
            assert!(tx.load_device_policy_cascade(&id(&fixture_id(2, 6))).await.expect("read").is_none());
            let _ = tx.rollback().await;
        }
        db.close().await;
        database.destroy().await;
    });
}

/// `MT-187`, `UP-44.2`: `read_active_devices_for_targets_limited` fetches at most `limit + 1` active devices in
/// ascending `id` order, truncating before decoding and reporting exact `has_more` across partial, exact, and zero bounds.
#[test]
fn mt_187_up_44_2_read_active_devices_for_targets_limited_bounds_sql_and_has_more() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let tenant = id(&fixture_id(1, 1));
        let site = fixture_id(1, 2);
        // Tenant 1 already has 1 seeded active device; insert 9 more for 10 active devices total.
        for n in 1..=9u32 {
            let dev_id = new_id(700 + n);
            must(
                &mut admin,
                &format!(
                    "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at)
                     VALUES ('{dev_id}', '{tenant}', '{site}', now())"
                ),
            )
            .await;
        }
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope");
        let mut tx = scope.begin_read(&db).await.expect("begin_read");

        let (all, all_more) =
            tx.read_active_devices_for_targets_limited(&[PolicyTarget::Tenant], 10).await.expect("exact limit");
        assert_eq!(all.len(), 10);
        assert!(!all_more, "exact fit must report has_more == false");

        let (three, three_more) =
            tx.read_active_devices_for_targets_limited(&[PolicyTarget::Tenant], 3).await.expect("limit 3");
        assert_eq!(three.len(), 3);
        assert!(three_more, "limit 3 on 10 devices must report has_more == true");
        assert_eq!(
            three.iter().map(|d| &d.device_id).collect::<Vec<_>>(),
            all[..3].iter().map(|d| &d.device_id).collect::<Vec<_>>(),
            "must return devices in ascending id order"
        );

        let (zero, zero_more) =
            tx.read_active_devices_for_targets_limited(&[PolicyTarget::Tenant], 0).await.expect("limit 0");
        assert!(zero.is_empty());
        assert!(zero_more, "limit 0 on non-empty tenant must report has_more == true");

        // Empty targets -> empty, false.
        let (none, none_more) = tx.read_active_devices_for_targets_limited(&[], 5).await.expect("empty targets");
        assert!(none.is_empty());
        assert!(!none_more);

        let _ = tx.rollback().await;
        db.close().await;
        database.destroy().await;
    });
}
