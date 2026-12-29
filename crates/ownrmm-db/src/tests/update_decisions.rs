//! The decisions on Windows updates, their history and the exceptions (`MT-181`, `MT-182`, `WU-124`, `WU-126`, `WU-128`).

use std::collections::BTreeMap;

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::policy::{ApprovalLimit, UpdateDecision, UpdateKey};
use sqlx::PgConnection;

use super::{ADMIN, T0, count, exec, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::cross_tenant::Claimed;
use crate::platform::PlatformTx;
use crate::testing::{TestDatabase, run};
use crate::{
    AuditRecord, Db, DecisionEnd, DeletedSite, ErrorKind, Hold, NewDecision, PolicyTarget, SetDecision, StoredDecision,
    TargetedDecision, TenantScope, TenantTx, UpdateException,
};

const HOLD: UpdateDecision = UpdateDecision::Hold;
const APPROVED: UpdateDecision = UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(T0));

struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
}

fn scope(n: u8) -> TenantScope {
    let tenant = id(&fixture_id(n, 1));
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope")
}

/// The fixture tenant 1's site, tag and device.
fn site() -> PolicyTarget {
    PolicyTarget::Site(id(&fixture_id(1, 2)))
}
fn tag() -> PolicyTarget {
    PolicyTarget::Tag(id(&fixture_id(1, 3)))
}
fn device() -> PolicyTarget {
    PolicyTarget::Device(id(&fixture_id(1, 6)))
}

impl World {
    /// Two tenants. Tenant 1 has decided nothing yet.
    async fn start() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        for table in ["device_patch_evidence", "update_decisions", "update_decision_history", "update_exceptions"] {
            let sql = format!("DELETE FROM app.{table} WHERE tenant_id = '{}'", fixture_id(1, 1));
            must(&mut admin, &sql).await;
        }
        let db = database.connect(3).await;
        Some(Self { database, admin, db, scope: scope(1) })
    }

    async fn change(&self) -> TenantTx {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
        tx
    }

    async fn set(&self, n: u32, target: &PolicyTarget, key: &str, decision: UpdateDecision) -> SetDecision {
        let mut tx = self.change().await;
        let (new, by, key) = (new_id(n), id(ADMIN), UpdateKey::parse(key).expect("a key"));
        let set = tx.set_update_decision(target, &decided(&new, &key, decision, &by, n), 5).await.expect("set");
        tx.commit().await.expect("commit");
        set
    }

    async fn in_force(&self) -> Vec<TargetedDecision> {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        tx.update_decisions().await.expect("read")
    }

    async fn ended(&self) -> Vec<(u32, DecisionEnd, Option<String>, Option<String>)> {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        let ended = tx.ended_update_decisions(None, 100).await.expect("read");
        let number = |id: &Id| (0..200).find(|n| new_id(*n) == *id).expect("one of this test");
        ended.into_iter().map(|e| (number(&e.decision.id), e.ended, e.level, e.target)).collect()
    }

    async fn end(self) {
        self.db.close().await;
        drop(self.admin);
        self.database.destroy().await;
    }
}

/// The decision number `n`, made `n` ms after [`T0`].
fn decided<'a>(id: &'a Id, key: &'a UpdateKey, decision: UpdateDecision, by: &'a Id, n: u32) -> NewDecision<'a> {
    NewDecision {
        id,
        key,
        decision,
        locked: n.is_multiple_of(2),
        reason: "waits für the ledger",
        by,
        now_ms: T0 + u64::from(n),
    }
}

#[test]
fn mt_181_wu_124_one_decision_for_a_key_at_a_target_and_the_history_of_the_rest() {
    run(async {
        let Some(world) = World::start().await else { return };
        let first = |version| SetDecision::Set { version, replaced: None };
        let update = "update:0f0f0f0f-0000-4000-8000-00000000000a";
        let ring = PolicyTarget::Ring(DeviceRing::Critical);
        assert_eq!(world.set(1, &PolicyTarget::Tenant, "kb:5", HOLD).await, first(1));
        // The same key at every other target, and another key at the same one, are decisions of their own.
        assert_eq!(world.set(2, &site(), "kb:5", APPROVED).await, first(1));
        assert_eq!(world.set(3, &ring, "kb:5", UpdateDecision::Decline).await, first(1));
        let exact = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(i32::MAX.unsigned_abs()));
        assert_eq!(world.set(4, &device(), update, exact).await, first(1));
        let all = world.in_force().await;
        assert_eq!(all.len(), 4);
        let fourth = all.iter().find(|d| d.target == device()).expect("the device's");
        let expected = StoredDecision {
            id: new_id(4),
            key: UpdateKey::parse(update).expect("a key"),
            decision: exact,
            locked: true,
            reason: "waits für the ledger".to_owned(),
            version: 1,
            decided_by: id(ADMIN),
            decided_ms: T0 + 4,
        };
        assert_eq!(fourth.decision, expected);
        assert!(all.iter().any(|d| d.target == ring && !d.decision.locked));

        // Another one for the same key at the same target takes its place, whatever it says.
        let SetDecision::Set { version: 2, replaced: Some(replaced) } =
            world.set(5, &PolicyTarget::Tenant, "kb:5", APPROVED).await
        else {
            panic!("it replaces one")
        };
        assert_eq!((replaced.id, replaced.decision), (new_id(1), HOLD));
        assert!(matches!(
            world.set(6, &PolicyTarget::Tenant, "kb:5", APPROVED).await,
            SetDecision::Set { version: 3, replaced: Some(_) }
        ));
        assert_eq!(world.in_force().await.len(), 4);

        let mut tx = world.change().await;
        let gone =
            tx.withdraw_update_decision(&new_id(2), "no longer true", &id(ADMIN), T0 + 90).await.expect("withdrawn");
        assert_eq!(gone.expect("it was there").target, site());
        assert_eq!(
            tx.withdraw_update_decision(&new_id(2), "no longer true", &id(ADMIN), T0 + 91).await.expect("judged"),
            None
        );
        tx.commit().await.expect("commit");
        let tenant = Some("tenant".to_owned());
        let history = world.ended().await;
        assert_eq!(
            history,
            [
                (2, DecisionEnd::Withdrawn, Some("site".to_owned()), Some(fixture_id(1, 2))),
                (5, DecisionEnd::Replaced, tenant.clone(), None),
                (1, DecisionEnd::Replaced, tenant, None),
            ]
        );
        // The pages follow each other without a gap, also between two that ended at one moment.
        let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
        let page = tx.ended_update_decisions(None, 2).await.expect("read");
        let last = page.last().expect("a row");
        assert_eq!((page.len(), last.ended_ms, &last.ended_by), (2, T0 + 6, &id(ADMIN)));
        assert_eq!((last.ended_reason.as_deref(), page[0].ended_reason.as_deref()), (None, Some("no longer true")));
        let rest = tx.ended_update_decisions(Some((last.ended_ms, &last.decision.id)), 2).await.expect("read");
        assert_eq!(rest.iter().map(|e| e.decision.id.clone()).collect::<Vec<_>>(), [new_id(1)]);
        drop(tx);
        world.end().await;
    });
}

#[test]
fn wu_100_a_decision_that_ended_says_what_it_said_and_who_made_it() {
    run(async {
        let Some(world) = World::start().await else { return };
        // Somebody else ends what the administrator decided.
        let other = id(&fixture_id(1, 0x40));
        let exact = UpdateKey::parse("update:0f0f0f0f-0000-4000-8000-00000000000a").expect("a key");
        let all = [
            (1, UpdateKey::Kb(u32::MAX), UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs((1 << 53) - 1))),
            (2, exact, UpdateDecision::Approve(ApprovalLimit::ThroughRevision(i32::MAX.unsigned_abs()))),
            (3, UpdateKey::Kb(3), UpdateDecision::Decline),
            (4, UpdateKey::Kb(4), HOLD),
        ];
        for (n, key, decision) in &all {
            world.set(*n, &site(), &key.to_string(), *decision).await;
        }
        assert!(matches!(world.set(5, &site(), "kb:4", APPROVED).await, SetDecision::Set { version: 2, .. }));
        let mut before: Vec<_> = world.in_force().await.into_iter().map(|d| d.decision).collect();
        before.sort_by_key(|d| d.decided_ms);
        assert_eq!(
            before.iter().map(|d| (d.locked, d.version)).collect::<Vec<_>>(),
            [(false, 1), (true, 1), (false, 1), (false, 2)]
        );
        let mut tx = world.change().await;
        for (n, decision) in (0..).zip(&before) {
            assert!(
                tx.withdraw_update_decision(&decision.id, "a mistake", &other, T0 + 50 + n)
                    .await
                    .expect("ok")
                    .is_some()
            );
        }
        tx.commit().await.expect("commit");
        let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
        let mut ended = tx.ended_update_decisions(None, 9).await.expect("read");
        ended.reverse();
        assert_eq!(ended.remove(0).decision.id, new_id(4), "the one that was replaced");
        assert_eq!(ended.iter().map(|e| e.decision.clone()).collect::<Vec<_>>(), before);
        assert!(ended.iter().all(|e| e.ended_by == other && e.ended_reason.as_deref() == Some("a mistake")));
        assert_eq!(ended.iter().map(|e| e.ended_ms).collect::<Vec<_>>(), [T0 + 50, T0 + 51, T0 + 52, T0 + 53]);
        drop(tx);

        // The same at the `global` level.
        let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
        tx.lock_platform_state().await.expect("the platform's row");
        let by = id(ADMIN);
        for (n, key, decision) in &all {
            let new = new_id(*n);
            tx.set_global_update_decision(&decided(&new, key, *decision, &by, *n), 9).await.expect("set");
        }
        let mut before = tx.global_update_decisions().await.expect("read");
        before.sort_by_key(|d| d.decided_ms);
        assert_eq!(before.iter().map(|d| (d.key.clone(), d.decision)).collect::<Vec<_>>(), all.map(|(_, k, d)| (k, d)));
        for (n, decision) in (0..).zip(&before) {
            tx.withdraw_global_update_decision(&decision.id, "a mistake", &other, T0 + 50 + n).await.expect("ok");
        }
        let mut ended = tx.ended_global_update_decisions(None, 9).await.expect("read");
        ended.reverse();
        assert_eq!(ended.iter().map(|e| e.decision.clone()).collect::<Vec<_>>(), before);
        assert!(ended.iter().all(|e| e.ended_by == other && e.ended_reason.as_deref() == Some("a mistake")));
        tx.commit().await.expect("commit");
        world.end().await;
    });
}

#[test]
fn wu_97_a_tenant_has_room_for_so_many_and_one_that_replaces_needs_none() {
    run(async {
        let Some(world) = World::start().await else { return };
        for n in 1..=5 {
            assert_ne!(world.set(n, &PolicyTarget::Tenant, &format!("kb:{n}"), HOLD).await, SetDecision::LimitReached);
        }
        assert_eq!(world.set(6, &PolicyTarget::Tenant, "kb:6", HOLD).await, SetDecision::LimitReached);
        assert_eq!(world.set(7, &site(), "kb:1", HOLD).await, SetDecision::LimitReached);
        assert_eq!(world.in_force().await.len(), 5, "nothing was written");
        assert!(matches!(
            world.set(8, &PolicyTarget::Tenant, "kb:5", APPROVED).await,
            SetDecision::Set { version: 2, .. }
        ));

        // Exceptions have a bound of their own (`MT-187`).
        let exception = |n: u32, target: Option<Id>| UpdateException {
            id: new_id(100 + n),
            level: if target.is_some() { "device" } else { "tenant" }.to_owned(),
            target,
            key: UpdateKey::Kb(5),
            reason: "its owner was away".to_owned(),
            recorded_by: id(ADMIN),
            recorded_ms: T0 + u64::from(n / 2),
            closes_missing: false,
        };
        let all = [exception(1, None), exception(2, Some(id(&fixture_id(1, 6)))), exception(3, None)];
        let mut tx = world.change().await;
        for (one, fits) in all.iter().zip([true, true, false]) {
            assert_eq!(tx.record_update_exception(one, 2).await.expect("recorded"), fits);
        }
        tx.commit().await.expect("commit");
        let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
        let page = tx.update_exceptions(None, 1).await.expect("read");
        assert_eq!(page, all[1..2]);
        assert_eq!(tx.update_exceptions(Some((page[0].recorded_ms, &page[0].id)), 9).await.expect("read"), all[..1]);
        drop(tx);
        world.end().await;
    });
}

#[test]
fn wu_124_a_deleted_tag_ends_its_decisions_and_a_site_with_one_stays() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        // What else holds the fixture's tag and site.
        let own = format!("tenant_id = '{}'", fixture_id(1, 1));
        let rules = format!(
            "UPDATE app.jobs SET rule_id = NULL, rule_occurrence_id = NULL WHERE {own};
             DELETE FROM app.rule_occurrences WHERE {own}; DELETE FROM app.rule_statements WHERE {own};
             DELETE FROM app.rules WHERE {own}"
        );
        for sql in rules.split(';') {
            must(&mut world.admin, sql).await;
        }
        world.set(1, &tag(), "kb:5", HOLD).await;
        world.set(2, &tag(), "kb:6", APPROVED).await;
        world.set(3, &PolicyTarget::Tenant, "kb:5", HOLD).await;
        let PolicyTarget::Tag(tag) = tag() else { unreachable!() };
        let mut tx = world.change().await;
        let deleted = tx.delete_tag_cascade(&tag, &id(ADMIN), T0 + 50).await.expect("deleted").expect("a tag");
        assert_eq!((deleted.tag.id, deleted.decisions_ended), (tag.clone(), 2));
        tx.commit().await.expect("commit");
        assert_eq!(world.in_force().await.len(), 1);
        let at_tag = |n| (n, DecisionEnd::TargetDeleted, Some("tag".to_owned()), Some(tag.as_str().to_owned()));
        let mut history = world.ended().await;
        history.sort_by_key(|row| row.0);
        assert_eq!(history, [at_tag(1), at_tag(2)], "what was decided is still known, though the tag is gone");

        // A second site, which only a decision holds.
        let other = new_id(150);
        let made = format!(
            "INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ('{}', '{}', 'annex', now())",
            other.as_str(),
            fixture_id(1, 1)
        );
        must(&mut world.admin, &made).await;
        let annex = PolicyTarget::Site(other.clone());
        world.set(4, &annex, "kb:5", HOLD).await;
        let mut tx = world.change().await;
        assert_eq!(tx.delete_site(&other).await.expect("judged"), DeletedSite::InUse);
        assert!(
            tx.withdraw_update_decision(&new_id(4), "no longer true", &id(ADMIN), T0 + 60)
                .await
                .expect("withdrawn")
                .is_some()
        );
        tx.commit().await.expect("commit");
        let mut tx = world.change().await;
        assert!(matches!(tx.delete_site(&other).await.expect("judged"), DeletedSite::Deleted(_)));
        tx.commit().await.expect("commit");
        assert_eq!(world.ended().await.len(), 3);
        world.end().await;
    });
}

#[test]
fn mt_26_mt_73_another_tenant_can_neither_be_decided_for_nor_read() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        world.set(1, &PolicyTarget::Tenant, "kb:5", HOLD).await;
        let foreign = scope(2);
        let mut tx = foreign.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("tenant");
        assert!(tx.update_decisions().await.expect("read").iter().all(|d| d.decision.id != new_id(1)));
        assert_eq!(
            tx.withdraw_update_decision(&new_id(1), "no longer true", &id(ADMIN), T0).await.expect("judged"),
            None
        );
        tx.rollback().await;
        // The database refuses what the server would have refused before it.
        for row in [2, 3, 6] {
            let theirs = id(&fixture_id(2, row));
            let target = match row {
                2 => PolicyTarget::Site(theirs),
                3 => PolicyTarget::Tag(theirs),
                _ => PolicyTarget::Device(theirs),
            };
            let mut tx = world.change().await;
            let (new, by, key) = (new_id(9), id(ADMIN), UpdateKey::Kb(9));
            let refused = tx.set_update_decision(&target, &decided(&new, &key, HOLD, &by, 9), 5).await;
            assert_eq!(refused.expect_err("a foreign target").kind(), ErrorKind::ForeignKey);
            tx.rollback().await;
        }
        assert_eq!(
            count(&mut world.admin, "SELECT count(*) FROM app.update_decisions WHERE reason <> 'fixture'").await,
            1
        );
        world.end().await;
    });
}

#[test]
fn mt_182_nothing_is_decided_without_the_row_that_guards_it() {
    run(async {
        let Some(world) = World::start().await else { return };
        let (new, by, key) = (new_id(1), id(ADMIN), UpdateKey::Kb(5));
        let new = decided(&new, &key, HOLD, &by, 1);
        // Shared is not enough: two decisions for one key would meet at the unique index.
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let exception = UpdateException {
            id: new_id(2),
            level: "tenant".to_owned(),
            target: None,
            key: key.clone(),
            reason: "x".to_owned(),
            recorded_by: by.clone(),
            recorded_ms: T0,
            closes_missing: false,
        };
        let refused = [
            tx.set_update_decision(&PolicyTarget::Tenant, &new, 5).await.expect_err("shared").kind(),
            tx.withdraw_update_decision(&new_id(1), "no longer true", &by, T0).await.expect_err("shared").kind(),
            tx.record_update_exception(&exception, 5).await.expect_err("shared").kind(),
        ];
        assert_eq!(refused, [ErrorKind::LockOrder; 3]);
        tx.rollback().await;
        // After the head there is nothing left to decide.
        let mut tx = world.change().await;
        tx.audit(AuditRecord {
            time_ms: T0,
            actor: AuditActor::System,
            action: "test.noop".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        tx.lock_audit_chains().await.expect("head");
        assert_eq!(
            tx.record_update_exception(&exception, 5).await.expect_err("after the head").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(
            tx.set_update_decision(&PolicyTarget::Tenant, &new, 5).await.expect_err("after the head").kind(),
            ErrorKind::LockOrder
        );
        tx.rollback().await;
        let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
        assert_eq!(tx.set_global_update_decision(&new, 5).await.expect_err("no guard").kind(), ErrorKind::LockOrder);
        assert_eq!(
            tx.withdraw_global_update_decision(&new_id(1), "no longer true", &by, T0)
                .await
                .expect_err("no guard")
                .kind(),
            ErrorKind::LockOrder
        );
        tx.rollback().await;
        world.end().await;
    });
}

#[test]
fn wu_126_a_global_decision_raises_the_version_that_every_device_is_compared_with() {
    run(async {
        let Some(world) = World::start().await else { return };
        let by = id(ADMIN);
        let set = async |n: u32, key: &str, decision, most| {
            let (new, key) = (new_id(n), UpdateKey::parse(key).expect("a key"));
            let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
            tx.lock_platform_state().await.expect("the platform's row");
            let set = tx.set_global_update_decision(&decided(&new, &key, decision, &by, n), most).await.expect("set");
            tx.commit().await.expect("commit");
            set
        };
        let (made, before) = set(1, "kb:5", HOLD, 2).await;
        assert_eq!(made, SetDecision::Set { version: 1, replaced: None });
        assert_eq!(set(2, "kb:6", APPROVED, 2).await.1, before + 1);
        assert_eq!(set(3, "kb:7", HOLD, 2).await, (SetDecision::LimitReached, before + 1), "nothing changed");
        let (made, version) = set(4, "kb:5", UpdateDecision::Decline, 2).await;
        assert!(matches!(made, SetDecision::Set { version: 2, replaced: Some(old) } if old.id == new_id(1)));
        assert_eq!(version, before + 2);

        let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
        tx.lock_platform_state().await.expect("the platform's row");
        assert_eq!(
            tx.withdraw_global_update_decision(&new_id(1), "no longer true", &by, T0 + 9).await.expect("judged"),
            None
        );
        let (gone, version) = tx
            .withdraw_global_update_decision(&new_id(2), "no longer true", &by, T0 + 9)
            .await
            .expect("judged")
            .expect("there");
        assert_eq!((gone.decision, version), (APPROVED, before + 3));
        let left = tx.global_update_decisions().await.expect("read");
        assert_eq!(
            left.iter().map(|d| (d.id.clone(), d.decision)).collect::<Vec<_>>(),
            [(new_id(4), UpdateDecision::Decline)]
        );
        let ended = tx.ended_global_update_decisions(None, 1).await.expect("read");
        assert_eq!(
            (ended[0].decision.id.clone(), ended[0].ended, ended[0].ended_ms),
            (new_id(2), DecisionEnd::Withdrawn, T0 + 9)
        );
        let rest = tx.ended_global_update_decisions(Some((T0 + 9, &new_id(2))), 9).await.expect("read");
        assert_eq!(
            rest.iter().map(|e| (e.decision.id.clone(), e.ended)).collect::<Vec<_>>(),
            [(new_id(1), DecisionEnd::Replaced)]
        );
        tx.commit().await.expect("commit");
        world.end().await;
    });
}

#[test]
fn mt_90_mt_181_the_constraints_refuse_what_no_decision_could_be() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let tenant = fixture_id(1, 1);
        let exact = "update:0f0f0f0f-0000-4000-8000-00000000000a";
        // Level, target columns, key, decision, revision, released, reason length: whether it is one.
        let cases = [
            ("tenant", "NULL, NULL", "kb:4294967295", "approve", "NULL, 1", 500, true),
            ("tenant", "NULL, NULL", exact, "approve", "0, NULL", 1, true),
            ("ring", "'canary', NULL", "kb:1", "hold", "NULL, NULL", 1, true),
            ("tenant", "'canary', NULL", "kb:2", "hold", "NULL, NULL", 1, false),
            ("ring", "'slow', NULL", "kb:2", "hold", "NULL, NULL", 1, false),
            ("ring", "NULL, NULL", "kb:2", "hold", "NULL, NULL", 1, false),
            ("global", "NULL, NULL", "kb:2", "hold", "NULL, NULL", 1, false),
            ("tenant", "NULL, NULL", "kb:0", "hold", "NULL, NULL", 1, false),
            ("tenant", "NULL, NULL", "KB2", "hold", "NULL, NULL", 1, false),
            ("tenant", "NULL, NULL", "update:0F0F0F0F-0000-4000-8000-00000000000A", "hold", "NULL, NULL", 1, false),
            ("tenant", "NULL, NULL", "kb:2", "approve", "NULL, NULL", 1, false),
            ("tenant", "NULL, NULL", "kb:2", "approve", "3, NULL", 1, false),
            ("tenant", "NULL, NULL", "kb:2", "approve", "3, 3", 1, false),
            ("tenant", "NULL, NULL", exact, "approve", "NULL, 3", 1, false),
            ("tenant", "NULL, NULL", exact, "approve", "-1, NULL", 1, false),
            ("tenant", "NULL, NULL", "kb:2", "hold", "NULL, 3", 1, false),
            ("tenant", "NULL, NULL", "kb:2", "pause", "NULL, NULL", 1, false),
            ("tenant", "NULL, NULL", "kb:2", "hold", "NULL, NULL", 0, false),
            ("tenant", "NULL, NULL", "kb:2", "hold", "NULL, NULL", 501, false),
        ];
        for (level, columns, key, decision, limits, reason, fits) in cases {
            let sql = format!(
                "INSERT INTO app.update_decisions
                     (id, tenant_id, level, ring, site_id, update_key, decision, through_revision, released_through_ms,
                      locked, reason, version, decided_by, decided_at)
                 VALUES (gen_random_uuid(), '{tenant}', '{level}', {columns}, '{key}', '{decision}', {limits}, false,
                         repeat('é', {reason}), 1, '{ADMIN}', now())"
            );
            let done = exec(&mut world.admin, &sql).await;
            assert_eq!(done.as_ref().err().map(sqlstate), (!fits).then(|| "23514".to_owned()), "{sql}");
        }
        // No KB number that the types cannot read back, and no control character, in any table that has them.
        let rest = "false, 'x', 1, 'ADMIN', now()".replace("ADMIN", ADMIN);
        let tables = [
            ("update_decisions", "tenant_id, level, ", format!("'{tenant}', 'tenant', ")),
            ("global_update_decisions", "", String::new()),
        ];
        for (table, own, values) in &tables {
            for (key, limits, reason, fits) in [
                ("kb:77", "NULL, 9", "'one line'", true),
                ("kb:4294967296", "NULL, 9", "'x'", false),
                ("kb:78", "9, NULL", "'x'", false),
                (exact, "NULL, 9", "'x'", false),
                ("kb:79", "NULL, 9", "E'two\\nlines'", false),
                ("kb:79", "NULL, 9", "E'\\u0085'", false),
                ("kb:79", "NULL, 9", "''", false),
            ] {
                let sql = format!(
                    "INSERT INTO app.{table} (id, {own}update_key, decision, through_revision, released_through_ms, locked,
                                              reason, version, decided_by, decided_at)
                     VALUES (gen_random_uuid(), {values}'{key}', 'approve', {limits}, false, {reason}, 1, '{ADMIN}', now())"
                );
                let done = exec(&mut world.admin, &sql).await;
                assert_eq!(done.as_ref().err().map(sqlstate), (!fits).then(|| "23514".to_owned()), "{sql}");
            }
        }
        // A history: how it ended, a target exactly where there is one, and a reason exactly for a withdrawal.
        for (level, target, ended, reason, fits) in [
            ("tenant", "NULL", "withdrawn", "'x'", true),
            ("tag", "'t'", "target_deleted", "NULL", true),
            ("site", "'s'", "replaced", "NULL", true),
            ("site", "'s'", "target_deleted", "NULL", false),
            ("site", "NULL", "replaced", "NULL", false),
            ("tenant", "'t'", "replaced", "NULL", false),
            ("tenant", "NULL", "replaced", "'x'", false),
            ("tenant", "NULL", "withdrawn", "NULL", false),
            ("tenant", "NULL", "forgotten", "NULL", false),
        ] {
            let sql = format!(
                "INSERT INTO app.update_decision_history
                     (id, tenant_id, level, target, update_key, decision, locked, reason, version, decided_by, decided_at,
                      ended, ended_by, ended_at, ended_reason)
                 VALUES (gen_random_uuid(), '{tenant}', '{level}', {target}, 'kb:1', 'hold', {rest}, '{ended}', '{ADMIN}',
                         now(), {reason})"
            );
            let done = exec(&mut world.admin, &sql).await;
            assert_eq!(done.as_ref().err().map(sqlstate), (!fits).then(|| "23514".to_owned()), "{sql}");
        }
        for (ended, reason, fits) in
            [("withdrawn", "'x'", true), ("withdrawn", "NULL", false), ("replaced", "'x'", false)]
        {
            let sql = format!(
                "INSERT INTO app.global_update_decision_history
                     (id, update_key, decision, locked, reason, version, decided_by, decided_at, ended, ended_by, ended_at,
                      ended_reason)
                 VALUES (gen_random_uuid(), 'kb:1', 'hold', {rest}, '{ended}', '{ADMIN}', now(), {reason})"
            );
            assert_eq!(exec(&mut world.admin, &sql).await.is_ok(), fits, "{sql}");
        }
        for (level, target, key, reason, fits) in [
            ("tenant", "NULL", "kb:1", "'x'", true),
            ("device", "'d'", "kb:1", "'x'", true),
            ("ring", "'canary'", "kb:1", "'x'", false),
            ("site", "NULL", "kb:1", "'x'", false),
            ("tenant", "NULL", "kb:4294967296", "'x'", false),
            ("tenant", "NULL", "kb:1", "E'a\\tb'", false),
        ] {
            let sql = format!(
                "INSERT INTO app.update_exceptions (id, tenant_id, level, target, update_key, reason, recorded_by, recorded_at)
                 VALUES (gen_random_uuid(), '{tenant}', '{level}', {target}, '{key}', {reason}, '{ADMIN}', now())"
            );
            assert_eq!(exec(&mut world.admin, &sql).await.is_ok(), fits, "{sql}");
        }
        // Two at one target are refused, though most of its columns are null.
        let twice = format!(
            "INSERT INTO app.update_decisions
                 (id, tenant_id, level, update_key, decision, locked, reason, version, decided_by, decided_at)
             VALUES (gen_random_uuid(), '{tenant}', 'tenant', 'kb:4294967295', 'hold', false, 'x', 1, '{ADMIN}', now())"
        );
        assert_eq!(sqlstate(&exec(&mut world.admin, &twice).await.expect_err("a second one")), "23505");
        // PR-213: 32 bytes, and none for what was only observed.
        for (operation, hash, fits) in
            [("install", "sha256('')", true), ("observed", "sha256('')", false), ("install", "'\\x00'", false)]
        {
            let sql = format!(
                "UPDATE app.device_patch_outcomes SET operation = '{operation}', policy_sha256 = {hash}
                 WHERE tenant_id = '{tenant}'"
            );
            assert_eq!(exec(&mut world.admin, &sql).await.is_ok(), fits, "{sql}");
        }
        world.end().await;
    });
}
