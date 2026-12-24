//! The trust changes that wait for their PCs (`MT-173` to `MT-175`; `PR-207`).

use ownrmm_proto::api::{TrustChangeKind, TrustChangeState};
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{TrustReport, TrustReportFrame, TrustState};
use sqlx::PgConnection;

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::cross_tenant::{Claimed, erase_trust_changes};
use crate::testing::{TestDatabase, run};
use crate::{
    CarriedOut, CommitTrustReportOutcome, Db, EndedTrustChange, ErrorKind, Hold, NewTrustChange, StoredTrustChange,
    TenantScope, TenantSigning, TrustChangeAct,
};

const DAY: u64 = 24 * 60 * 60 * 1000;
const OLD: [u8; 32] = [1; 32];
const NEW: [u8; 32] = [2; 32];

struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
    tenant: Id,
    device: Id,
}

fn leave(serial: u64) -> TrustChangeAct {
    TrustChangeAct {
        kind: TrustChangeKind::Leave,
        serial,
        signed_ms: T0,
        expires_ms: T0 + DAY,
        root_key: OLD,
        new_root: None,
    }
}

fn replace(serial: u64) -> TrustChangeAct {
    TrustChangeAct { kind: TrustChangeKind::ReplaceRoot, new_root: Some((NEW, 9)), ..leave(serial) }
}

impl World {
    /// Tenant 1 without the fixture's change, and with a device that trusts the old root key.
    async fn start() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        must(
            &mut admin,
            "DELETE FROM app.device_trust_changes; DELETE FROM app.device_trust;
             UPDATE app.device_uninstall_requests SET status = 'pending', resolved_at = NULL",
        )
        .await;
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope");
        let db = database.connect(3).await;
        let world = Self { database, admin, db, scope, tenant, device: id(&fixture_id(1, 6)) };
        assert_eq!(world.report(&world.anchored(OLD, 0)).await, None);
        Some(world)
    }

    fn anchored(&self, root: [u8; 32], change_serial: u64) -> TrustReportFrame {
        TrustReportFrame {
            state: TrustState::Anchor,
            anchor: Some(TrustReport {
                tenant_id: self.tenant.clone(),
                root: FixedBytes(root),
                list_serial: None,
                list_expires_ms: None,
                mark_ms: 0,
                enforces: vec!["script".to_owned()],
            }),
            change_serial: Some(change_serial),
        }
    }

    async fn report(&self, report: &TrustReportFrame) -> Option<CarriedOut> {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let outcome = tx.commit_trust_report(&new_id(900), &self.device, report, T0 + 7).await.expect("stored");
        tx.commit().await.expect("commit");
        match outcome {
            CommitTrustReportOutcome::Stored(carried_out) => carried_out,
            other => panic!("{other:?}"),
        }
    }

    async fn store(&self, act: &TrustChangeAct) {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let found = tx.lock_devices_for_trust_changes(std::slice::from_ref(&self.device)).await.expect("locked");
        assert_eq!(found.len(), 1);
        let row = NewTrustChange {
            row_id: new_id(u32::try_from(act.serial).expect("small") + 1000),
            device_id: self.device.clone(),
            statement: format!("statement {}", act.serial),
        };
        tx.store_trust_changes(act, &[row], &id(ADMIN), T0 + 1).await.expect("stored");
        tx.commit().await.expect("commit");
    }

    async fn stored(&self) -> Option<StoredTrustChange> {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        tx.device_trust_change(&self.device).await.expect("read")
    }

    async fn refuse(&self, serial: u64, reason: &str, for_good: bool) -> Option<EndedTrustChange> {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        tx.lock_devices_for_trust_changes(std::slice::from_ref(&self.device)).await.expect("locked");
        let ended = tx.refuse_trust_change(&self.device, serial, (reason, None), for_good, T0 + 5).await;
        tx.commit().await.expect("commit");
        ended.expect("written")
    }

    async fn end(self) {
        self.db.close().await;
        drop(self.admin);
        self.database.destroy().await;
    }
}

#[test]
fn mt_173_a_change_is_kept_whole_and_a_newer_one_takes_its_place() {
    run(async {
        let Some(world) = World::start().await else { return };
        assert_eq!(world.stored().await, None);
        world.store(&replace(5)).await;
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let found = tx.lock_devices_for_trust_changes(&[world.device.clone(), new_id(77)]).await.expect("locked");
        assert_eq!(found.len(), 1, "a device that is not there is left out");
        assert_eq!(found[0].target.device_id, world.device);
        assert_eq!(found[0].report.as_ref().map(|stored| &stored.report), Some(&world.anchored(OLD, 0)));
        assert!(found[0].removal_waits, "the fixture has a removal that waits");
        for at in [T0 + 2, T0 + 3] {
            tx.note_trust_change_sent(&world.device, 5, at).await.expect("noted");
        }
        tx.note_trust_change_sent(&world.device, 4, T0 + 1).await.expect("another serial changes nothing");
        tx.commit().await.expect("commit");
        let stored = world.stored().await.expect("a change");
        assert_eq!(
            stored,
            StoredTrustChange {
                act: replace(5),
                statement: Some("statement 5".to_owned()),
                stored_ms: T0 + 1,
                sent_ms: Some(T0 + 2),
                refused_ms: None,
                done_ms: None,
                reason: None,
                detail: None,
            }
        );
        assert_eq!(found[0].change.as_ref().map(|change| &change.act), Some(&stored.act));

        world.refuse(5, "no_time", false).await;
        world.store(&leave(6)).await;
        let stored = world.stored().await.expect("a change");
        assert_eq!(
            (stored.act, stored.sent_ms, stored.reason),
            (leave(6), None, None),
            "nothing of the old one is left"
        );

        // MT-35, MT-64: another tenant sees none of it.
        let other = id(&fixture_id(2, 1));
        let other = TenantScope::for_claimed(&Claimed { tenant: other.clone(), id: other }).expect("scope");
        let mut tx = other.begin_read(&world.db).await.expect("begin");
        assert_eq!(tx.device_trust_change(&world.device).await.expect("read"), None);
        assert!(tx.trust_changes().await.expect("read").is_empty());
        assert!(tx.trust_change_pcs(10).await.expect("read").is_empty());
        drop(tx);
        world.end().await;
    });
}

#[test]
fn mt_175_only_the_change_with_the_reported_serial_is_carried_out() {
    run(async {
        let Some(world) = World::start().await else { return };
        let done = |serial, kind| Some(CarriedOut { serial, kind: Some(kind) });
        world.store(&replace(5)).await;
        // The PC says the same as before: nothing has happened.
        assert_eq!(world.report(&world.anchored(OLD, 0)).await, None);
        assert_eq!(world.report(&world.anchored(NEW, 5)).await, done(5, TrustChangeKind::ReplaceRoot));
        let stored = world.stored().await.expect("a change");
        assert_eq!((stored.done_ms, stored.statement), (Some(T0 + 7), None), "the statement is erased");
        assert_eq!(world.report(&world.anchored(NEW, 5)).await, None, "said once");

        // One that was refused, by its reason, and that the PC took all the same.
        world.store(&leave(6)).await;
        assert_eq!(world.refuse(5, "too_old", true).await, None, "an answer to another change changes nothing");
        assert_eq!(world.refuse(6, "no_time", false).await, None);
        assert!(world.stored().await.is_some_and(|stored| stored.statement.is_some() && stored.refused_ms.is_none()));
        let ended = Some(EndedTrustChange { kind: TrustChangeKind::Leave, serial: 6 });
        assert_eq!(world.refuse(6, "too_old", true).await, ended);
        assert_eq!(world.refuse(6, "too_old", true).await, None, "written once");
        let stored = world.stored().await.expect("a change");
        assert_eq!((stored.refused_ms, stored.statement), (Some(T0 + 5), None));
        let left = TrustReportFrame { state: TrustState::None, anchor: None, change_serial: Some(6) };
        assert_eq!(world.report(&left).await, done(6, TrustChangeKind::Leave));
        assert!(world.stored().await.is_some_and(|stored| stored.refused_ms.is_none() && stored.reason.is_none()));

        // The PC took one that was replaced here meanwhile: it is told, and the one that is stored can do nothing more.
        assert_eq!(world.report(&world.anchored(OLD, 6)).await, None, "it joined again");
        world.store(&leave(9)).await;
        assert_eq!(world.report(&world.anchored(NEW, 8)).await, Some(CarriedOut { serial: 8, kind: None }));
        assert!(world.stored().await.is_some_and(|stored| stored.statement.is_none() && stored.done_ms.is_none()));
        world.end().await;
    });
}

#[test]
fn mt_175_the_state_is_the_first_that_fits() {
    let tenant = id(&fixture_id(1, 1));
    let anchor = |tenant: &Id, root, change_serial| TrustReportFrame {
        state: TrustState::Anchor,
        anchor: Some(TrustReport {
            tenant_id: tenant.clone(),
            root: FixedBytes(root),
            list_serial: None,
            list_expires_ms: None,
            mark_ms: 0,
            enforces: Vec::new(),
        }),
        change_serial: Some(change_serial),
    };
    let waits = |act: TrustChangeAct| StoredTrustChange {
        act,
        statement: Some("x".to_owned()),
        stored_ms: 0,
        sent_ms: None,
        refused_ms: None,
        done_ms: None,
        reason: None,
        detail: None,
    };
    let list = |root_key, serial, expires_ms| TenantSigning { root_key, key_list: String::new(), serial, expires_ms };
    let good = list(NEW, 9, T0 + DAY);
    let fits = anchor(&tenant, OLD, 4);
    let state = |change: &StoredTrustChange,
                 signing: Option<&TenantSigning>,
                 report: Option<&TrustReportFrame>,
                 now| { change.state(&tenant, signing, report, now) };
    let leaves = waits(leave(5));
    let replaces = waits(replace(5));
    assert_eq!(state(&leaves, None, Some(&fits), T0), TrustChangeState::Waiting, "a leave needs no list");
    assert_eq!(state(&replaces, Some(&good), Some(&fits), T0), TrustChangeState::Waiting);
    for bad in [None, Some(list(OLD, 9, T0 + DAY)), Some(list(NEW, 8, T0 + DAY)), Some(list(NEW, 9, T0))] {
        assert_eq!(state(&replaces, bad.as_ref(), Some(&fits), T0), TrustChangeState::HeldBack, "{bad:?}");
    }
    let unreadable = TrustReportFrame { state: TrustState::Unreadable, anchor: None, change_serial: None };
    for unclear in [None, Some(&unreadable)] {
        assert_eq!(state(&leaves, None, unclear, T0), TrustChangeState::Waiting);
    }
    let out = TrustReportFrame { state: TrustState::None, anchor: None, change_serial: Some(0) };
    let other = id(&fixture_id(2, 1));
    for passed in
        [out, anchor(&tenant, NEW, 4), anchor(&other, OLD, 4), anchor(&tenant, OLD, 5), anchor(&tenant, OLD, 6)]
    {
        assert_eq!(state(&leaves, None, Some(&passed), T0), TrustChangeState::Overtaken, "{passed:?}");
    }
    let erased = StoredTrustChange { statement: None, ..leaves.clone() };
    assert_eq!(state(&erased, None, Some(&fits), T0), TrustChangeState::Overtaken);
    assert_eq!(state(&erased, None, Some(&fits), T0 + DAY), TrustChangeState::Ended, "PR-157: at the end itself");
    let refused = StoredTrustChange { refused_ms: Some(1), ..erased.clone() };
    assert_eq!(state(&refused, None, None, T0 + DAY), TrustChangeState::Refused);
    let done = StoredTrustChange { done_ms: Some(1), ..erased };
    assert_eq!(state(&done, None, Some(&fits), T0 + DAY), TrustChangeState::CarriedOut);
}

#[test]
fn mt_173_the_sweep_erases_what_can_do_no_more_and_nothing_else() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let device = world.device.as_str().to_owned();
        let tenant = world.tenant.as_str().to_owned();
        let left = "SELECT count(*) FROM app.device_trust_changes WHERE statement IS NOT NULL";
        world.store(&leave(5)).await;
        // The database's own clock judges the end.
        let later = "UPDATE app.device_trust_changes SET signed_at = 'epoch', expires_at = now() + interval '1 hour'";
        must(&mut world.admin, later).await;
        assert_eq!(erase_trust_changes(&world.db).await.expect("swept"), 0);
        for (over, back) in [
            ("UPDATE app.device_trust_changes SET expires_at = now()".to_owned(), later.to_owned()),
            (
                format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{device}'"),
                format!("UPDATE app.devices SET revoked_at = NULL WHERE id = '{device}'"),
            ),
            (
                format!("UPDATE app.devices SET agent_removed_at = now() WHERE id = '{device}'"),
                format!("UPDATE app.devices SET agent_removed_at = NULL WHERE id = '{device}'"),
            ),
            (
                format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant}'"),
                format!("UPDATE app.tenants SET archived_at = NULL WHERE id = '{tenant}'"),
            ),
        ] {
            must(&mut world.admin, "UPDATE app.device_trust_changes SET statement = 'x'").await;
            must(&mut world.admin, &over).await;
            assert_eq!(erase_trust_changes(&world.db).await.expect("swept"), 1, "{over}");
            assert_eq!(count(&mut world.admin, left).await, 0, "{over}");
            assert_eq!(erase_trust_changes(&world.db).await.expect("swept"), 0, "{over}");
            must(&mut world.admin, &back).await;
        }
        world.end().await;
    });
}

#[test]
fn mt_174_mt_175_what_is_listed_is_what_is_there() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        world.store(&leave(5)).await;
        let read = async |world: &World| {
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            (tx.trust_changes().await.expect("read"), tx.trust_change_pcs(10).await.expect("read"))
        };
        let (changes, pcs) = read(&world).await;
        assert_eq!((changes.len(), pcs.len()), (1, 1));
        assert_eq!((&changes[0].device_id, &changes[0].change.act), (&world.device, &leave(5)));
        assert_eq!((&pcs[0].target.device_id, pcs[0].root_key), (&world.device, OLD));
        assert_eq!((&changes[0].hostname, &changes[0].site_name), (&pcs[0].target.hostname, &pcs[0].site_name));

        // A PC that is not in the mode, or names another tenant, is not in the file.
        let mut foreign = world.anchored(OLD, 0);
        foreign.anchor.as_mut().expect("an anchor").tenant_id = id(&fixture_id(2, 1));
        world.report(&foreign).await;
        assert!(read(&world).await.1.is_empty());
        world.report(&TrustReportFrame { state: TrustState::Unreadable, anchor: None, change_serial: None }).await;
        assert!(read(&world).await.1.is_empty());
        world.report(&world.anchored(OLD, 0)).await;
        let device = world.device.as_str().to_owned();
        for column in ["revoked_at", "agent_removed_at"] {
            must(&mut world.admin, &format!("UPDATE app.devices SET {column} = now() WHERE id = '{device}'")).await;
            let (changes, pcs) = read(&world).await;
            assert!(changes.is_empty() && pcs.is_empty(), "{column}");
            let mut tx = world.scope.begin(&world.db).await.expect("begin");
            tx.lock_tenant(Hold::Shared).await.expect("tenant");
            let found = tx.lock_devices_for_trust_changes(std::slice::from_ref(&world.device)).await.expect("locked");
            assert!(found.is_empty(), "{column}");
            drop(tx);
            must(&mut world.admin, &format!("UPDATE app.devices SET {column} = NULL WHERE id = '{device}'")).await;
        }
        world.end().await;
    });
}

#[test]
fn mt_173_the_locks_and_the_checks_hold() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        let order = tx.lock_devices_for_trust_changes(std::slice::from_ref(&world.device)).await;
        assert_eq!(order.expect_err("without the tenant's row").kind(), ErrorKind::LockOrder);
        let order = tx.drop_trust_change(&world.device).await;
        assert_eq!(order.expect_err("without the device's row").kind(), ErrorKind::LockOrder);
        let row = NewTrustChange { row_id: new_id(1), device_id: world.device.clone(), statement: String::new() };
        let order = tx.store_trust_changes(&leave(1), &[row], &id(ADMIN), T0).await;
        assert_eq!(order.expect_err("without the device's row").kind(), ErrorKind::LockOrder);
        drop(tx);

        world.store(&replace(5)).await;
        for bad in [
            "kind = 'leave'",
            "kind = 'join'",
            "new_root_key = NULL",
            "new_list_serial = NULL",
            "new_list_serial = 0",
            "serial = 0",
            "serial = 9007199254740992",
            "expires_at = signed_at",
            "root_key = '\\x00'",
            "new_root_key = '\\x00'",
            "statement = repeat('x', 8193)",
            "reason = 'With Capitals'",
            "detail = 'wall'",
            "done_at = now()",
            "refused_at = now(), reason = 'x'",
            "statement = NULL, refused_at = now()",
            "statement = NULL, refused_at = now(), reason = 'x', done_at = now()",
        ] {
            let changed = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("UPDATE app.device_trust_changes SET {bad}")))
                .execute(&mut world.admin)
                .await;
            assert_eq!(sqlstate(&changed.expect_err(bad)), "23514", "{bad}");
        }
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        tx.lock_devices_for_trust_changes(std::slice::from_ref(&world.device)).await.expect("locked");
        tx.drop_trust_change(&world.device).await.expect("dropped");
        tx.commit().await.expect("commit");
        assert_eq!(world.stored().await, None);
        world.end().await;
    });
}
