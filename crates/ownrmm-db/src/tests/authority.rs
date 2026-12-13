//! Authority at use (MT-95): the locks a change holds on the rows its authority rests on, what waits for
//! them, what a reading transaction sees, and the order the database layer keeps.
//!
//! Nothing here is shown by sleeping and seeing that nothing happened. A transaction that must wait is seen
//! waiting, in `pg_stat_activity`, before the lock it waits for is let go.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;

use super::{ADMIN, ADMIN_SESSION, T0, count, fixture_id, id, must, new_id, two_tenants};
use crate::credentials::{PasswordHash, PasswordParams};
use crate::platform::{NewOperator, NewSession, PlatformTx};
use crate::testing::{run, waiting_for_a_lock};
use crate::{AuditRecord, Db, ErrorKind, Hold, Role, TenantScope};

const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

/// Waits, by wall-clock time, until exactly `count` of the web role's connections wait for a lock.
async fn until_waiting(db: &Db, count: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await != count {
        assert!(began.elapsed() < Duration::from_secs(20), "{count} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn record(action: &str) -> AuditRecord {
    AuditRecord {
        time_ms: T0,
        actor: AuditActor::Operator(id(ADMIN)),
        action: action.to_owned(),
        target: None,
        detail: BTreeMap::new(),
    }
}

fn tech(tenant: u8) -> Id {
    id(&fixture_id(tenant, 0x40))
}

/// An identifier below the fixtures' `super_admin`'s, and so below every other operator's.
const LOWEST: &str = "00000000-0000-4000-8000-000000000011";

fn newcomer(id: &Id, email: &str) -> NewOperator {
    NewOperator {
        id: id.clone(),
        email: email.to_owned(),
        display_name: "A newcomer".to_owned(),
        is_super_admin: false,
        created_ms: T0,
    }
}

#[test]
fn mt_95_the_actors_rows_are_read_under_their_locks_and_say_who_cannot_act() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_actor(&admin, &session).await.expect("the locks").expect("a live session");
        assert_eq!((found.id.clone(), found.operator.id.clone()), (session.clone(), admin.clone()));
        assert!(found.operator.is_super_admin && !found.operator.disabled);
        assert!(found.expires_ms > found.created_ms);
        // A reading transaction is told the same, and takes no lock to be told.
        let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
        assert_eq!(reader.read_actor(&admin, &session).await.expect("the rows"), Some(found));
        drop((tx, reader));

        // Nobody: a session that is another operator's, and identifiers that name nothing.
        for (operator, with) in [(tech(1), session.clone()), (admin.clone(), new_id(7)), (new_id(8), session.clone())] {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            assert_eq!(tx.lock_actor(&operator, &with).await.expect("the locks"), None);
            let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
            assert_eq!(reader.read_actor(&operator, &with).await.expect("the rows"), None);
        }

        // A second session of the same operator, revoked: nobody. The first is untouched.
        let other = new_id(1);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_session(&NewSession {
            id: other.clone(),
            operator: admin.clone(),
            token_sha256: [0x11; 32],
            created_ms: T0,
            expires_ms: T0 + 1,
            step_up_ms: Some(T0),
        })
        .await
        .expect("created");
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_actor(&admin, &other).await.expect("the locks");
        assert_eq!(
            found.map(|found| (found.created_ms, found.expires_ms, found.step_up_ms)),
            Some((T0, T0 + 1, Some(T0)))
        );
        assert!(tx.revoke_session(&other, T0).await.expect("revoked"));
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_actor(&admin, &other).await.expect("the locks"), None);
        assert!(tx.lock_actor(&admin, &session).await.expect("the locks").is_some());
        drop(tx);

        // A disabled operator: nobody, with any session.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.disable_operator(&admin, T0).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_actor(&admin, &session).await.expect("the locks"), None);
        let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
        assert_eq!(reader.read_actor(&admin, &session).await.expect("the rows"), None);
        drop((tx, reader));
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_every_withdrawal_waits_for_a_change_that_holds_the_authority() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(6).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_operator(&db, &admin, &tenant).await.expect("the lookup").expect("a scope");
        let technician = TenantScope::for_operator(&db, &tech(1), &tenant).await.expect("the lookup").expect("a role");
        assert_eq!(technician.role(), Some(Role::Technician));

        // A change in flight: by the admin, through their session, in tenant 1, for which the technician's
        // role is read as the actor's would be.
        let mut change = scope.begin(&db).await.expect("a transaction");
        assert!(change.lock_actor(&admin, &session).await.expect("the locks").is_some());
        assert_eq!(change.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        assert_eq!(change.lock_role(&tech(1)).await.expect("the lock"), Some(Role::Technician));
        // A change by another operator in the same tenant holds the tenant's row at once with it: that row
        // is shared (Q-78). Each holds its own operator's row, which nobody shares.
        let (colleague, colleague_session) = (tech(1), new_id(0x51));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_session(&NewSession {
            id: colleague_session.clone(),
            operator: colleague.clone(),
            token_sha256: [0x51; 32],
            created_ms: T0,
            expires_ms: T0 + 1,
            step_up_ms: None,
        })
        .await
        .expect("created");
        tx.commit().await.expect("a commit");
        let mut beside = technician.begin(&db).await.expect("a transaction");
        assert!(beside.lock_actor(&colleague, &colleague_session).await.expect("the locks").is_some());
        assert_eq!(beside.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        assert_eq!(beside.lock_role(&colleague).await.expect("the lock"), Some(Role::Technician));
        beside.commit().await.expect("a commit");
        assert_eq!(waiting_for_a_lock(&db).await, 0);

        // Each of these would withdraw something the change rests on, and each waits for it: a sign-out, a
        // change of password, and taking the technician's role away. They wait on three different rows.
        let signing_out = tokio::spawn({
            let (db, session) = (db.clone(), session.clone());
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let revoked = tx.revoke_session(&session, T0 + 1).await.expect("the statement");
                tx.commit().await.expect("a commit");
                revoked
            }
        });
        until_waiting(&db, 1).await;
        let rotating = tokio::spawn({
            let (db, admin) = (db.clone(), admin.clone());
            async move {
                let hash = PasswordHash::create(b"another password", [5; 16], QUICK).expect("a hash");
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                tx.set_password(&admin, &hash, T0 + 1).await.expect("the statement");
                tx.commit().await.expect("a commit");
            }
        });
        until_waiting(&db, 2).await;
        let demoting = tokio::spawn({
            let (db, scope) = (db.clone(), scope.clone());
            async move {
                let mut tx = scope.begin(&db).await.expect("a transaction");
                let held = tx.remove_operator_role(&tech(1)).await.expect("the statement");
                tx.commit().await.expect("a commit");
                held
            }
        });
        until_waiting(&db, 3).await;
        // Nothing has changed while they wait.
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.sessions WHERE revoked_at IS NOT NULL").await, 0);
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.operator_passwords").await, 0);

        // The change commits, and all three go ahead.
        change.commit().await.expect("a commit");
        assert!(signing_out.await.expect("the task"));
        rotating.await.expect("the task");
        assert_eq!(demoting.await.expect("the task"), Some(Role::Technician));
        assert_eq!(waiting_for_a_lock(&db).await, 0);

        // The next change sees every one of them under its locks.
        let mut next = scope.begin(&db).await.expect("a transaction");
        assert_eq!(next.lock_actor(&admin, &session).await.expect("the locks"), None);
        assert_eq!(next.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        assert_eq!(next.lock_role(&tech(1)).await.expect("the lock"), None);
        drop(next);

        // An archive is one more change of the tenant's row, and the next change reads it under the lock.
        database.archive_tenant(&tenant, T0 + 2).await;
        let mut next = scope.begin(&db).await.expect("a transaction");
        assert_eq!(next.lock_tenant(Hold::Shared).await.expect("the lock"), Some(true));
        drop(next);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_a_reading_transaction_sees_one_moment_waits_for_nothing_and_writes_nothing() {
    run(async {
        let Some((database, _superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_operator(&db, &tech(1), &tenant).await.expect("the lookup").expect("a role");

        // A sign-out in flight holds the session's row exclusively. A reader does not wait for it, and
        // reads the session as it was before.
        let mut signing_out = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(signing_out.lock_actor(&admin, &session).await.expect("locks").is_some());
        assert!(signing_out.revoke_session(&session, T0).await.expect("revoked"));
        let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
        assert!(reader.read_actor(&admin, &session).await.expect("the rows").is_some());
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        // The sign-out commits. The reader's moment was before it, and stays there.
        signing_out.commit().await.expect("a commit");
        assert!(reader.read_actor(&admin, &session).await.expect("the rows").is_some());
        // It cannot write, whatever it is asked to.
        let error = reader.revoke_session(&session, T0).await.expect_err("a read-only transaction");
        assert_eq!((error.kind(), error.sqlstate()), (ErrorKind::Database, Some("25006")));
        drop(reader);
        let mut later = PlatformTx::begin_read(&db).await.expect("a transaction");
        assert_eq!(later.read_actor(&admin, &session).await.expect("the rows"), None);
        drop(later);

        // In a tenant: the role and the tenant are read as of one moment too, though the role is taken away
        // and the tenant archived after the first read.
        let mut reader = scope.begin_read(&db).await.expect("a transaction");
        assert_eq!(reader.operator_role(&tech(1)).await.expect("the role"), Some(Role::Technician));
        let admin_scope = TenantScope::for_operator(&db, &admin, &tenant).await.expect("the lookup").expect("a scope");
        let mut change = admin_scope.begin(&db).await.expect("a transaction");
        assert_eq!(change.remove_operator_role(&tech(1)).await.expect("removed"), Some(Role::Technician));
        change.commit().await.expect("a commit");
        database.archive_tenant(&tenant, T0).await;
        assert_eq!(reader.operator_role(&tech(1)).await.expect("the role"), Some(Role::Technician));
        assert_eq!(reader.tenant().await.expect("the tenant").map(|tenant| tenant.archived), Some(false));
        let error = reader.remove_operator_role(&tech(1)).await.expect_err("a read-only transaction");
        assert_eq!(error.sqlstate(), Some("25006"));
        drop(reader);
        let mut later = scope.begin_read(&db).await.expect("a transaction");
        assert_eq!(later.operator_role(&tech(1)).await.expect("the role"), None);
        assert_eq!(later.tenant().await.expect("the tenant").map(|tenant| tenant.archived), Some(true));
        drop(later);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_a_lock_out_of_place_is_refused_before_it_is_sent_and_the_transaction_goes_on() {
    run(async {
        let Some((database, _superuser)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_operator(&db, &admin, &tenant).await.expect("the lookup").expect("a scope");
        let hash = PasswordHash::create(b"another password", [5; 16], QUICK).expect("a hash");
        let refused = |error: crate::Error| assert_eq!(error.kind(), ErrorKind::LockOrder, "{error}");

        // The platform's head is the last lock: nothing is taken after it.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_audit_chain().await.expect("the head");
        refused(tx.lock_actor(&admin, &session).await.expect_err("above the head"));
        refused(tx.lock_totp(&admin).await.expect_err("above the head"));
        refused(tx.disable_operator(&admin, T0).await.expect_err("above the head"));
        // Nothing was sent, so nothing failed in the database: the transaction still works and commits.
        assert!(tx.operator(&admin).await.expect("a read").is_some());
        tx.audit(record("test.order"));
        tx.commit().await.expect("a commit");

        // A change holds its actor's two rows exclusively from the first (Q-79), so nothing it goes on to do
        // to them strengthens a lock: it may renew its session, end the operator's other sessions and
        // change a factor. The order still binds it: sessions come before factors in the list, so no
        // session is touched once a factor's row is held, the change's own, which it holds, excepted.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.lock_actor(&admin, &session).await.expect("the locks").is_some());
        tx.renew_session(&session, T0).await.expect("the session's row is held exclusively");
        assert_eq!(tx.revoke_other_sessions(&admin, &session, T0).await.expect("revoked"), 0);
        tx.set_password(&admin, &hash, T0).await.expect("set under the operator's row");
        assert_eq!(tx.password_hash(&admin).await.expect("the hash"), Some(hash.clone()));
        refused(tx.revoke_session(&new_id(3), T0).await.expect_err("a session after a factor"));
        assert!(tx.revoke_session(&session, T0).await.expect("its own session, which it holds"));
        drop(tx);
        // A guarded row is still not changed without its guard: a session's renewal needs the session's
        // row held, and a transaction that holds a lock below an operator's row cannot take that row to
        // change a factor under it.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        refused(tx.renew_session(&session, T0).await.expect_err("the session's row is not held"));
        assert!(tx.lock_session(&session).await.expect("the lock").is_some());
        refused(tx.set_password(&admin, &hash, T0).await.expect_err("the operator's row after a session's"));
        refused(
            tx.revoke_other_sessions(&admin, &session, T0).await.expect_err("the operator's row after a session's"),
        );
        drop(tx);

        // In a tenant: the platform's rows about the actor come first, and a role changes only under the
        // tenant's row held exclusively.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        refused(tx.lock_actor(&admin, &session).await.expect_err("above the tenant's row"));
        refused(tx.remove_operator_role(&tech(1)).await.expect_err("the tenant's row is shared"));
        refused(tx.set_operator_role(&new_id(1), &tech(1), Role::Auditor, &admin, T0).await.expect_err("shared"));
        assert_eq!(tx.operator_role(&tech(1)).await.expect("a read"), Some(Role::Technician));
        drop(tx);
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert!(tx.lock_actor(&admin, &session).await.expect("the locks").is_some());
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("the lock"), Some(false));
        // Under the tenant's row held exclusively the actor's own role is read, not locked, so that changing
        // that very row afterwards strengthens nothing.
        assert_eq!(tx.lock_role(&tech(1)).await.expect("the role"), Some(Role::Technician));
        assert_eq!(tx.remove_operator_role(&tech(1)).await.expect("removed"), Some(Role::Technician));
        tx.audit(record("test.role"));
        tx.lock_audit_chains().await.expect("the heads");
        // A row that is held may be asked for again, wherever the transaction has got to: it waits for nothing.
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("held already"), Some(false));
        refused(tx.expire_job(&new_id(9), T0).await.expect_err("above the heads"));
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_the_audit_heads_are_the_last_locks_and_a_second_writer_waits_at_them() {
    run(async {
        let Some((database, _superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let before = {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.audit_entries(0, 500).await.expect("the entries").len()
        };

        // One writer has locked the head and not yet committed: where a change reads its clock for the last
        // time (MT-95). A second writer waits there, and both entries are in the chain in the end.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        first.audit(record("test.first"));
        first.lock_audit_chain().await.expect("the head");
        let second = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                tx.audit(record("test.second"));
                tx.commit().await.expect("a commit");
            }
        });
        until_waiting(&db, 1).await;
        first.commit().await.expect("a commit");
        second.await.expect("the task");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let entries = tx.audit_entries(0, 500).await.expect("the entries");
        let actions: Vec<&str> = entries[before..].iter().map(|stored| stored.entry.action.as_str()).collect();
        assert_eq!(actions, ["test.first", "test.second"]);
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_23_a_withdrawal_that_meets_the_statement_limit_changes_nothing_and_can_be_made_again() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        // The host gives the web role 30 seconds a statement (MT-23), and so does a test database. Here it
        // is given a fifth of one second, the way the host sets it: on the role, in this database.
        let name = database.name();
        let limit = format!("ALTER ROLE {name}_web IN DATABASE {name} SET statement_timeout = '200ms'");
        must(&mut superuser, &limit).await;
        let db = database.connect(3).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));

        // A change holds the session's row, and goes on holding it past the limit.
        let mut change = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(change.lock_actor(&admin, &session).await.expect("the locks").is_some());
        // A sign-out waits for it, and the database ends the wait: the same kind of failure as a database
        // that cannot be reached, which a request is answered `503` for.
        let mut signing_out = PlatformTx::begin(&db).await.expect("a transaction");
        let error = signing_out.revoke_session(&session, T0).await.expect_err("the statement limit");
        assert_eq!((error.kind(), error.sqlstate()), (ErrorKind::Unavailable, Some("57014")));
        drop(signing_out);
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.sessions WHERE revoked_at IS NOT NULL").await, 0);

        // The change ends, and the sign-out, made again, goes through.
        change.commit().await.expect("a commit");
        let mut signing_out = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(signing_out.revoke_session(&session, T0).await.expect("revoked"));
        signing_out.commit().await.expect("a commit");
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.sessions WHERE revoked_at IS NOT NULL").await, 1);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_one_operators_changes_take_its_row_one_at_a_time_in_the_order_they_asked() {
    run(async {
        let Some((database, _superuser)) = two_tenants().await else { return };
        let db = database.connect(6).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let arrived = |what: &'static str| {
            let order = order.clone();
            move || order.lock().expect("the list").push(what)
        };

        // A change of the operator holds the operator's row and the session's. It only locks them.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(first.lock_actor(&admin, &session).await.expect("the locks").is_some());

        // A second change by the same operator, through the same session, does not hold them beside it
        // (Q-79): it waits. So do a sign-in of that operator, a disabling, and a change that asks after the
        // disabling. Each is seen waiting before the next asks, so the order of asking is known.
        let second = tokio::spawn({
            let (db, admin, session, arrived) =
                (db.clone(), admin.clone(), session.clone(), arrived("a second change"));
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let found = tx.lock_actor(&admin, &session).await.expect("the locks");
                arrived();
                tx.commit().await.expect("a commit");
                found.is_some()
            }
        });
        until_waiting(&db, 1).await;
        let signing_in = tokio::spawn({
            let (db, admin, arrived) = (db.clone(), admin.clone(), arrived("a sign-in"));
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let found = tx.lock_operator(&admin).await.expect("the lock");
                arrived();
                tx.commit().await.expect("a commit");
                found.map(|operator| operator.disabled)
            }
        });
        until_waiting(&db, 2).await;
        let disabling = tokio::spawn({
            let (db, admin, arrived) = (db.clone(), admin.clone(), arrived("the disabling"));
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let disabled = tx.disable_operator(&admin, T0).await.expect("the statement");
                arrived();
                tx.commit().await.expect("a commit");
                disabled
            }
        });
        until_waiting(&db, 3).await;
        let after = tokio::spawn({
            let (db, admin, session, arrived) = (db.clone(), admin.clone(), session.clone(), arrived("a later change"));
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let found = tx.lock_actor(&admin, &session).await.expect("the locks");
                arrived();
                found.is_some()
            }
        });
        until_waiting(&db, 4).await;
        assert!(order.lock().expect("the list").is_empty(), "nobody has the row while the first change holds it");

        // The first change ends. The rest get the row in the order they asked for it: the disabling waited
        // for the two that came before it and for no other, and the change that came after it finds the
        // operator disabled.
        first.commit().await.expect("a commit");
        assert!(second.await.expect("the task"), "the second change still had its authority");
        assert_eq!(signing_in.await.expect("the task"), Some(false), "the sign-in came before the disabling");
        assert!(disabling.await.expect("the task"));
        assert!(!after.await.expect("the task"), "the later change waited for the disabling and sees it");
        assert_eq!(
            *order.lock().expect("the list"),
            ["a second change", "a sign-in", "the disabling", "a later change"]
        );
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_a_change_to_another_operator_takes_both_operators_rows_before_the_session_in_either_order() {
    run(async {
        let Some((database, _superuser)) = two_tenants().await else { return };
        let db = database.connect(5).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let refused = |error: crate::Error| assert_eq!(error.kind(), ErrorKind::LockOrder, "{error}");
        // One operator whose identifier is below the actor's, and one whose identifier is above it.
        let (lower, higher) = (id(LOWEST), tech(1));
        assert!(lower < admin && admin < higher);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_operator(&newcomer(&lower, "lowest@example.test")).await.expect("created");
        tx.commit().await.expect("a commit");

        for other in [&lower, &higher] {
            // Both rows and the session, in one call, whichever identifier is the lower: the other
            // operator is read under its lock and may then be changed.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            let (actor, target) = tx.lock_actor_and(&admin, &session, other).await.expect("the locks");
            assert_eq!(actor.map(|actor| actor.operator.id), Some(admin.clone()));
            assert_eq!(target.map(|target| (target.id, target.disabled)), Some((other.clone(), false)));
            assert!(tx.disable_operator(other, T0).await.expect("its row is held"));
            assert_eq!(tx.revoke_other_sessions(other, &session, T0).await.expect("under its row"), 0);
            drop(tx);
            // Taken after the session's row, it is refused: a session's row comes after every operator's.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            assert!(tx.lock_actor(&admin, &session).await.expect("the locks").is_some());
            refused(tx.disable_operator(other, T0).await.expect_err("an operator's row after a session's"));
            refused(tx.lock_operator(other).await.expect_err("an operator's row after a session's"));
            drop(tx);
        }

        // The actor as the one changed is one row, taken once. Nobody is nobody, and the actor still acts.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let (actor, target) = tx.lock_actor_and(&admin, &session, &admin).await.expect("the locks");
        assert_eq!(target.map(|target| target.id), actor.map(|actor| actor.operator.id));
        drop(tx);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let (actor, target) = tx.lock_actor_and(&admin, &session, &new_id(9)).await.expect("the locks");
        assert!(actor.is_some() && target.is_none());
        drop(tx);

        // The order is by identifier. While another transaction holds the lower operator's row, a change
        // to that operator waits for it holding nothing, so the actor's row is free; while one holds the
        // higher operator's row, the change waits holding the actor's row, and a second asker waits too.
        for (other, waiting_with_the_actors_row) in [(&lower, false), (&higher, true)] {
            let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
            assert!(holder.lock_operator(other).await.expect("the lock").is_some());
            let changing = tokio::spawn({
                let (db, admin, session, other) = (db.clone(), admin.clone(), session.clone(), other.clone());
                async move {
                    let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                    let (actor, target) = tx.lock_actor_and(&admin, &session, &other).await.expect("the locks");
                    actor.is_some() && target.is_some()
                }
            });
            until_waiting(&db, 1).await;
            let asking = tokio::spawn({
                let (db, admin) = (db.clone(), admin.clone());
                async move {
                    let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                    tx.lock_operator(&admin).await.expect("the lock").is_some()
                }
            });
            if waiting_with_the_actors_row {
                until_waiting(&db, 2).await;
            } else {
                assert!(asking.await.expect("the task"), "the actor's row was free");
                assert_eq!(waiting_for_a_lock(&db).await, 1);
                drop(holder);
                assert!(changing.await.expect("the task"));
                continue;
            }
            drop(holder);
            assert!(changing.await.expect("the task"));
            assert!(asking.await.expect("the task"));
        }
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_an_operator_is_created_after_the_actors_rows_whichever_identifier_is_the_lower() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let refused = |error: crate::Error| assert_eq!(error.kind(), ErrorKind::LockOrder, "{error}");
        let hash = PasswordHash::create(b"a newcomer's password", [7; 16], QUICK).expect("a hash");
        let operators = "SELECT count(*) FROM app.operators";
        let before = count(&mut superuser, operators).await;

        // After the actor's rows, with an identifier below the actor's and with one above it. The new row
        // is the transaction's own: it has no turn among operators' rows, and the rows made for it follow.
        let (lower, higher) = (id(LOWEST), new_id(1));
        assert!(lower < admin && admin < higher);
        for (made, email) in [(&lower, "lower@example.test"), (&higher, "higher@example.test")] {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            assert!(tx.lock_actor(&admin, &session).await.expect("the locks").is_some());
            tx.create_operator(&newcomer(made, email)).await.expect("created after the actor's rows");
            tx.set_password(made, &hash, T0).await.expect("a row made for the new operator");
            // The address has had its turn, after every row: nothing else is taken now but a head. Not
            // another operator's row, not the actor's own factor, not a session.
            refused(tx.lock_operator(&tech(1)).await.expect_err("an operator's row after the address"));
            refused(tx.set_password(&admin, &hash, T0).await.expect_err("the actor's factor after the address"));
            refused(tx.revoke_other_sessions(&admin, &session, T0).await.expect_err("sessions after the address"));
            refused(tx.lock_totp(&admin).await.expect_err("a factor's row after the address"));
            tx.audit(record("operator.create"));
            tx.commit().await.expect("a commit, with the platform's head as its last lock");
        }
        assert_eq!(count(&mut superuser, operators).await, before + 2);
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.operator_passwords").await, 2);

        // Created before the actor's rows, the actor's rows are asked for after the address: refused, and
        // nothing is kept.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_operator(&newcomer(&new_id(2), "too.early@example.test")).await.expect("created");
        refused(tx.lock_actor(&admin, &session).await.expect_err("the actor's rows after the address"));
        drop(tx);
        assert_eq!(count(&mut superuser, operators).await, before + 2);

        // What another transaction waits for is the address, not the new row. One request has created an
        // operator and not committed. A second, by whoever, creates another operator with the same address
        // and waits; it holds no row that the first could ask for, and the first asks only for the head.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(first.lock_actor(&admin, &session).await.expect("the locks").is_some());
        first.create_operator(&newcomer(&new_id(3), "same@example.test")).await.expect("created");
        let second = racing_for(&db, 4, "same@example.test");
        until_waiting(&db, 1).await;
        first.audit(record("operator.create"));
        first.commit().await.expect("a commit");
        let lost = second.await.expect("the task");
        assert_eq!(lost, Err((ErrorKind::Unique, Some("operators_email_key".to_owned()))));
        // And when the first gives up, the one that waited has the address.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(first.lock_actor(&admin, &session).await.expect("the locks").is_some());
        first.create_operator(&newcomer(&new_id(5), "other@example.test")).await.expect("created");
        let second = racing_for(&db, 6, "other@example.test");
        until_waiting(&db, 1).await;
        drop(first);
        assert_eq!(second.await.expect("the task"), Ok(()));
        assert_eq!(count(&mut superuser, operators).await, before + 4);
        db.close().await;
        database.destroy().await;
    });
}

/// Creates an operator with an address in a transaction of its own, and says how that went.
fn racing_for(
    db: &Db,
    n: u32,
    email: &'static str,
) -> tokio::task::JoinHandle<Result<(), (ErrorKind, Option<String>)>> {
    let db = db.clone();
    tokio::spawn(async move {
        let failed = |error: crate::Error| (error.kind(), error.constraint().map(str::to_owned));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_operator(&newcomer(&new_id(n), email)).await.map_err(failed)?;
        tx.commit().await.map_err(failed)
    })
}
