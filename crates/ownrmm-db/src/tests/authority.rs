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
use crate::platform::{NewSession, PlatformTx};
use crate::testing::{run, waiting_for_a_lock};
use crate::{AuditRecord, Db, ErrorKind, Hold, Role, TenantScope};

const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };
const SHARED: (Hold, Hold) = (Hold::Shared, Hold::Shared);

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

#[test]
fn mt_95_the_actors_rows_are_read_under_their_locks_and_say_who_cannot_act() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_actor(&admin, &session, SHARED).await.expect("the locks").expect("a live session");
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
            assert_eq!(tx.lock_actor(&operator, &with, SHARED).await.expect("the locks"), None);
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
        let found = tx.lock_actor(&admin, &other, (Hold::Shared, Hold::Exclusive)).await.expect("the locks");
        assert_eq!(
            found.map(|found| (found.created_ms, found.expires_ms, found.step_up_ms)),
            Some((T0, T0 + 1, Some(T0)))
        );
        assert!(tx.revoke_session(&other, T0).await.expect("revoked"));
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_actor(&admin, &other, SHARED).await.expect("the locks"), None);
        assert!(tx.lock_actor(&admin, &session, SHARED).await.expect("the locks").is_some());
        drop(tx);

        // A disabled operator: nobody, with any session.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.disable_operator(&admin, T0).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_actor(&admin, &session, SHARED).await.expect("the locks"), None);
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
        // role is read as the actor's would be. Two such changes hold the same rows at once.
        let mut change = scope.begin(&db).await.expect("a transaction");
        assert!(change.lock_actor(&admin, &session, SHARED).await.expect("the locks").is_some());
        assert_eq!(change.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        assert_eq!(change.lock_role(&tech(1)).await.expect("the lock"), Some(Role::Technician));
        let mut beside = scope.begin(&db).await.expect("a transaction");
        assert!(beside.lock_actor(&admin, &session, SHARED).await.expect("the locks").is_some());
        assert_eq!(beside.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        assert_eq!(beside.lock_role(&tech(1)).await.expect("the lock"), Some(Role::Technician));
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
        assert_eq!(next.lock_actor(&admin, &session, SHARED).await.expect("the locks"), None);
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
        assert!(
            signing_out.lock_actor(&admin, &session, (Hold::Shared, Hold::Exclusive)).await.expect("locks").is_some()
        );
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
        refused(tx.lock_actor(&admin, &session, SHARED).await.expect_err("above the head"));
        refused(tx.lock_totp(&admin).await.expect_err("above the head"));
        refused(tx.disable_operator(&admin, T0).await.expect_err("above the head"));
        // Nothing was sent, so nothing failed in the database: the transaction still works and commits.
        assert!(tx.operator(&admin).await.expect("a read").is_some());
        tx.audit(record("test.order"));
        tx.commit().await.expect("a commit");

        // A row held shared is never strengthened: a change of a factor, or of several sessions, asks for
        // the operator's row exclusively from the start.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.lock_actor(&admin, &session, SHARED).await.expect("the locks").is_some());
        refused(tx.set_password(&admin, &hash, T0).await.expect_err("the operator's row is shared"));
        refused(tx.revoke_other_sessions(&admin, &session, T0).await.expect_err("the operator's row is shared"));
        refused(tx.revoke_session(&session, T0).await.expect_err("the session's row is shared"));
        refused(tx.renew_session(&session, T0).await.expect_err("the session's row is shared"));
        drop(tx);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.lock_actor(&admin, &session, (Hold::Exclusive, Hold::Shared)).await.expect("the locks").is_some());
        // The other sessions end before the password changes: sessions come before factors in the list.
        assert_eq!(tx.revoke_other_sessions(&admin, &session, T0).await.expect("revoked"), 0);
        tx.set_password(&admin, &hash, T0).await.expect("set under the operator's row");
        assert_eq!(tx.password_hash(&admin).await.expect("the hash"), Some(hash.clone()));
        refused(tx.revoke_session(&new_id(3), T0).await.expect_err("a session after a factor"));
        drop(tx);

        // In a tenant: the platform's rows about the actor come first, and a role changes only under the
        // tenant's row held exclusively.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the lock"), Some(false));
        refused(tx.lock_actor(&admin, &session, SHARED).await.expect_err("above the tenant's row"));
        refused(tx.remove_operator_role(&tech(1)).await.expect_err("the tenant's row is shared"));
        refused(tx.set_operator_role(&new_id(1), &tech(1), Role::Auditor, &admin, T0).await.expect_err("shared"));
        assert_eq!(tx.operator_role(&tech(1)).await.expect("a read"), Some(Role::Technician));
        drop(tx);
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert!(tx.lock_actor(&admin, &session, SHARED).await.expect("the locks").is_some());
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
        assert!(change.lock_actor(&admin, &session, SHARED).await.expect("the locks").is_some());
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
