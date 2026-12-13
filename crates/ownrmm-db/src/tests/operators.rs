//! Changing an operator's own row and seeing operators (`docs/spec/operator-accounts.md`, OA-22, OA-24),
//! and the order of the locks a whole change takes (MT-95).
//!
//! A transaction that must wait is seen waiting, in `pg_stat_activity`, before what it waits for is let go.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use sqlx::Row;

use super::{ADMIN, ADMIN_SESSION, T0, count, fixture_id, id, must, new_id, text, texts, two_tenants, web};
use crate::credentials::{PasswordHash, PasswordParams, SealedPlace, SealingKeys};
use crate::platform::{
    self, ChangedMembers, ListedOperator, NewOperator, NewPasskey, NewSession, NewSetupToken, OPERATORS_PAGE, Operator,
    OperatorChange, PlatformTx, SetupRefusal,
};
use crate::testing::{run, waiting_for_a_lock};
use crate::{AuditRecord, Db, ErrorKind, convert};

const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

/// An identifier below the fixtures' `super_admin`'s, and so below every other operator's.
const LOWEST: &str = "00000000-0000-4000-8000-000000000011";

type Failure = (ErrorKind, Option<String>);

fn failure(error: crate::Error) -> Failure {
    (error.kind(), error.constraint().map(str::to_owned))
}

fn tech(tenant: u8) -> Id {
    id(&fixture_id(tenant, 0x40))
}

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

/// Creates an operator in a transaction of its own.
async fn create(db: &Db, id: &Id, email: &str, is_super_admin: bool) {
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    tx.create_operator(&NewOperator {
        id: id.clone(),
        email: email.to_owned(),
        display_name: format!("Operator {email}"),
        is_super_admin,
        created_ms: T0,
    })
    .await
    .expect("created");
    tx.commit().await.expect("a commit");
}

/// An operator's row as it reads now.
async fn row(db: &Db, id: &Id) -> Operator {
    let mut tx = PlatformTx::begin_read(db).await.expect("a transaction");
    tx.operator(id).await.expect("a read").expect("an operator")
}

/// The change that alters nothing in a row.
fn as_is(operator: &Operator) -> OperatorChange {
    OperatorChange {
        email: operator.email.clone(),
        display_name: operator.display_name.clone(),
        is_super_admin: operator.is_super_admin,
        disabled: operator.disabled,
    }
}

/// A session for an operator, committed. `n` makes its identifier and its token's hash.
async fn make_session(db: &Db, n: u32, operator: &Id) -> ([u8; 32], Id) {
    let mut token = [0x5e; 32];
    for (to, from) in token.iter_mut().zip(n.to_be_bytes()) {
        *to = from;
    }
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    tx.create_session(&NewSession {
        id: new_id(n),
        operator: operator.clone(),
        token_sha256: token,
        created_ms: T0,
        expires_ms: T0 + 43_200_000,
        step_up_ms: Some(T0),
    })
    .await
    .expect("a session");
    tx.commit().await.expect("a commit");
    (token, new_id(n))
}

/// Issues a setup token for an operator, committed. It expires an hour after `issued_ms`.
async fn issue(db: &Db, n: u32, operator: &Id, hash: [u8; 32], issued_ms: u64) {
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    tx.lock_operator(operator).await.expect("the lock").expect("an operator");
    tx.issue_setup_token(&NewSetupToken {
        id: new_id(n),
        operator: operator.clone(),
        token_sha256: hash,
        issued_by: Some(id(ADMIN)),
        issued_ms,
        expires_ms: issued_ms + 3_600_000,
    })
    .await
    .expect("issued");
    tx.commit().await.expect("a commit");
}

fn passkey(n: u32, operator: &Id, credential: u8) -> NewPasskey {
    NewPasskey {
        id: new_id(n),
        operator: operator.clone(),
        credential_id: vec![credential; 20],
        public_key: vec![0xa5, credential],
        sign_count: 0,
        backup_eligible: false,
        backup_state: false,
        label: format!("Passkey {n}"),
        created_ms: T0,
    }
}

/// Gives an operator a password and a TOTP seed, confirmed or not, committed.
async fn give_password(db: &Db, operator: &Id, confirmed: bool) {
    let keys = SealingKeys::parse(&format!("1:{}", "5a".repeat(32))).expect("keys");
    let seed = keys.seal(SealedPlace::OperatorTotpSeed, operator, [4; 24], b"12345678901234567890").expect("sealed");
    let hash = PasswordHash::create(b"correct horse battery staple", [3; 16], QUICK).expect("a hash");
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    tx.lock_operator(operator).await.expect("the lock").expect("an operator");
    tx.set_password(operator, &hash, T0).await.expect("set");
    tx.set_totp(operator, &seed, confirmed, T0).await.expect("set");
    tx.commit().await.expect("a commit");
}

/// When an operator was disabled, in milliseconds, or nothing.
async fn disabled_ms(superuser: &mut sqlx::postgres::PgConnection, operator: &Id) -> Option<i64> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT (extract(epoch FROM disabled_at) * 1000)::bigint FROM app.operators WHERE id = '{operator}'"
    )))
    .fetch_one(superuser)
    .await
    .expect("the row")
    .get::<Option<i64>, _>(0)
}

#[test]
fn oa_22_an_operators_row_is_changed_under_its_lock_and_the_change_says_what_it_altered() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let (admin, session, ada) = (id(ADMIN), id(ADMIN_SESSION), new_id(1));
        let refused = |error: crate::Error| assert_eq!(error.kind(), ErrorKind::LockOrder, "{error}");
        create(&db, &ada, "ada@example.test", false).await;
        let first = row(&db, &ada).await;
        let renamed = OperatorChange { display_name: "Ada L.".to_owned(), ..as_is(&first) };

        // Without the operator's row, held exclusively, nothing is sent and the transaction goes on.
        // Another operator's row is no guard.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        refused(tx.change_operator(&ada, &renamed, T0).await.expect_err("no row is held"));
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        refused(tx.change_operator(&ada, &renamed, T0).await.expect_err("another operator's row is held"));
        assert_eq!(tx.operator(&ada).await.expect("a read"), Some(first.clone()));
        // Under it, the change is made and says what it altered.
        assert_eq!(tx.lock_operator(&ada).await.expect("the lock"), Some(first.clone()));
        let changed = tx.change_operator(&ada, &renamed, T0).await.expect("changed").expect("an operator");
        assert_eq!(changed.names(), ["display_name"]);
        tx.commit().await.expect("a commit");
        assert_eq!(row(&db, &ada).await, Operator { display_name: "Ada L.".to_owned(), ..first.clone() });

        // A change that alters nothing says so and writes no version of the row: its `xmin` is the same.
        let version = format!("SELECT xmin::text FROM app.operators WHERE id = '{ada}'");
        let before = text(&mut superuser, &version).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
        let changed = tx.change_operator(&ada, &as_is(&found), T0 + 1).await.expect("asked").expect("an operator");
        assert_eq!(changed, ChangedMembers::default());
        assert!(!changed.any());
        tx.commit().await.expect("a commit");
        assert_eq!(text(&mut superuser, &version).await, before);

        // Each member by itself, and what the row then reads. A disabling is dated; an operator who stays
        // disabled keeps that date whatever else changes; enabling clears it.
        let change = |to: OperatorChange, now_ms: u64| {
            let (db, ada) = (db.clone(), ada.clone());
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
                let changed = tx.change_operator(&ada, &to, now_ms).await.expect("changed").expect("an operator");
                tx.commit().await.expect("a commit");
                changed.names()
            }
        };
        let now = row(&db, &ada).await;
        assert_eq!(change(OperatorChange { is_super_admin: true, ..as_is(&now) }, T0 + 2).await, ["is_super_admin"]);
        assert!(row(&db, &ada).await.is_super_admin);
        assert_eq!(disabled_ms(&mut superuser, &ada).await, None);
        let now = row(&db, &ada).await;
        assert_eq!(change(OperatorChange { disabled: true, ..as_is(&now) }, T0 + 5).await, ["disabled"]);
        assert_eq!(disabled_ms(&mut superuser, &ada).await, i64::try_from(T0 + 5).ok());
        let now = row(&db, &ada).await;
        assert!(now.disabled && now.is_super_admin);
        assert_eq!(
            change(OperatorChange { display_name: "Ada".to_owned(), ..as_is(&now) }, T0 + 9).await,
            ["display_name"]
        );
        assert_eq!(disabled_ms(&mut superuser, &ada).await, i64::try_from(T0 + 5).ok(), "the date of the disabling");
        let now = row(&db, &ada).await;
        let back = OperatorChange { is_super_admin: false, disabled: false, ..as_is(&now) };
        assert_eq!(change(back, T0 + 11).await, ["is_super_admin", "disabled"]);
        assert_eq!(disabled_ms(&mut superuser, &ada).await, None);
        let now = row(&db, &ada).await;
        assert_eq!((now.is_super_admin, now.disabled, now.display_name.as_str()), (false, false, "Ada"));
        // The address alone: the other members are as they were.
        let moved = OperatorChange { email: "ada@other.test".to_owned(), ..as_is(&now) };
        assert_eq!(change(moved, T0 + 12).await, ["email"]);
        assert_eq!(row(&db, &ada).await, Operator { email: "ada@other.test".to_owned(), ..now });
        // All four at once.
        let all = OperatorChange {
            email: "lovelace@example.test".to_owned(),
            display_name: "Ada Lovelace".to_owned(),
            is_super_admin: true,
            disabled: true,
        };
        assert_eq!(change(all.clone(), T0 + 13).await, ["email", "display_name", "is_super_admin", "disabled"]);
        assert_eq!(as_is(&row(&db, &ada).await), all);
        assert_eq!(disabled_ms(&mut superuser, &ada).await, i64::try_from(T0 + 13).ok());
        // The address is found again by a sign-in's lookup, and the old one names nobody.
        let found = platform::operator_for_sign_in(&db, "lovelace@example.test").await.expect("the lookup");
        assert_eq!(found.map(|(operator, _)| operator.id), Some(ada.clone()));
        assert_eq!(platform::operator_for_sign_in(&db, "ada@example.test").await.expect("the lookup"), None);

        // An identifier that names nobody: no row changes, the answer says so, and the transaction goes on.
        let operators = "SELECT count(*) FROM app.operators";
        let before = count(&mut superuser, operators).await;
        let nobody = new_id(99);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let (actor, target) = tx.lock_actor_and(&admin, &session, &nobody).await.expect("the locks");
        assert!(actor.is_some() && target.is_none());
        assert_eq!(tx.change_operator(&nobody, &all, T0 + 14).await.expect("asked"), None);
        tx.commit().await.expect("a commit");
        assert_eq!(count(&mut superuser, operators).await, before);
        assert_eq!(as_is(&row(&db, &ada).await), all);

        // The address has its turn whether or not it changes: after a change, of the name alone here,
        // nothing is asked for but a head. Not another operator's row, not this operator's sessions, token
        // or factors, not the actor's own factor.
        let hash = PasswordHash::create(b"another password entirely", [7; 16], QUICK).expect("a hash");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let (actor, target) = tx.lock_actor_and(&admin, &session, &ada).await.expect("the locks");
        let target = target.expect("an operator");
        assert!(actor.is_some());
        let named = OperatorChange { display_name: "A. Lovelace".to_owned(), ..as_is(&target) };
        assert_eq!(
            tx.change_operator(&ada, &named, T0 + 15).await.expect("changed").map(ChangedMembers::names),
            Some(vec!["display_name"])
        );
        refused(tx.lock_operator(&tech(2)).await.expect_err("an operator's row after the address"));
        refused(tx.revoke_sessions(&ada, T0 + 15).await.expect_err("sessions after the address"));
        refused(tx.end_setup_tokens(&ada, T0 + 15).await.expect_err("a setup token after the address"));
        refused(tx.set_password(&ada, &hash, T0 + 15).await.expect_err("a factor after the address"));
        refused(tx.lock_totp(&admin).await.expect_err("the actor's factor after the address"));
        refused(tx.lock_platform_state().await.expect_err("place 1 after the address"));
        // The same operator may be changed again, and the head is the last lock.
        let again = OperatorChange { display_name: "Ada Lovelace".to_owned(), ..named.clone() };
        assert!(
            tx.change_operator(&ada, &again, T0 + 15).await.expect("changed again").is_some_and(ChangedMembers::any)
        );
        tx.audit(record("operator.change"));
        tx.lock_audit_chain().await.expect("the head");
        // Once a head is held no address is changed: whoever holds an address asks for the head.
        refused(tx.change_operator(&ada, &named, T0 + 15).await.expect_err("after the head"));
        tx.commit().await.expect("a commit");
        assert_eq!(as_is(&row(&db, &ada).await), all);
        db.close().await;
        database.destroy().await;
    });
}

/// Changes an operator's address, and nothing else, in a transaction of its own, and says how that went.
fn moving(db: &Db, operator: &Id, email: &'static str) -> tokio::task::JoinHandle<Result<Vec<&'static str>, Failure>> {
    let (db, operator) = (db.clone(), operator.clone());
    tokio::spawn(async move {
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&operator).await.expect("the lock").expect("an operator");
        let to = OperatorChange { email: email.to_owned(), ..as_is(&found) };
        let changed = tx.change_operator(&operator, &to, T0).await.map_err(failure)?.expect("an operator");
        tx.audit(record("operator.change"));
        tx.commit().await.map_err(failure)?;
        Ok(changed.names())
    })
}

#[test]
fn oa_22_an_address_is_held_once_and_a_second_change_to_it_waits_and_meets_the_unique_key() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (ada, bea, cy) = (new_id(1), new_id(2), new_id(3));
        create(&db, &ada, "ada@example.test", false).await;
        create(&db, &bea, "bea@example.test", false).await;
        create(&db, &cy, "cy@example.test", false).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&cy).await.expect("the lock").expect("an operator");
        let disabled = OperatorChange { disabled: true, ..as_is(&found) };
        tx.change_operator(&cy, &disabled, T0).await.expect("disabled");
        tx.commit().await.expect("a commit");
        let first = row(&db, &ada).await;
        let version = format!("SELECT xmin::text FROM app.operators WHERE id = '{ada}'");
        let written = text(&mut superuser, &version).await;

        // An address another operator has, disabled or not: refused by the unique key. The name that the
        // same change carried is not kept either: the transaction has failed, and commits nothing.
        for taken in ["bea@example.test", "cy@example.test"] {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
            let to =
                OperatorChange { email: taken.to_owned(), display_name: "Changed too".to_owned(), ..as_is(&first) };
            let error = tx.change_operator(&ada, &to, T0).await.expect_err("the address is taken");
            assert_eq!(failure(error), (ErrorKind::Unique, Some("operators_email_key".to_owned())), "{taken}");
            // Not even by a commit: the database answers it with a rollback.
            let _ = tx.commit().await;
            assert_eq!(row(&db, &ada).await, first, "{taken}");
        }

        // What the table refuses is refused here, by the constraint that says why, and changes nothing.
        let long_name = "n".repeat(129);
        let long_address = format!("{}@example.test", "a".repeat(255 - 13));
        let bad = [
            (OperatorChange { display_name: String::new(), ..as_is(&first) }, "operators_display_name_length"),
            (OperatorChange { display_name: long_name, ..as_is(&first) }, "operators_display_name_length"),
            (OperatorChange { email: "Ada@Example.Test".to_owned(), ..as_is(&first) }, "operators_email_form"),
            (OperatorChange { email: "a@".to_owned(), ..as_is(&first) }, "operators_email_form"),
            (OperatorChange { email: long_address, ..as_is(&first) }, "operators_email_form"),
            // A good name with an address the table refuses: the name is not kept.
            (
                OperatorChange { email: "A@B".to_owned(), display_name: "A good name".to_owned(), ..as_is(&first) },
                "operators_email_form",
            ),
        ];
        for (to, constraint) in bad {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
            let error = tx.change_operator(&ada, &to, T0).await.expect_err("the table refuses it");
            assert_eq!(failure(error), (ErrorKind::Check, Some(constraint.to_owned())), "{to:?}");
            drop(tx);
            assert_eq!(row(&db, &ada).await, first, "{to:?}");
        }
        assert_eq!(text(&mut superuser, &version).await, written, "no version of the row was ever committed");

        // Two changes to one address. The first has changed its operator and not committed; the second, of
        // another operator, is seen waiting at the unique key. When the first commits, the second meets the
        // key and keeps nothing.
        let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
        let found = holder.lock_operator(&ada).await.expect("the lock").expect("an operator");
        let to = OperatorChange { email: "same@example.test".to_owned(), ..as_is(&found) };
        assert_eq!(
            holder.change_operator(&ada, &to, T0).await.expect("changed").map(ChangedMembers::names),
            Some(vec!["email"])
        );
        let second = moving(&db, &bea, "same@example.test");
        until_waiting(&db, 1).await;
        holder.audit(record("operator.change"));
        holder.commit().await.expect("a commit");
        let lost = second.await.expect("the task");
        assert_eq!(lost, Err((ErrorKind::Unique, Some("operators_email_key".to_owned()))));
        assert_eq!(row(&db, &ada).await.email, "same@example.test");
        assert_eq!(row(&db, &bea).await.email, "bea@example.test");
        // When the first gives up, the one that waited has the address.
        let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
        let found = holder.lock_operator(&ada).await.expect("the lock").expect("an operator");
        let to = OperatorChange { email: "other@example.test".to_owned(), ..as_is(&found) };
        holder.change_operator(&ada, &to, T0).await.expect("changed");
        let second = moving(&db, &bea, "other@example.test");
        until_waiting(&db, 1).await;
        drop(holder);
        assert_eq!(second.await.expect("the task"), Ok(vec!["email"]));
        assert_eq!(row(&db, &ada).await.email, "same@example.test");
        assert_eq!(row(&db, &bea).await.email, "other@example.test");

        // A new operator's insert meets a changed address in the same way, and so does a change that meets
        // an insert.
        let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
        let found = holder.lock_operator(&ada).await.expect("the lock").expect("an operator");
        let to = OperatorChange { email: "third@example.test".to_owned(), ..as_is(&found) };
        holder.change_operator(&ada, &to, T0).await.expect("changed");
        let inserting = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let new = NewOperator {
                    id: new_id(7),
                    email: "third@example.test".to_owned(),
                    display_name: "A newcomer".to_owned(),
                    is_super_admin: false,
                    created_ms: T0,
                };
                tx.create_operator(&new).await.map_err(failure)?;
                tx.commit().await.map_err(failure)
            }
        });
        until_waiting(&db, 1).await;
        holder.commit().await.expect("a commit");
        assert_eq!(
            inserting.await.expect("the task"),
            Err((ErrorKind::Unique, Some("operators_email_key".to_owned())))
        );
        let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
        holder
            .create_operator(&NewOperator {
                id: new_id(8),
                email: "fourth@example.test".to_owned(),
                display_name: "A newcomer".to_owned(),
                is_super_admin: false,
                created_ms: T0,
            })
            .await
            .expect("created");
        let second = moving(&db, &bea, "fourth@example.test");
        until_waiting(&db, 1).await;
        holder.commit().await.expect("a commit");
        assert_eq!(second.await.expect("the task"), Err((ErrorKind::Unique, Some("operators_email_key".to_owned()))));

        // An address that an operator has left is free at once: nothing remembers it.
        assert_eq!(moving(&db, &bea, "ada@example.test").await.expect("the task"), Ok(vec!["email"]));
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_a_changed_address_waits_for_a_check_of_its_operator_and_a_changed_name_does_not() {
    run(async {
        let Some((database, _superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let ada = new_id(1);
        create(&db, &ada, "ada@example.test", false).await;
        let session = |n: u32| NewSession {
            id: new_id(n),
            operator: ada.clone(),
            token_sha256: [u8::try_from(n).expect("a small number"); 32],
            created_ms: T0,
            expires_ms: T0 + 1,
            step_up_ms: None,
        };

        // A row that points at the operator, inserted and not committed: its foreign key's check holds the
        // operator's row `FOR KEY SHARE` until that transaction ends. A session stands in here for a role
        // or a job, which are made without the operator's row (MT-95, "Statements that are stronger by
        // themselves").
        let mut checking = PlatformTx::begin(&db).await.expect("a transaction");
        checking.create_session(&session(40)).await.expect("inserted");

        // The operator's row is still to be had exclusively, and a change of the name, of `is_super_admin`
        // and of `disabled` is made at once: none of them is a column of a key.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
        let to =
            OperatorChange { display_name: "Ada L.".to_owned(), is_super_admin: true, disabled: true, ..as_is(&found) };
        assert!(tx.change_operator(&ada, &to, T0).await.expect("changed").is_some_and(ChangedMembers::any));
        tx.commit().await.expect("a commit");
        assert_eq!(waiting_for_a_lock(&db).await, 0);

        // A change of the address waits for the check, holding the operator's row meanwhile: that is why
        // it is the last statement before the head, when nothing else is still to be asked for.
        let changing = moving(&db, &ada, "ada@other.test");
        until_waiting(&db, 1).await;
        checking.commit().await.expect("a commit");
        assert_eq!(changing.await.expect("the task"), Ok(vec!["email"]));

        // And the other way: while a changed address is not committed, a new check of that operator waits
        // for it. A changed name makes no check wait.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
        let named = OperatorChange { display_name: "Ada".to_owned(), ..as_is(&found) };
        tx.change_operator(&ada, &named, T0).await.expect("changed");
        let mut pointing = PlatformTx::begin(&db).await.expect("a transaction");
        pointing.create_session(&session(41)).await.expect("a check passes a changed name");
        pointing.commit().await.expect("a commit");
        let moved = OperatorChange { email: "ada@third.test".to_owned(), ..named };
        tx.change_operator(&ada, &moved, T0).await.expect("changed");
        let pointing = tokio::spawn({
            let (db, new) = (db.clone(), session(42));
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                tx.create_session(&new).await.map_err(failure)?;
                tx.commit().await.map_err(failure)
            }
        });
        until_waiting(&db, 1).await;
        tx.audit(record("operator.change"));
        tx.commit().await.expect("a commit, which asks only for the head");
        assert_eq!(pointing.await.expect("the task"), Ok(()));
        assert_eq!(as_is(&row(&db, &ada).await), moved);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_22_enabling_an_operator_gives_back_their_methods_and_brings_no_session_or_setup_token_back() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let (admin, session, ada, bea) = (id(ADMIN), id(ADMIN_SESSION), new_id(1), new_id(2));
        // Ada has every kind of factor and two sessions. Bea is new: a setup token and nothing else.
        create(&db, &ada, "ada@example.test", false).await;
        create(&db, &bea, "bea@example.test", false).await;
        give_password(&db, &ada, true).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
        tx.store_passkey(&passkey(10, &ada, 0x1a), 10).await.expect("stored");
        tx.commit().await.expect("a commit");
        let (token_one, _) = make_session(&db, 20, &ada).await;
        let (token_two, _) = make_session(&db, 21, &ada).await;
        let setup = [0x71; 32];
        issue(&db, 30, &bea, setup, T0).await;
        let live = |operator: &Id| {
            format!("SELECT count(*) FROM app.sessions WHERE operator_id = '{operator}' AND revoked_at IS NULL")
        };

        // The whole of a disabling, and then of an enabling, as a request makes them: place 1, both
        // operators' rows and the session, the sessions, the setup token, the row. It says what it ended.
        let whole = |target: Id, disabled: bool, now_ms: u64| {
            let (db, admin, session) = (db.clone(), admin.clone(), session.clone());
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                tx.lock_platform_state().await.expect("place 1");
                let (actor, found) = tx.lock_actor_and(&admin, &session, &target).await.expect("the locks");
                let (_, found) = (actor.expect("an actor"), found.expect("an operator"));
                let to = OperatorChange { disabled, ..as_is(&found) };
                assert!(to.could_leave_no_super_admin(), "neither is a super_admin, so the request takes place 1");
                let methods = tx.sign_in_methods(&target).await.expect("the methods");
                let will = to.against(&found);
                let sessions =
                    if will.ends_sessions() { tx.revoke_sessions(&target, now_ms).await.expect("ended") } else { 0 };
                let token = to.disabled && will.disabled && tx.end_setup_tokens(&target, now_ms).await.expect("ended");
                let changed = tx.change_operator(&target, &to, now_ms).await.expect("changed").expect("an operator");
                assert_eq!(changed, will);
                if changed.any() {
                    tx.audit(record("operator.change"));
                }
                tx.commit().await.expect("a commit");
                (changed.names(), sessions, token, methods)
            }
        };

        let (names, sessions, token, had) = whole(ada.clone(), true, T0 + 100).await;
        assert_eq!((names, sessions, token), (vec!["disabled"], 2, false));
        assert!(had.usable() && had.password_with_totp() && had.passkeys == 1);
        assert_eq!(count(&mut superuser, &live(&ada)).await, 0);
        for token in [&token_one, &token_two] {
            assert_eq!(platform::session_by_token(&db, token).await.expect("the lookup"), None);
        }
        let (names, sessions, token, _) = whole(bea.clone(), true, T0 + 100).await;
        assert_eq!((names, sessions, token), (vec!["disabled"], 0, true));
        let mut tx = PlatformTx::begin_read(&db).await.expect("a transaction");
        let found = tx.setup_token(&setup).await.expect("the lookup").expect("a token");
        assert!(found.replaced && found.operator_disabled);
        assert_eq!(found.refusal(T0 + 101), Some(SetupRefusal::Replaced));
        assert_eq!(tx.outstanding_setup_token(&bea).await.expect("the lookup"), None);
        let shown = tx.listed_operator(&ada).await.expect("the lookup").expect("an operator");
        assert!(shown.operator.disabled && shown.password_totp && shown.passkeys == 1);
        drop(tx);
        // A second disabling alters nothing and ends nothing.
        let (names, sessions, token, _) = whole(bea.clone(), true, T0 + 150).await;
        assert_eq!((names, sessions, token), (Vec::<&str>::new(), 0, false));

        // Enabling them again. Ada's methods are the ones she had, and her sessions stay ended: she signs
        // in again. Bea's token stays replaced: disabling ended it for good, and she has none outstanding.
        let (names, sessions, token, again) = whole(ada.clone(), false, T0 + 200).await;
        assert_eq!((names, sessions, token), (vec!["disabled"], 0, false));
        assert_eq!(again, had);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&ada).await.expect("the lock").expect("an operator");
        assert_eq!(tx.sign_in_methods(&ada).await.expect("the methods"), had);
        assert_eq!(tx.passkeys(&ada).await.expect("the list").len(), 1);
        drop(tx);
        assert_eq!(count(&mut superuser, &live(&ada)).await, 0);
        for token in [&token_one, &token_two] {
            assert_eq!(platform::session_by_token(&db, token).await.expect("the lookup"), None);
        }
        let (found, hash) =
            platform::operator_for_sign_in(&db, "ada@example.test").await.expect("the lookup").expect("an operator");
        assert!(!found.disabled && hash.is_some());
        let (names, sessions, token, _) = whole(bea.clone(), false, T0 + 200).await;
        assert_eq!((names, sessions, token), (vec!["disabled"], 0, false));
        let mut tx = PlatformTx::begin_read(&db).await.expect("a transaction");
        let found = tx.setup_token(&setup).await.expect("the lookup").expect("a token");
        assert!(found.replaced && !found.operator_disabled);
        assert_eq!(found.refusal(T0 + 201), Some(SetupRefusal::Replaced), "enabling brings no token back");
        assert_eq!(tx.outstanding_setup_token(&bea).await.expect("the lookup"), None);
        let shown = tx.listed_operator(&bea).await.expect("the lookup").expect("an operator");
        assert_eq!(
            (shown.operator.disabled, shown.password_totp, shown.passkeys, shown.setup_expires_ms),
            (false, false, 0, None)
        );
        drop(tx);
        let entries = "SELECT count(*) FROM app.platform_audit_events WHERE action = 'operator.change'";
        // One entry for each change that altered something, and none for the one that altered nothing.
        assert_eq!(count(&mut superuser, entries).await, 4);
        db.close().await;
        database.destroy().await;
    });
}

/// What a walk of one whole change found: the members it altered, the sessions it ended and whether it
/// ended a setup token.
type Walked = (Vec<&'static str>, u64, bool);

/// One whole change to an operator, as a request makes it, in MT-95's order: place 1 where the request
/// calls for it, both operators' rows and the actor's session, the count that place 1 guards, the target's
/// sessions, their setup token, the row with the address last, and the head.
async fn walk(db: &Db, target: &Id, to: &OperatorChange, now_ms: u64) -> Result<Walked, crate::Error> {
    let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
    let mut tx = PlatformTx::begin(db).await?;
    if to.could_leave_no_super_admin() {
        tx.lock_platform_state().await?;
    }
    let (actor, found) = tx.lock_actor_and(&admin, &session, target).await?;
    let (_, found) = (actor.expect("an actor"), found.expect("an operator"));
    if to.could_leave_no_super_admin() {
        tx.usable_super_admins_besides(target).await?;
    }
    let will = to.against(&found);
    let sessions = if will.ends_sessions() { tx.revoke_sessions(target, now_ms).await? } else { 0 };
    let token = to.disabled && will.disabled && tx.end_setup_tokens(target, now_ms).await?;
    let changed = tx.change_operator(target, to, now_ms).await?.expect("an operator");
    assert_eq!(changed, will, "the row read as it did under the caller's lock");
    if changed.any() {
        tx.audit(record("operator.change"));
    }
    tx.lock_audit_chain().await?;
    tx.commit().await?;
    Ok((changed.names(), sessions, token))
}

#[test]
fn mt_95_a_disabling_a_demotion_and_a_change_of_address_are_walked_in_the_lists_order() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let refused = |error: crate::Error| assert_eq!(error.kind(), ErrorKind::LockOrder, "{error}");
        // The one who is changed, with an identifier below the actor's and with one above it: the two
        // operators' rows are then taken in either order of actor and target.
        let (lower, higher) = (id(LOWEST), new_id(1));
        assert!(lower < admin && admin < higher);
        let entries = "SELECT count(*) FROM app.platform_audit_events WHERE action = 'operator.change'";
        for (n, target, name) in [(100_u32, &lower, "lower"), (200, &higher, "higher")] {
            create(&db, target, &format!("{name}@example.test"), true).await;
            make_session(&db, n, target).await;
            issue(&db, n + 1, target, [u8::try_from(n).expect("a small number"); 32], T0).await;
            let live =
                format!("SELECT count(*) FROM app.sessions WHERE operator_id = '{target}' AND revoked_at IS NULL");
            let outstanding = format!(
                "SELECT count(*) FROM app.operator_setup_tokens
                 WHERE operator_id = '{target}' AND spent_at IS NULL AND replaced_at IS NULL"
            );
            let written = count(&mut superuser, entries).await;
            let first = row(&db, target).await;

            // A change of the address alone. The request keeps a `super_admin` enabled, so it takes no
            // place 1; it ends no session and no token.
            let moved = OperatorChange { email: format!("{name}@other.test"), ..as_is(&first) };
            assert!(!moved.could_leave_no_super_admin());
            let walked = walk(&db, target, &moved, T0 + 1).await.expect("in order");
            assert_eq!(walked, (vec!["email"], 0, false));
            assert_eq!(count(&mut superuser, &live).await, 1);
            assert_eq!(count(&mut superuser, &outstanding).await, 1);

            // A demotion, under place 1: every session of theirs ends, and the setup token does not.
            let demoted = OperatorChange { is_super_admin: false, ..moved.clone() };
            assert!(demoted.could_leave_no_super_admin());
            let walked = walk(&db, target, &demoted, T0 + 2).await.expect("in order");
            assert_eq!(walked, (vec!["is_super_admin"], 1, false));
            assert_eq!(count(&mut superuser, &live).await, 0);
            assert_eq!(count(&mut superuser, &outstanding).await, 1);

            // A disabling that changes the address and the name as well: place 1, the session they have
            // made since, the setup token, the row, the address last.
            make_session(&db, n + 2, target).await;
            let disabled = OperatorChange {
                email: format!("{name}@third.test"),
                display_name: "Gone".to_owned(),
                disabled: true,
                ..demoted.clone()
            };
            let walked = walk(&db, target, &disabled, T0 + 3).await.expect("in order");
            assert_eq!(walked, (vec!["email", "display_name", "disabled"], 1, true));
            assert_eq!(count(&mut superuser, &live).await, 0);
            assert_eq!(count(&mut superuser, &outstanding).await, 0);
            assert_eq!(as_is(&row(&db, target).await), disabled);
            // Each wrote one entry. The same request again alters nothing; it still takes place 1, which
            // is decided from what it says.
            assert_eq!(count(&mut superuser, entries).await, written + 3);
            let walked = walk(&db, target, &disabled, T0 + 4).await.expect("in order");
            assert_eq!(walked, (Vec::<&str>::new(), 0, false));

            // Each step asked for out of its place is refused before it is sent, and nothing is kept.
            let enabled = OperatorChange { disabled: false, ..disabled.clone() };
            // Place 1 after the operators' rows.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_actor_and(&admin, &session, target).await.expect("the locks");
            refused(tx.lock_platform_state().await.expect_err("place 1 after place 2"));
            drop(tx);
            // The other operator's row after the actor's session, and a change without that row.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            assert!(tx.lock_actor(&admin, &session).await.expect("the locks").is_some());
            refused(tx.lock_operator(target).await.expect_err("an operator's row after a session's"));
            refused(tx.change_operator(target, &enabled, T0 + 5).await.expect_err("the row is not held"));
            refused(tx.revoke_sessions(target, T0 + 5).await.expect_err("sessions without their operator's row"));
            refused(tx.end_setup_tokens(target, T0 + 5).await.expect_err("a token without its operator's row"));
            drop(tx);
            // The two operators' rows in descending order.
            let (below, above) = if *target < admin { (target, &admin) } else { (&admin, target) };
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_operator(above).await.expect("the lock").expect("an operator");
            refused(tx.lock_operator(below).await.expect_err("a lower operator's row after a higher one's"));
            drop(tx);
            // The sessions after the setup token.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_actor_and(&admin, &session, target).await.expect("the locks");
            tx.end_setup_tokens(target, T0 + 5).await.expect("place 4");
            refused(tx.revoke_sessions(target, T0 + 5).await.expect_err("place 3 after place 4"));
            drop(tx);
            // The sessions and the setup token after the row and its address.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_actor_and(&admin, &session, target).await.expect("the locks");
            tx.change_operator(target, &enabled, T0 + 5).await.expect("changed").expect("an operator");
            refused(tx.revoke_sessions(target, T0 + 5).await.expect_err("place 3 after the address"));
            refused(tx.end_setup_tokens(target, T0 + 5).await.expect_err("place 4 after the address"));
            refused(tx.lock_platform_state().await.expect_err("place 1 after the address"));
            drop(tx);
            // The row and its address after the head.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_actor_and(&admin, &session, target).await.expect("the locks");
            tx.lock_audit_chain().await.expect("the head");
            refused(tx.change_operator(target, &enabled, T0 + 5).await.expect_err("an address after the head"));
            refused(tx.revoke_sessions(target, T0 + 5).await.expect_err("place 3 after the head"));
            drop(tx);
            assert_eq!(as_is(&row(&db, target).await), disabled, "no step out of its place changed anything");
            assert_eq!(count(&mut superuser, entries).await, written + 3);
        }
        db.close().await;
        database.destroy().await;
    });
}

/// Every operator, page by page of `limit`, with how many pages that took.
async fn every_page(db: &Db, limit: u32) -> (Vec<ListedOperator>, usize) {
    let (mut all, mut pages, mut after): (Vec<ListedOperator>, usize, Option<Id>) = (Vec::new(), 0, None);
    loop {
        let mut tx = PlatformTx::begin_read(db).await.expect("a transaction");
        let page = tx.operators_page(after.as_ref(), limit).await.expect("a page");
        pages += 1;
        let full = page.len() == limit.min(OPERATORS_PAGE) as usize;
        after = page.last().map(|last| last.operator.id.clone());
        all.extend(page);
        if !full {
            return (all, pages);
        }
        assert!(pages < 1_000, "the pages never ended");
    }
}

#[test]
fn oa_24_a_page_of_operators_shows_their_methods_and_their_outstanding_token_and_no_secret() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(5).await;
        let operator = |n: u32| new_id(n);
        // Beside the fixtures' three: one for each thing a row can say.
        for (n, email, is_super_admin) in [
            (1_u32, "b.passkeys@example.test", false),
            (2, "c.password@example.test", true),
            (3, "d.unconfirmed@example.test", false),
            (4, "e.token@example.test", false),
            (5, "f.spent@example.test", false),
            (6, "g.disabled@example.test", true),
        ] {
            create(&db, &operator(n), email, is_super_admin).await;
        }
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&operator(1)).await.expect("the lock").expect("an operator");
        tx.store_passkey(&passkey(11, &operator(1), 0x11), 10).await.expect("stored");
        tx.store_passkey(&passkey(12, &operator(1), 0x12), 10).await.expect("stored");
        tx.commit().await.expect("a commit");
        give_password(&db, &operator(2), true).await;
        give_password(&db, &operator(3), false).await;
        // A token that is outstanding; and two that are not, one replaced and then one spent.
        issue(&db, 40, &operator(4), [0x40; 32], T0 + 7).await;
        issue(&db, 50, &operator(5), [0x50; 32], T0).await;
        issue(&db, 51, &operator(5), [0x51; 32], T0 + 1).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&operator(5)).await.expect("the lock").expect("an operator");
        let token = tx.lock_setup_token(&[0x51; 32], &operator(5)).await.expect("the lock").expect("a token");
        assert!(tx.spend_setup_token(&token, T0 + 2).await.expect("spent"));
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&operator(6)).await.expect("the lock").expect("an operator");
        tx.change_operator(&operator(6), &OperatorChange { disabled: true, ..as_is(&found) }, T0)
            .await
            .expect("disabled");
        tx.commit().await.expect("a commit");

        // One page holds them all, in the order of address and then identifier, as the database sorts.
        let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
        let page = reader.operators_page(None, OPERATORS_PAGE).await.expect("a page");
        let order = texts(&mut superuser, "SELECT email FROM app.operators ORDER BY email, id").await;
        assert_eq!(page.iter().map(|listed| listed.operator.email.clone()).collect::<Vec<_>>(), order);
        assert_eq!(page.len(), 9);
        let shown = |email: &str| {
            let listed = page.iter().find(|listed| listed.operator.email == email).expect("listed");
            let operator = &listed.operator;
            (operator.is_super_admin, operator.disabled, listed.password_totp, listed.passkeys, listed.setup_expires_ms)
        };
        assert_eq!(shown("admin@example.test"), (true, false, false, 0, None));
        assert_eq!(shown("tech1@example.test"), (false, false, false, 0, None));
        assert_eq!(shown("b.passkeys@example.test"), (false, false, false, 2, None));
        assert_eq!(shown("c.password@example.test"), (true, false, true, 0, None));
        // A seed nobody confirmed is no method (OA-1).
        assert_eq!(shown("d.unconfirmed@example.test"), (false, false, false, 0, None));
        // An outstanding token is shown with its expiry, whatever the time is: whether it has expired is
        // the reader's to judge, with a clock. One that was replaced or spent is not shown.
        assert_eq!(shown("e.token@example.test"), (false, false, false, 0, Some(T0 + 7 + 3_600_000)));
        assert_eq!(shown("f.spent@example.test"), (false, false, false, 0, None));
        assert_eq!(shown("g.disabled@example.test"), (true, true, false, 0, None));
        // The operator's own members are the row's.
        let listed = page.iter().find(|listed| listed.operator.id == operator(1)).expect("listed");
        assert_eq!(listed.operator, row(&db, &operator(1)).await);

        // One operator by identifier is the page's row, and nobody is nothing.
        for listed in &page {
            assert_eq!(reader.listed_operator(&listed.operator.id).await.expect("a read").as_ref(), Some(listed));
        }
        assert_eq!(reader.listed_operator(&new_id(77)).await.expect("a read"), None);

        // After a cursor: each page starts after the operator the last one ended with, every operator is
        // shown once, the last page is short, and nothing follows it.
        for limit in [1_u32, 2, 4, 8, 9, 10] {
            let (all, pages) = every_page(&db, limit).await;
            assert_eq!(all, page, "pages of {limit}");
            assert_eq!(pages, 9 / limit as usize + 1, "pages of {limit}");
        }
        let last = page.last().map(|listed| listed.operator.id.clone());
        assert_eq!(reader.operators_page(last.as_ref(), 10).await.expect("a page"), Vec::new());
        assert_eq!(reader.operators_page(Some(&page[3].operator.id), 3).await.expect("a page"), page[4..7]);
        // A page of none, and a cursor that names nobody.
        assert_eq!(reader.operators_page(None, 0).await.expect("a page"), Vec::new());
        assert_eq!(reader.operators_page(Some(&new_id(77)), 10).await.expect("a page"), Vec::new());

        // No secret is read. The statement names no column that holds one, and what it returned holds no
        // hash, no seed, no credential id and no key.
        for column in ["password_hash", "seed_sealed", "credential_id", "public_key", "token_sha256", "sign_count"] {
            assert!(!platform::PAGE_OF_OPERATORS.contains(column), "the page reads {column}");
        }
        let printed = format!("{page:?}");
        assert!(!printed.contains("argon2") && !printed.contains("Sealed") && !printed.contains("credential"));

        // A reading transaction sees one moment. A change that commits while it is open is not in what it
        // reads next, and did not wait for it: a read takes no lock.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.lock_operator(&operator(1)).await.expect("the lock").expect("an operator");
        let to = OperatorChange { email: "zzz.moved@example.test".to_owned(), disabled: true, ..as_is(&found) };
        tx.change_operator(&operator(1), &to, T0 + 9).await.expect("changed");
        // Not committed yet: a new reader does not wait for the row that is held, and sees it as it was.
        let mut early = PlatformTx::begin_read(&db).await.expect("a transaction");
        assert_eq!(early.operators_page(None, OPERATORS_PAGE).await.expect("a page"), page);
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        drop(early);
        tx.commit().await.expect("a commit while two readers are open");
        create(&db, &operator(7), "aaa.newcomer@example.test", false).await;
        assert_eq!(reader.operators_page(None, OPERATORS_PAGE).await.expect("a page"), page);
        assert_eq!(reader.listed_operator(&operator(7)).await.expect("a read"), None);
        drop(reader);
        let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
        let now = reader.operators_page(None, OPERATORS_PAGE).await.expect("a page");
        assert_eq!(now.len(), 10);
        assert_eq!(now.first().map(|listed| listed.operator.email.as_str()), Some("aaa.newcomer@example.test"));
        let moved = now.last().expect("an operator");
        assert_eq!(
            (moved.operator.email.as_str(), moved.operator.disabled, moved.passkeys),
            ("zzz.moved@example.test", true, 2)
        );
        // A cursor is the operator, where they stand now: after the one who moved to the end, nothing.
        assert_eq!(reader.operators_page(Some(&operator(1)), 10).await.expect("a page"), Vec::new());
        drop(reader);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_24_a_page_of_1000_operators_is_read_from_the_address_index_at_its_cursor() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        // A thousand operators beside the fixtures' three. Half have a password and most of those a
        // confirmed seed; three in eight have two passkeys; every one has a spent setup token, and a
        // quarter have a replaced one and an outstanding one as well.
        must(
            &mut superuser,
            "INSERT INTO app.operators (id, email, display_name, is_super_admin, disabled_at, created_at)
                 SELECT ('00000000-0000-4000-9000-' || lpad(to_hex(n), 12, '0'))::uuid,
                        'op' || lpad(n::text, 4, '0') || '@example.test', 'Operator ' || n, n % 50 = 0,
                        CASE WHEN n % 17 = 0 THEN now() END, now()
                 FROM generate_series(1, 1000) AS n;
             INSERT INTO app.operator_passwords (operator_id, password_hash, changed_at)
                 SELECT id, '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('a', 22) || '$' || repeat('b', 43), now()
                 FROM app.operators WHERE right(id::text, 1) IN ('0', '1', '2', '3', '4', '5', '6', '7')
                                      AND id::text LIKE '00000000-0000-4000-9000-%';
             INSERT INTO app.operator_totp (operator_id, seed_sealed, seed_key_version, confirmed_at, created_at)
                 SELECT operator_id, decode(repeat('5a', 60), 'hex'), 1,
                        CASE WHEN right(operator_id::text, 1) <> '7' THEN now() END, now()
                 FROM app.operator_passwords;
             INSERT INTO app.operator_passkeys
                     (id, operator_id, credential_id, public_key, sign_count, label, created_at, backup_eligible,
                      backup_state)
                 SELECT gen_random_uuid(), o.id, sha256((o.id::text || k)::bytea), decode(repeat('a5', 77), 'hex'),
                        0, 'key ' || k, now(), false, false
                 FROM app.operators AS o, generate_series(1, 2) AS k
                 WHERE right(o.id::text, 1) IN ('6', '7', '8', '9', 'a', 'b')
                   AND o.id::text LIKE '00000000-0000-4000-9000-%';
             INSERT INTO app.operator_setup_tokens
                     (id, operator_id, token_sha256, issued_at, expires_at, spent_at, replaced_at)
                 SELECT gen_random_uuid(), o.id, sha256((o.id::text || 't' || k)::bytea), now(),
                        now() + interval '1 hour', CASE WHEN k = 1 THEN now() END, CASE WHEN k = 2 THEN now() END
                 FROM app.operators AS o, generate_series(1, 3) AS k
                 WHERE o.id::text LIKE '00000000-0000-4000-9000-%'
                   AND (right(o.id::text, 1) IN ('c', 'd', 'e', 'f') OR k = 1);
             ANALYZE app.operators; ANALYZE app.operator_passwords; ANALYZE app.operator_totp;
             ANALYZE app.operator_passkeys; ANALYZE app.operator_setup_tokens;",
        )
        .await;
        let db = database.connect(2).await;

        // Every operator is shown once, a hundred at a time and never more, in the database's own order.
        let mut reader = PlatformTx::begin_read(&db).await.expect("a transaction");
        assert_eq!(reader.operators_page(None, 500).await.expect("a page").len(), OPERATORS_PAGE as usize);
        drop(reader);
        let (all, pages) = every_page(&db, OPERATORS_PAGE).await;
        let order = texts(&mut superuser, "SELECT email FROM app.operators ORDER BY email, id").await;
        assert_eq!(all.iter().map(|listed| listed.operator.email.clone()).collect::<Vec<_>>(), order);
        assert_eq!((all.len(), pages), (1_003, 11));
        // What the rows say adds up to what was seeded.
        let number = |count: usize| i64::try_from(count).expect("a small number");
        let with_method = count(
            &mut superuser,
            "SELECT count(*) FROM app.operator_passwords AS p JOIN app.operator_totp AS t USING (operator_id)
             WHERE t.confirmed_at IS NOT NULL",
        )
        .await;
        assert_eq!(number(all.iter().filter(|listed| listed.password_totp).count()), with_method);
        let passkeys = count(&mut superuser, "SELECT count(*) FROM app.operator_passkeys").await;
        assert_eq!(all.iter().map(|listed| i64::from(listed.passkeys)).sum::<i64>(), passkeys);
        let outstanding = count(
            &mut superuser,
            "SELECT count(*) FROM app.operator_setup_tokens WHERE spent_at IS NULL AND replaced_at IS NULL",
        )
        .await;
        assert_eq!(number(all.iter().filter(|listed| listed.setup_expires_ms.is_some()).count()), outstanding);
        assert!(with_method > 300 && passkeys > 500 && outstanding > 200, "the fixture has rows of each kind");

        // The plan of the statement that runs, as the web role, from the start and from the middle. It
        // enters the unique index on the address at the cursor's position and reads the page's hundred
        // operators from it: none that it discards, no sort, and the table never from end to end. The
        // passkeys and the outstanding token are found through their own indexes, once for each operator.
        let mut web = web(&database).await;
        let explain =
            format!("EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF, BUFFERS) {}", platform::PAGE_OF_OPERATORS);
        let middle = convert::uuid(&all[500].operator.id).expect("an identifier");
        for (what, after) in [("the first page", None), ("a page from the middle", Some(middle))] {
            let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(explain.clone()))
                .bind(after)
                .bind(i64::from(OPERATORS_PAGE))
                .fetch_all(&mut web)
                .await
                .expect("a plan")
                .iter()
                .map(|row| row.get::<String, _>(0))
                .collect();
            let plan = plan.join("\n");
            println!("{what}:\n{plan}\n");
            let scan = plan
                .lines()
                .find(|line| line.contains("Index Scan using operators_email_key on operators o"))
                .unwrap_or_else(|| panic!("{what} does not read the address's index:\n{plan}"));
            let rows = scan.split("actual rows=").nth(1).and_then(|rest| rest.split([' ', ')']).next());
            assert_eq!(
                rows.and_then(|rows| rows.parse::<f64>().ok()),
                Some(100.0),
                "{what} reads its page and no more:\n{plan}"
            );
            assert!(plan.contains("Index Cond: (email > "), "{what} does not start at its cursor:\n{plan}");
            assert!(!plan.contains("Seq Scan on operators "), "{what} reads the operators from end to end:\n{plan}");
            assert!(!plan.contains("Sort"), "{what} sorts:\n{plan}");
            assert!(plan.contains("operator_passkeys_operator"), "{what} counts passkeys with no index:\n{plan}");
            let by_index = ["operator_setup_tokens_one_live", "operator_setup_tokens_operator"];
            assert!(by_index.iter().any(|index| plan.contains(index)), "{what} finds a token with no index:\n{plan}");
            for table in ["operator_passkeys", "operator_setup_tokens"] {
                assert!(!plan.contains(&format!("Seq Scan on {table}")), "{what} reads {table} whole:\n{plan}");
            }
        }
        db.close().await;
        database.destroy().await;
    });
}
