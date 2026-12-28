//! The platform's rows: operators, their credentials, sessions and tenant roles (MT-10, MT-37, MT-87, TM-34).

use std::collections::BTreeMap;

use ownrmm_proto::audit::{AuditActor, AuditChain};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, text, two_tenants};
use crate::credentials::{PasswordHash, PasswordParams, SealedPlace, SealingKeys, TotpSeed};
use crate::platform::{self, HostRecovery, HostToken, IssuedSetup, NewOperator, NewSession, PlatformTx, SignInMethods};
use crate::testing::{TestDatabase, run, waiting_for_a_lock};
use crate::{AuditRecord, ErrorKind, Role, TenantScope, maintenance};

const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

fn keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "5a".repeat(32))).expect("keys")
}

fn operator(n: u32, email: &str, is_super_admin: bool) -> NewOperator {
    NewOperator {
        id: new_id(n),
        email: email.to_owned(),
        display_name: format!("Operator {n}"),
        is_super_admin,
        created_ms: T0,
    }
}

fn record(action: &str, by: &Id, at: u64) -> AuditRecord {
    AuditRecord {
        time_ms: at,
        actor: AuditActor::Operator(by.clone()),
        action: action.to_owned(),
        target: Some(("operator".to_owned(), Some(by.clone()))),
        detail: BTreeMap::from([("method".to_owned(), Value::Str("password".to_owned()))]),
    }
}

#[test]
fn tm_22_the_first_operator_is_created_once_and_a_fresh_database_has_none() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let db = database.connect(4).await;
        let mut admin = database.connect_as_superuser(true).await;
        // A migrated database holds no operator, no credential and no session: there is no default account.
        for table in ["operators", "operator_passwords", "operator_totp", "operator_passkeys", "sessions"] {
            assert_eq!(count(&mut admin, &format!("SELECT count(*) FROM app.{table}")).await, 0, "{table}");
        }

        // Two bootstraps at once: each locks the platform's row first, so exactly one creates its operator.
        let attempt = |n: u32| {
            let db = db.clone();
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let created = tx
                    .create_first_operator(&operator(n, &format!("first{n}@example.test"), true))
                    .await
                    .expect("the attempt");
                tx.commit().await.expect("a commit");
                created
            }
        };
        let (one, two) = (tokio::spawn(attempt(1)), tokio::spawn(attempt(2)));
        let (one, two) = (one.await.expect("an attempt"), two.await.expect("an attempt"));
        assert_eq!(u8::from(one) + u8::from(two), 1, "exactly one bootstrap creates an operator");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operators WHERE is_super_admin").await, 1);

        // And never again, whoever asks.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(!tx.create_first_operator(&operator(3, "third@example.test", true)).await.expect("the attempt"));
        tx.commit().await.expect("a commit");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operators").await, 1);

        // An address is taken once, and the table refuses one that is not in lower case.
        let taken = text(&mut admin, "SELECT email FROM app.operators").await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let error = tx.create_operator(&operator(4, &taken, false)).await.expect_err("the address is taken");
        assert_eq!((error.kind(), error.constraint()), (ErrorKind::Unique, Some("operators_email_key")));
        drop(tx);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let error = tx.create_operator(&operator(5, "Upper@example.test", false)).await.expect_err("not lower case");
        assert_eq!((error.kind(), error.constraint()), (ErrorKind::Check, Some("operators_email_form")));
        drop(tx);
        database.destroy().await;
    });
}

#[test]
fn tm_34_a_password_and_a_seed_are_stored_only_as_a_hash_and_a_sealed_value() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let who = id(ADMIN);
        let password = b"correct horse battery staple";
        let seed = TotpSeed::new(*b"12345678901234567890");
        let sealed = keys().seal(SealedPlace::OperatorTotpSeed, &who, [4; 24], seed.bytes()).expect("sealed");

        // Before any credential is set, a sign-in finds the operator and no hash.
        let (found, hash) =
            platform::operator_for_sign_in(&db, "admin@example.test").await.expect("the lookup").expect("an operator");
        assert_eq!((found.id.clone(), found.is_super_admin, found.disabled, hash), (who.clone(), true, false, None));
        assert_eq!(platform::operator_for_sign_in(&db, "nobody@example.test").await.expect("the lookup"), None);

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.set_password(&who, &PasswordHash::create(password, [3; 16], QUICK).expect("a hash"), T0).await.expect("set");
        tx.set_totp(&who, &sealed, false, T0).await.expect("set");
        assert_eq!(
            tx.lock_totp(&who).await.expect("the row").map(|row| (row.confirmed, row.last_step)),
            Some((false, None))
        );
        tx.commit().await.expect("a commit");

        // What the columns hold: an Argon2id PHC string, and bytes that are not the seed.
        let stored = text(&mut admin, "SELECT password_hash FROM app.operator_passwords").await;
        assert!(stored.starts_with("$argon2id$v=19$m=64,t=1,p=1$"), "{stored}");
        assert!(!stored.contains("correct horse"));
        let seed_hex = ownrmm_proto::encoding::hex_encode(seed.bytes());
        let stored_seed = text(&mut admin, "SELECT encode(seed_sealed, 'hex') FROM app.operator_totp").await;
        assert_eq!(stored_seed.len(), 2 * (24 + 20 + 16));
        assert!(!stored_seed.contains(&seed_hex));
        assert_eq!(count(&mut admin, "SELECT seed_key_version::bigint FROM app.operator_totp").await, 1);

        // Read back, the hash matches its password and the seed opens for its own row alone.
        let (_, hash) =
            platform::operator_for_sign_in(&db, "admin@example.test").await.expect("the lookup").expect("found");
        let hash = hash.expect("a hash");
        assert!(hash.verify(password) && !hash.verify(b"correct horse battery stapl3"));
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let row = tx.lock_totp(&who).await.expect("the row").expect("a row");
        let opened = keys().open(SealedPlace::OperatorTotpSeed, &who, &row.seed).expect("opens");
        assert_eq!(TotpSeed::from_opened(&opened).expect("a seed"), seed);
        assert!(keys().open(SealedPlace::OperatorTotpSeed, &id(&fixture_id(1, 0x40)), &row.seed).is_err());

        // An accepted code's step is remembered, and confirms the seed.
        tx.record_totp_step(&who, 59_000_000, T0 + 1).await.expect("recorded");
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let row = tx.lock_totp(&who).await.expect("the row").expect("a row");
        assert_eq!((row.confirmed, row.last_step), (true, Some(59_000_000)));
        // A seed is replaced under the operator's row, which comes before the seed's: asked for now, it is
        // refused, and nothing was sent (MT-95).
        assert_eq!(
            tx.set_totp(&who, &sealed, false, T0 + 2).await.expect_err("out of order").kind(),
            ErrorKind::LockOrder
        );
        drop(tx);
        // A new seed forgets the old one's step and is unconfirmed until a code proves it.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.set_totp(&who, &sealed, false, T0 + 2).await.expect("set");
        let row = tx.lock_totp(&who).await.expect("the row").expect("a row");
        assert_eq!((row.confirmed, row.last_step), (false, None));
        drop(tx);

        // A password set again replaces the first; there is one row for an operator.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.set_password(&who, &PasswordHash::create(b"another password", [5; 16], QUICK).expect("a hash"), T0 + 3)
            .await
            .expect("set");
        tx.commit().await.expect("a commit");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operator_passwords").await, 1);
        let (_, hash) =
            platform::operator_for_sign_in(&db, "admin@example.test").await.expect("the lookup").expect("found");
        assert!(hash.expect("a hash").verify(b"another password"));

        // A stored hash that is not one is an error, never a match.
        must(&mut admin, "ALTER TABLE app.operator_passwords DROP CONSTRAINT operator_passwords_hash_form").await;
        must(&mut admin, "UPDATE app.operator_passwords SET password_hash = 'another password'").await;
        let error = platform::operator_for_sign_in(&db, "admin@example.test").await.expect_err("not a hash");
        assert_eq!(error.kind(), ErrorKind::Invalid);
        database.destroy().await;
    });
}

#[test]
fn mt_37_a_session_is_found_by_its_tokens_hash_until_it_is_revoked_or_its_operator_disabled() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let who = id(ADMIN);
        let session = |n: u32, token: u8, step_up_ms: Option<u64>| NewSession {
            id: new_id(n),
            operator: who.clone(),
            token_sha256: [token; 32],
            created_ms: T0,
            expires_ms: T0 + 43_200_000,
            step_up_ms,
        };

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_session(&session(1, 0x11, Some(T0))).await.expect("created");
        tx.create_session(&session(2, 0x22, None)).await.expect("created");
        tx.create_session(&session(3, 0x33, None)).await.expect("created");
        tx.commit().await.expect("a commit");

        let found = platform::session_by_token(&db, &[0x11; 32]).await.expect("the lookup").expect("a session");
        assert_eq!(found.id, new_id(1));
        assert_eq!((found.operator.id.clone(), found.operator.email.as_str()), (who.clone(), "admin@example.test"));
        assert_eq!((found.created_ms, found.expires_ms), (T0, T0 + 43_200_000));
        assert_eq!((found.last_seen_ms, found.step_up_ms), (Some(T0), Some(T0)));
        assert_eq!(platform::session_by_token(&db, &[0x99; 32]).await.expect("the lookup"), None);
        // Only the hash is stored, exactly 32 bytes of it.
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.sessions WHERE octet_length(token_sha256) = 32").await,
            4
        );

        // A renewal locks the session's row, and is refused without that lock (MT-95).
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let error = tx.renew_session(&new_id(1), T0 + 60_000).await.expect_err("the row is not locked");
        assert_eq!(error.kind(), ErrorKind::LockOrder);
        let locked = tx.lock_session(&new_id(1)).await.expect("the lock").expect("a session");
        assert_eq!((locked.created_ms, locked.expires_ms, locked.last_seen_ms), (T0, T0 + 43_200_000, Some(T0)));
        tx.renew_session(&new_id(1), T0 + 60_000).await.expect("renewed");
        assert_eq!(tx.lock_session(&new_id(77)).await.expect("the lock"), None);
        tx.commit().await.expect("a commit");
        let found = platform::session_by_token(&db, &[0x11; 32]).await.expect("the lookup").expect("a session");
        assert_eq!(found.last_seen_ms, Some(T0 + 60_000));

        // A proof of a second factor belongs to one session's row and to no other.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.mark_step_up(&new_id(2), T0 + 5).await.expect("marked"));
        assert!(!tx.mark_step_up(&new_id(77), T0 + 5).await.expect("no such session"));
        tx.commit().await.expect("a commit");
        let step_up = |token: u8| {
            let db = db.clone();
            async move {
                platform::session_by_token(&db, &[token; 32]).await.expect("the lookup").expect("a session").step_up_ms
            }
        };
        assert_eq!((step_up(0x11).await, step_up(0x22).await, step_up(0x33).await), (Some(T0), Some(T0 + 5), None));

        // Revoked: gone at once, and revoking twice changes nothing.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.revoke_session(&new_id(3), T0 + 9).await.expect("revoked"));
        assert!(!tx.revoke_session(&new_id(3), T0 + 10).await.expect("already revoked"));
        assert!(!tx.mark_step_up(&new_id(3), T0 + 11).await.expect("a revoked session proves nothing"));
        tx.commit().await.expect("a commit");
        assert_eq!(platform::session_by_token(&db, &[0x33; 32]).await.expect("the lookup"), None);

        // Every session but one: what a change of password does.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.revoke_other_sessions(&who, &new_id(2), T0 + 12).await.expect("revoked"), 2);
        tx.commit().await.expect("a commit");
        assert_eq!(platform::session_by_token(&db, &[0x11; 32]).await.expect("the lookup"), None);
        assert!(platform::session_by_token(&db, &[0x22; 32]).await.expect("the lookup").is_some());

        // A disabled operator has no session and opens no tenant, from the next lookup on.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.disable_operator(&who, T0 + 13).await.expect("disabled"));
        assert!(!tx.disable_operator(&who, T0 + 14).await.expect("already disabled"));
        assert_eq!(tx.operator(&who).await.expect("the row").map(|operator| operator.disabled), Some(true));
        tx.commit().await.expect("a commit");
        assert_eq!(platform::session_by_token(&db, &[0x22; 32]).await.expect("the lookup"), None);
        let (found, _) =
            platform::operator_for_sign_in(&db, "admin@example.test").await.expect("the lookup").expect("found");
        assert!(found.disabled);
        assert_eq!(TenantScope::for_operator(&db, &who, &id(&fixture_id(1, 1))).await.expect("the lookup"), None);
        database.destroy().await;
    });
}

#[test]
fn mt_45_a_platform_transaction_appends_to_the_platforms_chain_or_keeps_nothing() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let who = id(ADMIN);

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.create_session(&NewSession {
            id: new_id(1),
            operator: who.clone(),
            token_sha256: [0x11; 32],
            created_ms: T0,
            expires_ms: T0 + 1000,
            step_up_ms: None,
        })
        .await
        .expect("created");
        tx.audit(record("operator.sign_in", &who, T0));
        tx.audit(record("operator.step_up", &who, T0 + 1));
        tx.commit().await.expect("a commit");

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let entries = tx.audit_entries(0, 500).await.expect("the entries");
        assert_eq!(
            entries.iter().map(|stored| (stored.entry.seq, stored.entry.action.as_str())).collect::<Vec<_>>(),
            [(1, "operator.sign_in"), (2, "operator.step_up")]
        );
        assert_eq!(entries[0].entry.chain, AuditChain::Platform);
        assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
        assert_eq!(tx.audit_entries(1, 500).await.expect("the entries").len(), 1);
        assert_eq!(tx.audit_entries(0, 1).await.expect("the entries").len(), 1);
        drop(tx);

        // A transaction that is dropped keeps neither the action nor its record.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.revoke_session(&new_id(1), T0 + 2).await.expect("revoked"));
        tx.audit(record("operator.sign_out", &who, T0 + 2));
        drop(tx);
        assert!(platform::session_by_token(&db, &[0x11; 32]).await.expect("the lookup").is_some());
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.platform_audit_events").await, 2);

        // An entry with no canonical form refuses the whole transaction: the action does not happen (MT-46).
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.revoke_session(&new_id(1), T0 + 3).await.expect("revoked"));
        tx.audit(AuditRecord { action: "Not An Action".to_owned(), ..record("x", &who, T0 + 3) });
        assert_eq!(tx.commit().await.expect_err("no canonical form").kind(), ErrorKind::Audit);
        assert!(platform::session_by_token(&db, &[0x11; 32]).await.expect("the lookup").is_some());

        // The platform's transaction sets no tenant, so it sees no tenant's rows (MT-28).
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.tenants").await, 2);
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("a verifier");
        let platform_chain = reports.iter().find(|report| report.chain == AuditChain::Platform).expect("the chain");
        assert_eq!((platform_chain.entries, platform_chain.problem), (2, None));
        database.destroy().await;
    });
}

#[test]
fn mt_87_a_role_is_given_replaced_and_removed_inside_its_tenant() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let (tenant_1, tenant_2) = (id(&fixture_id(1, 1)), id(&fixture_id(2, 1)));
        let (tech_1, tech_2, by) = (id(&fixture_id(1, 0x40)), id(&fixture_id(2, 0x40)), id(ADMIN));
        let scope = TenantScope::for_operator(&db, &by, &tenant_1).await.expect("the lookup").expect("a scope");

        let mut tx = scope.begin(&db).await.expect("a transaction");
        // An operator is named by address; a disabled one and an unknown one are both nobody.
        assert_eq!(tx.active_operator_by_email("tech2@example.test").await.expect("the lookup"), Some(tech_2.clone()));
        assert_eq!(tx.active_operator_by_email("nobody@example.test").await.expect("the lookup"), None);
        assert_eq!(tx.operator_role(&tech_1).await.expect("the role"), Some(Role::Technician));
        assert_eq!(tx.operator_role(&tech_2).await.expect("the role"), None);

        // Given: tech 2 becomes an auditor of tenant 1, and keeps their own role in tenant 2.
        assert_eq!(tx.set_operator_role(&new_id(1), &tech_2, Role::Auditor, &by, T0).await.expect("given"), None);
        // Replaced: one row for a tenant and an operator, whatever is given twice.
        let held = tx.set_operator_role(&new_id(2), &tech_2, Role::TenantAdmin, &by, T0 + 1).await.expect("replaced");
        assert_eq!(held, Some(Role::Auditor));
        assert_eq!(tx.operator_role(&tech_2).await.expect("the role"), Some(Role::TenantAdmin));
        // `super_admin` is not a tenant's to give.
        let error = tx.set_operator_role(&new_id(3), &tech_2, Role::SuperAdmin, &by, T0).await.expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::Invalid);
        tx.commit().await.expect("a commit");

        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.operator_tenant_roles WHERE operator_id = '{tech_2}'")
            )
            .await,
            2
        );
        let scope_2 = TenantScope::for_operator(&db, &tech_2, &tenant_1).await.expect("the lookup").expect("a role");
        assert_eq!(scope_2.role(), Some(Role::TenantAdmin));
        let own = TenantScope::for_operator(&db, &tech_2, &tenant_2).await.expect("the lookup").expect("a role");
        assert_eq!(own.role(), Some(Role::Technician));

        // Removed: it takes effect at the next lookup, and removing twice changes nothing.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.remove_operator_role(&tech_2).await.expect("removed"), Some(Role::TenantAdmin));
        assert_eq!(tx.remove_operator_role(&tech_2).await.expect("nothing to remove"), None);
        tx.commit().await.expect("a commit");
        assert_eq!(TenantScope::for_operator(&db, &tech_2, &tenant_1).await.expect("the lookup"), None);
        assert!(TenantScope::for_operator(&db, &tech_2, &tenant_2).await.expect("the lookup").is_some());

        // A role is given to an operator who exists.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let error = tx.set_operator_role(&new_id(4), &new_id(99), Role::Auditor, &by, T0).await.expect_err("nobody");
        assert_eq!(error.kind(), ErrorKind::ForeignKey);
        database.destroy().await;
    });
}

/// `MT-72`, `MT-98`: re-granting the same role is a no-op and must not overwrite `granted_by` or `granted_at`
/// without an audit entry, while changing the role updates both.
#[test]
fn mt_72_mt_98_same_role_regrant_preserves_granted_by_and_granted_at() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let tenant_1 = id(&fixture_id(1, 1));
        let admin_a = id(ADMIN);
        let admin_b = id(&fixture_id(1, 0x40));
        let target = id(&fixture_id(2, 0x40));
        let scope = TenantScope::for_operator(&db, &admin_a, &tenant_1).await.expect("lookup").expect("role");

        // Admin A grants Technician at T0.
        let mut tx = scope.begin(&db).await.expect("begin grant 1");
        let prev = tx.set_operator_role(&new_id(101), &target, Role::Technician, &admin_a, T0).await.expect("grant 1");
        assert_eq!(prev, None);
        tx.commit().await.expect("commit grant 1");

        let meta_sql = format!(
            "SELECT role || '|' || granted_by::text || '|' || (extract(epoch from granted_at) * 1000)::bigint::text
             FROM app.operator_tenant_roles
             WHERE tenant_id = '{tenant_1}' AND operator_id = '{target}'"
        );
        assert_eq!(super::text(&mut admin, &meta_sql).await, format!("technician|{admin_a}|{T0}"));

        // Admin B re-grants the identical Technician role at T0 + 60_000 -> must leave granted_by/granted_at intact.
        let mut tx = scope.begin(&db).await.expect("begin regrant");
        let prev = tx
            .set_operator_role(&new_id(102), &target, Role::Technician, &admin_b, T0 + 60_000)
            .await
            .expect("regrant");
        assert_eq!(prev, Some(Role::Technician));
        tx.commit().await.expect("commit regrant");
        assert_eq!(
            super::text(&mut admin, &meta_sql).await,
            format!("technician|{admin_a}|{T0}"),
            "same-role re-grant must not overwrite granted_by or granted_at"
        );

        // Real change control: Admin B promotes target to TenantAdmin at T0 + 120_000 -> updates role and metadata.
        let mut tx = scope.begin(&db).await.expect("begin promote");
        let prev = tx
            .set_operator_role(&new_id(103), &target, Role::TenantAdmin, &admin_b, T0 + 120_000)
            .await
            .expect("promote");
        assert_eq!(prev, Some(Role::Technician));
        tx.commit().await.expect("commit promote");
        assert_eq!(super::text(&mut admin, &meta_sql).await, format!("tenant_admin|{admin_b}|{}", T0 + 120_000));

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_34_a_recovery_from_the_host_needs_no_readable_credential_and_is_dated_after_its_locks() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let who = id(ADMIN);
        let seed = TotpSeed::new(*b"12345678901234567890");
        let sealed = keys().seal(SealedPlace::OperatorTotpSeed, &who, [4; 24], seed.bytes()).expect("sealed");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.set_password(&who, &PasswordHash::create(b"a lost password", [3; 16], QUICK).expect("a hash"), T0)
            .await
            .expect("set");
        tx.set_totp(&who, &sealed, true, T0).await.expect("set");
        tx.commit().await.expect("a commit");
        // The stored hash is damaged: a sign-in's lookup cannot read it. The operator who most needs a
        // recovery is one whose credentials are of no use, and the recovery reads none of them.
        must(&mut admin, "ALTER TABLE app.operator_passwords DROP CONSTRAINT operator_passwords_hash_form").await;
        must(&mut admin, "UPDATE app.operator_passwords SET password_hash = 'not a hash'").await;
        let unreadable = platform::operator_for_sign_in(&db, "admin@example.test").await.expect_err("not a hash");
        assert_eq!(unreadable.kind(), ErrorKind::Invalid);

        // The recovery waits for the operator's row, which another transaction holds, as a change of that
        // operator's in the server would. Its clock is the caller's, and it is read after the row comes:
        // the clock moves while it waits, and everything it writes carries the later time (MT-95).
        let clock = Arc::new(AtomicU64::new(T0 + 1));
        let token = HostToken { id: new_id(7), token_sha256: [7; 32], lifetime_ms: 3_600_000 };
        let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(holder.lock_operator(&who).await.expect("the lock").is_some());
        let recovering = tokio::spawn({
            let (db, token, clock) = (db.clone(), token.clone(), clock.clone());
            async move {
                platform::recover_from_host(&db, "admin@example.test", &token, move || clock.load(Ordering::Relaxed))
                    .await
            }
        });
        let began = Instant::now();
        while waiting_for_a_lock(&db).await != 1 {
            assert!(began.elapsed() < Duration::from_secs(20), "the recovery never waited for the operator's row");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        clock.store(T0 + 30_000, Ordering::Relaxed);
        drop(holder);
        let done = recovering.await.expect("the task").expect("the recovery");
        let removed = SignInMethods { passkeys: 0, password: true, totp: true, totp_confirmed: true };
        assert_eq!(
            done,
            HostRecovery::Recovered {
                operator: who.clone(),
                issued: IssuedSetup { replaced: false, removed, sessions_ended: 1 }
            }
        );
        // Every factor is gone and the session is ended; the token is the operator's, issued when the
        // locks were held and good for its life from then.
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operator_passwords").await, 0);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operator_totp").await, 0);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sessions WHERE revoked_at IS NULL").await, 0);
        let stored = platform::setup_token_by_hash(&db, &[7; 32]).await.expect("the lookup").expect("the token");
        assert_eq!((&stored.operator, stored.issued_ms, stored.expires_ms), (&who, T0 + 30_000, T0 + 3_630_000));
        assert_eq!(platform::judge_setup_token(Some(&stored), T0 + 30_000), Ok(()));
        // One entry, by `system`, dated at the same reading.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let audit = tx.audit_entries(0, 10).await.expect("the entries");
        drop(tx);
        let entry = &audit.last().expect("an entry").entry;
        assert_eq!(
            (entry.action.as_str(), &entry.actor, entry.time_ms),
            ("operator.setup_issue", &AuditActor::System, T0 + 30_000)
        );
        assert_eq!(entry.target, Some(("operator".to_owned(), Some(who.clone()))));
        assert_eq!(entry.detail.get("setup_token"), Some(&Value::Str(new_id(7).as_str().to_owned())));
        let entries = audit.len();

        // Nobody has the address; and a disabled operator gets no token. Neither changes anything.
        let other = HostToken { id: new_id(8), token_sha256: [8; 32], lifetime_ms: 3_600_000 };
        let nobody = platform::recover_from_host(&db, "nobody@example.test", &other, || T0 + 40_000).await;
        assert_eq!(nobody.expect("the lookup"), HostRecovery::NoSuchOperator);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(tx.disable_operator(&who, T0 + 50_000).await.expect("disabled"));
        tx.commit().await.expect("a commit");
        let disabled = platform::recover_from_host(&db, "admin@example.test", &other, || T0 + 60_000).await;
        assert_eq!(disabled.expect("the lookup"), HostRecovery::Disabled);
        assert_eq!(platform::setup_token_by_hash(&db, &[8; 32]).await.expect("the lookup"), None);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.audit_entries(0, 10).await.expect("the entries").len(), entries);
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}
