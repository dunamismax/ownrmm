//! The audit chains: MT-79 (and MT-46, MT-47, MT-91, R-10).

use std::collections::BTreeMap;

use ownrmm_proto::audit::{AuditActor, AuditChain, ChainError, verify_chain};
use ownrmm_proto::json::Value;
use sqlx::postgres::PgConnection;

use super::{ADMIN, ADMIN_SESSION, T0, count, exec, id, in_tenant, must, new_id, seed_platform, sqlstate, text, web};
use crate::maintenance::{self, ChainProblem, ChainReport};
use crate::testing::{TestDatabase, run};
use crate::{AuditRecord, CreatedSite, Db, ErrorKind, Hold, SITES_PER_TENANT, SuperAdminView, TenantScope};

fn record(n: u64) -> AuditRecord {
    AuditRecord {
        time_ms: T0 + n,
        actor: AuditActor::Operator(id(ADMIN)),
        action: "job.create".to_owned(),
        target: Some(("device".to_owned(), Some(new_id(900)))),
        detail: BTreeMap::from([
            ("n".to_owned(), Value::Int(i64::try_from(n).expect("a small number"))),
            // What an endpoint can put in a hostname: quotes, a backslash, a control character, U+0000, and
            // text outside ASCII. Every byte must come back as it went in.
            ("hostname".to_owned(), Value::Str("pc-\"01\"\\ \u{0000}\u{0007}\n caf\u{e9} \u{1F600}".to_owned())),
            ("secret_env".to_owned(), Value::Array(vec![Value::Str("API_TOKEN".to_owned())])),
            ("nested".to_owned(), Value::Object(BTreeMap::from([("exit_code".to_owned(), Value::Int(-1))]))),
        ]),
    }
}

/// A database with one tenant made through the crate's own path, so its chain is real from its first entry.
async fn one_real_tenant() -> Option<(TestDatabase, PgConnection, Db, TenantScope)> {
    let database = TestDatabase::create().await?;
    let mut admin = database.connect_as_superuser(true).await;
    seed_platform(&mut admin).await;
    let db = database.connect(8).await;
    let view =
        SuperAdminView::for_session(&db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("the lookup").expect("a view");
    let scope = TenantScope::for_new_tenant(&view, &new_id(100)).expect("a scope");
    let mut tx = scope.begin(&db).await.expect("a transaction");
    tx.create_tenant("Chain", false, &id(ADMIN), T0).await.expect("a tenant");
    tx.commit().await.expect("a commit");
    Some((database, admin, db, scope))
}

async fn report(database: &TestDatabase, chain: &AuditChain) -> ChainReport {
    let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("a verifier");
    reports.into_iter().find(|report| report.chain == *chain).expect("a report for the chain")
}

// Also MT-92: an entry's `detail` comes back byte for byte, an escaped U+0000 included.
#[test]
fn mt_79_concurrent_writers_produce_one_unbroken_chain() {
    run(async {
        let Some((database, mut admin, db, scope)) = one_real_tenant().await else { return };
        let chain = AuditChain::Tenant(scope.tenant().clone());

        // Eight writers, each committing 25 transactions of one or two entries, all on one chain.
        let mut writers = Vec::new();
        for writer in 0..8u64 {
            let (db, scope) = (db.clone(), scope.clone());
            writers.push(tokio::spawn(async move {
                let mut written = 0u64;
                for round in 0..25u64 {
                    let mut tx = scope.begin(&db).await.expect("a transaction");
                    tx.audit(record(writer * 1000 + round));
                    written += 1;
                    if round % 5 == 0 {
                        tx.audit(record(writer * 1000 + round + 500));
                        written += 1;
                    }
                    tx.commit().await.expect("a commit");
                }
                written
            }));
        }
        let mut written = 1; // the tenant's first entry
        for writer in writers {
            written += writer.await.expect("a writer");
        }
        assert_eq!(written, 1 + 8 * 30);

        // One chain, every position taken once, each entry after the one before, and it verifies end to end.
        let found = report(&database, &chain).await;
        assert_eq!((found.entries, found.problem), (written, None));
        let positions = text(
            &mut admin,
            "SELECT count(*) || ' ' || count(DISTINCT seq) || ' ' || min(seq) || ' ' || max(seq)
                 || ' ' || count(DISTINCT prev_hash) || ' ' || count(DISTINCT entry_hash)
             FROM app.audit_events",
        )
        .await;
        assert_eq!(positions, format!("{written} {written} 1 {written} {written} {written}"));

        // Read back through the tenant's scope, in pages, it is the same chain, and what went in came out.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let mut entries = Vec::new();
        loop {
            let page = tx.audit_entries(entries.len() as u64, 100).await.expect("a page");
            if page.is_empty() {
                break;
            }
            entries.extend(page);
        }
        assert_eq!(verify_chain(&chain, &entries), Ok((written, found.head)));
        let head = tx.audit_head().await.expect("the head").expect("exists");
        assert_eq!((head.seq, head.hash), (written, found.head));
        let sample = entries.get(1).expect("a second entry");
        assert_eq!(sample.entry.detail.get("hostname"), record(0).detail.get("hostname"));
        assert_eq!(sample.entry.target, record(0).target);
        drop(tx);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_79_a_writer_that_skips_the_lock_cannot_fork_the_chain() {
    run(async {
        let Some((database, mut admin, db, scope)) = one_real_tenant().await else { return };
        let tenant = scope.tenant().as_str().to_owned();
        let mut tx = scope.begin(&db).await.expect("a transaction");
        tx.audit(record(1));
        tx.audit(record(2));
        tx.commit().await.expect("a commit");
        let mut web = web(&database).await;

        // A second entry in a position that is taken, and a second entry after the same one: the database
        // refuses both, whatever the writer did or did not lock (MT-47). The hashes need not even be right.
        let forged = |seq: u64, prev: &str, hash: &str| {
            format!(
                "INSERT INTO app.audit_events
                     (id, tenant_id, seq, time_ms, actor_kind, action, detail, prev_hash, entry_hash)
                 VALUES (encode(decode(repeat('{hash}', 16), 'hex'), 'hex')::uuid, '{tenant}', {seq}, 1, 'system',
                         'forged', '{{}}', {prev}, decode(repeat('{hash}', 32), 'hex'))"
            )
        };
        let second = format!("(SELECT prev_hash FROM app.audit_events WHERE tenant_id = '{tenant}' AND seq = 2)");
        let same_position =
            in_tenant(&mut web, Some(&tenant), &forged(2, "decode(repeat('aa', 32), 'hex')", "bb")).await;
        let refused = same_position.expect_err("a second entry at one position");
        assert_eq!(sqlstate(&refused), "23505", "{refused}");
        assert!(refused.to_string().contains("audit_events_tenant_seq_key"), "{refused}");
        let same_parent = in_tenant(&mut web, Some(&tenant), &forged(9, &second, "cc")).await;
        let refused = same_parent.expect_err("a second entry after the same one");
        assert_eq!(sqlstate(&refused), "23505", "{refused}");
        assert!(refused.to_string().contains("audit_events_tenant_prev_hash_key"), "{refused}");

        // The platform's chain has the same two constraints: its first entry is the tenant's creation, at
        // position 1, after 32 zero bytes.
        let forged_platform = |seq: u64, prev: &str, hash: &str| {
            format!(
                "INSERT INTO app.platform_audit_events
                     (id, seq, time_ms, actor_kind, action, detail, prev_hash, entry_hash)
                 VALUES (encode(decode(repeat('{hash}', 16), 'hex'), 'hex')::uuid, {seq}, 1, 'system', 'forged',
                         '{{}}', decode(repeat('{prev}', 32), 'hex'), decode(repeat('{hash}', 32), 'hex'))"
            )
        };
        for (statement, constraint) in [
            (forged_platform(1, "aa", "dd"), "platform_audit_events_seq_key"),
            (forged_platform(9, "00", "ee"), "platform_audit_events_prev_hash_key"),
        ] {
            let refused = exec(&mut web, &statement).await.expect_err("a fork of the platform's chain");
            assert_eq!(sqlstate(&refused), "23505", "{refused}");
            assert!(refused.to_string().contains(constraint), "{refused}");
        }
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.platform_audit_events").await, 1);

        // A writer that appends honestly after all that still finds the chain whole.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        tx.audit(record(3));
        tx.commit().await.expect("a commit");
        let found = report(&database, &AuditChain::Tenant(scope.tenant().clone())).await;
        assert_eq!((found.entries, found.problem), (4, None));

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_79_the_verifier_finds_an_edited_removed_or_reordered_entry() {
    run(async {
        let Some((database, mut admin, db, scope)) = one_real_tenant().await else { return };
        let chain = AuditChain::Tenant(scope.tenant().clone());
        for n in 1..=5 {
            let mut tx = scope.begin(&db).await.expect("a transaction");
            tx.audit(record(n));
            tx.commit().await.expect("a commit");
        }
        let intact = report(&database, &chain).await;
        assert_eq!((intact.entries, intact.problem), (6, None));
        must(&mut admin, "CREATE TABLE public.audit_snapshot AS SELECT * FROM app.audit_events").await;

        // Each tampering is done by a superuser, the only one who can. The chain is put back from a copy after
        // each, so every case starts from the intact chain.
        let cases: [(&str, &str, ChainProblem, u64); 8] = [
            (
                "an edited action",
                "UPDATE app.audit_events SET action = 'job.cancel' WHERE seq = 3",
                ChainProblem::Chain(ChainError::Hash { seq: 3 }),
                2,
            ),
            (
                "an edited detail",
                r#"UPDATE app.audit_events SET detail = '{"n":99}' WHERE seq = 4"#,
                ChainProblem::Chain(ChainError::Hash { seq: 4 }),
                3,
            ),
            (
                "an edited time",
                "UPDATE app.audit_events SET time_ms = time_ms + 1 WHERE seq = 2",
                ChainProblem::Chain(ChainError::Hash { seq: 2 }),
                1,
            ),
            (
                "a removed entry",
                "DELETE FROM app.audit_events WHERE seq = 3",
                ChainProblem::Chain(ChainError::Sequence { expected: 3, found: 4 }),
                2,
            ),
            ("the newest entry removed", "DELETE FROM app.audit_events WHERE seq = 6", ChainProblem::Head, 5),
            (
                "two entries that changed places",
                "UPDATE app.audit_events SET seq = 100 WHERE seq = 2;
                 UPDATE app.audit_events SET seq = 2 WHERE seq = 3;
                 UPDATE app.audit_events SET seq = 3 WHERE seq = 100",
                ChainProblem::Chain(ChainError::Link { seq: 2 }),
                1,
            ),
            (
                "a detail that is no longer an entry's",
                r#"UPDATE app.audit_events SET detail = '{"n":1.5}' WHERE seq = 5"#,
                ChainProblem::Unreadable { after_seq: 4 },
                4,
            ),
            ("a head that was moved back", "UPDATE app.audit_chain_heads SET seq = 5", ChainProblem::Head, 6),
        ];
        for (what, tampering, problem, verified) in cases {
            must(&mut admin, tampering).await;
            let found = report(&database, &chain).await;
            assert_eq!((found.problem, found.entries), (Some(problem), verified), "{what}");
            // The platform's chain is another chain, and is not touched.
            assert_eq!(report(&database, &AuditChain::Platform).await.problem, None, "{what}");
            restore(&mut admin, "public.audit_snapshot").await;
            assert_eq!(report(&database, &chain).await.problem, None, "{what}: the chain was restored");
        }

        db.close().await;
        database.destroy().await;
    });
}

async fn restore(admin: &mut PgConnection, snapshot: &str) {
    must(
        admin,
        &format!(
            "DELETE FROM app.audit_events;
             INSERT INTO app.audit_events SELECT * FROM {snapshot};
             UPDATE app.audit_chain_heads SET seq = (SELECT max(seq) FROM {snapshot}),
                 head_hash = (SELECT entry_hash FROM {snapshot} ORDER BY seq DESC LIMIT 1)"
        ),
    )
    .await;
}

#[test]
fn mt_46_an_action_whose_audit_entry_cannot_be_written_does_not_happen() {
    run(async {
        let Some((database, mut admin, db, scope)) = one_real_tenant().await else { return };
        let sites = "SELECT count(*) FROM app.sites";

        // An entry MT-91 gives no canonical form: an action that is not a name, and one that is too large.
        let not_a_name = AuditRecord { action: "Site Create".to_owned(), ..record(1) };
        let too_large =
            AuditRecord { detail: BTreeMap::from([("blob".to_owned(), Value::Str("x".repeat(70_000)))]), ..record(2) };
        for (n, bad) in [(1, not_a_name), (2, too_large)] {
            let mut tx = scope.begin(&db).await.expect("a transaction");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
            assert!(matches!(
                tx.create_site(&new_id(n), &format!("site {n}"), T0, SITES_PER_TENANT)
                    .await
                    .expect("the action itself is fine"),
                CreatedSite::Created(_)
            ));
            tx.audit(record(10));
            tx.audit(bad);
            assert_eq!(tx.commit().await.expect_err("no canonical form").kind(), ErrorKind::Audit);
            assert_eq!(count(&mut admin, sites).await, 0, "the site was not created");
        }
        // The good entry that was queued beside the bad one was not written either.
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.audit_events").await, 1);

        // The database refusing the entry has the same end: here the chain's head row is gone.
        must(
            &mut admin,
            "CREATE TABLE public.heads AS SELECT * FROM app.audit_chain_heads; DELETE FROM app.audit_chain_heads",
        )
        .await;
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
        assert!(matches!(
            tx.create_site(&new_id(3), "site 3", T0, SITES_PER_TENANT).await.expect("the action itself is fine"),
            CreatedSite::Created(_)
        ));
        tx.audit(record(11));
        assert_eq!(tx.commit().await.expect_err("no chain").kind(), ErrorKind::Audit);
        assert_eq!(count(&mut admin, sites).await, 0);
        must(&mut admin, "INSERT INTO app.audit_chain_heads SELECT * FROM public.heads").await;

        // And with an entry that can be written, the action and its record arrive together.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
        assert!(matches!(
            tx.create_site(&new_id(4), "site 4", T0, SITES_PER_TENANT).await.expect("a site"),
            CreatedSite::Created(_)
        ));
        tx.audit(record(12));
        tx.commit().await.expect("a commit");
        assert_eq!(count(&mut admin, sites).await, 1);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.audit_events").await, 2);

        // A transaction that is dropped leaves neither.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
        assert!(matches!(
            tx.create_site(&new_id(5), "site 5", T0, SITES_PER_TENANT).await.expect("a site"),
            CreatedSite::Created(_)
        ));
        tx.audit(record(13));
        drop(tx);
        assert_eq!(count(&mut admin, sites).await, 1);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.audit_events").await, 2);

        db.close().await;
        database.destroy().await;
    });
}
