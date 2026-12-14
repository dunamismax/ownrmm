//! The jobs table as a queue (MT-42), and the plans of the tenant-scoped statements at realistic sizes (MT-34).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::Id;
use ownrmm_proto::job::Interpreter;
use sqlx::{Connection, Row};

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, text, two_tenants};
use crate::testing::run;
use crate::{ErrorKind, JobState, NewJob, TenantScope};

fn job(n: u32, device: &Id, created_ms: u64) -> NewJob {
    NewJob {
        id: new_id(n),
        device: device.clone(),
        author: id(ADMIN),
        tenant_script_version: None,
        global_script_version: None,
        interpreter: Interpreter::Powershell,
        body: "Get-Service".to_owned(),
        args: vec!["-Name".to_owned(), "Spooler \"quoted\"".to_owned()],
        env: BTreeMap::from([("OWNRMM_TARGET".to_owned(), "caf\u{e9}".to_owned())]),
        timeout_s: 300,
        output_cap_bytes: 262_144,
        created_ms,
        expires_ms: created_ms + 3_600_000,
    }
}

#[test]
fn mt_42_competing_workers_take_every_job_once_and_lose_none() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(8).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("the lookup").expect("tenant 1");
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs").await;

        let total = 200u32;
        let mut tx = scope.begin(&db).await.expect("a transaction");
        for n in 0..total {
            tx.enqueue_job(&job(n, &device, T0 + u64::from(n))).await.expect("a job");
        }
        tx.commit().await.expect("a commit");

        // Eight workers, as eight connections of one device would be, each taking up to four at a time until
        // nothing is left. Half of them hold their transaction open for a moment, so claims really overlap.
        let mut workers = Vec::new();
        for worker in 0..8u32 {
            let (db, scope, device) = (db.clone(), scope.clone(), device.clone());
            workers.push(tokio::spawn(async move {
                let mut taken = Vec::new();
                let mut empty_rounds = 0;
                while empty_rounds < 3 {
                    let mut tx = scope.begin(&db).await.expect("a transaction");
                    let claimed = tx.claim_queued_jobs(&device, 4, T0 + 1_000_000).await.expect("a claim");
                    if worker % 2 == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    }
                    tx.commit().await.expect("a commit");
                    if claimed.is_empty() {
                        // Another worker may hold the last rows locked and then roll back; look again.
                        empty_rounds += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    } else {
                        empty_rounds = 0;
                        assert!(claimed.len() <= 4);
                        taken.extend(claimed);
                    }
                }
                taken
            }));
        }
        let mut all = Vec::new();
        let mut busiest = 0;
        for worker in workers {
            let taken = worker.await.expect("a worker");
            busiest = busiest.max(taken.len());
            all.extend(taken);
        }
        let distinct: BTreeSet<&Id> = all.iter().collect();
        assert_eq!(all.len(), total as usize, "no job was taken twice");
        assert_eq!(distinct.len(), total as usize, "no job was lost");
        assert!(busiest < total as usize, "more than one worker took jobs");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state = 'sent' AND sent_at IS NOT NULL").await,
            200
        );
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state <> 'sent'").await, 0);

        db.close().await;
        database.destroy().await;
    });
}

// Also MT-93: a claim of two takes two. Written as a subquery in FROM, it took all six.
#[test]
fn mt_42_a_claim_takes_the_oldest_first_skips_what_is_locked_and_leaves_what_expired() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("the lookup").expect("tenant 1");
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs").await;

        let mut tx = scope.begin(&db).await.expect("a transaction");
        // Queued out of order, to show the claim sorts by when a job was made.
        for (n, age) in [(3, 30), (1, 10), (2, 20), (4, 40), (5, 50), (6, 60)] {
            tx.enqueue_job(&job(n, &device, T0 + age)).await.expect("a job");
        }
        // One that has already expired by the time of the claim.
        let expired = NewJob { expires_ms: T0 + 500, ..job(7, &device, T0 + 5) };
        tx.enqueue_job(&expired).await.expect("a job");
        tx.commit().await.expect("a commit");
        let now = T0 + 1_000;

        // The stored job is what was queued: its script's hash, and its parameters as data.
        let stored = text(
            &mut admin,
            &format!(
                "SELECT encode(body_sha256, 'hex') || ' ' || (args ->> 1) || ' ' || (env ->> 'OWNRMM_TARGET') || ' ' || state
                 FROM app.jobs WHERE id = '{}'",
                new_id(1)
            ),
        )
        .await;
        let hash = ownrmm_proto::encoding::hex_encode(&ownrmm_proto::encoding::sha256(b"Get-Service"));
        assert_eq!(stored, format!("{hash} Spooler \"quoted\" caf\u{e9} queued"));

        // One connection takes the two oldest and does not commit yet.
        let mut first = scope.begin(&db).await.expect("a transaction");
        assert_eq!(first.claim_queued_jobs(&device, 2, now).await.expect("a claim"), [new_id(1), new_id(2)]);
        // A second connection, meanwhile, is not made to wait and is not given the same rows.
        let mut second = scope.begin(&db).await.expect("a transaction");
        assert_eq!(second.claim_queued_jobs(&device, 2, now).await.expect("a claim"), [new_id(3), new_id(4)]);
        second.commit().await.expect("a commit");
        // The first connection drops: its two jobs go back to the queue, and are the oldest again.
        drop(first);
        let mut third = scope.begin(&db).await.expect("a transaction");
        // The limit is four at most, whatever is asked (PR-76).
        assert_eq!(
            third.claim_queued_jobs(&device, 100, now).await.expect("a claim"),
            [new_id(1), new_id(2), new_id(5), new_id(6)]
        );
        assert_eq!(third.claim_queued_jobs(&device, 4, now).await.expect("a claim"), []);
        // Another device's queue is another queue.
        assert_eq!(third.claim_queued_jobs(&new_id(99), 4, now).await.expect("a claim"), []);
        third.commit().await.expect("a commit");

        // The expired job was never offered, and the sweep's handler ends it.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.job(&new_id(7)).await.expect("a read").expect("the job").state, JobState::Queued);
        assert!(!tx.expire_job(&new_id(7), T0 + 499).await.expect("not yet"));
        assert!(tx.expire_job(&new_id(7), now).await.expect("an expiry"));
        let ended = tx.job(&new_id(7)).await.expect("a read").expect("the job");
        assert_eq!((ended.state, ended.created_ms, ended.expires_ms), (JobState::Expired, T0 + 5, T0 + 500));
        tx.commit().await.expect("a commit");
        // A job that is sent and unacknowledged past its expiry ends the same way; one that is not past it stays.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert!(!tx.expire_job(&new_id(1), now).await.expect("not expired"));
        assert!(tx.expire_job(&new_id(1), T0 + 10 + 3_600_000).await.expect("an expiry"));
        tx.commit().await.expect("a commit");

        // The table's own limits refuse a job that breaks them, and a NUL in a parameter (PR-72).
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let too_long = NewJob { timeout_s: 86_401, ..job(20, &device, T0) };
        assert_eq!(tx.enqueue_job(&too_long).await.expect_err("a timeout over a day").kind(), ErrorKind::Check);
        drop(tx);
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let backwards = NewJob { expires_ms: T0, ..job(21, &device, T0) };
        assert_eq!(tx.enqueue_job(&backwards).await.expect_err("an expiry at its creation").kind(), ErrorKind::Check);
        drop(tx);
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let nul = NewJob { args: vec!["a\u{0}b".to_owned()], ..job(22, &device, T0) };
        assert_eq!(tx.enqueue_job(&nul).await.expect_err("a NUL in an argument").kind(), ErrorKind::Invalid);
        drop(tx);
        // What `Debug` shows of a job: names and sizes, never a value.
        let shown = format!("{:?}", job(23, &device, T0));
        assert!(shown.contains("OWNRMM_TARGET") && shown.contains("body_bytes"), "{shown}");
        assert!(!shown.contains("Get-Service") && !shown.contains("Spooler") && !shown.contains("caf"), "{shown}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_34_the_policy_does_not_hide_the_tenant_leading_indexes() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        // Four more tenants of 2,500 devices each: the size 1.0 is proven at, in every one of them, with 20
        // jobs a device. 10,000 devices and 200,000 jobs in all.
        let started = std::time::Instant::now();
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.tenants (id, name, created_at)
                     SELECT ('0000000' || t || '-0000-4000-9000-000000000001')::uuid, 'big ' || t, now()
                     FROM generate_series(4, 7) AS t;
                 INSERT INTO app.sites (id, tenant_id, name, created_at)
                     SELECT ('0000000' || t || '-0000-4000-9000-000000000002')::uuid,
                            ('0000000' || t || '-0000-4000-9000-000000000001')::uuid, 'hq', now()
                     FROM generate_series(4, 7) AS t;
                 INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname)
                     SELECT ('0000000' || t || '-0000-4000-a000-' || lpad(to_hex(d), 12, '0'))::uuid,
                            ('0000000' || t || '-0000-4000-9000-000000000001')::uuid,
                            ('0000000' || t || '-0000-4000-9000-000000000002')::uuid, now(), 'pc-' || d
                     FROM generate_series(4, 7) AS t, generate_series(1, 2500) AS d;
                 INSERT INTO app.jobs
                         (id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                          timeout_s, output_cap_bytes, created_at, expires_at)
                     SELECT ('0000000' || t || '-' || lpad(to_hex(j), 4, '0') || '-4000-b000-' || lpad(to_hex(d), 12, '0'))::uuid,
                            ('0000000' || t || '-0000-4000-9000-000000000001')::uuid,
                            ('0000000' || t || '-0000-4000-a000-' || lpad(to_hex(d), 12, '0'))::uuid,
                            '{ADMIN}', CASE WHEN j <= 2 THEN 'queued' ELSE 'finished' END, 'sh', 'true',
                            decode(repeat('00', 32), 'hex'), 60, 0, now() - make_interval(mins => j),
                            now() + interval '1 day'
                     FROM generate_series(4, 7) AS t, generate_series(1, 2500) AS d, generate_series(1, 20) AS j;
                 ANALYZE app.tenants; ANALYZE app.sites; ANALYZE app.devices; ANALYZE app.jobs;"
            ),
        )
        .await;
        let seeded = started.elapsed();

        let tenant = "00000005-0000-4000-9000-000000000001";
        let device = "00000005-0000-4000-a000-0000000004d2";
        let mut web = super::web(&database).await;
        // The statements this crate runs, as the web role, with the policy in force. Each must reach its rows
        // through an index that leads with the tenant, and none may read a table from end to end.
        let statements = [
            (
                "one device by id",
                format!("SELECT site_id FROM app.devices WHERE tenant_id = '{tenant}' AND id = '{device}'"),
            ),
            (
                "one job by id",
                format!("SELECT state FROM app.jobs WHERE tenant_id = '{tenant}' AND id = '00000005-0003-4000-b000-0000000004d2'"),
            ),
            (
                "a device's queued jobs, oldest first",
                format!(
                    "SELECT id FROM app.jobs WHERE tenant_id = '{tenant}' AND device_id = '{device}' AND state = 'queued'
                     AND expires_at > now() ORDER BY created_at, id LIMIT 4 FOR UPDATE SKIP LOCKED"
                ),
            ),
            (
                "a device's newest jobs",
                format!(
                    "SELECT id FROM app.jobs WHERE tenant_id = '{tenant}' AND device_id = '{device}'
                     ORDER BY created_at DESC LIMIT 50"
                ),
            ),
            (
                "a tenant's newest jobs",
                format!("SELECT id FROM app.jobs WHERE tenant_id = '{tenant}' ORDER BY created_at DESC LIMIT 50"),
            ),
            (
                "a page of a tenant's devices by hostname",
                format!(
                    "SELECT id FROM app.devices WHERE tenant_id = '{tenant}' AND hostname > 'pc-2' ORDER BY hostname LIMIT 50"
                ),
            ),
        ];
        let mut report = Vec::new();
        for (what, statement) in &statements {
            let mut tx = web.begin().await.expect("a transaction");
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(tenant)
                .execute(&mut *tx)
                .await
                .expect("set");
            let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) {statement}"
            )))
            .fetch_all(&mut *tx)
            .await
            .expect("a plan")
            .iter()
            .map(|row| row.get::<String, _>(0))
            .collect();
            tx.rollback().await.expect("a rollback");
            let plan = plan.join("\n");
            assert!(!plan.contains("Seq Scan"), "{what} reads a table from end to end:\n{plan}");
            assert!(plan.contains("Index"), "{what} uses no index:\n{plan}");
            // The widest thing any of them may read is one page of rows: the planner found the tenant's rows,
            // not everyone's with the policy as a filter afterwards.
            let removed: u64 = plan
                .lines()
                .filter_map(|line| line.trim().strip_prefix("Rows Removed by Filter: "))
                .filter_map(|rows| rows.parse::<u64>().ok())
                .sum();
            assert!(removed <= 50, "{what} read and discarded {removed} rows:\n{plan}");
            report.push(format!("--- {what}\n{plan}"));
        }
        // Printed for docs/schema.md: run with `--nocapture` to read the plans.
        println!("seeded 10,000 devices and 200,000 jobs in {seeded:?}\n{}", report.join("\n"));

        // And through the crate's own functions the answers are right at that size.
        let db = database.connect(2).await;
        let scope = TenantScope::for_device(&db, &id(device)).await.expect("the lookup").expect("the tenant");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let claimed = tx.claim_queued_jobs(&id(device), 4, 1).await.expect("a claim");
        assert_eq!(claimed.len(), 2, "the device has two queued jobs");
        drop(tx);

        db.close().await;
        database.destroy().await;
    });
}
