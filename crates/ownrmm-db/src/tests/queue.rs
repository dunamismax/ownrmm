//! The jobs table as a queue (MT-42, MT-93, MT-95, PR-145), and the plans of the tenant-scoped statements at
//! realistic sizes (MT-34).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::Id;
use ownrmm_proto::job::{AgentJobState, Interpreter, JobResult};
use sqlx::{Connection, Row};

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, text, two_tenants};
use crate::credentials::SealingKeys;
use crate::testing::run;
use crate::{ErrorKind, Hold, JobResultOutcome, JobState, NewJob, TenantScope};

fn test_keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys")
}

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
        env: BTreeMap::from([("JOB_TARGET".to_owned(), "caf\u{e9}".to_owned())]),
        stdin: None,
        secret_env: Vec::new(),
        secret_env_sealed: None,
        timeout_s: 300,
        output_cap_bytes: 262_144,
        created_ms,
        expires_ms: created_ms + 3_600_000,
        request_id: None,
        request_fingerprint: None,
    }
}

#[test]
fn mt_42_competing_workers_respect_four_slot_cap_take_every_job_once_and_lose_none() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(8).await;
        let keys = test_keys();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("the lookup").expect("tenant 1");
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;

        let total = 48u32;
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 0..total {
            tx.enqueue_job(&job(n, &device, T0 + u64::from(n))).await.expect("a job");
        }
        tx.commit().await.expect("a commit");

        // Six competing workers claim, verify the total active slot count never exceeds 4 across all
        // transactions (MT-42, PR-145), and immediately record a final result for each claimed job to free
        // its slot until all 48 jobs finish once with zero duplicates and zero losses.
        let mut workers = Vec::new();
        for worker in 0..6u32 {
            let (db, scope, device, keys) = (db.clone(), scope.clone(), device.clone(), keys.clone());
            workers.push(tokio::spawn(async move {
                let mut taken = Vec::new();
                let mut empty_rounds = 0;
                while empty_rounds < 4 {
                    let mut tx = scope.begin(&db).await.expect("a transaction");
                    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
                    let outcome = tx.claim_queued_jobs(&device, 4, T0 + 1_000_000, &keys).await.expect("a claim");
                    assert!(outcome.unreadable.is_empty());
                    if worker % 2 == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    }
                    tx.commit().await.expect("a commit");
                    if outcome.claimed.is_empty() {
                        empty_rounds += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    } else {
                        empty_rounds = 0;
                        assert!(outcome.claimed.len() <= 4);
                        for offer in outcome.claimed {
                            let mut rtx = scope.begin(&db).await.expect("result tx");
                            assert_eq!(rtx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
                            let res = rtx
                                .record_job_result(
                                    &device,
                                    &JobResult {
                                        job_id: offer.job_id.clone(),
                                        state: AgentJobState::Finished,
                                        exit_code: Some(0),
                                        started_ms: Some(T0 + 1_000_001),
                                        finished_ms: T0 + 1_000_002,
                                        output_bytes: 0,
                                        output_kept_bytes: 0,
                                        output_sha256: ownrmm_proto::encoding::Sha256Hex::of(&[]),
                                        check: None,
                                        updates: None,
                                        restart: None,
                                    },
                                    T0 + 1_000_002,
                                )
                                .await
                                .expect("record result");
                            assert!(matches!(res, JobResultOutcome::Recorded { state: JobState::Finished, .. }));
                            rtx.commit().await.expect("commit result");
                            taken.push(offer.job_id);
                        }
                    }
                }
                taken
            }));
        }
        let mut all = Vec::new();
        for worker in workers {
            all.extend(worker.await.expect("a worker"));
        }
        let distinct: BTreeSet<&Id> = all.iter().collect();
        assert_eq!(all.len(), total as usize, "no job was taken twice");
        assert_eq!(distinct.len(), total as usize, "no job was lost");
        assert_eq!(
            count(
                &mut admin,
                "SELECT count(*) FROM app.jobs WHERE state = 'finished' AND result_received_at IS NOT NULL"
            )
            .await,
            i64::from(total)
        );
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state <> 'finished'").await, 0);

        db.close().await;
        database.destroy().await;
    });
}

// Also MT-93: a claim of two takes two. Written as a subquery in FROM, it took all six.
#[test]
fn mt_42_a_claim_takes_the_oldest_first_respects_four_total_slots_and_leaves_what_expired() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let keys = test_keys();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("the lookup").expect("tenant 1");
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;

        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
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
                "SELECT encode(body_sha256, 'hex') || ' ' || (args ->> 1) || ' ' || (env ->> 'JOB_TARGET') || ' ' || state
                 FROM app.jobs WHERE id = '{}'",
                new_id(1)
            ),
        )
        .await;
        let hash = ownrmm_proto::encoding::hex_encode(&ownrmm_proto::encoding::sha256(b"Get-Service"));
        assert_eq!(stored, format!("{hash} Spooler \"quoted\" caf\u{e9} queued"));

        // First claim takes the two oldest and commits; now 2 slots are occupied.
        let mut first = scope.begin(&db).await.expect("a transaction");
        assert_eq!(first.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let c1 = first.claim_queued_jobs(&device, 2, now, &keys).await.expect("a claim");
        assert_eq!(c1.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(1), new_id(2)]);
        first.commit().await.expect("commit first");

        // Second claim asks for 100: only 2 slots remain free out of 4 (MT-42, PR-145).
        let mut second = scope.begin(&db).await.expect("a transaction");
        assert_eq!(second.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let c2 = second.claim_queued_jobs(&device, 100, now, &keys).await.expect("a claim");
        assert_eq!(c2.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(3), new_id(4)]);
        second.commit().await.expect("commit second");

        // Third claim sees all 4 slots occupied and claims nothing even though jobs 5 and 6 are queued.
        let mut third = scope.begin(&db).await.expect("a transaction");
        assert_eq!(third.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(third.claim_queued_jobs(&device, 4, now, &keys).await.expect("a claim").claimed.is_empty());
        // Another device's queue is another queue.
        assert!(third.claim_queued_jobs(&new_id(99), 4, now, &keys).await.expect("a claim").claimed.is_empty());
        third.commit().await.expect("a commit");

        // The expired job was never offered, and the sweep's handler ends it.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.job(&new_id(7)).await.expect("a read").expect("the job").state, JobState::Queued);
        assert!(!tx.expire_job(&new_id(7), T0 + 499).await.expect("not yet"));
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(tx.expire_job(&new_id(7), now).await.expect("an expiry"));
        let ended = tx.job(&new_id(7)).await.expect("a read").expect("the job");
        assert_eq!((ended.state, ended.created_ms, ended.expires_ms), (JobState::Expired, T0 + 5, T0 + 500));
        tx.commit().await.expect("a commit");

        // A job that is sent and ungranted past its expiry ends the same way, freeing a slot; one not past stays.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(!tx.expire_job(&new_id(1), now).await.expect("not expired"));
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(tx.expire_job(&new_id(1), T0 + 10 + 3_600_000).await.expect("an expiry"));
        tx.commit().await.expect("a commit");

        // Now one slot is free: job 5 is claimed next.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let c5 = tx.claim_queued_jobs(&device, 4, now, &keys).await.expect("claim 5");
        assert_eq!(c5.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(5)]);
        tx.commit().await.expect("commit 5");

        // The table's own limits refuse a job that breaks them, and a NUL in a parameter (PR-72).
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let too_long = NewJob { timeout_s: 86_401, ..job(20, &device, T0) };
        assert_eq!(tx.enqueue_job(&too_long).await.expect_err("a timeout over a day").kind(), ErrorKind::Check);
        drop(tx);
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let backwards = NewJob { expires_ms: T0, ..job(21, &device, T0) };
        assert_eq!(tx.enqueue_job(&backwards).await.expect_err("an expiry at its creation").kind(), ErrorKind::Check);
        drop(tx);
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let nul = NewJob { args: vec!["a\u{0}b".to_owned()], ..job(22, &device, T0) };
        assert_eq!(tx.enqueue_job(&nul).await.expect_err("a NUL in an argument").kind(), ErrorKind::Invalid);
        drop(tx);
        // What `Debug` shows of a job: names and sizes, never a value.
        let shown = format!("{:?}", job(23, &device, T0));
        assert!(shown.contains("JOB_TARGET") && shown.contains("body_bytes"), "{shown}");
        assert!(!shown.contains("Get-Service") && !shown.contains("Spooler") && !shown.contains("caf"), "{shown}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_34_the_policy_does_not_hide_the_tenant_leading_indexes() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        // Four more tenants of 2,500 devices each, five times the fleet 1.0 is proven with (D-23), with 20
        // jobs a device. 10,000 devices and 200,000 jobs in all.
        let started = std::time::Instant::now();
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.tenants (id, name, created_at)
                     SELECT ('0000000' || t || '-0000-4000-9000-000000000001')::uuid, 'big ' || t, now()
                     FROM generate_series(4, 7) AS t;
                 INSERT INTO app.tenant_settings (id, tenant_id, signed_script_mode, updated_at)
                     SELECT id, id, false, now() FROM app.tenants WHERE name LIKE 'big %';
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
                "a device's active slot count",
                format!(
                    "SELECT count(*) FROM app.jobs WHERE tenant_id = '{tenant}' AND device_id = '{device}'
                     AND state IN ('sent', 'acknowledged', 'granted', 'running')"
                ),
            ),
            (
                "a device's queued jobs, oldest first",
                format!(
                    "SELECT id FROM app.jobs WHERE tenant_id = '{tenant}' AND device_id = '{device}' AND state = 'queued'
                     AND expires_at > now() AND cancelled_at IS NULL AND NOT (id = ANY('{{}}'::uuid[]))
                     ORDER BY created_at, id LIMIT 4 FOR NO KEY UPDATE SKIP LOCKED"
                ),
            ),
            (
                "a device's reconnect work",
                format!(
                    "SELECT id FROM app.jobs WHERE tenant_id = '{tenant}' AND device_id = '{device}'
                     AND (state IN ('sent', 'acknowledged', 'granted', 'running')
                          OR (cancelled_at IS NOT NULL AND cancel_resolved_at IS NULL)
                          OR restore_reconcile_needed)
                     ORDER BY created_at, id"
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
        let keys = test_keys();
        let scope = TenantScope::for_device(&db, &id(device)).await.expect("the lookup").expect("the tenant");
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let claimed = tx.claim_queued_jobs(&id(device), 4, 1, &keys).await.expect("a claim");
        assert_eq!(claimed.claimed.len(), 2, "the device has two queued jobs");
        drop(tx);

        db.close().await;
        database.destroy().await;
    });
}
