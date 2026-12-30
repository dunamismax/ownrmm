//! What withdrawing a script version's approval does to the jobs that wait (`MT-99`, `MT-157`, `PR-156`, `Q-88`;
//! `P1.12`), against PostgreSQL 18: which jobs it cancels, and what it does beside a grant, a cancel, a new job
//! and another withdrawal of the same moment.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::job::{Interpreter, StartNonce, StartRefusalReason, StartRequest};
use ownrmm_proto::json::Value;
use sqlx::postgres::PgConnection;

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, seed_tenant, text, texts, two_tenants};
use crate::platform::PlatformTx;
use crate::testing::{TestDatabase, run, waiting_for_a_lock};
use crate::{ApprovalChange, AuditRecord, CancelJobOutcome, Db, ErrorKind, Hold, NewJob, StartGrantOutcome};
use crate::{TenantScope, TenantTx};

/// The version of the global library's script in the fixtures.
const GLOBAL_VERSION: &str = "00000000-0000-4000-8000-0000000000a4";
const LATER: u64 = T0 + 60_000;

async fn until_waiting(db: &Db, wanted: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await < wanted {
        assert!(began.elapsed() < Duration::from_secs(15), "{wanted} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Three tenants with no job, no audit entry and every version approved.
async fn bench() -> Option<(TestDatabase, PgConnection, Db)> {
    let (database, mut admin) = two_tenants().await?;
    seed_tenant(&mut admin, 3).await;
    must(
        &mut admin,
        &format!(
            "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events;
             UPDATE app.tenant_script_versions
             SET approved_for_technicians = true, approved_by = '{ADMIN}', approved_at = now();
             UPDATE app.global_script_versions
             SET approved_for_technicians = true, approved_by = '{ADMIN}', approved_at = now()"
        ),
    )
    .await;
    let db = database.connect(8).await;
    Some((database, admin, db))
}

fn device(tenant: u8) -> Id {
    id(&fixture_id(tenant, 6))
}

fn tenant_version(tenant: u8) -> Id {
    id(&fixture_id(tenant, 0x0a))
}

async fn in_tenant(db: &Db, tenant: u8) -> TenantTx {
    let scope = TenantScope::for_device(db, &device(tenant)).await.expect("the lookup").expect("a tenant");
    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
    tx
}

fn job(n: u32, on: &Id) -> NewJob {
    NewJob {
        id: new_id(n),
        device: on.clone(),
        author: id(ADMIN),
        tenant_script_version: None,
        global_script_version: None,
        interpreter: Interpreter::Powershell,
        body: "Restart-Service Spooler".to_owned(),
        args: Vec::new(),
        env: BTreeMap::new(),
        stdin: None,
        secret_env: Vec::new(),
        secret_env_sealed: None,
        timeout_s: 60,
        output_cap_bytes: 1_024,
        created_ms: T0,
        expires_ms: T0 + 86_400_000,
        request_id: None,
        request_fingerprint: None,
    }
}

fn of_tenant(n: u32, tenant: u8) -> NewJob {
    NewJob { tenant_script_version: Some(tenant_version(tenant)), ..job(n, &device(tenant)) }
}

fn of_global(n: u32, on: &Id) -> NewJob {
    NewJob { global_script_version: Some(id(GLOBAL_VERSION)), ..job(n, on) }
}

async fn make(db: &Db, tenant: u8, jobs: &[NewJob]) {
    let mut tx = in_tenant(db, tenant).await;
    for job in jobs {
        tx.enqueue_job(job).await.expect("a job");
    }
    tx.commit().await.expect("the jobs");
}

/// Puts a job in a state as if it had been offered, without an agent.
async fn state(admin: &mut PgConnection, n: u32, set: &str) {
    assert_eq!(must(admin, &format!("UPDATE app.jobs SET {set} WHERE id = '{}'", new_id(n))).await, 1);
}

async fn state_of(admin: &mut PgConnection, n: u32) -> String {
    text(
        admin,
        &format!("SELECT state || ' ' || coalesce(cancelled_by::text, '-') FROM app.jobs WHERE id = '{}'", new_id(n)),
    )
    .await
}

fn by(operator: &str) -> String {
    format!("cancelled {operator}")
}

async fn withdraw(tx: &mut TenantTx, tenant: u8, by: &str) -> ApprovalChange {
    tx.set_tenant_script_version_approval(&tenant_version(tenant), false, &id(by), LATER)
        .await
        .expect("a withdrawal")
        .expect("the version")
}

async fn withdraw_global(tx: &mut PlatformTx) -> ApprovalChange {
    tx.set_global_script_version_approval(&id(GLOBAL_VERSION), false, &id(ADMIN), LATER)
        .await
        .expect("a withdrawal")
        .expect("the version")
}

fn granted(n: u32) -> StartRequest {
    StartRequest { job_id: new_id(n), nonce: StartNonce(FixedBytes([7; 32])) }
}

#[test]
fn mt_99_a_withdrawal_cancels_every_job_of_the_version_that_waits_and_touches_no_other() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let tech = fixture_id(1, 0x40);
        make(&db, 1, &(1..=7).map(|n| of_tenant(n, 1)).collect::<Vec<_>>()).await;
        make(&db, 1, &[job(8, &device(1)), of_global(9, &device(1))]).await;
        make(&db, 2, &[of_tenant(10, 2)]).await;
        // 1 waits for a device that is offline. 2 and 3 were offered, and a rule made 3. 4 was granted and 5 runs. 6 was cancelled
        // by somebody else and 7 has ended. 8 is ad hoc, 9 the global library's, and 10 another tenant's.
        state(&mut admin, 1, "secret_env = '{TOKEN}', secret_env_sealed = '\\x01', secret_key_version = 1").await;
        state(&mut admin, 2, "state = 'sent', sent_at = now(), output_kept_bytes = 0").await;
        state(&mut admin, 3, "state = 'acknowledged', sent_at = now(), acknowledged_at = now()").await;
        let (rule, occurrence) = (fixture_id(1, 0x28), fixture_id(1, 0x29));
        state(&mut admin, 3, &format!("rule_id = '{rule}', rule_occurrence_id = '{occurrence}'")).await;
        let grant = "start_nonce_sha256 = decode(repeat('0b', 32), 'hex'), granted_at = now(), sent_at = now()";
        state(&mut admin, 4, &format!("state = 'granted', {grant}")).await;
        state(&mut admin, 5, &format!("state = 'running', started_at = now(), {grant}")).await;
        state(&mut admin, 6, &format!("state = 'cancelled', cancelled_by = '{tech}', cancelled_at = now()")).await;
        state(&mut admin, 7, &format!("state = 'finished', finished_at = now(), {grant}")).await;

        // An entry that cannot be written takes the withdrawal and every cancel with it (`MT-46`).
        let mut tx = in_tenant(&db, 1).await;
        assert_eq!(withdraw(&mut tx, 1, ADMIN).await.jobs.cancelled, 3);
        tx.audit(AuditRecord { action: "NOT AN ACTION".to_owned(), ..withdrawal_entry() });
        assert_eq!(tx.commit().await.expect_err("no such entry").kind(), ErrorKind::Audit);
        assert_eq!(state_of(&mut admin, 1).await, "queued -");
        assert_eq!(state_of(&mut admin, 2).await, "sent -");

        let mut tx = in_tenant(&db, 1).await;
        let change = withdraw(&mut tx, 1, ADMIN).await;
        assert!(change.changed && !change.version.approved_for_technicians);
        assert_eq!(change.jobs.cancelled, 3);
        // What was offered is owed a `job.cancel` (`PR-156`, item 4); what was not is not.
        let owed: Vec<_> = change.jobs.owed.iter().map(|owed| (owed.job.clone(), owed.device.clone())).collect();
        assert_eq!(owed, [(new_id(2), device(1)), (new_id(3), device(1))]);
        assert!(change.jobs.owed.iter().all(|owed| owed.expires_ms == T0 + 86_400_000 && owed.received == 0));
        tx.commit().await.expect("the withdrawal");

        for n in 1..=3 {
            assert_eq!(state_of(&mut admin, n).await, by(ADMIN), "job {n}");
        }
        assert_eq!(state_of(&mut admin, 4).await, "granted -");
        assert_eq!(state_of(&mut admin, 5).await, "running -");
        assert_eq!(state_of(&mut admin, 6).await, by(&tech), "whoever cancelled it first stays");
        assert_eq!(state_of(&mut admin, 7).await, "finished -");
        for n in 8..=10 {
            assert_eq!(state_of(&mut admin, n).await, "queued -", "job {n}");
        }
        let resolved = "SELECT id::text FROM app.jobs WHERE cancel_resolved_at IS NOT NULL ORDER BY id";
        assert_eq!(texts(&mut admin, resolved).await, [new_id(1).to_string()], "never offered, so nothing is owed");
        let left =
            "SELECT count(*) FROM app.jobs WHERE secret_env_sealed IS NOT NULL OR secret_key_version IS NOT NULL";
        assert_eq!(count(&mut admin, left).await, 0, "`PR-144`: the sealed value is erased");
        let ended = format!(
            "SELECT count(*) FROM app.jobs WHERE finished_at = 'epoch'::timestamptz + {LATER} * interval '1 millisecond'"
        );
        assert_eq!(count(&mut admin, &ended).await, 3);

        // An administrator may run a version that is not approved. A repeated withdrawal changes nothing, and
        // leaves that job alone. Approving cancels nothing either.
        make(&db, 1, &[of_tenant(20, 1)]).await;
        let mut tx = in_tenant(&db, 1).await;
        let again = withdraw(&mut tx, 1, ADMIN).await;
        assert!(!again.changed && again.jobs.cancelled == 0 && again.jobs.owed.is_empty());
        let approved = tx
            .set_tenant_script_version_approval(&tenant_version(1), true, &id(ADMIN), LATER)
            .await
            .expect("an approval")
            .expect("the version");
        assert!(approved.changed && approved.jobs.cancelled == 0);
        tx.commit().await.expect("an approval");
        assert_eq!(state_of(&mut admin, 20).await, "queued -");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_99_pr_156_a_grant_and_a_withdrawal_of_the_same_moment_are_one_before_the_other() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        make(&db, 1, &[of_tenant(1, 1), of_tenant(2, 1)]).await;
        must(&mut admin, "UPDATE app.jobs SET state = 'sent', sent_at = now()").await;

        // The grant first: the withdrawal waits for it, and finds a job that no longer waits.
        let mut grant = in_tenant(&db, 1).await;
        let answer = grant.request_job_start(&device(1), &granted(1), LATER).await.expect("a request");
        assert!(matches!(answer, StartGrantOutcome::Granted(_)), "{answer:?}");
        let withdrawal = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                let change = withdraw(&mut tx, 1, ADMIN).await;
                (tx, change)
            }
        });
        until_waiting(&db, 1).await;
        grant.commit().await.expect("the grant");
        let (tx, change) = withdrawal.await.expect("the task");
        assert_eq!(change.jobs.cancelled, 1);

        // The withdrawal first: the request waits for it, and is refused as `cancelled`.
        let request = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                tx.request_job_start(&device(1), &granted(2), LATER).await.expect("a request")
            }
        });
        until_waiting(&db, 1).await;
        tx.commit().await.expect("the withdrawal");
        let answer = request.await.expect("the task");
        assert!(
            matches!(&answer, StartGrantOutcome::Refused(refusal) if refusal.reason == StartRefusalReason::Cancelled),
            "{answer:?}"
        );
        assert_eq!(state_of(&mut admin, 1).await, "granted -");
        assert_eq!(state_of(&mut admin, 2).await, by(ADMIN));
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_99_a_job_made_between_the_two_looks_is_found_by_the_second() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        // A run of the tenant's version holds the version's row, and its job is not committed: the first look
        // cannot see it.
        let mut run = in_tenant(&db, 1).await;
        assert!(run.lock_tenant_script_version(&tenant_version(1)).await.expect("the version").is_some());
        run.enqueue_job(&of_tenant(1, 1)).await.expect("a job");
        let withdrawal = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                let change = withdraw(&mut tx, 1, ADMIN).await;
                tx.commit().await.expect("the withdrawal");
                change.jobs.cancelled
            }
        });
        until_waiting(&db, 1).await;
        run.commit().await.expect("the run");
        assert_eq!(withdrawal.await.expect("the task"), 1);
        assert_eq!(state_of(&mut admin, 1).await, by(ADMIN));

        // The same with the global library, in a tenant where nothing of that version waited at the first look.
        make(&db, 1, &[of_global(2, &device(1))]).await;
        let mut run = in_tenant(&db, 3).await;
        assert!(run.lock_global_script_version(&id(GLOBAL_VERSION)).await.expect("the version").is_some());
        run.enqueue_job(&of_global(3, &device(3))).await.expect("a job");
        let withdrawal = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
                let change = withdraw_global(&mut tx).await;
                tx.commit().await.expect("the withdrawal");
                change.jobs.cancelled
            }
        });
        until_waiting(&db, 1).await;
        run.commit().await.expect("the run");
        assert_eq!(withdrawal.await.expect("the task"), 2);
        assert_eq!(state_of(&mut admin, 2).await, by(ADMIN));
        assert_eq!(state_of(&mut admin, 3).await, by(ADMIN));
        db.close().await;
        database.destroy().await;
    });
}

/// The withdrawal's second look finds a job that a technician's cancel holds, and that cancel then asks for the
/// version's row, which the withdrawal has. Waiting there would be a deadlock.
#[test]
fn mt_99_a_job_the_second_look_cannot_have_sends_the_withdrawal_back_and_never_into_a_deadlock() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let mut run = in_tenant(&db, 1).await;
        assert!(run.lock_tenant_script_version(&tenant_version(1)).await.expect("the version").is_some());
        run.enqueue_job(&of_tenant(1, 1)).await.expect("a job");
        run.enqueue_job(&of_tenant(2, 1)).await.expect("a job");
        // The device's row is held by the cancel that is to come, before the run commits.
        let withdrawal = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                let change = withdraw(&mut tx, 1, ADMIN).await;
                tx.commit().await.expect("the withdrawal");
                change.jobs.cancelled
            }
        });
        until_waiting(&db, 1).await;
        let mut cancel = in_tenant(&db, 1).await;
        assert!(cancel.lock_devices_for_run(&[device(1)]).await.is_ok(), "the device");
        run.commit().await.expect("the run");
        // The withdrawal has had the version, could not have the device, went back, and waits for it in order.
        until_waiting(&db, 1).await;
        let version = cancel.lock_tenant_script_version(&tenant_version(1)).await.expect("no deadlock");
        assert!(version.is_some_and(|version| version.approved_for_technicians), "nothing of the withdrawal is seen");
        cancel.rollback().await;
        assert_eq!(withdrawal.await.expect("the task"), 2);

        let deadlocks = "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()";
        assert_eq!(count(&mut admin, deadlocks).await, 0);
        assert_eq!(state_of(&mut admin, 1).await, by(ADMIN));
        db.close().await;
        database.destroy().await;
    });
}

/// A claim that the new job woke holds its device for a moment. It needs nothing the withdrawal holds, so the
/// withdrawal asks again and does not go back: one try is enough.
#[test]
fn mt_99_a_device_held_for_a_moment_does_not_send_the_withdrawal_back() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let mut run = in_tenant(&db, 1).await;
        assert!(run.lock_tenant_script_version(&tenant_version(1)).await.expect("the version").is_some());
        run.enqueue_job(&of_tenant(1, 1)).await.expect("a job");
        let withdrawal = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                let done = tx.withdraw_tenant_script_version(&tenant_version(1), &id(ADMIN), LATER, 1).await;
                tx.commit().await.expect("the withdrawal");
                done.expect("one try").expect("the version").jobs.cancelled
            }
        });
        until_waiting(&db, 1).await;
        let mut claim = in_tenant(&db, 1).await;
        assert!(claim.lock_devices_for_run(&[device(1)]).await.is_ok(), "the device");
        run.commit().await.expect("the run");
        tokio::time::sleep(Duration::from_millis(100)).await;
        claim.commit().await.expect("the claim");
        assert_eq!(withdrawal.await.expect("the task"), 1);
        assert_eq!(state_of(&mut admin, 1).await, by(ADMIN));
        db.close().await;
        database.destroy().await;
    });
}

/// A run after another of the global version in every tenant, each device claiming what it is given, and a
/// withdrawal in the middle of it: it ends, and nothing it should have cancelled is left.
#[test]
fn mt_99_a_withdrawal_ends_while_jobs_of_the_version_are_being_made_and_claimed() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let keys = crate::credentials::SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys");
        let mut tasks = Vec::new();
        for tenant in 1..=3u8 {
            let (db, keys) = (db.clone(), keys.clone());
            tasks.push(tokio::spawn(async move {
                for n in 0..5_000 {
                    let mut tx = in_tenant(&db, tenant).await;
                    tx.lock_devices_for_run(&[device(tenant)]).await.expect("the device");
                    let version = tx.lock_global_script_version(&id(GLOBAL_VERSION)).await.expect("the version");
                    if !version.is_some_and(|version| version.approved_for_technicians) {
                        return u64::from(n);
                    }
                    tx.enqueue_job(&of_global(u32::from(tenant) * 10_000 + n, &device(tenant))).await.expect("a job");
                    tx.commit().await.expect("a run");
                    let mut tx = in_tenant(&db, tenant).await;
                    tx.claim_queued_jobs(&device(tenant), 4, T0 + 1, &keys).await.expect("a claim");
                    tx.commit().await.expect("a claim");
                }
                panic!("the withdrawal never came");
            }));
        }
        while count(&mut admin, "SELECT count(*) FROM app.jobs").await < 60 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let began = Instant::now();
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let change = withdraw_global(&mut tx).await;
        tx.audit(withdrawal_entry());
        tx.commit().await.expect("the withdrawal");
        println!("{} jobs cancelled in {:?}, while others were made", change.jobs.cancelled, began.elapsed());
        let mut made = 0;
        for task in tasks {
            made += task.await.expect("a task");
        }
        assert_eq!(change.jobs.cancelled, made, "no job was granted, so every one was cancelled");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state <> 'cancelled'").await, 0);
        let deadlocks = "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()";
        assert_eq!(count(&mut admin, deadlocks).await, 0);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_99_a_withdrawal_that_never_has_every_job_gives_up_and_changes_nothing() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let mut run = in_tenant(&db, 1).await;
        assert!(run.lock_tenant_script_version(&tenant_version(1)).await.expect("the version").is_some());
        run.enqueue_job(&of_tenant(1, 1)).await.expect("a job");
        let withdrawal = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                // One try in place of five, so that the first job it cannot have is the last.
                tx.withdraw_tenant_script_version(&tenant_version(1), &id(ADMIN), LATER, 1).await.map(|_| ())
            }
        });
        until_waiting(&db, 1).await;
        let mut other = in_tenant(&db, 1).await;
        assert!(other.lock_devices_for_run(&[device(1)]).await.is_ok(), "the device");
        run.commit().await.expect("the run");
        let refused = withdrawal.await.expect("the task").expect_err("it gives up");
        assert_eq!(refused.kind(), ErrorKind::Unavailable, "`503`: it may be made again");
        other.rollback().await;
        assert_eq!(state_of(&mut admin, 1).await, "queued -");
        let approved = "SELECT count(*) FROM app.tenant_script_versions WHERE approved_for_technicians";
        assert_eq!(count(&mut admin, approved).await, 3);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_99_a_cancel_and_a_second_withdrawal_of_the_same_moment_keep_what_came_first() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let tech = fixture_id(1, 0x40);
        make(&db, 1, &[of_tenant(1, 1), of_tenant(2, 1)]).await;
        let mut cancel = in_tenant(&db, 1).await;
        let done = cancel.cancel_job(&new_id(1), &id(&tech), LATER).await.expect("a cancel");
        assert!(matches!(done, CancelJobOutcome::CancelledBeforeGrant { .. }));
        let first = tokio::spawn({
            let db = db.clone();
            async move {
                let mut tx = in_tenant(&db, 1).await;
                let change = withdraw(&mut tx, 1, ADMIN).await;
                (tx, change)
            }
        });
        until_waiting(&db, 1).await;
        cancel.commit().await.expect("the cancel");
        let (first, change) = first.await.expect("the task");
        assert_eq!((change.changed, change.jobs.cancelled), (true, 1));

        // A second withdrawal in the name of another operator waits, and finds the approval gone.
        let second = tokio::spawn({
            let (db, tech) = (db.clone(), tech.clone());
            async move {
                let mut tx = in_tenant(&db, 1).await;
                let change = withdraw(&mut tx, 1, &tech).await;
                tx.commit().await.expect("nothing");
                (change.changed, change.jobs.cancelled)
            }
        });
        until_waiting(&db, 1).await;
        first.commit().await.expect("the withdrawal");
        assert_eq!(second.await.expect("the task"), (false, 0));
        assert_eq!(state_of(&mut admin, 1).await, by(&tech));
        assert_eq!(state_of(&mut admin, 2).await, by(ADMIN));
        db.close().await;
        database.destroy().await;
    });
}

/// More devices and more jobs than one batch of 500, and the time it takes.
#[test]
fn mt_99_mt_23_more_waiting_jobs_than_one_batch_are_all_cancelled_in_one_transaction() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        let (tenant, site) = (fixture_id(1, 1), fixture_id(1, 2));
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname)
                 SELECT gen_random_uuid(), '{tenant}', '{site}', now(), 'pc-' || n FROM generate_series(1, 1200) AS n;
                 INSERT INTO app.jobs
                     (id, tenant_id, device_id, tenant_script_version_id, author_operator_id, interpreter, body,
                      body_sha256, timeout_s, output_cap_bytes, created_at, expires_at, state, sent_at)
                 SELECT gen_random_uuid(), '{tenant}', d.id, '{version}', '{ADMIN}', 'powershell', 'x',
                        decode(repeat('1a', 32), 'hex'), 60, 1024, now(), now() + interval '1 day',
                        CASE WHEN n = 1 THEN 'sent' ELSE 'queued' END, CASE WHEN n = 1 THEN now() END
                 FROM app.devices AS d CROSS JOIN generate_series(1, 3) AS n WHERE d.tenant_id = '{tenant}';
                 ANALYZE app.jobs; ANALYZE app.devices",
                version = tenant_version(1)
            ),
        )
        .await;
        let mut tx = in_tenant(&db, 1).await;
        let began = Instant::now();
        let change = withdraw(&mut tx, 1, ADMIN).await;
        println!("{} jobs on 1,201 devices cancelled in {:?}", change.jobs.cancelled, began.elapsed());
        assert_eq!(change.jobs.cancelled, 3 * 1_201);
        assert_eq!(change.jobs.owed.len(), 1_201);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state = 'cancelled'").await, 0, "not yet");
        tx.commit().await.expect("the withdrawal");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state <> 'cancelled'").await, 0);
        db.close().await;
        database.destroy().await;
    });
}

fn withdrawal_entry() -> AuditRecord {
    AuditRecord {
        time_ms: LATER,
        actor: AuditActor::Operator(id(ADMIN)),
        action: "global_script_version.unapprove".to_owned(),
        target: Some(("global_script_version".to_owned(), Some(id(GLOBAL_VERSION)))),
        detail: BTreeMap::from([("jobs_cancelled".to_owned(), Value::Int(3))]),
    }
}

#[test]
fn mt_99_mt_157_a_global_withdrawal_cancels_in_every_tenant_and_each_chain_says_so() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        make(&db, 1, &[of_global(1, &device(1)), of_global(2, &device(1)), of_tenant(3, 1)]).await;
        make(&db, 3, &[of_global(4, &device(3))]).await;
        make(&db, 2, &[of_tenant(5, 2)]).await;
        let states = "SELECT string_agg(state, ' ' ORDER BY id) FROM app.jobs";

        // An entry that cannot be written, in the second of the two tenants: nothing is kept, in either.
        let head = format!("DELETE FROM app.audit_chain_heads WHERE tenant_id = '{}'", fixture_id(3, 1));
        must(&mut admin, &head).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(withdraw_global(&mut tx).await.jobs.cancelled, 3);
        tx.audit(withdrawal_entry());
        assert_eq!(tx.commit().await.expect_err("no chain").kind(), ErrorKind::Audit);
        assert_eq!(text(&mut admin, states).await, "queued queued queued queued queued");
        let approved = "SELECT count(*) FROM app.global_script_versions WHERE approved_for_technicians";
        assert_eq!(count(&mut admin, approved).await, 1);
        let entries =
            "SELECT (SELECT count(*) FROM app.audit_events) + (SELECT count(*) FROM app.platform_audit_events)";
        assert_eq!(count(&mut admin, entries).await, 0);

        let again =
            format!("INSERT INTO app.audit_chain_heads (id, tenant_id) VALUES ('{0}', '{0}')", fixture_id(3, 1));
        must(&mut admin, &again).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(withdraw_global(&mut tx).await.jobs.cancelled, 3);
        tx.audit(withdrawal_entry());
        // As the server does before it judges the time once more: the tenants' heads, and then the platform's.
        tx.lock_pending_audit_chain().await.expect("the heads");
        tx.commit().await.expect("the withdrawal");
        assert_eq!(text(&mut admin, states).await, "cancelled cancelled queued cancelled queued");
        let said = "SELECT tenant_id::text || ' ' || action || ' ' || actor_id::text || ' ' || target_id::text || ' '
                        || (detail->>'jobs_cancelled') FROM app.audit_events ORDER BY tenant_id";
        assert_eq!(
            texts(&mut admin, said).await,
            [(1, 2), (3, 1)].map(|(tenant, jobs)| {
                format!("{} global_script_version.unapprove {ADMIN} {GLOBAL_VERSION} {jobs}", fixture_id(tenant, 1))
            }),
            "a tenant where nothing waited has no entry"
        );
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.platform_audit_events").await, 1);
        let chains = crate::maintenance::verify_audit_chains(&database.migration_url()).await;
        assert!(chains.is_ok(), "every chain still verifies");
        db.close().await;
        database.destroy().await;
    });
}

/// `MT-31`: the transaction that worked in several tenants is left in none.
#[test]
fn mt_99_a_global_withdrawal_leaves_its_transaction_in_no_tenant() {
    run(async {
        let Some((database, _admin, db)) = bench().await else { return };
        make(&db, 1, &[of_global(1, &device(1))]).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        withdraw_global(&mut tx).await;
        let seen: i64 =
            sqlx::query_scalar("SELECT count(*) FROM app.jobs").fetch_one(&mut *tx.tx).await.expect("a count");
        assert_eq!(seen, 0);
        tx.rollback().await;
        db.close().await;
        database.destroy().await;
    });
}

/// `SR-012`, `MT-24`, `MT-26`, `MT-28`: `PlatformTx::lock_pending_audit_chain` and `withdraw_global_script_version`
/// must leave `app.tenant_id` empty even when returning a non-aborting Rust error (`ErrorKind::Audit` or `LockOrder`).
#[test]
fn sr_012_mt_24_mt_28_withdrawal_and_lock_pending_audit_chain_clear_tenant_context_on_error() {
    run(async {
        let Some((database, mut admin, db)) = bench().await else { return };
        make(&db, 1, &[of_global(1, &device(1))]).await;

        // 1. `lock_pending_audit_chain` failing with `ErrorKind::Audit` (missing chain head) must clear `app.tenant_id`.
        let head = format!("DELETE FROM app.audit_chain_heads WHERE tenant_id = '{}'", fixture_id(1, 1));
        must(&mut admin, &head).await;
        let mut tx = PlatformTx::begin(&db).await.expect("tx audit");
        assert_eq!(withdraw_global(&mut tx).await.jobs.cancelled, 1);
        let err = tx.lock_pending_audit_chain().await.expect_err("missing chain head must fail with Audit");
        assert_eq!(err.kind(), ErrorKind::Audit);
        let leaked: String = sqlx::query_scalar("SELECT coalesce(current_setting('app.tenant_id', true), '')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("read app.tenant_id");
        assert_eq!(leaked, "", "lock_pending_audit_chain must clear app.tenant_id on Audit error");
        let _ = tx.rollback().await;

        // Restore chain head for test 2.
        let again =
            format!("INSERT INTO app.audit_chain_heads (id, tenant_id) VALUES ('{0}', '{0}')", fixture_id(1, 1));
        must(&mut admin, &again).await;

        // 2. `first_look` failing with `ErrorKind::LockOrder` (when a lower place is already held) must leave `app.tenant_id` empty.
        let mut tx = PlatformTx::begin(&db).await.expect("tx lock order");
        tx.lock_audit_chain().await.expect("take place 15 first");
        let err = tx
            .withdraw_global_script_version(&id(GLOBAL_VERSION), &id(ADMIN), LATER, 4)
            .await
            .expect_err("withdrawing after locking head must fail with LockOrder");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        let leaked: String = sqlx::query_scalar("SELECT coalesce(current_setting('app.tenant_id', true), '')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("read app.tenant_id");
        assert_eq!(leaked, "", "withdrawal first_look must not leak app.tenant_id on LockOrder");
        let _ = tx.rollback().await;

        db.close().await;
        database.destroy().await;
    });
}
