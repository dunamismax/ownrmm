//! Comprehensive PostgreSQL 18 concurrency, state-machine, secret-custody, restore-quarantine,
//! output-hashing, library-version-locking, and request-idempotency tests for P1.4c:
//! TM-15, TM-35, TM-50; PR-69 to PR-90, PR-128, PR-129, PR-136, PR-137, PR-139, PR-144 to PR-148,
//! PR-153 to PR-158; MT-23, MT-41, MT-42, MT-70, MT-93, MT-95, MT-99.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, OsFamily, Sha256Hex, hex_encode, sha256};
use ownrmm_proto::job::{
    AckReason, AgentJobState, Interpreter, JobAck, JobOutput, JobResult, JobStatus, StartNonce, StartRefusalReason,
    StartRequest, Stream,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::limits::JOB_LIFE_MS;

use super::{ADMIN, T0, count, exec, fixture_id, id, must, new_id, sqlstate, text, two_tenants};
use crate::credentials::SealingKeys;
use crate::cross_tenant;
use crate::maintenance;
use crate::platform::PlatformTx;
use crate::testing::{run, waiting_for_a_lock};
use crate::{
    AuditRecord, CancelJobOutcome, Db, EnqueueRequestOutcome, ErrorKind, Hold, JobAckOutcome, JobOutputOutcome,
    JobResultOutcome, JobState, JobStatusOutcome, JobSweepOutcome, JournalIdOutcome, NewJob, NewScript,
    NewScriptVersion, StartGrantOutcome, TenantScope, open_job_secret_env, seal_job_secret_env,
};

fn keys_v1() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys v1")
}

fn keys_v2_only() -> SealingKeys {
    SealingKeys::parse(&format!("2:{}", "22".repeat(32))).expect("keys v2")
}

fn nonce_from(byte: u8) -> StartNonce {
    StartNonce(FixedBytes([byte; 32]))
}

async fn until_waiting(db: &Db, wanted: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await < wanted {
        assert!(began.elapsed() < Duration::from_secs(15), "{wanted} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn base_job(n: u32, device: &Id, created_ms: u64) -> NewJob {
    NewJob {
        id: new_id(n),
        device: device.clone(),
        author: id(ADMIN),
        tenant_script_version: None,
        global_script_version: None,
        interpreter: Interpreter::Powershell,
        body: "Write-Output 'ok'".to_owned(),
        args: Vec::new(),
        env: BTreeMap::from([("PUBLIC_KEY".to_owned(), "visible".to_owned())]),
        stdin: None,
        secret_env: Vec::new(),
        secret_env_sealed: None,
        timeout_s: 300,
        output_cap_bytes: 65_536,
        created_ms,
        expires_ms: created_ms + 3_600_000,
        request_id: None,
        request_fingerprint: None,
    }
}

fn secret_job(n: u32, device: &Id, created_ms: u64, keys: &SealingKeys, secret_val: &str) -> NewJob {
    let job_id = new_id(n);
    let secret_map = BTreeMap::from([("API_SECRET".to_owned(), secret_val.to_owned())]);
    let sealed = seal_job_secret_env(keys, &job_id, [n as u8; 24], &secret_map).expect("seal secret");
    NewJob {
        id: job_id,
        secret_env: vec!["API_SECRET".to_owned()],
        secret_env_sealed: Some(sealed),
        ..base_job(n, device, created_ms)
    }
}

async fn pg_now_ms(admin: &mut sqlx::postgres::PgConnection) -> u64 {
    let ms = count(admin, "SELECT (extract(epoch FROM now()) * 1000)::bigint").await;
    u64::try_from(ms).expect("positive pg now ms")
}

#[test]
fn mt_42_mt_93_mt_95_pr_145_racing_claims_enforce_four_total_slots_and_no_key_update() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        // Enqueue 10 jobs for the same device.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 1..=10u32 {
            tx.enqueue_job(&base_job(n, &device, T0 + u64::from(n))).await.expect("enqueue");
        }
        tx.commit().await.expect("commit");

        // Race two transactions claiming against >4 jobs: tx1 holds the device lock while tx2 asks for it.
        // tx1 claims 4 (materialized CTE), tx2 waits visibly on Device(place 11), and after tx1 commits
        // tx2 sees all 4 slots occupied and claims 0 (total active slots strictly capped at 4).
        let mut tx1 = scope.begin(&db).await.expect("tx1");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("tenant 1"), Some(false));
        let c1 = tx1.claim_queued_jobs(&device, 4, T0 + 1_000, &keys).await.expect("claim 1");
        assert_eq!(c1.claimed.len(), 4);
        assert!(c1.unreadable.is_empty());

        let (db2, scope2, device2, keys2) = (db.clone(), scope.clone(), device.clone(), keys.clone());
        let waiter = tokio::spawn(async move {
            let mut tx2 = scope2.begin(&db2).await.expect("tx2");
            assert_eq!(tx2.lock_tenant(Hold::Shared).await.expect("tenant 2"), Some(false));
            let c2 = tx2.claim_queued_jobs(&device2, 4, T0 + 1_001, &keys2).await.expect("claim 2");
            tx2.commit().await.expect("commit 2");
            c2
        });
        until_waiting(&db, 1).await;

        // While tx1 holds its claimed jobs FOR NO KEY UPDATE, a foreign-key check against a locked job
        // (inserting into job_output) does NOT wait (MT-95: FOR NO KEY UPDATE, not FOR UPDATE).
        // First commit tx1 so job 1 is visible, then lock job 1 FOR NO KEY UPDATE and test FK check.
        tx1.commit().await.expect("commit 1");
        let c2 = waiter.await.expect("waiter");
        assert!(c2.claimed.is_empty(), "second racing transaction must claim 0 while 4 slots are occupied");

        // Move the 4 claimed jobs across ALL FOUR active states:
        // job 1 = sent, job 2 = acknowledged, job 3 = granted, job 4 = running.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Accepted { job_id: new_id(2) }, T0 + 2_000).await.expect("ack 2"),
            JobAckOutcome::Acknowledged
        );
        tx.commit().await.expect("commit ack 2");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(3), nonce: nonce_from(3) }, T0 + 2_000)
                .await
                .expect("grant 3"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit grant 3");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(4), nonce: nonce_from(4) }, T0 + 2_000)
                .await
                .expect("grant 4"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit grant 4");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_status(
                &device,
                &JobStatus { job_id: new_id(4), state: AgentJobState::Running, started_ms: T0 + 2_100 },
                T0 + 2_100
            )
            .await
            .expect("status 4"),
            JobStatusOutcome::Accepted { without_grant: false }
        );
        tx.commit().await.expect("commit status 4");

        // All 4 states occupied -> claim takes 0!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(tx.claim_queued_jobs(&device, 4, T0 + 3_000, &keys).await.expect("claim 0").claimed.is_empty());
        tx.commit().await.expect("commit");

        // Also prove FOR NO KEY UPDATE on jobs does not block a foreign-key check (`job_output` insert).
        let now_real = pg_now_ms(&mut admin).await;
        let mut locker = scope.begin(&db).await.expect("locker");
        assert_eq!(locker.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let _ = locker.claim_queued_jobs(&device, 4, T0 + 3_000, &keys).await.expect("lock");
        // Directly lock job 4 FOR NO KEY UPDATE in a separate tx, then insert job_output as admin without waiting.
        drop(locker);
        let mut locker = scope.begin(&db).await.expect("locker");
        assert_eq!(locker.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let _ = locker
            .record_job_status(
                &device,
                &JobStatus { job_id: new_id(4), state: AgentJobState::Running, started_ms: T0 + 2_100 },
                T0 + 3_100,
            )
            .await
            .expect("lock job 4");
        // Insert into job_output referencing locked job 4 from another connection: completes immediately!
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                 VALUES ('{}', '{}', '{}', 0, 'stdout', '\\x61', 'epoch'::timestamptz + {now_real}::bigint * interval '1 millisecond')",
                new_id(901),
                fixture_id(1, 1),
                new_id(4)
            ),
        )
        .await;
        locker.commit().await.expect("locker commit");

        // Finish job 4 (frees 1 slot) and cancel job 1 before grant (frees 1 slot) -> next claim takes exactly 2 (jobs 5 and 6).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.cancel_job(&new_id(1), &id(ADMIN), T0 + 4_000).await.expect("cancel 1"),
            CancelJobOutcome::CancelledBeforeGrant { cancel_owed: true, .. }
        ));
        tx.commit().await.expect("commit cancel 1");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(4),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(T0 + 2_100),
                    finished_ms: T0 + 4_000,
                    output_bytes: 1,
                    output_kept_bytes: 1,
                    output_sha256: Sha256Hex::of(b"a"),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 4_000
            )
            .await
            .expect("result 4"),
            JobResultOutcome::Recorded { state: JobState::Finished, .. }
        ));
        tx.commit().await.expect("commit result 4");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let c_next = tx.claim_queued_jobs(&device, 4, T0 + 5_000, &keys).await.expect("claim next");
        assert_eq!(c_next.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(5), new_id(6)]);
        tx.commit().await.expect("commit next");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_147_pr_153_pr_154_exactly_one_durable_grant_and_all_refusal_reasons() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 1..=6u32 {
            tx.enqueue_job(&base_job(n, &device, T0 + u64::from(n))).await.expect("enqueue");
        }
        tx.commit().await.expect("commit");

        // Requesting a start grant on a `queued` (never offered) job is `NotAllowed` (PR-128, PR-154).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(1), nonce: nonce_from(1) }, T0 + 100)
                .await
                .expect("queued start"),
            StartGrantOutcome::NotAllowed
        );
        tx.commit().await.expect("commit");

        // Claim jobs 1..=4.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 100, &keys).await.expect("claim").claimed.len(), 4);
        tx.commit().await.expect("commit");

        // Race two start requests with different nonces on job 1: exactly one gets Granted, the other
        // waits on Device/Job lock and gets Refused(AlreadyGranted).
        let mut tx1 = scope.begin(&db).await.expect("tx1");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let g1 = tx1
            .request_job_start(&device, &StartRequest { job_id: new_id(1), nonce: nonce_from(0xaa) }, T0 + 200)
            .await
            .expect("grant 1");
        assert!(matches!(g1, StartGrantOutcome::Granted(_)));

        let (db2, scope2, device2) = (db.clone(), scope.clone(), device.clone());
        let racer = tokio::spawn(async move {
            let mut tx2 = scope2.begin(&db2).await.expect("tx2");
            assert_eq!(tx2.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let g2 = tx2
                .request_job_start(&device2, &StartRequest { job_id: new_id(1), nonce: nonce_from(0xbb) }, T0 + 201)
                .await
                .expect("grant 2");
            tx2.commit().await.expect("commit 2");
            g2
        });
        until_waiting(&db, 1).await;
        tx1.commit().await.expect("commit 1");
        let g2 = racer.await.expect("racer");
        assert!(matches!(
            g2,
            StartGrantOutcome::Refused(r) if r.reason == StartRefusalReason::AlreadyGranted
        ));

        // Resuming under the SAME nonce succeeds with GrantedAgain and keeps the original granted_ms.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(1), nonce: nonce_from(0xaa) }, T0 + 500)
                .await
                .expect("resume"),
            StartGrantOutcome::GrantedAgain(_)
        ));
        let rec1 = tx.job_record(&new_id(1)).await.expect("rec").expect("exists");
        assert_eq!(rec1.state, JobState::Granted);
        assert_eq!(rec1.granted_ms, Some(T0 + 200));
        assert_eq!(rec1.start_nonce_sha256, Some(nonce_from(0xaa).sha256().0));
        tx.commit().await.expect("commit");

        // Same nonce at or past expires_ms is refused as Expired (PR-146 denies at equality).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(1), nonce: nonce_from(0xaa) }, rec1.expires_ms)
                .await
                .expect("expired"),
            StartGrantOutcome::Refused(r) if r.reason == StartRefusalReason::Expired
        ));
        // Refusal changes nothing in the row (PR-154).
        assert_eq!(tx.job_record(&new_id(1)).await.expect("rec").expect("exists").state, JobState::Granted);
        tx.commit().await.expect("commit");

        // PR-83 / PR-154: `job.ack(duplicate, running)` is NOT a sight of start (`start_seen == false`),
        // so job 2 can still be granted; whereas `job.status(running)` IS a sight of start (`AlreadyGranted`).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Duplicate { job_id: new_id(2), state: AgentJobState::Running },
                T0 + 300
            )
            .await
            .expect("dup running"),
            JobAckOutcome::Acknowledged
        );
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(2), nonce: nonce_from(2) }, T0 + 301)
                .await
                .expect("grant 2 after dup running"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit");

        // Job 3: `job.status(running)` without a grant makes `start_seen == true`, so start request gets `AlreadyGranted`.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_status(
                &device,
                &JobStatus { job_id: new_id(3), state: AgentJobState::Running, started_ms: T0 + 310 },
                T0 + 310
            )
            .await
            .expect("ungranted status"),
            JobStatusOutcome::Accepted { without_grant: true }
        );
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(3), nonce: nonce_from(3) }, T0 + 311)
                .await
                .expect("refused after start seen"),
            StartGrantOutcome::Refused(r) if r.reason == StartRefusalReason::AlreadyGranted
        ));
        tx.commit().await.expect("commit");

        // Job 4: cancel before grant -> start request gets `Cancelled` even if also past `expires_ms` (PR-154 order).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.cancel_job(&new_id(4), &id(ADMIN), T0 + 320).await.expect("cancel 4"),
            CancelJobOutcome::CancelledBeforeGrant { cancel_owed: true, .. }
        ));
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(
                &device,
                &StartRequest { job_id: new_id(4), nonce: nonce_from(4) },
                T0 + 9_999_999
            )
            .await
            .expect("cancelled beats expired"),
            StartGrantOutcome::Refused(r) if r.reason == StartRefusalReason::Cancelled
        ));
        tx.commit().await.expect("commit");

        // Job 5: claim and refuse as Unsupported -> start request gets `Ended`.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 1, T0 + 330, &keys).await.expect("claim 5").claimed.len(), 1);
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Refused { job_id: new_id(5), reason: AckReason::Unsupported },
                T0 + 331
            )
            .await
            .expect("refuse 5"),
            JobAckOutcome::Refused { reason: AckReason::Unsupported }
        );
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(5), nonce: nonce_from(5) }, T0 + 332)
                .await
                .expect("ended"),
            StartGrantOutcome::Refused(r) if r.reason == StartRefusalReason::Ended
        ));
        tx.commit().await.expect("commit");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_139_pr_155_pr_83_every_transition_duplicate_ack_journal_change_and_ungranted_result() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        // Seed 6 jobs: 1..=4 for transitions, 5 with secret for busy/journal_full requeue, 6 stays queued across journal change.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 1..=4u32 {
            tx.enqueue_job(&base_job(n, &device, T0 + u64::from(n))).await.expect("enqueue");
        }
        tx.enqueue_job(&secret_job(5, &device, T0 + 5, &keys, "requeue-secret-999")).await.expect("enqueue 5");
        tx.enqueue_job(&base_job(6, &device, T0 + 6)).await.expect("enqueue 6");
        tx.commit().await.expect("commit");

        // Initialize journal_id on first hello.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_journal_id(&device, &new_id(500), T0 + 10).await.expect("init"),
            JournalIdOutcome::Initialized
        );
        assert_eq!(
            tx.record_journal_id(&device, &new_id(500), T0 + 11).await.expect("same"),
            JournalIdOutcome::Unchanged
        );
        tx.commit().await.expect("commit");

        // Claim 1..=4.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 20, &keys).await.expect("claim").claimed.len(), 4);
        tx.commit().await.expect("commit");

        // Job 1: sent -> refused(invalid).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Refused { job_id: new_id(1), reason: AckReason::Invalid }, T0 + 21)
                .await
                .expect("invalid"),
            JobAckOutcome::Refused { reason: AckReason::Invalid }
        );
        let rec1 = tx.job_record(&new_id(1)).await.expect("rec1").expect("exists");
        assert_eq!((rec1.state, rec1.refusal_reason.as_deref()), (JobState::Refused, Some("invalid")));
        tx.commit().await.expect("commit");

        // Job 2: sent -> expired (agent refusal).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Refused { job_id: new_id(2), reason: AckReason::Expired }, T0 + 22)
                .await
                .expect("expired"),
            JobAckOutcome::Expired
        );
        tx.commit().await.expect("commit");

        // Job 3: sent -> acknowledged -> lost via reminder `unknown`.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Accepted { job_id: new_id(3) }, T0 + 23).await.expect("ack 3"),
            JobAckOutcome::Acknowledged
        );
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Refused { job_id: new_id(3), reason: AckReason::Unknown }, T0 + 24)
                .await
                .expect("unknown 3"),
            JobAckOutcome::Lost
        );
        tx.commit().await.expect("commit");

        // Job 4: start WITHOUT grant via job.status, then result with started_ms: None -> keeps observed started_at
        // and records both `without_grant` and `result_omitted_observed_start` (PR-154).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_status(
                &device,
                &JobStatus { job_id: new_id(4), state: AgentJobState::Running, started_ms: T0 + 25 },
                T0 + 25
            )
            .await
            .expect("status 4"),
            JobStatusOutcome::Accepted { without_grant: true }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let res4 = tx
            .record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(4),
                    state: AgentJobState::Interrupted,
                    exit_code: None,
                    started_ms: None,
                    finished_ms: T0 + 26,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 26,
            )
            .await
            .expect("result 4");
        assert!(matches!(
            res4,
            JobResultOutcome::Recorded {
                state: JobState::Interrupted,
                started_without_grant: true,
                result_omitted_observed_start: true,
                ..
            }
        ));
        let rec4 = tx.job_record(&new_id(4)).await.expect("rec4").expect("exists");
        assert_eq!(rec4.started_ms, Some(T0 + 25), "null started_ms must never erase observed start");
        tx.commit().await.expect("commit");

        // Job 5 (with secret): claim -> busy -> back to queued with secret preserved -> re-claim -> journal_full -> back to queued with secret preserved -> re-claim!
        for reason in [AckReason::Busy, AckReason::JournalFull] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let c = tx.claim_queued_jobs(&device, 1, T0 + 30, &keys).await.expect("claim 5");
            assert_eq!(c.claimed.len(), 1);
            assert_eq!(c.claimed[0].job_id, new_id(5));
            assert_eq!(c.claimed[0].offer.script.env.get("API_SECRET").map(String::as_str), Some("requeue-secret-999"));
            tx.commit().await.expect("commit claim 5");

            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert_eq!(
                tx.record_job_ack(&device, &JobAck::Refused { job_id: new_id(5), reason }, T0 + 31)
                    .await
                    .expect("requeue"),
                JobAckOutcome::Requeued
            );
            let rec5 = tx.job_record(&new_id(5)).await.expect("rec5").expect("exists");
            assert_eq!(rec5.state, JobState::Queued);
            assert!(rec5.has_sealed_secret, "{reason:?} must not erase secret");
            assert_eq!(rec5.sent_ms, None);
            tx.commit().await.expect("commit requeue");
        }

        // Claim job 5 (leaving job 6 queued), then change journal_id:
        // job 5 (sent) becomes `lost` with secret erased, while job 6 (queued) stays `queued` (PR-137, PR-155)!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 1, T0 + 40, &keys).await.expect("claim 5").claimed.len(), 1);
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_journal_id(&device, &new_id(501), T0 + 41).await.expect("journal change"),
            JournalIdOutcome::Changed { previous: new_id(500), jobs_lost: 1 }
        );
        let rec5 = tx.job_record(&new_id(5)).await.expect("rec5").expect("exists");
        assert_eq!(rec5.state, JobState::Lost);
        assert!(!rec5.has_sealed_secret);
        let rec6 = tx.job_record(&new_id(6)).await.expect("rec6").expect("exists");
        assert_eq!(rec6.state, JobState::Queued);
        tx.commit().await.expect("commit");

        // Verify all audit chains pass!
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_148_pr_156_cancel_reminders_late_correction_and_expiry_sweep() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        // Anchor fixture job timestamps to PostgreSQL time so unrelated queued job 6 stays unexpired across
        // calendar dates without masking `due_job_expiry`'s eligible set (MT-93, PR-84, PR-139, PR-156).
        let base_ms = pg_now_ms(&mut admin).await;

        // Seed 6 jobs.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 1..=6u32 {
            tx.enqueue_job(&base_job(n, &device, base_ms + u64::from(n))).await.expect("enqueue");
        }
        tx.commit().await.expect("commit");

        // 1) Cancel job 1 while queued (never offered): final cancelled, cancel_resolved_at set immediately,
        // NOT in owed_cancels, and late result is IgnoredNeverOffered (PR-148, PR-156 item 1).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.cancel_job(&new_id(1), &id(ADMIN), base_ms + 100).await.expect("cancel 1"),
            CancelJobOutcome::CancelledBeforeGrant { device_id: device.clone(), cancel_owed: false }
        );
        let rec1 = tx.job_record(&new_id(1)).await.expect("rec1").expect("exists");
        assert_eq!(rec1.state, JobState::Cancelled);
        assert_eq!(rec1.cancel_resolved_ms, Some(base_ms + 100));
        tx.commit().await.expect("commit");

        // Second cancel on already-final job (a separate request) changes nothing and adds no audit entry (PR-156 item 3).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.cancel_job(&new_id(1), &id(ADMIN), base_ms + 101).await.expect("cancel 1 again"),
            CancelJobOutcome::AlreadyFinal { state: JobState::Cancelled, cancel_already_recorded: true }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(1),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(base_ms + 90),
                    finished_ms: base_ms + 95,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                base_ms + 102
            )
            .await
            .expect("never offered result"),
            JobResultOutcome::IgnoredNeverOffered
        );
        tx.commit().await.expect("commit");

        // Claim jobs 2, 3, 4, 5.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, base_ms + 200, &keys).await.expect("claim").claimed.len(), 4);
        tx.commit().await.expect("commit");

        // 2) Cancel job 2 while `sent` (before grant): final `cancelled`, frees slot immediately,
        // `cancel_owed = true`, appears in reconnect owed_cancels + reminders; non-final duplicate ack does NOT
        // resolve it; `unknown` resolves it and keeps it `cancelled` (PR-83, PR-148, PR-156).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.cancel_job(&new_id(2), &id(ADMIN), base_ms + 210).await.expect("cancel 2"),
            CancelJobOutcome::CancelledBeforeGrant { device_id: device.clone(), cancel_owed: true }
        );
        tx.commit().await.expect("commit");

        let mut rtx = scope.begin_read(&db).await.expect("read");
        let work = rtx.device_reconnect_work(&device, base_ms + 211, &keys).await.expect("work");
        assert_eq!(work.owed_cancels, [new_id(2)]);
        assert!(work.reminders.iter().any(|r| r.job_id == new_id(2)));
        assert!(!work.sent_offers.iter().any(|o| o.job_id == new_id(2)));
        drop(rtx);

        // Non-final duplicate ack on cancelled job 2 changes nothing and does NOT resolve cancel (PR-83).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Duplicate { job_id: new_id(2), state: AgentJobState::Accepted },
                base_ms + 212
            )
            .await
            .expect("dup accepted"),
            JobAckOutcome::Unchanged
        );
        assert_eq!(tx.job_record(&new_id(2)).await.expect("rec2").expect("exists").cancel_resolved_ms, None);
        tx.commit().await.expect("commit");

        // Reminder `unknown` resolves job 2's cancel and keeps state `cancelled`.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Refused { job_id: new_id(2), reason: AckReason::Unknown },
                base_ms + 213
            )
            .await
            .expect("unknown 2"),
            JobAckOutcome::Resolved
        );
        let rec2 = tx.job_record(&new_id(2)).await.expect("rec2").expect("exists");
        assert_eq!((rec2.state, rec2.cancel_resolved_ms), (JobState::Cancelled, Some(base_ms + 213)));
        tx.commit().await.expect("commit");

        // 3) Grant job 3, then cancel after grant: state stays `granted` (keeps slot), cancel owed, then late
        // authentic `job.result(Finished)` resolves cancel and stores Finished; duplicate result is ignored!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(3), nonce: nonce_from(3) }, base_ms + 220)
                .await
                .expect("grant 3"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.cancel_job(&new_id(3), &id(ADMIN), base_ms + 221).await.expect("cancel 3"),
            CancelJobOutcome::CancelRequestedAfterGrant { device_id: device.clone(), state: JobState::Granted }
        );
        tx.commit().await.expect("commit");

        // Repeating cancel (separate request) is idempotent (AlreadyRequested).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.cancel_job(&new_id(3), &id(ADMIN), base_ms + 222).await.expect("cancel 3 again"),
            CancelJobOutcome::AlreadyRequested { state: JobState::Granted, cancel_owed: true }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(3),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(base_ms + 220),
                    finished_ms: base_ms + 225,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                base_ms + 225
            )
            .await
            .expect("result 3"),
            JobResultOutcome::Recorded { state: JobState::Finished, .. }
        ));
        let rec3 = tx.job_record(&new_id(3)).await.expect("rec3").expect("exists");
        assert_eq!(rec3.cancel_resolved_ms, Some(base_ms + 225));
        tx.commit().await.expect("commit");

        // Second `job.result` with a different state cannot replace the existing agent result (PR-80, PR-83).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(3),
                    state: AgentJobState::Cancelled,
                    exit_code: None,
                    started_ms: None,
                    finished_ms: base_ms + 230,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                base_ms + 230
            )
            .await
            .expect("dup result 3"),
            JobResultOutcome::IgnoredAlreadyHasResult
        );
        tx.commit().await.expect("commit");

        // 4) Acknowledge job 4 (no grant), grant job 5, and test expiry sweep + PR-84 / PR-139 / PR-148:
        // - Job 4 (acknowledged, ungranted) MUST expire at expires_ms (PR-84, PR-156)!
        // - Job 5 (granted) MUST NOT expire at expires_ms, and MUST become `lost` at expires_ms + 30 days (PR-139)!
        // - Late authentic `job.ack(duplicate, Finished)` + `job.result(Finished)` corrects expired job 4!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Accepted { job_id: new_id(4) }, base_ms + 240).await.expect("ack 4"),
            JobAckOutcome::Acknowledged
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(5), nonce: nonce_from(5) }, base_ms + 240)
                .await
                .expect("grant 5"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit");

        // Move both expires_at to 1 hour ago on PG clock: x_due_job_expiry MUST claim job 4 (acknowledged, ungranted)
        // and MUST NOT claim job 5 (granted, <30 days past expiry).
        must(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'
                 WHERE id IN ('{}', '{}')",
                new_id(4),
                new_id(5)
            ),
        )
        .await;
        let due = cross_tenant::due_job_expiry(&db, 500).await.expect("sweep 1");
        assert_eq!(due.iter().map(|c| c.id.clone()).collect::<Vec<_>>(), [new_id(4)]);

        // Reconcile job 4 at exact expires_ms - 1 -> NotDue; at exact expires_ms -> Expired (PR-146 equality!).
        let rec4_exp = {
            let mut rtx = scope.begin_read(&db).await.expect("rtx");
            rtx.job_record(&new_id(4)).await.expect("rec4").expect("exists").expires_ms
        };
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.reconcile_due_job(&new_id(4), rec4_exp - 1).await.expect("before exp"), JobSweepOutcome::NotDue);
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.reconcile_due_job(&new_id(4), rec4_exp).await.expect("at exp"), JobSweepOutcome::Expired);
        tx.commit().await.expect("commit");

        // Late authentic correction on expired job 4: first via duplicate final ack (`job.state_corrected`),
        // then full `job.result` fills exit_code & output_sha256!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Duplicate { job_id: new_id(4), state: AgentJobState::Finished },
                rec4_exp + 50
            )
            .await
            .expect("dup final 4"),
            JobAckOutcome::Finalized { state: JobState::Finished, replaced_server_state: Some(JobState::Expired) }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(4),
                    state: AgentJobState::Finished,
                    exit_code: Some(42),
                    started_ms: Some(rec4_exp - 10),
                    finished_ms: rec4_exp + 40,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                rec4_exp + 51
            )
            .await
            .expect("result 4 after dup final"),
            JobResultOutcome::Recorded { state: JobState::Finished, .. }
        ));
        let rec4_final = tx.job_record(&new_id(4)).await.expect("rec4").expect("exists");
        assert_eq!(rec4_final.exit_code, Some(42));
        tx.commit().await.expect("commit");

        // Now push granted job 5 past 30 days since expires_at -> x_due_job_expiry claims it and reconcile_due_job
        // ends it as `lost` (PR-139, PR-148: no indefinite slot leak).
        must(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET created_at = now() - interval '32 days', expires_at = now() - interval '31 days'
                 WHERE id = '{}'",
                new_id(5)
            ),
        )
        .await;
        let due_lost = cross_tenant::due_job_expiry(&db, 500).await.expect("sweep 30d");
        assert_eq!(due_lost.iter().map(|c| c.id.clone()).collect::<Vec<_>>(), [new_id(5)]);
        let rec5_exp = {
            let mut rtx = scope.begin_read(&db).await.expect("rtx");
            rtx.job_record(&new_id(5)).await.expect("rec5").expect("exists").expires_ms
        };
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.reconcile_due_job(&new_id(5), rec5_exp + JOB_LIFE_MS - 1).await.expect("before 30d"),
            JobSweepOutcome::NotDue
        );
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.reconcile_due_job(&new_id(5), rec5_exp + JOB_LIFE_MS).await.expect("at 30d"),
            JobSweepOutcome::LostAfterThirtyDays
        );
        tx.commit().await.expect("commit");

        // Revoked job cannot be reopened by a late result (PR-148): claim job 6, revoke device -> job 6 becomes
        // `revoked`; then confirm `record_job_result` on a revoked job returns DeviceRevoked (and even if another
        // active device existed, revoked state is never reopened).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let claimed6 = tx.claim_queued_jobs(&device, 1, base_ms + 300, &keys).await.expect("claim 6");
        assert_eq!(claimed6.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(6)]);
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let rev = tx.revoke_device(&device, base_ms + 310).await.expect("revoke");
        assert!(matches!(rev, crate::RevokedDevice::Revoked { jobs_revoked: 1, .. }));
        tx.commit().await.expect("commit");
        // Verify revoked job stays revoked and cannot receive a result.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(6),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(base_ms + 305),
                    finished_ms: base_ms + 315,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                base_ms + 320
            )
            .await
            .expect("revoked result"),
            JobResultOutcome::DeviceRevoked
        );
        tx.commit().await.expect("commit");

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn tm_50_pr_144_pr_148_secret_custody_erasure_unreadable_secret_and_failed_audit_write() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys1 = keys_v1();
        let keys2 = keys_v2_only();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        let secret_val = "s3cr3t-cl1n1c-t0k3n-98765";
        let secret_sha = hex_encode(&sha256(secret_val.as_bytes()));

        // Verify sealing/opening round-trip and that wrong job_id / wrong key fails.
        let job_a = secret_job(1, &device, T0 + 1, &keys1, secret_val);
        let sealed_a = job_a.secret_env_sealed.as_ref().expect("sealed");
        assert_eq!(
            open_job_secret_env(&keys1, &job_a.id, sealed_a).expect("open").get("API_SECRET").map(String::as_str),
            Some(secret_val)
        );
        assert!(open_job_secret_env(&keys2, &job_a.id, sealed_a).is_err(), "missing key version must fail");
        assert!(open_job_secret_env(&keys1, &new_id(999), sealed_a).is_err(), "wrong job id AAD must fail");
        // Debug redacts every secret value (PR-144).
        let debug_new = format!("{job_a:?}");
        assert!(!debug_new.contains(secret_val) && !debug_new.contains(&secret_sha), "{debug_new}");

        // 1) Failed audit write on ENQUEUE rolls back the job AND its sealed secret (MT-46, TM-50).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&job_a).await.expect("enqueue");
        // Queue an invalid audit action (spaces refused by MT-91) so commit() fails on audit write.
        tx.audit(AuditRecord {
            time_ms: T0 + 1,
            actor: AuditActor::Operator(id(ADMIN)),
            action: "BAD ACTION WITH SPACES".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        assert_eq!(tx.commit().await.expect_err("audit failure").kind(), ErrorKind::Audit);
        assert_eq!(count(&mut admin, &format!("SELECT count(*) FROM app.jobs WHERE id = '{}'", job_a.id)).await, 0);

        // 2) Committed job with secret: transition whose audit write fails rolls back state (MT-46) AND
        // emergency `erase_job_secret` erases `secret_env_sealed` & `secret_key_version` immediately so the
        // secret never lingers even when the audit chain cannot be written (TM-50, PR-144).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&job_a).await.expect("enqueue");
        tx.commit().await.expect("commit");
        // Corrupt the tenant audit chain head temporarily so audit append fails inside expire_job's commit!
        must(&mut admin, &format!("DELETE FROM app.audit_chain_heads WHERE tenant_id = '{}'", fixture_id(1, 1))).await;
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(tx.expire_job(&job_a.id, job_a.expires_ms).await.expect("expire"));
        assert_eq!(tx.commit().await.expect_err("missing head fails audit").kind(), ErrorKind::Audit);
        // State stayed `queued` (MT-46), and now fallback `erase_job_secret` wipes the secret immediately!
        let mut etx = scope.begin(&db).await.expect("etx");
        assert_eq!(etx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(etx.erase_job_secret(&job_a.id).await.expect("erase secret"));
        etx.commit().await.expect("commit erase");
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.jobs WHERE id = '{}' AND secret_env_sealed IS NULL AND secret_key_version IS NULL",
                    job_a.id
                )
            )
            .await,
            1
        );
        // Restore tenant 1 audit chain head and expire job_a cleanly.
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.audit_chain_heads (id, tenant_id) VALUES ('{}', '{}')",
                fixture_id(1, 1),
                fixture_id(1, 1)
            ),
        )
        .await;
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(tx.expire_job(&job_a.id, job_a.expires_ms).await.expect("expire now"));
        tx.commit().await.expect("commit expire");

        // 3) Unreadable sealed secret (PR-148): job 2 sealed with key v1, jobs 3..=6 normal.
        // Claiming with keys2 (only v2) MUST leave job 2 `queued` (never offered, no slot taken), return it in
        // `unreadable`, claim jobs 3..=6 into the 4 slots, and raise a deduplicated high-severity alert!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&secret_job(2, &device, T0 + 10, &keys1, secret_val)).await.expect("enqueue 2");
        for n in 3..=6u32 {
            tx.enqueue_job(&base_job(n, &device, T0 + 10 + u64::from(n))).await.expect("enqueue");
        }
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let claim = tx.claim_queued_jobs(&device, 4, T0 + 100, &keys2).await.expect("claim with v2");
        assert_eq!(claim.unreadable, [new_id(2)]);
        assert_eq!(
            claim.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(),
            [new_id(3), new_id(4), new_id(5), new_id(6)]
        );
        assert!(tx.record_unreadable_secret_alert(&new_id(800), &device, &new_id(2), T0 + 100).await.expect("alert"));
        tx.commit().await.expect("commit");

        // Deduplicated on a later claim attempt's alert call (separate transaction).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(!tx.record_unreadable_secret_alert(&new_id(801), &device, &new_id(2), T0 + 101).await.expect("dedup"));
        tx.commit().await.expect("commit");

        // Job 2 stayed `queued` and expires cleanly at `expires_ms`, erasing its unreadable sealed blob.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.job_record(&new_id(2)).await.expect("rec2").expect("exists").state, JobState::Queued);
        assert!(tx.expire_job(&new_id(2), T0 + 10 + 3_600_000).await.expect("expire 2"));
        assert!(!tx.job_record(&new_id(2)).await.expect("rec2").expect("exists").has_sealed_secret);
        tx.commit().await.expect("commit");

        // 4) Secret erasure on grant, ack, status, output, result — and zero secret value or SHA-256 in DB or audit!
        // Finish jobs 3..=6 to free slots, then test job 7 with secret through claim -> grant -> result.
        for n in 3..=6u32 {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert!(matches!(
                tx.cancel_job(&new_id(n), &id(ADMIN), T0 + 200).await.expect("cancel"),
                CancelJobOutcome::CancelledBeforeGrant { .. }
            ));
            tx.commit().await.expect("commit");
        }
        let job7 = secret_job(7, &device, T0 + 300, &keys1, secret_val);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&job7).await.expect("enqueue 7");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let c7 = tx.claim_queued_jobs(&device, 1, T0 + 310, &keys1).await.expect("claim 7");
        assert_eq!(c7.claimed.len(), 1);
        let debug_offer = format!("{:?}", c7.claimed[0]);
        assert!(!debug_offer.contains(secret_val) && !debug_offer.contains(&secret_sha), "{debug_offer}");
        assert_eq!(c7.claimed[0].offer.script.env.get("API_SECRET").map(String::as_str), Some(secret_val));
        tx.commit().await.expect("commit");

        // Grant erases the sealed secret immediately (PR-144, PR-153).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(7), nonce: nonce_from(7) }, T0 + 320)
                .await
                .expect("grant 7"),
            StartGrantOutcome::Granted(_)
        ));
        assert!(!tx.job_record(&new_id(7)).await.expect("rec7").expect("exists").has_sealed_secret);
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(7),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(T0 + 321),
                    finished_ms: T0 + 325,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 325
            )
            .await
            .expect("result 7"),
            JobResultOutcome::Recorded { state: JobState::Finished, .. }
        ));
        tx.commit().await.expect("commit");

        // Search EVERY audit entry and EVERY job row for the secret value and its SHA-256: neither exists (TM-50)!
        let leaked_audit = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.audit_events
                 WHERE detail::text LIKE '%{secret_val}%' OR detail::text LIKE '%{secret_sha}%'"
            ),
        )
        .await;
        assert_eq!(leaked_audit, 0, "secret value or its SHA-256 leaked into audit_events");
        let audit_has_name = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.audit_events
                 WHERE target_id = '{}' AND detail::text LIKE '%API_SECRET%'",
                new_id(7)
            ),
        )
        .await;
        assert_eq!(audit_has_name, 1, "audit entry must record secret_env by name");
        let leaked_jobs = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.jobs
                 WHERE env::text LIKE '%{secret_val}%' OR env::text LIKE '%{secret_sha}%'
                    OR secret_env_sealed IS NOT NULL"
            ),
        )
        .await;
        assert_eq!(leaked_jobs, 0, "no secret value or un-erased sealed blob may remain in app.jobs");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_148_q_56_restored_server_quarantines_every_unfinished_job_and_reconciles_by_reminder() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let dev1 = id(&fixture_id(1, 6));
        let dev2 = id(&fixture_id(2, 6));
        let scope1 = TenantScope::for_device(&db, &dev1).await.expect("l1").expect("t1");
        let scope2 = TenantScope::for_device(&db, &dev2).await.expect("l2").expect("t2");

        // Tenant 1: jobs in queued (with secret), sent (with secret), acknowledged, granted, running, plus finished.
        let mut tx = scope1.begin(&db).await.expect("tx1");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&secret_job(1, &dev1, T0 + 1, &keys, "restore-sec-1")).await.expect("e1");
        tx.enqueue_job(&secret_job(2, &dev1, T0 + 2, &keys, "restore-sec-2")).await.expect("e2");
        tx.enqueue_job(&base_job(3, &dev1, T0 + 3)).await.expect("e3");
        tx.enqueue_job(&base_job(4, &dev1, T0 + 4)).await.expect("e4");
        tx.enqueue_job(&base_job(5, &dev1, T0 + 5)).await.expect("e5");
        tx.enqueue_job(&base_job(6, &dev1, T0 + 6)).await.expect("e6");
        tx.commit().await.expect("c1");

        // Advance: 2=sent, 3=acknowledged, 4=granted, 5=running, 6=finished; leave 1=queued!
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        // Claim 1..=4, requeue 1 via busy so 1 stays queued with its secret!
        assert_eq!(tx.claim_queued_jobs(&dev1, 4, T0 + 10, &keys).await.expect("c").claimed.len(), 4);
        tx.commit().await.expect("commit");

        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(&dev1, &JobAck::Refused { job_id: new_id(1), reason: AckReason::Busy }, T0 + 11)
                .await
                .expect("requeue 1"),
            JobAckOutcome::Requeued
        );
        tx.commit().await.expect("commit");
        // Acknowledge 3, grant 4, claim 5 and make 5 running, finish 6.
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(&dev1, &JobAck::Accepted { job_id: new_id(3) }, T0 + 12).await.expect("a3"),
            JobAckOutcome::Acknowledged
        );
        tx.commit().await.expect("commit");
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.request_job_start(&dev1, &StartRequest { job_id: new_id(4), nonce: nonce_from(4) }, T0 + 13)
                .await
                .expect("g4"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit");
        // Set job 5 running and job 6 finished directly through normal flow: finish 6 via SQL or claim after freeing?
        // Easier: put 5 in running and 6 in finished cleanly:
        must(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET state = 'running', sent_at = now(), acknowledged_at = now(),
                        start_nonce_sha256 = decode(repeat('55', 32), 'hex'), granted_at = now(), started_at = now()
                 WHERE id = '{}';
                 UPDATE app.jobs SET state = 'finished', sent_at = now(), finished_at = now(), result_received_at = now()
                 WHERE id = '{}';",
                new_id(5),
                new_id(6)
            ),
        )
        .await;

        // Tenant 2: 1 queued job with secret.
        let mut tx = scope2.begin(&db).await.expect("tx2");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&secret_job(10, &dev2, T0 + 20, &keys, "restore-sec-t2")).await.expect("e10");
        tx.commit().await.expect("c2");

        // Run pre-reopen restored-server quarantine across all tenants!
        let report = maintenance::quarantine_restored_jobs_with(database.migration_options(), T0 + 1_000)
            .await
            .expect("quarantine");
        assert_eq!((report.tenants_affected, report.jobs_lost), (2, 6));

        // Zero sealed secrets remain anywhere, job 6 stayed finished, all 5 unfinished of tenant 1 + 1 of tenant 2 are lost.
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE secret_env_sealed IS NOT NULL").await, 0);
        assert_eq!(
            text(&mut admin, &format!("SELECT state FROM app.jobs WHERE id = '{}'", new_id(6))).await,
            "finished"
        );

        // After reconnect on tenant 1, EVERY restore-ended job (1..=5, including 1 which was queued in backup!)
        // is in `reminders`, NONE is in `sent_offers`!
        let mut rtx = scope1.begin_read(&db).await.expect("rtx");
        let work = rtx.device_reconnect_work(&dev1, T0 + 1_001, &keys).await.expect("work");
        assert!(work.sent_offers.is_empty(), "restored jobs must never be offered in full again");
        let reminded: Vec<Id> = work.reminders.iter().map(|r| r.job_id.clone()).collect();
        assert_eq!(reminded, [new_id(1), new_id(2), new_id(3), new_id(4), new_id(5)]);
        drop(rtx);

        // Agent never held job 1 -> answers `unknown` -> stays `lost` and clears `restore_reconcile_needed`.
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(&dev1, &JobAck::Refused { job_id: new_id(1), reason: AckReason::Unknown }, T0 + 1_010)
                .await
                .expect("unknown 1"),
            JobAckOutcome::Resolved
        );
        let rec1 = tx.job_record(&new_id(1)).await.expect("r1").expect("exists");
        assert_eq!((rec1.state, rec1.restore_reconcile_needed), (JobState::Lost, false));
        tx.commit().await.expect("commit");

        // Agent DID run job 2 (which backup had as `sent` -> quarantined to `lost`) -> late `job.result` corrects it!
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &dev1,
                &JobResult {
                    job_id: new_id(2),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(T0 + 50),
                    finished_ms: T0 + 60,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 1_020
            )
            .await
            .expect("correct 2"),
            JobResultOutcome::Recorded { state: JobState::Finished, replaced_server_state: Some(JobState::Lost), .. }
        ));
        tx.commit().await.expect("commit");

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_86_pr_87_pr_129_output_chunks_monotonic_cap_and_server_computed_hash() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");
        let now = pg_now_ms(&mut admin).await;

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&NewJob { output_cap_bytes: 16, ..base_job(1, &device, now - 10_000) }).await.expect("e1");
        tx.enqueue_job(&NewJob { output_cap_bytes: 16, ..base_job(2, &device, now - 9_000) }).await.expect("e2");
        tx.commit().await.expect("c");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 2, now, &keys).await.expect("claim").claimed.len(), 2);
        tx.commit().await.expect("c");

        // Grant both jobs.
        for n in [1u32, 2u32] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
            assert!(matches!(
                tx.request_job_start(&device, &StartRequest { job_id: new_id(n), nonce: nonce_from(n as u8) }, now + 1)
                    .await
                    .expect("grant"),
                StartGrantOutcome::Granted(_)
            ));
            tx.commit().await.expect("c");
        }

        // Job 1: append "hello " (stdout, 0..6), duplicate at offset 0 -> Duplicate(6), gap at offset 8 -> Invalid,
        // append "world!" (stderr, 6..12), overflow cap 12..18 -> Invalid.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(701),
                &JobOutput { job_id: new_id(1), stream: Stream::Stdout, offset: 0, data: Bytes(b"hello ".to_vec()) },
                now + 2
            )
            .await
            .expect("chunk 1"),
            JobOutputOutcome::Stored { received: 6, without_grant: false }
        );
        tx.commit().await.expect("c");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(702),
                &JobOutput { job_id: new_id(1), stream: Stream::Stdout, offset: 0, data: Bytes(b"hello ".to_vec()) },
                now + 3
            )
            .await
            .expect("dup chunk"),
            JobOutputOutcome::Duplicate { received: 6 }
        );
        // PR-87: a lower-offset piece whose end would pass `output_cap_bytes` (16) is `Invalid`, not `Duplicate`.
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(709),
                &JobOutput {
                    job_id: new_id(1),
                    stream: Stream::Stdout,
                    offset: 4,
                    data: Bytes(b"0123456789abcdef".to_vec()), // 4 + 16 = 20 > 16
                },
                now + 3
            )
            .await
            .expect("lower-offset over-cap chunk"),
            JobOutputOutcome::Invalid
        );
        tx.commit().await.expect("c");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(703),
                &JobOutput { job_id: new_id(1), stream: Stream::Stderr, offset: 8, data: Bytes(b"gap".to_vec()) },
                now + 4
            )
            .await
            .expect("gap"),
            JobOutputOutcome::Invalid
        );
        tx.commit().await.expect("c");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(704),
                &JobOutput { job_id: new_id(1), stream: Stream::Stderr, offset: 6, data: Bytes(b"world!".to_vec()) },
                now + 5
            )
            .await
            .expect("chunk 2"),
            JobOutputOutcome::Stored { received: 12, without_grant: false }
        );
        tx.commit().await.expect("c");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(705),
                &JobOutput { job_id: new_id(1), stream: Stream::Stdout, offset: 12, data: Bytes(b"123456".to_vec()) },
                now + 6
            )
            .await
            .expect("over cap"),
            JobOutputOutcome::Invalid
        );
        tx.commit().await.expect("c");

        // Record matching result for job 1: server hash == sha256(b"hello world!"), output_mismatch == false!
        let expected_hash = sha256(b"hello world!");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(1),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(now + 1),
                    finished_ms: now + 7,
                    output_bytes: 12,
                    output_kept_bytes: 12,
                    output_sha256: Sha256Hex(expected_hash),
                    check: None,
                    updates: None,
                    restart: None,
                },
                now + 7
            )
            .await
            .expect("result 1"),
            JobResultOutcome::Recorded {
                state: JobState::Finished,
                replaced_server_state: None,
                output_sha256: expected_hash,
                output_mismatch: false,
                started_without_grant: false,
                result_omitted_observed_start: false,
            }
        );
        tx.commit().await.expect("c");

        // PR-129: output after result is NotAllowed.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(706),
                &JobOutput { job_id: new_id(1), stream: Stream::Stdout, offset: 12, data: Bytes(b"!".to_vec()) },
                now + 8
            )
            .await
            .expect("after result"),
            JobOutputOutcome::NotAllowed
        );
        tx.commit().await.expect("c");

        // Job 2: store "abc", agent reports bogus hash -> stored with output_mismatch=true and SERVER'S hash!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(707),
                &JobOutput { job_id: new_id(2), stream: Stream::Stdout, offset: 0, data: Bytes(b"abc".to_vec()) },
                now + 9
            )
            .await
            .expect("chunk j2"),
            JobOutputOutcome::Stored { received: 3, without_grant: false }
        );
        tx.commit().await.expect("c");

        let server_hash_2 = sha256(b"abc");
        let bogus_hash = [0xee; 32];
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(2),
                    state: AgentJobState::Finished,
                    exit_code: Some(1),
                    started_ms: Some(now + 8),
                    finished_ms: now + 10,
                    output_bytes: 3,
                    output_kept_bytes: 3,
                    output_sha256: Sha256Hex(bogus_hash),
                    check: None,
                    updates: None,
                    restart: None,
                },
                now + 10
            )
            .await
            .expect("result 2"),
            JobResultOutcome::Recorded {
                state: JobState::Finished,
                replaced_server_state: None,
                output_sha256: server_hash_2,
                output_mismatch: true,
                started_without_grant: false,
                result_omitted_observed_start: false,
            }
        );
        let rec2 = tx.job_record(&new_id(2)).await.expect("r2").expect("exists");
        assert_eq!(rec2.output_sha256, Some(server_hash_2));
        assert_eq!(rec2.agent_output_sha256, Some(bogus_hash));
        assert!(rec2.output_mismatch);
        tx.commit().await.expect("c");

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_70_mt_99_pr_158_libraries_place_13_locking_and_request_id_idempotency() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let dev1 = id(&fixture_id(1, 6));
        let dev2 = id(&fixture_id(2, 6));
        let scope1 = TenantScope::for_device(&db, &dev1).await.expect("l1").expect("t1");
        let scope2 = TenantScope::for_device(&db, &dev2).await.expect("l2").expect("t2");

        // Add a second device in tenant 1 for multi-device request_id testing.
        let dev1b = new_id(600);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname)
                 VALUES ('{dev1b}', '{}', '{}', now(), 'pc-1b')",
                fixture_id(1, 1),
                fixture_id(1, 2)
            ),
        )
        .await;

        // 1) Global script library CRUD, versioning, approval and withdrawal.
        let g_script = NewScript {
            id: new_id(101),
            name: "flush-dns".to_owned(),
            description: "Flush DNS cache".to_owned(),
            created_by: id(ADMIN),
            created_ms: T0,
        };
        let g_v1 = NewScriptVersion {
            id: new_id(102),
            interpreter: Interpreter::Powershell,
            body: "Clear-DnsClientCache".to_owned(),
            parameters: vec![Value::Object(BTreeMap::from([("name".to_owned(), Value::Str("VERBOSE".to_owned()))]))],
            os_families: vec![OsFamily::Windows],
            timeout_s: 60,
            output_cap_bytes: 4096,
            created_by: id(ADMIN),
            created_ms: T0,
        };
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        let (gs, gv1) = ptx.create_global_script(&g_script, &g_v1).await.expect("create global");
        assert_eq!((gs.name.as_str(), gv1.version, gv1.approved_for_technicians), ("flush-dns", 1, false));
        let g_v2_in = NewScriptVersion { id: new_id(103), body: "ipconfig /flushdns".to_owned(), ..g_v1.clone() };
        let gv2 = ptx.create_global_script_version(&gs.id, &g_v2_in).await.expect("v2").expect("active");
        assert_eq!((gv2.version, gv2.approved_for_technicians), (2, false));
        let approved = ptx
            .set_global_script_version_approval(&gv2.id, true, &id(ADMIN), T0 + 10)
            .await
            .expect("approve")
            .expect("found");
        assert!(approved.changed && approved.version.approved_for_technicians);
        let noop = ptx
            .set_global_script_version_approval(&gv2.id, true, &id(ADMIN), T0 + 11)
            .await
            .expect("noop")
            .expect("found");
        assert!(!noop.changed);
        ptx.commit().await.expect("commit global");

        // 2) Tenant script library CRUD, versioning, approval, and cross-tenant isolation.
        let t_script = NewScript { id: new_id(201), name: "check-disk".to_owned(), ..g_script.clone() };
        let t_v1 = NewScriptVersion { id: new_id(202), ..g_v1.clone() };
        let mut tx = scope1.begin(&db).await.expect("tx1");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let (ts, tv1) = tx.create_tenant_script(&t_script, &t_v1).await.expect("create tenant script");
        assert_eq!((ts.name.as_str(), tv1.version, tv1.approved_for_technicians), ("check-disk", 1, false));
        let approved_t = tx
            .set_tenant_script_version_approval(&tv1.id, true, &id(ADMIN), T0 + 20)
            .await
            .expect("approve t")
            .expect("found");
        assert!(approved_t.changed && approved_t.version.approved_for_technicians);
        tx.commit().await.expect("commit t1");

        // Tenant 2 cannot see or lock tenant 1's script version.
        let mut tx2 = scope2.begin(&db).await.expect("tx2");
        assert_eq!(tx2.lock_tenant(Hold::Shared).await.expect("t2"), Some(false));
        assert_eq!(tx2.lock_tenant_script_version(&tv1.id).await.expect("foreign lock"), None);
        tx2.commit().await.expect("c2");

        // Seed live sessions for ADMIN and tech1 so enqueue_job_request holds Place::Operator exclusively (PR-158, MT-99).
        let admin_sess = new_id(701);
        let tech1 = id(&fixture_id(1, 0x40));
        let tech_sess = new_id(702);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at, last_seen_at)
                 VALUES ('{admin_sess}', '{ADMIN}', decode(repeat('c1', 32), 'hex'), now(), now() + interval '1 day', now()),
                        ('{tech_sess}', '{tech1}', decode(repeat('c2', 32), 'hex'), now(), now() + interval '1 day', now())"
            ),
        )
        .await;

        // 3) MT-99 Place-13 lock serialization: TenantTx locking a global script version serializes against
        // PlatformTx withdrawing its approval — AND enqueue_job_request succeeds right after Place-13 lock!
        let mut runner = scope1.begin(&db).await.expect("runner");
        assert!(runner.lock_actor(&id(ADMIN), &admin_sess).await.expect("actor").is_some());
        assert_eq!(runner.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let locked_gv2 = runner.lock_global_script_version(&gv2.id).await.expect("lock gv2").expect("exists");
        assert!(locked_gv2.approved_for_technicians);
        assert_eq!(locked_gv2.script_archived_ms, None);

        let (db_w, gv2_id) = (db.clone(), gv2.id.clone());
        let withdrawer = tokio::spawn(async move {
            let mut ptx = PlatformTx::begin(&db_w).await.expect("ptx");
            let res = ptx
                .set_global_script_version_approval(&gv2_id, false, &id(ADMIN), T0 + 30)
                .await
                .expect("withdraw")
                .expect("found");
            ptx.commit().await.expect("commit withdraw");
            res
        });
        until_waiting(&db, 1).await;

        // Enqueue a job from the locked global version (Place 13 already held; insert has no turn per MT-99!).
        let req_id = new_id(300);
        let fp = sha256(b"canonical-request-v1");
        let batch = vec![
            NewJob {
                global_script_version: Some(gv2.id.clone()),
                request_id: Some(req_id.clone()),
                request_fingerprint: Some(fp),
                ..base_job(301, &dev1, T0 + 25)
            },
            NewJob {
                global_script_version: Some(gv2.id.clone()),
                request_id: Some(req_id.clone()),
                request_fingerprint: Some(fp),
                ..base_job(302, &dev1b, T0 + 25)
            },
        ];
        assert_eq!(
            runner.enqueue_job_request(&id(ADMIN), &req_id, fp, &batch).await.expect("batch create"),
            EnqueueRequestOutcome::Created(vec![new_id(301), new_id(302)])
        );
        // Taking a Place-12 lock AFTER Place-13 is refused by Held (MT-95)!
        assert_eq!(
            runner.erase_job_secret(&new_id(301)).await.expect_err("place 12 after 13").kind(),
            ErrorKind::LockOrder
        );
        runner.commit().await.expect("commit runner");

        // Now withdrawer finishes, and a subsequent runner locking gv2 sees approval withdrawn (MT-99)!
        let withdrawn = withdrawer.await.expect("withdrawer");
        assert!(withdrawn.changed && !withdrawn.version.approved_for_technicians);

        let mut runner2 = scope1.begin(&db).await.expect("runner2");
        assert_eq!(runner2.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(
            !runner2.lock_global_script_version(&gv2.id).await.expect("lock").expect("exists").approved_for_technicians
        );
        runner2.commit().await.expect("commit");

        // 4) PR-158 request_id idempotency & 409 conflict:
        // Exact repeat (same fingerprint and target devices, even with fresh job IDs) -> Duplicate with original IDs!
        let repeat_batch = vec![
            NewJob {
                global_script_version: Some(gv2.id.clone()),
                request_id: Some(req_id.clone()),
                request_fingerprint: Some(fp),
                ..base_job(391, &dev1, T0 + 40)
            },
            NewJob {
                global_script_version: Some(gv2.id.clone()),
                request_id: Some(req_id.clone()),
                request_fingerprint: Some(fp),
                ..base_job(392, &dev1b, T0 + 40)
            },
        ];
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert!(tx.lock_actor(&id(ADMIN), &admin_sess).await.expect("actor").is_some());
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let dup = tx.enqueue_job_request(&id(ADMIN), &req_id, fp, &repeat_batch).await.expect("repeat");
        match dup {
            EnqueueRequestOutcome::Duplicate(mut ids) => {
                ids.sort();
                let mut expected = vec![new_id(301), new_id(302)];
                expected.sort();
                assert_eq!(ids, expected);
            }
            other => panic!("expected Duplicate, got {other:?}"),
        }

        // Different fingerprint with same request_id -> Conflict (409)!
        let other_fp = sha256(b"different-request");
        let conflict_batch = vec![NewJob {
            global_script_version: Some(gv2.id.clone()),
            request_id: Some(req_id.clone()),
            request_fingerprint: Some(other_fp),
            ..base_job(393, &dev1, T0 + 41)
        }];
        assert_eq!(
            tx.enqueue_job_request(&id(ADMIN), &req_id, other_fp, &conflict_batch).await.expect("conflict"),
            EnqueueRequestOutcome::Conflict
        );
        tx.commit().await.expect("commit");

        // Same request_id by a DIFFERENT operator in the same tenant succeeds independently!
        let other_op_batch = vec![NewJob {
            author: tech1.clone(),
            request_id: Some(req_id.clone()),
            request_fingerprint: Some(fp),
            ..base_job(394, &dev1, T0 + 42)
        }];
        let mut tx = scope1.begin(&db).await.expect("tx tech");
        assert!(tx.lock_actor(&tech1, &tech_sess).await.expect("tech actor").is_some());
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.enqueue_job_request(&tech1, &req_id, fp, &other_op_batch).await.expect("other author"),
            EnqueueRequestOutcome::Created(vec![new_id(394)])
        );
        tx.commit().await.expect("commit");

        // 5) Migration 0007 CHECK constraints refuse malformed rows (MT-90).
        let bad_grant = exec(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET state = 'granted', start_nonce_sha256 = NULL, granted_at = NULL WHERE id = '{}'",
                new_id(301)
            ),
        )
        .await
        .expect_err("granted without nonce hash");
        assert_eq!(sqlstate(&bad_grant), "23514");
        assert!(bad_grant.to_string().contains("jobs_grant_record"), "{bad_grant}");

        let bad_cancel = exec(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET cancel_resolved_at = now(), cancelled_at = NULL, cancelled_by = NULL WHERE id = '{}'",
                new_id(301)
            ),
        )
        .await
        .expect_err("cancel_resolved_at without cancelled_at");
        assert_eq!(sqlstate(&bad_cancel), "23514");
        assert!(bad_cancel.to_string().contains("jobs_cancel_record"), "{bad_cancel}");

        let bad_req =
            exec(&mut admin, &format!("UPDATE app.jobs SET request_fingerprint = NULL WHERE id = '{}'", new_id(301)))
                .await
                .expect_err("request_id without request_fingerprint");
        assert_eq!(sqlstate(&bad_req), "23514");
        assert!(bad_req.to_string().contains("jobs_request_id_record"), "{bad_req}");

        let bad_restore = exec(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET restore_reconcile_needed = true, restore_lost_at = NULL WHERE id = '{}'",
                new_id(301)
            ),
        )
        .await
        .expect_err("restore_reconcile_needed without restore_lost_at");
        assert_eq!(sqlstate(&bad_restore), "23514");
        assert!(bad_restore.to_string().contains("jobs_restore_reconcile_record"), "{bad_restore}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn racing_cancel_vs_grant_device_and_tenant_revocation_and_sweep_skip_locked() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let dev1 = id(&fixture_id(1, 6));
        let dev2 = id(&fixture_id(2, 6));
        let scope1 = TenantScope::for_device(&db, &dev1).await.expect("lookup 1").expect("tenant 1");
        let scope2 = TenantScope::for_device(&db, &dev2).await.expect("lookup 2").expect("tenant 2");
        let keys = keys_v1();
        // Anchor unrelated fixture jobs to PostgreSQL time so granted job 502 stays outside the 30-day
        // reconciliation sweep regardless of calendar date (MT-93, PR-139, PR-156).
        let base_ms = pg_now_ms(&mut admin).await;

        // 1) Racing cancel_job vs request_job_start on an acknowledged job:
        //    Place::Device serializes them so EITHER cancel wins before grant (and grant is refused as
        //    Cancelled) OR grant wins first (and cancel records CancelRequestedAfterGrant), never both!
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&base_job(501, &dev1, base_ms)).await.expect("enqueue 501");
        tx.commit().await.expect("commit");
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&dev1, 4, base_ms + 1, &keys).await.expect("claim").claimed.len(), 1);
        tx.commit().await.expect("commit");
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(&dev1, &JobAck::Accepted { job_id: new_id(501) }, base_ms + 2).await.expect("ack"),
            JobAckOutcome::Acknowledged
        );
        tx.commit().await.expect("commit");

        // Hold Place::Device inside the grant transaction while cancel_job waits on Place::Device.
        let mut holder = scope1.begin(&db).await.expect("holder");
        assert_eq!(holder.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            holder
                .request_job_start(&dev1, &StartRequest { job_id: new_id(501), nonce: nonce_from(51) }, base_ms + 3)
                .await
                .expect("grant"),
            StartGrantOutcome::Granted(_)
        ));

        let (db_c, scope1_c) = (db.clone(), scope1.clone());
        let canceller = tokio::spawn(async move {
            let mut tx = scope1_c.begin(&db_c).await.expect("cancel tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
            let out = tx.cancel_job(&new_id(501), &id(ADMIN), base_ms + 4).await.expect("cancel");
            tx.commit().await.expect("commit");
            out
        });
        until_waiting(&db, 1).await;
        holder.commit().await.expect("commit grant");

        assert_eq!(
            canceller.await.expect("canceller"),
            CancelJobOutcome::CancelRequestedAfterGrant { device_id: dev1.clone(), state: JobState::Granted }
        );

        // 2) revoke_device revokes a `granted` job (clearing cancel_resolved_at/restore_reconcile_needed and secret).
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.revoke_device(&dev1, base_ms + 10).await.expect("revoke device"),
            crate::RevokedDevice::Revoked { jobs_revoked: 1, .. }
        ));
        let rec501 = tx.job_record(&new_id(501)).await.expect("rec501").expect("exists");
        assert_eq!(rec501.state, JobState::Revoked);
        assert_eq!(rec501.cancel_resolved_ms, Some(base_ms + 10));
        assert!(!rec501.restore_reconcile_needed);
        tx.commit().await.expect("commit");

        // 3) archive_tenant revokes a `granted` job in tenant 2.
        let mut tx = scope2.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&base_job(502, &dev2, base_ms)).await.expect("enqueue 502");
        tx.commit().await.expect("commit");
        let mut tx = scope2.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&dev2, 4, base_ms + 1, &keys).await.expect("claim 2").claimed.len(), 1);
        tx.commit().await.expect("commit");
        let mut tx = scope2.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.request_job_start(&dev2, &StartRequest { job_id: new_id(502), nonce: nonce_from(52) }, base_ms + 2)
                .await
                .expect("grant 502"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit");

        // 4) x_due_job_expiry uses FOR NO KEY UPDATE SKIP LOCKED:
        //    Hold a lock on an expired job in holder_exp, and verify due_job_expiry skips it without blocking
        //    and still returns another due job!
        let now_pg = pg_now_ms(&mut admin).await;
        let mut tx = scope2.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&NewJob {
            created_ms: now_pg - 10_000,
            expires_ms: now_pg - 1_000,
            ..base_job(503, &dev2, now_pg - 10_000)
        })
        .await
        .expect("enqueue 503");
        tx.enqueue_job(&NewJob {
            created_ms: now_pg - 9_999,
            expires_ms: now_pg - 999,
            ..base_job(504, &dev2, now_pg - 9_999)
        })
        .await
        .expect("enqueue 504");
        tx.commit().await.expect("commit");

        let mut holder_exp = scope2.begin(&db).await.expect("holder_exp");
        assert_eq!(holder_exp.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        // Lock dev2 and job 503 via expire_job (uncommitted).
        assert!(holder_exp.expire_job(&new_id(503), now_pg).await.expect("hold 503"));

        let due = cross_tenant::due_job_expiry(&db, 10).await.expect("due sweep skip locked");
        assert_eq!(due.iter().map(|d| d.id.clone()).collect::<Vec<_>>(), [new_id(504)]);
        let _ = holder_exp.rollback().await;

        // Now archive tenant 2 and verify the `granted` job (502) plus queued jobs (503, 504) are all revoked.
        let mut tx = scope2.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("t excl"), Some(false));
        assert!(matches!(
            tx.archive_tenant(&id(ADMIN), now_pg + 200).await.expect("archive"),
            crate::ArchiveOutcome::Archived(counts) if counts.jobs_revoked == 3
        ));
        assert_eq!(tx.job_record(&new_id(502)).await.expect("rec502").expect("exists").state, JobState::Revoked);
        tx.commit().await.expect("commit");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn review_edge_cases_restore_cancel_race_reconnect_order_late_correction_and_audit_headroom() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let keys1 = keys_v1();
        let keys2 = keys_v2_only();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        // 1) Concurrent race where cancel_job wins BEFORE request_job_start (PR-154, PR-156):
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&base_job(601, &device, T0)).await.expect("e601");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 1, &keys1).await.expect("claim").claimed.len(), 1);
        tx.commit().await.expect("commit");

        let mut cancel_holder = scope.begin(&db).await.expect("cancel holder");
        assert_eq!(cancel_holder.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            cancel_holder.cancel_job(&new_id(601), &id(ADMIN), T0 + 2).await.expect("cancel wins"),
            CancelJobOutcome::CancelledBeforeGrant { device_id: device.clone(), cancel_owed: true }
        );
        let (db_g, scope_g, dev_g) = (db.clone(), scope.clone(), device.clone());
        let granter = tokio::spawn(async move {
            let mut tx = scope_g.begin(&db_g).await.expect("grant tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
            let out = tx
                .request_job_start(&dev_g, &StartRequest { job_id: new_id(601), nonce: nonce_from(61) }, T0 + 3)
                .await
                .expect("grant after cancel");
            tx.commit().await.expect("commit");
            out
        });
        until_waiting(&db, 1).await;
        cancel_holder.commit().await.expect("commit cancel");
        assert!(matches!(
            granter.await.expect("granter"),
            StartGrantOutcome::Refused(refusal) if refusal.reason == StartRefusalReason::Cancelled
        ));

        // Late authentic job.result correction over post-offer cancelled job 601 (PR-83, PR-148):
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(601),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(T0 + 2),
                    finished_ms: T0 + 5,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 6,
            )
            .await
            .expect("late correction over cancelled"),
            JobResultOutcome::Recorded {
                state: JobState::Finished,
                replaced_server_state: Some(JobState::Cancelled),
                ..
            }
        ));
        let rec601 = tx.job_record(&new_id(601)).await.expect("r601").expect("exists");
        assert_eq!(rec601.cancel_resolved_ms, Some(T0 + 6));
        tx.commit().await.expect("commit");

        // 2) record_job_status and append_job_output return NotAllowed on JobState::Refused (PR-83, PR-129, PR-154):
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&base_job(602, &device, T0 + 10)).await.expect("e602");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 11, &keys1).await.expect("claim 602").claimed.len(), 1);
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Refused { job_id: new_id(602), reason: AckReason::Unsupported },
                T0 + 12
            )
            .await
            .expect("refuse 602"),
            JobAckOutcome::Refused { reason: AckReason::Unsupported }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_status(
                &device,
                &JobStatus { job_id: new_id(602), state: AgentJobState::Running, started_ms: T0 + 13 },
                T0 + 13,
            )
            .await
            .expect("status on refused"),
            JobStatusOutcome::NotAllowed
        );
        tx.commit().await.expect("commit");

        let now = pg_now_ms(&mut admin).await;
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.append_job_output(
                &device,
                &new_id(699),
                &JobOutput { job_id: new_id(602), offset: 0, stream: Stream::Stdout, data: Bytes(b"no".to_vec()) },
                now,
            )
            .await
            .expect("output on refused"),
            JobOutputOutcome::NotAllowed
        );
        tx.commit().await.expect("commit");

        // 3) TenantTx::quarantine_restored_jobs preserves unresolved cancelled_at (PR-148, PR-156) AND
        //    device_reconnect_work emits owed_cancels -> reminders -> unexpired sent offers while withholding
        //    expired sent offers and listing unreadable_sent!
        //    Seed:
        //      603: granted + cancelled (unresolved cancel) -> quarantined to `lost` with cancel_resolved_at STILL NULL!
        //      604: granted (no cancel) -> quarantined to `lost` with restore_reconcile_needed = true (reminder only)
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&base_job(603, &device, T0 + 20)).await.expect("e603");
        tx.enqueue_job(&base_job(604, &device, T0 + 21)).await.expect("e604");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 22, &keys1).await.expect("claim 603/604").claimed.len(), 2);
        tx.commit().await.expect("commit");
        for (n, b) in [(603u32, 63u8), (604u32, 64u8)] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
            assert!(matches!(
                tx.request_job_start(&device, &StartRequest { job_id: new_id(n), nonce: nonce_from(b) }, T0 + 23)
                    .await
                    .expect("grant"),
                StartGrantOutcome::Granted(_)
            ));
            tx.commit().await.expect("commit");
        }
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.cancel_job(&new_id(603), &id(ADMIN), T0 + 24).await.expect("cancel 603"),
            CancelJobOutcome::CancelRequestedAfterGrant { device_id: device.clone(), state: JobState::Granted }
        );
        tx.commit().await.expect("commit");

        // Quarantine via TenantTx::quarantine_restored_jobs (requires Tenant Exclusive)!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("shared"), Some(false));
        assert_eq!(tx.quarantine_restored_jobs(T0 + 30).await.expect_err("needs excl").kind(), ErrorKind::LockOrder);
        let _ = tx.rollback().await;

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        assert_eq!(tx.quarantine_restored_jobs(T0 + 30).await.expect("quarantine"), 2);
        let rec603 = tx.job_record(&new_id(603)).await.expect("r603").expect("exists");
        assert_eq!(rec603.state, JobState::Lost);
        assert!(rec603.cancelled_ms.is_some());
        assert_eq!(rec603.cancel_resolved_ms, None, "restore quarantine must NOT resolve pending cancellations");
        assert!(rec603.restore_reconcile_needed);
        tx.commit().await.expect("commit");

        // Now add 3 `sent` jobs for reconnect ordering checks:
        //   605: unexpired sent (normal offer)
        //   606: expired sent (MUST be withheld from offers)
        //   607: unexpired sent with v1 secret (MUST appear in unreadable_sent under keys2!)
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&base_job(605, &device, T0 + 40)).await.expect("e605");
        tx.enqueue_job(&NewJob { expires_ms: T0 + 50, ..base_job(606, &device, T0 + 41) }).await.expect("e606");
        tx.enqueue_job(&secret_job(607, &device, T0 + 42, &keys1, "sent-unreadable-sec")).await.expect("e607");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 45, &keys1).await.expect("claim 605..607").claimed.len(), 3);
        tx.commit().await.expect("commit");

        // At now = T0 + 60 (past 606's expiry of T0 + 50), with keys2 (cannot open 607's v1 secret):
        let mut rtx = scope.begin_read(&db).await.expect("read");
        let work = rtx.device_reconnect_work(&device, T0 + 60, &keys2).await.expect("reconnect work");
        assert_eq!(work.owed_cancels, [new_id(603)], "cancelled restored job 603 MUST still get job.cancel first");
        assert_eq!(work.reminders.iter().map(|r| r.job_id.clone()).collect::<Vec<_>>(), [new_id(603), new_id(604)]);
        assert_eq!(
            work.sent_offers.iter().map(|o| o.job_id.clone()).collect::<Vec<_>>(),
            [new_id(605)],
            "only unexpired readable sent offer 605 is sent"
        );
        assert_eq!(work.unreadable_sent, [new_id(607)], "unreadable sent offer 607 withheld and reported");
        let _ = rtx.rollback().await;

        // 4) Restore-reconciled job.result with missing output chunks (PR-148 spool-gone waiver):
        //    Agent reports output_kept_bytes = 50 with its hash, server has 0 stored chunks -> stores result
        //    with output_mismatch = true and preserves server SHA-256 of empty bytes!
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let spool_gone = tx
            .record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(604),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(T0 + 23),
                    finished_ms: T0 + 28,
                    output_bytes: 50,
                    output_kept_bytes: 50,
                    output_sha256: Sha256Hex::of(b"spool was cleared before restore"),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 70,
            )
            .await
            .expect("spool gone result");
        assert_eq!(
            spool_gone,
            JobResultOutcome::Recorded {
                state: JobState::Finished,
                replaced_server_state: Some(JobState::Lost),
                output_sha256: sha256(&[]),
                output_mismatch: true,
                started_without_grant: false,
                result_omitted_observed_start: false,
            }
        );
        tx.commit().await.expect("commit");

        // 5) MAX_JOB_AUDIT_PARAMS_BYTES headroom (MT-91 65,536-byte limit):
        //    Oversized public env (>60 KiB) refused cleanly at enqueue_job, while ~58 KiB env succeeds through
        //    BOTH enqueue_job AND record_job_result with a valid MT-91 audit entry!
        let mut oversized_env = BTreeMap::new();
        for i in 0..20u32 {
            oversized_env.insert(format!("BIG_{i:02}"), "x".repeat(3_500));
        }
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.enqueue_job(&NewJob { env: oversized_env, ..base_job(608, &device, T0 + 80) })
                .await
                .expect_err("exceeds MT-91 headroom")
                .kind(),
            ErrorKind::Invalid
        );
        let _ = tx.rollback().await;

        let mut near_cap_env = BTreeMap::new();
        for i in 0..15u32 {
            near_cap_env.insert(format!("CAP_{i:02}"), "y".repeat(3_800));
        }
        // Finish 605..607 first so slot is free for 609.
        for n in 605..=607u32 {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
            assert!(matches!(
                tx.cancel_job(&new_id(n), &id(ADMIN), T0 + 85).await.expect("cancel"),
                CancelJobOutcome::CancelledBeforeGrant { .. }
            ));
            tx.commit().await.expect("commit");
        }
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        tx.enqueue_job(&NewJob { env: near_cap_env, ..base_job(609, &device, T0 + 90) }).await.expect("near cap ok");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 91, &keys1).await.expect("claim 609").claimed.len(), 1);
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.record_job_result(
                &device,
                &JobResult {
                    job_id: new_id(609),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: Some(T0 + 92),
                    finished_ms: T0 + 93,
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(&[]),
                    check: None,
                    updates: None,
                    restart: None,
                },
                T0 + 94,
            )
            .await
            .expect("near cap result"),
            JobResultOutcome::Recorded { state: JobState::Finished, .. }
        ));
        tx.commit().await.expect("near cap audit entry MUST fit under MT-91 65,536-byte limit");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn review_library_pagination_archival_parameter_cap_concurrent_versions_and_request_race() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(6).await;
        let dev1 = id(&fixture_id(1, 6));
        let dev1b = new_id(920);
        let site1 = fixture_id(1, 2);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at)
                 VALUES ('{dev1b}', '{}', '{site1}', now())",
                fixture_id(1, 1)
            ),
        )
        .await;
        let admin_sess = new_id(921);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at, last_seen_at)
                 VALUES ('{admin_sess}', '{ADMIN}', decode(repeat('b1', 32), 'hex'), now(), now() + interval '1 day', now())"
            ),
        )
        .await;
        let scope1 = TenantScope::for_device(&db, &dev1).await.expect("l1").expect("t1");

        // 1) Guard checks on enqueue_job and enqueue_job_request (MT-95, MT-97, PR-158):
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(
            tx.enqueue_job(&base_job(701, &dev1, T0)).await.expect_err("enqueue without tenant lock").kind(),
            ErrorKind::LockOrder
        );
        let _ = tx.rollback().await;

        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let fp1 = sha256(b"race-fp-1");
        let req = new_id(750);
        let batch_a =
            vec![NewJob { request_id: Some(req.clone()), request_fingerprint: Some(fp1), ..base_job(702, &dev1, T0) }];
        assert_eq!(
            tx.enqueue_job_request(&id(ADMIN), &req, fp1, &batch_a)
                .await
                .expect_err("enqueue_job_request without operator lock")
                .kind(),
            ErrorKind::LockOrder
        );
        let _ = tx.rollback().await;

        // 2) Concurrent enqueue_job_request race with same request_id and DISJOINT device sets (PR-158):
        //    Place::Operator serializes them so the second sees the first's committed row and returns Conflict!
        let mut tx_a = scope1.begin(&db).await.expect("tx_a");
        assert!(tx_a.lock_actor(&id(ADMIN), &admin_sess).await.expect("actor a").is_some());
        assert_eq!(tx_a.lock_tenant(Hold::Shared).await.expect("t a"), Some(false));
        assert_eq!(
            tx_a.enqueue_job_request(&id(ADMIN), &req, fp1, &batch_a).await.expect("create a"),
            EnqueueRequestOutcome::Created(vec![new_id(702)])
        );

        let (db_b, scope_b, req_b, sess_b, dev1b_c) =
            (db.clone(), scope1.clone(), req.clone(), admin_sess.clone(), dev1b.clone());
        let fp2 = sha256(b"race-fp-disjoint-device");
        let racer = tokio::spawn(async move {
            let mut tx_b = scope_b.begin(&db_b).await.expect("tx_b");
            assert!(tx_b.lock_actor(&id(ADMIN), &sess_b).await.expect("actor b").is_some());
            assert_eq!(tx_b.lock_tenant(Hold::Shared).await.expect("t b"), Some(false));
            let batch_b = vec![NewJob {
                request_id: Some(req_b.clone()),
                request_fingerprint: Some(fp2),
                ..base_job(703, &dev1b_c, T0 + 1)
            }];
            let out = tx_b.enqueue_job_request(&id(ADMIN), &req_b, fp2, &batch_b).await.expect("conflict b");
            tx_b.commit().await.expect("commit b");
            out
        });
        until_waiting(&db, 1).await;
        tx_a.commit().await.expect("commit a");
        assert_eq!(racer.await.expect("racer"), EnqueueRequestOutcome::Conflict);
        assert_eq!(count(&mut admin, &format!("SELECT count(*) FROM app.jobs WHERE request_id = '{req}'")).await, 1);

        // 3) Library CRUD, parameter size cap (>256 KiB refused), pagination, archival, script_archived_ms,
        //    and concurrent version creation (MT-70, MT-99):
        let big_params = vec![Value::Str("p".repeat(262_200))];
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        assert_eq!(
            ptx.create_global_script(
                &NewScript {
                    id: new_id(810),
                    name: "Too Big Params".to_owned(),
                    description: String::new(),
                    created_by: id(ADMIN),
                    created_ms: T0,
                },
                &NewScriptVersion {
                    id: new_id(811),
                    interpreter: Interpreter::Sh,
                    body: "true".to_owned(),
                    parameters: big_params,
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0,
                },
            )
            .await
            .expect_err("oversized parameters JSON")
            .kind(),
            ErrorKind::Invalid
        );
        let _ = ptx.rollback().await;

        // Create two global scripts and page over them; create concurrent versions 2 and 3.
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        let (gs_a, gv_a1) = ptx
            .create_global_script(
                &NewScript {
                    id: new_id(820),
                    name: "Alpha Global".to_owned(),
                    description: "first".to_owned(),
                    created_by: id(ADMIN),
                    created_ms: T0,
                },
                &NewScriptVersion {
                    id: new_id(821),
                    interpreter: Interpreter::Sh,
                    body: "echo 1".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0,
                },
            )
            .await
            .expect("gs_a");
        let (gs_b, _gv_b1) = ptx
            .create_global_script(
                &NewScript {
                    id: new_id(822),
                    name: "Beta Global".to_owned(),
                    description: "second".to_owned(),
                    created_by: id(ADMIN),
                    created_ms: T0 + 1,
                },
                &NewScriptVersion {
                    id: new_id(823),
                    interpreter: Interpreter::Sh,
                    body: "echo b".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0 + 1,
                },
            )
            .await
            .expect("gs_b");
        ptx.commit().await.expect("commit globals");

        let mut pr = PlatformTx::begin_read(&db).await.expect("pr");
        let page1 = pr.global_scripts_page(None, 1).await.expect("gp1");
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].id, gs_a.id);
        let page2 = pr.global_scripts_page(Some(&gs_a.name), 10).await.expect("gp2");
        assert_eq!(page2.first().map(|s| &s.id), Some(&gs_b.id));
        assert!(!page2.iter().any(|s| s.id == gs_a.id));
        let _ = pr.rollback().await;

        // Concurrent create_global_script_version serializes on Place::GlobalScript -> distinct versions 2 and 3!
        let mut ptx1 = PlatformTx::begin(&db).await.expect("ptx1");
        let gv_a2 = ptx1
            .create_global_script_version(
                &gs_a.id,
                &NewScriptVersion {
                    id: new_id(824),
                    interpreter: Interpreter::Sh,
                    body: "echo 2".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0 + 2,
                },
            )
            .await
            .expect("gv_a2")
            .expect("exists");
        assert_eq!(gv_a2.version, 2);

        let (db_v, gs_a_id) = (db.clone(), gs_a.id.clone());
        let gv3_task = tokio::spawn(async move {
            let mut ptx2 = PlatformTx::begin(&db_v).await.expect("ptx2");
            let v = ptx2
                .create_global_script_version(
                    &gs_a_id,
                    &NewScriptVersion {
                        id: new_id(825),
                        interpreter: Interpreter::Sh,
                        body: "echo 3".to_owned(),
                        parameters: Vec::new(),
                        os_families: vec![OsFamily::Linux],
                        timeout_s: 60,
                        output_cap_bytes: 1024,
                        created_by: id(ADMIN),
                        created_ms: T0 + 3,
                    },
                )
                .await
                .expect("gv_a3")
                .expect("exists");
            ptx2.commit().await.expect("commit gv3");
            v
        });
        until_waiting(&db, 1).await;
        ptx1.commit().await.expect("commit gv2");
        assert_eq!(gv3_task.await.expect("gv3").version, 3);

        // Archive global script -> idempotent on repeat, new versions refused, and lock_global_script_version
        // exposes script_archived_ms!
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        assert_eq!(ptx.archive_global_script(&gs_a.id, T0 + 10).await.expect("arch"), Some(true));
        ptx.commit().await.expect("commit");
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        assert_eq!(ptx.archive_global_script(&gs_a.id, T0 + 11).await.expect("arch again"), Some(false));
        ptx.commit().await.expect("commit");

        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let locked_arch = tx.lock_global_script_version(&gv_a1.id).await.expect("lock arch").expect("exists");
        assert_eq!(locked_arch.script_archived_ms, Some(T0 + 10));
        tx.commit().await.expect("commit");

        // Tenant library: create_tenant_script_version, tenant_scripts_page, archive_tenant_script, script_archived_ms.
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let (ts, tv1) = tx
            .create_tenant_script(
                &NewScript {
                    id: new_id(830),
                    name: "Zeta Tenant".to_owned(),
                    description: "tenant script".to_owned(),
                    created_by: id(ADMIN),
                    created_ms: T0 + 20,
                },
                &NewScriptVersion {
                    id: new_id(831),
                    interpreter: Interpreter::Powershell,
                    body: "Write-Output 1".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Windows],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0 + 20,
                },
            )
            .await
            .expect("ts");
        tx.commit().await.expect("commit");

        // Concurrent create_tenant_script_version serializes on Place::TenantScript -> versions 2 and 3!
        let mut ttx1 = scope1.begin(&db).await.expect("ttx1");
        assert_eq!(ttx1.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let tv2 = ttx1
            .create_tenant_script_version(
                &ts.id,
                &NewScriptVersion {
                    id: new_id(832),
                    interpreter: Interpreter::Powershell,
                    body: "Write-Output 2".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Windows],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0 + 21,
                },
            )
            .await
            .expect("tv2")
            .expect("exists");
        assert_eq!(tv2.version, 2);

        let (db_tv, scope_tv, ts_id) = (db.clone(), scope1.clone(), ts.id.clone());
        let tv3_task = tokio::spawn(async move {
            let mut ttx2 = scope_tv.begin(&db_tv).await.expect("ttx2");
            assert_eq!(ttx2.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
            let v = ttx2
                .create_tenant_script_version(
                    &ts_id,
                    &NewScriptVersion {
                        id: new_id(833),
                        interpreter: Interpreter::Powershell,
                        body: "Write-Output 3".to_owned(),
                        parameters: Vec::new(),
                        os_families: vec![OsFamily::Windows],
                        timeout_s: 60,
                        output_cap_bytes: 1024,
                        created_by: id(ADMIN),
                        created_ms: T0 + 22,
                    },
                )
                .await
                .expect("tv3")
                .expect("exists");
            ttx2.commit().await.expect("commit tv3");
            v
        });
        until_waiting(&db, 1).await;
        ttx1.commit().await.expect("commit tv2");
        assert_eq!(tv3_task.await.expect("tv3").version, 3);

        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.archive_tenant_script(&ts.id, T0 + 30).await.expect("arch ts"), Some(true));
        tx.commit().await.expect("commit");

        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let locked_tv1 = tx.lock_tenant_script_version(&tv1.id).await.expect("lock tv1").expect("exists");
        assert_eq!(locked_tv1.script_archived_ms, Some(T0 + 30));
        let tpage = tx.tenant_scripts_page(None, 50).await.expect("tpage");
        assert!(tpage.iter().any(|s| s.id == ts.id && s.archived_ms == Some(T0 + 30)));
        tx.commit().await.expect("commit");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_70_mt_37_global_script_versions_page_and_platform_read_operator_tenants() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;

        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        let (gs, gv1) = ptx
            .create_global_script(
                &NewScript {
                    id: new_id(860),
                    name: "Paged Global".to_owned(),
                    description: "paged".to_owned(),
                    created_by: id(ADMIN),
                    created_ms: T0,
                },
                &NewScriptVersion {
                    id: new_id(861),
                    interpreter: Interpreter::Sh,
                    body: "echo v1".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0,
                },
            )
            .await
            .expect("gs");
        let gv2 = ptx
            .create_global_script_version(
                &gs.id,
                &NewScriptVersion {
                    id: new_id(862),
                    interpreter: Interpreter::Sh,
                    body: "echo v2".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0 + 1,
                },
            )
            .await
            .expect("gv2")
            .expect("active");
        let gv3 = ptx
            .create_global_script_version(
                &gs.id,
                &NewScriptVersion {
                    id: new_id(863),
                    interpreter: Interpreter::Sh,
                    body: "echo v3".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 1024,
                    created_by: id(ADMIN),
                    created_ms: T0 + 2,
                },
            )
            .await
            .expect("gv3")
            .expect("active");
        assert!(
            ptx.set_global_script_version_approval(&gv1.id, true, &id(ADMIN), T0 + 10)
                .await
                .expect("app1")
                .expect("found")
                .changed
        );
        assert!(
            ptx.set_global_script_version_approval(&gv3.id, true, &id(ADMIN), T0 + 11)
                .await
                .expect("app3")
                .expect("found")
                .changed
        );
        ptx.commit().await.expect("commit");

        let mut pr = PlatformTx::begin_read(&db).await.expect("pr");
        assert!(pr.global_script_versions_page(&gs.id, false, None, 0).await.expect("zero").is_empty());

        let all_p1 = pr.global_script_versions_page(&gs.id, false, None, 2).await.expect("all p1");
        assert_eq!(all_p1.iter().map(|v| v.version).collect::<Vec<_>>(), [3, 2]);
        let all_p2 = pr.global_script_versions_page(&gs.id, false, Some(2), 2).await.expect("all p2");
        assert_eq!(all_p2.iter().map(|v| v.version).collect::<Vec<_>>(), [1]);

        let app_p1 = pr.global_script_versions_page(&gs.id, true, None, 1).await.expect("app p1");
        assert_eq!(app_p1.iter().map(|v| v.version).collect::<Vec<_>>(), [3]);
        let app_p2 = pr.global_script_versions_page(&gs.id, true, Some(3), 10).await.expect("app p2");
        assert_eq!(app_p2.iter().map(|v| v.version).collect::<Vec<_>>(), [1]);
        assert!(app_p2.iter().all(|v| v.approved_for_technicians && v.id != gv2.id));

        // PlatformTx::operator_tenants runs inside the same REPEATABLE READ, READ ONLY snapshot.
        let tech1 = id(&fixture_id(1, 0x40));
        let roles = pr.operator_tenants(&tech1).await.expect("roles");
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].role, crate::Role::Technician);
        let _ = pr.rollback().await;

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_81_pr_145_mt_23_wake_listener_reconcile_query_and_journal_full_alert() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else {
            return;
        };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let _ = sqlx::Connection::close(admin).await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let tenant_a = id(&fixture_id(1, 1));
        let dev_a = id(&fixture_id(1, 6));
        let dev_b = new_id(901);
        let site_a = id(&fixture_id(1, 2));
        let scope = TenantScope::for_device(&db, &dev_a).await.expect("scope").expect("found");

        // Add a second device in tenant A so reconcile can test connected-device filtering & 4-slot cap.
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        assert!(
            tx.insert_device(&crate::NewDevice {
                id: dev_b.clone(),
                site: site_a,
                enrollment_token: None,
                public_key: [0x91; 32],
                hostname: Some("host-b".to_owned()),
                os_family: Some(OsFamily::Linux),
                os_version: None,
                arch: None,
                agent_version: None,
                enrolled_ms: T0,
            })
            .await
            .expect("dev_b")
        );
        tx.commit().await.expect("commit");

        // 1. One dedicated LISTEN connection outside the pool (MT-23, PR-145).
        let mut listener = crate::JobWakeListener::connect(&database.web_url()).await.expect("listener");
        assert_eq!(database.listener_backend_count().await, 1);

        // A rolled-back enqueue emits NO notification; a committed enqueue wakes `dev_a`.
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.enqueue_job(&base_job(910, &dev_a, T0)).await.expect("enqueue rb");
        let _ = tx.rollback().await;

        let job_a = new_id(911);
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        tx.enqueue_job(&NewJob { expires_ms: T0 + 60_000, ..base_job(911, &dev_a, T0) }).await.expect("enqueue");
        tx.commit().await.expect("commit");

        let ev = tokio::time::timeout(Duration::from_secs(5), listener.next())
            .await
            .expect("notify in time")
            .expect("notify ok");
        assert_eq!(ev, crate::WakeEvent::Device(dev_a.clone()));

        // 2. Single-statement per-tenant reconcile respects connected filter, expiry, cancel and 4-slot cap.
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        for i in 0..5u32 {
            tx.enqueue_job(&NewJob { expires_ms: T0 + 60_000, ..base_job(920 + i, &dev_b, T0 + u64::from(i)) })
                .await
                .expect("enqueue b");
        }
        // Fill all 4 active slots on dev_b, leaving the 5th job queued.
        let claimed = tx.claim_queued_jobs(&dev_b, 4, T0 + 10, &keys).await.expect("claim b");
        assert_eq!(claimed.claimed.len(), 4);
        tx.commit().await.expect("commit");

        // Drain the queued notification from dev_b's enqueue.
        let _ = tokio::time::timeout(Duration::from_millis(500), listener.next()).await;

        let mut rtx = scope.begin_read(&db).await.expect("read");
        assert!(rtx.devices_with_eligible_queued_jobs(&[], T0 + 20).await.expect("empty").is_empty());
        // dev_a has 1 queued job and 0 occupied slots; dev_b has 1 queued job and 4 occupied slots (excluded!).
        let due = rtx.devices_with_eligible_queued_jobs(&[dev_a.clone(), dev_b.clone()], T0 + 20).await.expect("due");
        assert_eq!(due, vec![dev_a.clone()]);
        // Past expiry, dev_a is excluded too.
        let expired_due = rtx
            .devices_with_eligible_queued_jobs(&[dev_a.clone(), dev_b.clone()], T0 + 60_000)
            .await
            .expect("expired due");
        assert!(expired_due.is_empty());
        let _ = rtx.rollback().await;

        // 3. `record_journal_full_alert` runs after `record_job_ack` in the same transaction (Place 12 -> 13)
        // and deduplicates open alerts per device (PR-81).
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let claimed_a = tx.claim_queued_jobs(&dev_a, 1, T0 + 30, &keys).await.expect("claim a");
        assert_eq!(claimed_a.claimed.len(), 1);
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let ack = tx
            .record_job_ack(&dev_a, &JobAck::Refused { job_id: job_a.clone(), reason: AckReason::JournalFull }, T0 + 31)
            .await
            .expect("ack");
        assert_eq!(ack, JobAckOutcome::Requeued);
        let opened = tx.record_journal_full_alert(&new_id(940), &dev_a, &job_a, T0 + 31).await.expect("alert 1");
        assert!(opened);
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let opened2 = tx.record_journal_full_alert(&new_id(941), &dev_a, &job_a, T0 + 32).await.expect("alert 2");
        assert!(!opened2, "deduplicated against existing open alert");
        tx.commit().await.expect("commit");

        let alerts = database.alerts_of_kind(&tenant_a, &dev_a, "device_journal_full").await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].1, "high");
        assert_eq!(alerts[0].2, 2);

        // 4. Terminating the listener backend surfaces either Reconnected or Err cleanly.
        assert_eq!(database.terminate_listener_backends().await, 1);
        let after_kill =
            tokio::time::timeout(Duration::from_secs(5), listener.next()).await.expect("kill observed in time");
        assert!(matches!(after_kill, Ok(crate::WakeEvent::Disconnected) | Err(_)));
        listener.close().await;

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_83_pr_148_pr_156_8_same_label_late_correction_and_single_marker() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        let make_result = |job_id: Id, state: AgentJobState, finished_ms: u64| JobResult {
            job_id,
            state,
            exit_code: None,
            started_ms: None,
            finished_ms,
            output_bytes: 0,
            output_kept_bytes: 0,
            output_sha256: Sha256Hex::of(&[]),
            check: None,
            updates: None,
            restart: None,
        };

        // Enqueue 5 jobs:
        // 1: server-cancelled -> direct result(Cancelled) (must emit job.result_corrected with replaced_server_state)
        // 2: server-expired   -> direct result(Expired)   (must emit job.result_corrected with replaced_server_state)
        // 3: server-cancelled -> dup_ack(Cancelled) -> result(Cancelled) (1 correction on ack, 0 on result)
        // 4: server-expired   -> dup_ack(Expired)   -> result(Expired)   (1 correction on ack, 0 on result)
        // 5: non-server-ended sent -> dup_ack(Cancelled) -> result(Cancelled) (0 corrections on either step)
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 1..=5u32 {
            tx.enqueue_job(&base_job(n, &device, T0 + u64::from(n))).await.expect("enqueue");
        }
        tx.commit().await.expect("commit");

        // Claim 1..=4, then server-end 1 & 3 as cancelled and 2 & 4 as expired (freeing slots for job 5).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 100, &keys).await.expect("claim 1..4").claimed.len(), 4);
        tx.commit().await.expect("commit");

        for n in [1u32, 3] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert!(matches!(
                tx.cancel_job(&new_id(n), &id(ADMIN), T0 + 110).await.expect("cancel"),
                CancelJobOutcome::CancelledBeforeGrant { cancel_owed: true, .. }
            ));
            tx.commit().await.expect("commit");
        }
        for n in [2u32, 4] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let exp = T0 + u64::from(n) + 3_600_000;
            assert_eq!(tx.reconcile_due_job(&new_id(n), exp).await.expect("expire"), JobSweepOutcome::Expired);
            tx.commit().await.expect("commit");
        }

        // Claim job 5 so it is in `sent` (not server-ended).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 1, T0 + 120, &keys).await.expect("claim 5").claimed.len(), 1);
        tx.commit().await.expect("commit");

        // Case 1: server-cancelled -> direct result(Cancelled).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(&device, &make_result(new_id(1), AgentJobState::Cancelled, T0 + 200), T0 + 200)
                .await
                .expect("result 1"),
            JobResultOutcome::Recorded {
                state: JobState::Cancelled,
                replaced_server_state: Some(JobState::Cancelled),
                ..
            }
        ));
        tx.commit().await.expect("commit");
        // Repeated result is ignored.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_result(&device, &make_result(new_id(1), AgentJobState::Cancelled, T0 + 201), T0 + 201)
                .await
                .expect("dup result 1"),
            JobResultOutcome::IgnoredAlreadyHasResult
        );
        tx.commit().await.expect("commit");

        assert_eq!(
            text(
                &mut admin,
                &format!(
                    "SELECT action || ':' || coalesce(detail->>'replaced_server_state', '')
                     FROM app.audit_events
                     WHERE target_id = '{}' AND action LIKE 'job.result%'",
                    new_id(1)
                )
            )
            .await,
            "job.result_corrected:cancelled"
        );

        // Case 2: server-expired -> direct result(Expired).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(&device, &make_result(new_id(2), AgentJobState::Expired, T0 + 210), T0 + 210)
                .await
                .expect("result 2"),
            JobResultOutcome::Recorded { state: JobState::Expired, replaced_server_state: Some(JobState::Expired), .. }
        ));
        tx.commit().await.expect("commit");
        assert_eq!(
            text(
                &mut admin,
                &format!(
                    "SELECT action || ':' || coalesce(detail->>'replaced_server_state', '')
                     FROM app.audit_events
                     WHERE target_id = '{}' AND action LIKE 'job.result%'",
                    new_id(2)
                )
            )
            .await,
            "job.result_corrected:expired"
        );

        // Case 3a & 3b: server-cancelled & server-expired -> dup_ack -> result (exactly 1 correction on ack, 0 on result).
        for (n, agent_state, expected_state, label) in [
            (3u32, AgentJobState::Cancelled, JobState::Cancelled, "cancelled"),
            (4u32, AgentJobState::Expired, JobState::Expired, "expired"),
        ] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert_eq!(
                tx.record_job_ack(&device, &JobAck::Duplicate { job_id: new_id(n), state: agent_state }, T0 + 220)
                    .await
                    .expect("dup ack"),
                JobAckOutcome::Finalized { state: expected_state, replaced_server_state: Some(expected_state) }
            );
            tx.commit().await.expect("commit");

            // A second duplicate ack before result must NOT emit a second correction.
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert_eq!(
                tx.record_job_ack(&device, &JobAck::Duplicate { job_id: new_id(n), state: agent_state }, T0 + 221)
                    .await
                    .expect("second dup ack"),
                JobAckOutcome::Finalized { state: expected_state, replaced_server_state: None }
            );
            tx.commit().await.expect("commit");

            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert!(matches!(
                tx.record_job_result(&device, &make_result(new_id(n), agent_state, T0 + 222), T0 + 222)
                    .await
                    .expect("result after dup ack"),
                JobResultOutcome::Recorded { state, replaced_server_state: None, .. } if state == expected_state
            ));
            tx.commit().await.expect("commit");

            assert_eq!(
                count(
                    &mut admin,
                    &format!(
                        "SELECT count(*) FROM app.audit_events
                         WHERE target_id = '{}' AND action = 'job.state_corrected'
                           AND detail->>'previous_state' = '{label}' AND detail->>'agent_state' = '{label}'",
                        new_id(n)
                    )
                )
                .await,
                1,
                "job {n} must have exactly one job.state_corrected"
            );
            assert_eq!(
                text(
                    &mut admin,
                    &format!(
                        "SELECT action || ':' || coalesce(detail->>'replaced_server_state', 'none')
                         FROM app.audit_events
                         WHERE target_id = '{}' AND action LIKE 'job.result%'",
                        new_id(n)
                    )
                )
                .await,
                "job.result:none",
                "job {n} result after dup_ack must not emit a second correction"
            );
        }

        // Case 4: non-server-ended `sent` -> dup_ack(Cancelled) -> result(Cancelled) (0 corrections on either step).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Duplicate { job_id: new_id(5), state: AgentJobState::Cancelled },
                T0 + 230
            )
            .await
            .expect("dup ack 5"),
            JobAckOutcome::Finalized { state: JobState::Cancelled, replaced_server_state: None }
        );
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert!(matches!(
            tx.record_job_result(&device, &make_result(new_id(5), AgentJobState::Cancelled, T0 + 231), T0 + 231)
                .await
                .expect("result 5"),
            JobResultOutcome::Recorded { state: JobState::Cancelled, replaced_server_state: None, .. }
        ));
        tx.commit().await.expect("commit");

        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.audit_events
                     WHERE target_id = '{}' AND action IN ('job.state_corrected', 'job.result_corrected')",
                    new_id(5)
                )
            )
            .await,
            0,
            "non-server-ended job must emit zero correction markers"
        );

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_145_pr_148_pr_157_unreadable_secrets_do_not_starve_readable_jobs_behind_64_or_256() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys1 = keys_v1();
        let keys2 = keys_v2_only();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        // Helper to clear all jobs on `device`.
        let clear_jobs = async |admin: &mut sqlx::PgConnection| {
            must(admin, "DELETE FROM app.job_output; DELETE FROM app.jobs").await;
        };

        // Case 1 (boundary): 3 occupied slots + 63 unreadable + 1 readable #64 -> claimed in a single call.
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            for n in 1..=3u32 {
                tx.enqueue_job(&base_job(n, &device, T0 + u64::from(n))).await.expect("enqueue active");
            }
            assert_eq!(tx.claim_queued_jobs(&device, 3, T0 + 50, &keys2).await.expect("claim 3").claimed.len(), 3);
            for n in 10..73u32 {
                tx.enqueue_job(&secret_job(n, &device, T0 + 100 + u64::from(n), &keys1, "v1-secret"))
                    .await
                    .expect("enqueue unreadable");
            }
            tx.enqueue_job(&base_job(99, &device, T0 + 500)).await.expect("enqueue readable #64");
            tx.commit().await.expect("commit");

            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let claim = tx.claim_queued_jobs(&device, 4, T0 + 1_000, &keys2).await.expect("claim boundary");
            assert_eq!(claim.unreadable.len(), 63);
            assert_eq!(claim.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(99)]);
            tx.commit().await.expect("commit");
        }

        // Case 2: 3 occupied slots + 64 unreadable + 1 readable #65 -> claimed within 2 bounded calls;
        // unreadable jobs stay queued (0 slots), reconcile skips backed-off unreadable-only devices,
        // PR-84 expiry still claims them, and after +5 min retry they open when keys1 returns!
        clear_jobs(&mut admin).await;
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            for n in 1..=3u32 {
                tx.enqueue_job(&base_job(n, &device, T0 + u64::from(n))).await.expect("enqueue active");
            }
            assert_eq!(tx.claim_queued_jobs(&device, 3, T0 + 50, &keys2).await.expect("claim 3").claimed.len(), 3);
            for n in 100..164u32 {
                tx.enqueue_job(&secret_job(n, &device, T0 + 100 + u64::from(n), &keys1, "v1-secret"))
                    .await
                    .expect("enqueue 64 unreadable");
            }
            tx.enqueue_job(&base_job(165, &device, T0 + 500)).await.expect("enqueue readable #65");
            tx.commit().await.expect("commit");

            // Call 1: marks the first 64 unreadable rows backed off for 5 minutes.
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let c1 = tx.claim_queued_jobs(&device, 4, T0 + 1_000, &keys2).await.expect("claim call 1");
            assert_eq!(c1.unreadable.len(), 64);
            assert!(c1.claimed.is_empty());
            tx.commit().await.expect("commit call 1");

            // Reconcile STILL sees the device as eligible because readable #65 has no backoff.
            let mut rtx = scope.begin_read(&db).await.expect("rtx");
            assert_eq!(
                rtx.devices_with_eligible_queued_jobs(std::slice::from_ref(&device), T0 + 1_001).await.expect("due"),
                vec![device.clone()]
            );
            drop(rtx);

            // Call 2: immediately claims readable #65 without re-scanning the 64 backed-off rows!
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let c2 = tx.claim_queued_jobs(&device, 4, T0 + 1_001, &keys2).await.expect("claim call 2");
            assert!(c2.unreadable.is_empty(), "backed-off unreadable jobs must be skipped: {:?}", c2.unreadable);
            assert_eq!(c2.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(165)]);
            tx.commit().await.expect("commit call 2");

            // Free 1 slot (cancel #165): device now has ONLY the 64 backed-off unreadable queued jobs.
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let _ = tx.cancel_job(&new_id(165), &id(ADMIN), T0 + 1_002).await.expect("cancel 165");
            tx.commit().await.expect("commit");

            // Before +5 min (300_000 ms): reconcile does NOT wake the device.
            let mut rtx = scope.begin_read(&db).await.expect("rtx");
            assert!(
                rtx.devices_with_eligible_queued_jobs(std::slice::from_ref(&device), T0 + 1_000 + 299_999)
                    .await
                    .expect("due before retry")
                    .is_empty()
            );
            // At +5 min (300_000 ms): reconcile sees it again!
            assert_eq!(
                rtx.devices_with_eligible_queued_jobs(std::slice::from_ref(&device), T0 + 1_000 + 300_000)
                    .await
                    .expect("due at retry"),
                vec![device.clone()]
            );
            drop(rtx);

            // PR-84 expiry is untouched by secret_retry_after: push job 100 past expires_at on PG clock.
            must(
                &mut admin,
                &format!(
                    "UPDATE app.jobs SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'
                     WHERE id = '{}'",
                    new_id(100)
                ),
            )
            .await;
            let due_exp = cross_tenant::due_job_expiry(&db, 500).await.expect("due expiry");
            assert_eq!(due_exp.iter().map(|c| c.id.clone()).collect::<Vec<_>>(), [new_id(100)]);

            // At +5 min with keys1 restored, unreadable job 101 is claimed and opened cleanly!
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let recovered = tx.claim_queued_jobs(&device, 1, T0 + 1_000 + 300_000, &keys1).await.expect("recover");
            assert!(recovered.unreadable.is_empty());
            assert_eq!(recovered.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(101)]);
            assert_eq!(recovered.claimed[0].offer.script.env.get("API_SECRET").map(String::as_str), Some("v1-secret"));
            tx.commit().await.expect("commit recover");
        }

        // Case 3: 0 occupied slots + 256 unreadable + 1 readable #257 -> claimed within 2 bounded calls.
        clear_jobs(&mut admin).await;
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            for n in 1_000..1_256u32 {
                tx.enqueue_job(&secret_job(n, &device, T0 + 100 + u64::from(n), &keys1, "v1-secret"))
                    .await
                    .expect("enqueue 256 unreadable");
            }
            tx.enqueue_job(&base_job(1_257, &device, T0 + 5_000)).await.expect("enqueue readable #257");
            tx.commit().await.expect("commit");

            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let c1 = tx.claim_queued_jobs(&device, 4, T0 + 10_000, &keys2).await.expect("call 1 (256)");
            assert_eq!(c1.unreadable.len(), 256);
            assert!(c1.claimed.is_empty());
            tx.commit().await.expect("commit call 1");

            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let c2 = tx.claim_queued_jobs(&device, 4, T0 + 10_001, &keys2).await.expect("call 2 (256)");
            assert!(c2.unreadable.is_empty());
            assert_eq!(c2.claimed.iter().map(|c| c.job_id.clone()).collect::<Vec<_>>(), [new_id(1_257)]);
            tx.commit().await.expect("commit call 2");
        }

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_23_mt_99_9_pr_136_q_56_paged_reconnect_cancels_reminders_and_bounded_sent_offers() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        // Insert 250 quarantined `queued` jobs with large (~16 KiB) bodies so they span > 1 page.
        let large_body = "x".repeat(16 * 1024);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        for n in 1..=250u32 {
            let mut job = base_job(n, &device, T0 + u64::from(n));
            job.body.clone_from(&large_body);
            tx.enqueue_job(&job).await.expect("enqueue quarantined");
        }
        tx.commit().await.expect("commit 250");

        // Quarantine all 250 jobs as restored (`state = 'lost'`, `restore_reconcile_needed = true`).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
        assert_eq!(tx.quarantine_restored_jobs(T0 + 500).await.expect("quarantine"), 250);
        tx.commit().await.expect("commit quarantine");

        // Add 2 unresolved cancels (one at T0+0 before page 1, one at T0+600 after page 2) and 2 active `sent`
        // jobs (one script at T0+700, one install_updates at T0+701).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&base_job(501, &device, T0)).await.expect("enqueue early cancel");
        tx.enqueue_job(&base_job(502, &device, T0 + 600)).await.expect("enqueue late cancel");
        assert_eq!(tx.claim_queued_jobs(&device, 2, T0 + 610, &keys).await.expect("claim cancels").claimed.len(), 2);
        tx.commit().await.expect("commit claim cancels");

        for n in [501u32, 502] {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert!(matches!(
                tx.cancel_job(&new_id(n), &id(ADMIN), T0 + 620).await.expect("cancel"),
                CancelJobOutcome::CancelledBeforeGrant { cancel_owed: true, .. }
            ));
            tx.commit().await.expect("commit cancel");
        }

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&base_job(601, &device, T0 + 700)).await.expect("enqueue active script");
        tx.commit().await.expect("commit script");

        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 1, T0 + 710, &keys).await.expect("claim script").claimed.len(), 1);
        tx.commit().await.expect("commit claim script");

        // Add a `sent` install_updates job via enqueue_install_request (separate tx from claim_jobs_for).
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert!(tx.lock_actor(&id(ADMIN), &id(super::ADMIN_SESSION)).await.expect("author").is_some());
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            assert_eq!(tx.lock_devices_for_run(std::slice::from_ref(&device)).await.expect("device").len(), 1);
            let install = crate::NewInstallJob {
                id: new_id(602),
                device: device.clone(),
                author: id(ADMIN),
                request_id: new_id(699),
                request_fingerprint: [0x42; 32],
                updates: vec![ownrmm_proto::patch::UpdateIdentity::new(new_id(700), 1).expect("update id")],
                created_ms: T0 + 701,
                expires_ms: T0 + 701 + 3_600_000,
            };
            assert!(matches!(
                tx.enqueue_install_request(&install).await.expect("enqueue install"),
                crate::EnqueueRequestOutcome::Created(_)
            ));
            tx.commit().await.expect("commit enqueue install");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let claimed = tx
                .claim_jobs_for(&device, 4, T0 + 711, &keys, crate::TakenRequests { installs: true, restarts: false })
                .await
                .expect("claim install");
            assert_eq!(claimed.installs.len(), 1);
            tx.commit().await.expect("commit claim install");
        }

        // Page with `limit = 100` when `takes_full.installs == false`: 254 matching rows -> 3 bounded pages
        // (100, 100, 54); zero omissions; exact `(created_at, id)` order; install 602 is downgraded to Reminder!
        let mut all_cancels = Vec::new();
        let mut all_reminders = Vec::new();
        let mut page_count = 0usize;
        let mut cursor = None;
        loop {
            let mut rtx = scope.begin_read(&db).await.expect("rtx");
            let page = rtx
                .device_reconnect_cancels_and_reminders_page(
                    &device,
                    T0 + 800,
                    crate::TakenRequests { installs: false, restarts: false },
                    cursor.as_ref(),
                    100,
                )
                .await
                .expect("page");
            drop(rtx);
            assert!(page.reminders.len() <= 100, "page size must stay bounded");
            all_cancels.extend(page.owed_cancels);
            all_reminders.extend(page.reminders.into_iter().map(|r| r.job_id));
            page_count += 1;
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(page_count, 3, "254 matching rows at limit 100 must take exactly 3 pages");
        assert_eq!(all_cancels, vec![new_id(501), new_id(502)]);
        // 501 (early cancel) + 1..=250 (quarantined) + 502 (late cancel) + 602 (downgraded sent install) = 253 reminders
        // (601 is an active sent script, so it is NOT in reminders).
        let mut expected_reminders = vec![new_id(501)];
        expected_reminders.extend((1..=250u32).map(new_id));
        expected_reminders.push(new_id(502));
        expected_reminders.push(new_id(602));
        assert_eq!(all_reminders, expected_reminders);

        // `device_reconnect_sent_offers` with `takes_full.installs == false`: returns ONLY script 601 (never restored
        // jobs, never downgraded install 602).
        let mut rtx = scope.begin_read(&db).await.expect("rtx");
        let offers_no_install = rtx
            .device_reconnect_sent_offers(&device, T0 + 800, crate::TakenRequests::default(), &keys)
            .await
            .expect("offers no install");
        assert_eq!(
            offers_no_install.sent_offers.iter().map(|o| o.job_id.clone()).collect::<Vec<_>>(),
            vec![new_id(601)]
        );
        assert!(offers_no_install.sent_installs.is_empty());
        assert!(offers_no_install.sent_restarts.is_empty());

        // With `takes_full.installs == true`: returns BOTH script 601 and install 602, and install 602 is NOT in reminders.
        let offers_with_install = rtx
            .device_reconnect_sent_offers(
                &device,
                T0 + 800,
                crate::TakenRequests { installs: true, restarts: false },
                &keys,
            )
            .await
            .expect("offers with install");
        assert_eq!(offers_with_install.sent_offers.len(), 1);
        assert_eq!(
            offers_with_install.sent_installs.iter().map(|o| o.job_id.clone()).collect::<Vec<_>>(),
            vec![new_id(602)]
        );
        drop(rtx);

        db.close().await;
        database.destroy().await;
    });
}

/// `Q-29`, `D-15`, `TM-50`, `PR-144.5` (`F527`): every per-job audit record must list declared `secret_env`
/// parameter names and never any secret value or digest, across all 6 transition builders.
#[test]
fn pr_144_5_tm_50_all_per_job_audit_records_include_secret_env_names_only() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let keys = keys_v1();
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("tenant 1");

        let secret_val = "f527-clinic-secret-never-logged";
        let secret_sha = hex_encode(&sha256(secret_val.as_bytes()));

        // Enqueue 6 jobs declaring secret_env = ["API_SECRET"]:
        // 1: job.state_corrected (final duplicate job.ack after server-side expire)
        // 2: job.lost (AckReason::Unknown)
        // 3: job.expired (AckReason::Expired)
        // 4: job.refused (AckReason::Unsupported)
        // 5: job.refused (JobAck::Unauthorized { passes: false })
        // 6: job.lost (30-day sweep in reconcile_due_job)
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        for n in 1..=6u32 {
            tx.enqueue_job(&secret_job(n, &device, T0 + u64::from(n), &keys, secret_val)).await.expect("enqueue");
        }
        tx.commit().await.expect("commit");

        // Claim jobs 1..=4 (active slots = 4).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 100, &keys).await.expect("claim 1..4").claimed.len(), 4);
        tx.commit().await.expect("commit");

        // Job 1: expire server-side, then agent sends final Duplicate(Finished) -> job.state_corrected.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.reconcile_due_job(&new_id(1), T0 + 1 + 3_600_000).await.expect("expire 1"),
            JobSweepOutcome::Expired
        );
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Duplicate { job_id: new_id(1), state: AgentJobState::Finished },
                T0 + 200
            )
            .await
            .expect("dup final 1"),
            JobAckOutcome::Finalized { state: JobState::Finished, replaced_server_state: Some(JobState::Expired) }
        );
        tx.commit().await.expect("commit");

        // Job 2: AckReason::Unknown -> job.lost.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Refused { job_id: new_id(2), reason: AckReason::Unknown }, T0 + 201)
                .await
                .expect("unknown 2"),
            JobAckOutcome::Lost
        );
        tx.commit().await.expect("commit");

        // Job 3: AckReason::Expired -> job.expired.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(&device, &JobAck::Refused { job_id: new_id(3), reason: AckReason::Expired }, T0 + 202)
                .await
                .expect("expired 3"),
            JobAckOutcome::Expired
        );
        tx.commit().await.expect("commit");

        // Job 4: AckReason::Unsupported -> job.refused.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Refused { job_id: new_id(4), reason: AckReason::Unsupported },
                T0 + 203
            )
            .await
            .expect("unsupported 4"),
            JobAckOutcome::Refused { reason: AckReason::Unsupported }
        );
        tx.commit().await.expect("commit");

        // Claim jobs 5 and 6 now that slots are free.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 210, &keys).await.expect("claim 5..6").claimed.len(), 2);
        tx.commit().await.expect("commit");

        // Job 5: JobAck::Unauthorized { passes: false } -> job.refused.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert_eq!(
            tx.record_job_ack(
                &device,
                &JobAck::Unauthorized {
                    job_id: new_id(5),
                    passes: false,
                    check: ownrmm_proto::job::CheckRefusal {
                        reason: "unsigned_in_signed_mode".to_owned(),
                        detail: None,
                    },
                },
                T0 + 211
            )
            .await
            .expect("unauth 5"),
            JobAckOutcome::Unauthorized
        );
        tx.commit().await.expect("commit");

        // Job 6: grant, then 30-day sweep -> job.lost.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        assert!(matches!(
            tx.request_job_start(&device, &StartRequest { job_id: new_id(6), nonce: nonce_from(6) }, T0 + 220)
                .await
                .expect("grant 6"),
            StartGrantOutcome::Granted(_)
        ));
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("t"), Some(false));
        let thirty_days_ms = 30_u64 * 24 * 60 * 60 * 1_000;
        assert_eq!(
            tx.reconcile_due_job(&new_id(6), T0 + 6 + 3_600_000 + thirty_days_ms).await.expect("sweep lost 6"),
            JobSweepOutcome::LostAfterThirtyDays
        );
        tx.commit().await.expect("commit");

        // Verify all 6 per-job audit records carry `detail["secret_env"] == ["API_SECRET"]`.
        let expected = [
            (new_id(1), "job.state_corrected"),
            (new_id(2), "job.lost"),
            (new_id(3), "job.expired"),
            (new_id(4), "job.refused"),
            (new_id(5), "job.refused"),
            (new_id(6), "job.lost"),
        ];
        for (job_id, action) in expected {
            let detail_text = text(
                &mut admin,
                &format!(
                    "SELECT detail::text FROM app.audit_events WHERE target_id = '{job_id}' AND action = '{action}' ORDER BY seq DESC LIMIT 1"
                ),
            )
            .await;
            let parsed = ownrmm_proto::json::parse(detail_text.as_bytes(), 65_536).expect("valid audit json");
            let ownrmm_proto::json::Value::Object(map) = parsed else {
                panic!("expected audit object for {action}: {detail_text}");
            };
            assert_eq!(
                map.get("secret_env"),
                Some(&ownrmm_proto::json::Value::Array(vec![ownrmm_proto::json::Value::Str("API_SECRET".to_owned())])),
                "missing or wrong secret_env on {action} for {job_id}: {detail_text}"
            );
        }

        // Zero secret values or digests anywhere in audit_events.
        let leaked = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.audit_events WHERE detail::text LIKE '%{secret_val}%' OR detail::text LIKE '%{secret_sha}%'"
            ),
        )
        .await;
        assert_eq!(leaked, 0, "secret value or digest leaked into audit_events");

        db.close().await;
        database.destroy().await;
    });
}

/// `F307` (`PR-146`, `PR-157`, `MT-93`): `x_due_job_expiry_startup` reclaims stale predecessor leases
/// immediately while `x_due_job_expiry` respects `lease_until`, and `x_has_due_job_expiry` reports `true`
/// while any due expired job remains unreconciled regardless of `lease_until`.
#[test]
fn pr_146_pr_157_startup_job_expiry_functions_reclaim_leases_and_report_remaining_due() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let device = id(&fixture_id(1, 6));
        let now_ms = pg_now_ms(&mut admin).await;
        let scope = TenantScope::for_device(&db, &device).await.expect("scope").expect("found");

        let mut job = base_job(307, &device, now_ms - 120_000);
        job.expires_ms = now_ms - 60_000;
        let job_id = job.id.clone();
        {
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.enqueue_job(&job).await.expect("enqueue expired job");
            tx.commit().await.expect("commit");
        }

        // Before claiming: `has_due_job_expiry` is true; regular `due_job_expiry` claims and leases for 5m.
        assert!(cross_tenant::has_due_job_expiry(&db).await.expect("has_due"));
        let regular = cross_tenant::due_job_expiry(&db, 10).await.expect("regular claim");
        assert_eq!(regular.len(), 1);
        assert_eq!(regular[0].id, job_id);

        // Immediately after leasing: regular `due_job_expiry` returns empty, yet `has_due_job_expiry` is
        // STILL true and `due_job_expiry_startup` immediately reclaims the leased expired job!
        assert!(cross_tenant::due_job_expiry(&db, 10).await.expect("second regular").is_empty());
        assert!(cross_tenant::has_due_job_expiry(&db).await.expect("has_due while leased"));
        let reclaimed = cross_tenant::due_job_expiry_startup(&db, 10).await.expect("startup reclaim");
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].id, job_id);

        // Reconcile the job -> `has_due_job_expiry` becomes false.
        {
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            assert_eq!(tx.reconcile_due_job(&job_id, now_ms).await.expect("reconcile"), JobSweepOutcome::Expired);
            tx.commit().await.expect("commit");
        }
        assert!(!cross_tenant::has_due_job_expiry(&db).await.expect("has_due after reconcile"));
        assert!(cross_tenant::due_job_expiry_startup(&db, 10).await.expect("startup after").is_empty());

        db.close().await;
        database.destroy().await;
    });
}
