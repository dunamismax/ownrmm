//! What is stored beside a signed job, and what erases it (`SI-51`, `MT-163`, `MT-164`; `PR-144`, `TM-50`, `TM-53`).

use std::collections::BTreeMap;

use ownrmm_proto::encoding::{Id, Sha256Hex, b64_encode};
use ownrmm_proto::job::{AckReason, AgentJobState, CheckRefusal, Interpreter, JobAck, JobResult, JobStatus};

use super::{ADMIN, T0, count, exec, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::credentials::{SealedPlace, SealingKeys};
use crate::maintenance;
use crate::testing::run;
use crate::{
    ErrorKind, Hold, JobAckOutcome, JobResultOutcome, JobState, NewJob, SealedSignature, TenantScope, TenantSigning,
    seal_job_secret_env, seal_statement_salt,
};

fn keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys")
}

/// A job of a signed request, with a secret, and what is stored beside it.
fn signed_job(n: u32, device: &Id) -> (NewJob, SealedSignature) {
    let id_ = new_id(n);
    let secrets = BTreeMap::from([("PASSWORD".to_owned(), "hunter22".to_owned())]);
    let nonce = [n as u8; 24];
    let job = NewJob {
        id: id_.clone(),
        device: device.clone(),
        author: id(ADMIN),
        tenant_script_version: None,
        global_script_version: None,
        interpreter: Interpreter::Powershell,
        body: "Get-Date".to_owned(),
        args: Vec::new(),
        env: BTreeMap::new(),
        stdin: Some(b"in".to_vec()),
        secret_env: vec!["PASSWORD".to_owned()],
        secret_env_sealed: Some(seal_job_secret_env(&keys(), &id_, nonce, &secrets).expect("sealed")),
        timeout_s: 60,
        output_cap_bytes: 1000,
        created_ms: T0,
        expires_ms: T0 + 86_400_000,
        request_id: Some(new_id(900 + n)),
        request_fingerprint: Some([n as u8; 32]),
    };
    let salt = seal_statement_salt(&keys(), &id_, [n as u8 + 100; 24], &[9; 32]).expect("sealed");
    (job, SealedSignature { statement: envelope(n), salt_sealed: Some(salt) })
}

/// Something in the form of an envelope. Nothing here looks inside.
fn envelope(n: u32) -> String {
    let (payload, signature) = (b64_encode(&n.to_be_bytes()), b64_encode(&[7; 64]));
    format!(r#"{{"key_id":"k{n}","payload":"{payload}","purpose":"ownrmm.v1.script","signature":"{signature}"}}"#)
}

const HELD: &str = "SELECT count(*) FROM app.jobs WHERE statement IS NOT NULL";
const SALTED: &str = "SELECT count(*) FROM app.jobs WHERE statement_salt_sealed IS NOT NULL";

#[test]
fn si_51_the_salt_goes_with_the_secrets_and_the_statement_with_the_job() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        // Every state that ends a job, reached by the plainest statement: whatever writes it, the trigger answers.
        for (n, state) in [
            "finished",
            "timed_out",
            "cancelled",
            "failed_to_start",
            "interrupted",
            "expired",
            "refused",
            "lost",
            "revoked",
        ]
        .into_iter()
        .enumerate()
        {
            let n = u32::try_from(n).expect("small") + 1;
            let (job, signature) = signed_job(n, &device);
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.enqueue_job(&job).await.expect("queued");
            tx.store_job_signature(&job.id, &signature).await.expect("stored");
            tx.commit().await.expect("commit");
            assert_eq!((count(&mut admin, HELD).await, count(&mut admin, SALTED).await), (1, 1), "{state}");
            // A change of a job that goes on leaves both.
            must(&mut admin, &format!("UPDATE app.jobs SET state = 'sent', sent_at = now() WHERE id = '{}'", job.id))
                .await;
            assert_eq!((count(&mut admin, HELD).await, count(&mut admin, SALTED).await), (1, 1), "{state}");
            exec(
                &mut admin,
                &format!(
                    "UPDATE app.jobs SET state = '{state}', finished_at = now(), started_at = now(),
                         refusal_reason = CASE WHEN '{state}' = 'refused' THEN 'invalid' END
                     WHERE id = '{}'",
                    job.id
                ),
            )
            .await
            .unwrap_or_else(|error| panic!("{state}: {error}"));
            assert_eq!((count(&mut admin, HELD).await, count(&mut admin, SALTED).await), (0, 0), "{state}");
            must(&mut admin, "DELETE FROM app.jobs").await;
        }
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn si_51_an_acknowledged_job_keeps_its_statement_and_loses_its_salt_and_a_cancelled_one_loses_both() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        let mut jobs = Vec::new();
        for n in 1..=3 {
            let (job, signature) = signed_job(n, &device);
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.enqueue_job(&job).await.expect("queued");
            tx.store_job_signature(&job.id, &signature).await.expect("stored");
            tx.commit().await.expect("commit");
            jobs.push(job.id);
        }
        let report = maintenance::verify_sealed_columns(&database.migration_url(), &keys()).await.expect("verified");
        assert_eq!(report.checked.get(SealedPlace::JobStatementSalt.column_name()), Some(&3));
        assert!(report.failures.is_empty());

        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        assert_eq!(tx.claim_queued_jobs(&device, 2, T0 + 1, &keys()).await.expect("claimed").claimed.len(), 2);
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let taken = JobAck::Accepted { job_id: jobs[0].clone() };
        tx.record_job_ack(&device, &taken, T0 + 2).await.expect("acknowledged");
        let refused = JobAck::Refused { job_id: jobs[1].clone(), reason: AckReason::Invalid };
        tx.record_job_ack(&device, &refused, T0 + 2).await.expect("refused");
        tx.commit().await.expect("commit");
        assert_eq!((count(&mut admin, HELD).await, count(&mut admin, SALTED).await), (2, 1));

        // A restore ends what is left (TM-53).
        maintenance::quarantine_restored_jobs(&database.migration_url(), T0 + 3).await.expect("quarantined");
        assert_eq!((count(&mut admin, HELD).await, count(&mut admin, SALTED).await), (0, 0));
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_164_a_signature_that_does_not_go_with_its_job_is_not_stored() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        let (job, signature) = signed_job(1, &device);
        let other_version = SealedSignature {
            salt_sealed: signature
                .salt_sealed
                .clone()
                .map(|sealed| crate::credentials::Sealed { key_version: 2, ..sealed }),
            ..signature.clone()
        };
        let no_salt = SealedSignature { salt_sealed: None, ..signature.clone() };
        for (what, stored) in [("another key's version", &other_version), ("no salt", &no_salt)] {
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.enqueue_job(&job).await.expect("queued");
            let refused = tx.store_job_signature(&job.id, stored).await.err().map(|error| error.kind());
            assert_eq!(refused, Some(ErrorKind::Invalid), "{what}");
            tx.rollback().await;
        }
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs").await, 0);
        // The table itself keeps a salt from standing alone.
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.jobs (id, tenant_id, device_id, author_operator_id, interpreter, body, body_sha256,
                                       timeout_s, output_cap_bytes, created_at, expires_at)
                 SELECT '{}', tenant_id, id, '{}', 'powershell', 'x', sha256('x'), 60, 0, now(), now() + interval '1 hour'
                 FROM app.devices WHERE id = '{}'",
                job.id,
                id(ADMIN),
                device
            ),
        )
        .await;
        let alone = format!(
            "UPDATE app.jobs SET statement_salt_sealed = decode(repeat('ab', 72), 'hex') WHERE id = '{}'",
            job.id
        );
        assert_eq!(sqlstate(&exec(&mut admin, &alone).await.expect_err("refused")), "23514");
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_163_the_root_key_and_the_list_are_stored_together_under_the_tenants_row() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        let signing = TenantSigning { root_key: [7; 32], key_list: "{}".to_owned(), serial: 5, expires_ms: T0 };
        // Shared is not enough: a run that reads the list under the tenant's row must see one that stays.
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let refused = tx.store_tenant_signing(&signing, &[], T0).await.err().map(|error| error.kind());
        assert_eq!(refused, Some(ErrorKind::LockOrder));
        tx.rollback().await;
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        assert_eq!(tx.tenant_signing().await.expect("read").and_then(|found| found.signing), None);
        tx.store_tenant_signing(&signing, &[], T0).await.expect("stored");
        assert_eq!(tx.tenant_signing().await.expect("read").and_then(|found| found.signing), Some(signing));
        tx.commit().await.expect("commit");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.tenant_settings WHERE signing_root_key IS NOT NULL").await,
            1
        );
        let half = "UPDATE app.tenant_settings SET signing_root_key = NULL";
        assert_eq!(sqlstate(&exec(&mut admin, half).await.expect_err("refused")), "23514");
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_167_a_claimed_job_comes_with_its_statement_and_its_salt_or_not_at_all() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        for n in 1..=3 {
            let (job, signature) = signed_job(n, &device);
            tx.enqueue_job(&job).await.expect("queued");
            tx.store_job_signature(&job.id, &signature).await.expect("stored");
        }
        tx.commit().await.expect("commit");
        // A salt that this server cannot open, and a statement that is no envelope: both are withheld (PR-148).
        must(
            &mut admin,
            &format!(
                "UPDATE app.jobs SET statement_salt_sealed = decode(repeat('00', 72), 'hex') WHERE id = '{}'",
                new_id(2)
            ),
        )
        .await;
        must(&mut admin, &format!("UPDATE app.jobs SET statement = '{{}}' WHERE id = '{}'", new_id(3))).await;

        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let claimed = tx.claim_queued_jobs(&device, 4, T0 + 1, &keys()).await.expect("a claim");
        let ids: Vec<_> = claimed.claimed.iter().map(|offer| offer.job_id.clone()).collect();
        assert_eq!((ids, claimed.unreadable), (vec![new_id(1)], vec![new_id(2), new_id(3)]));
        let signature = claimed.claimed[0].signature.as_ref().expect("signed");
        assert_eq!(
            (signature.statement.key_id.as_str(), &signature.statement.payload.0[..]),
            ("k1", &[0, 0, 0, 1][..])
        );
        assert_eq!(signature.salt.as_ref().expect("a salt").0.0, [9; 32]);
        tx.commit().await.expect("commit");
        // The same after a reconnect.
        let mut tx = scope.begin_read(&db).await.expect("tx");
        let work = tx.device_reconnect_work(&device, T0 + 2, &keys()).await.expect("work");
        assert_eq!(work.sent_offers, claimed.claimed);
        drop(tx);
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_166_a_tenant_that_requires_signatures_gets_and_sends_no_unsigned_job() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        // Before it does: one unsigned job is on its way, one waits, and a signed one waits behind them.
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let plain = |n| {
            let (job, _) = signed_job(n, &device);
            NewJob { secret_env: Vec::new(), secret_env_sealed: None, created_ms: T0 + u64::from(n), ..job }
        };
        tx.enqueue_job(&plain(1)).await.expect("queued");
        assert_eq!(tx.claim_queued_jobs(&device, 1, T0 + 9, &keys()).await.expect("a claim").claimed.len(), 1);
        tx.enqueue_job(&plain(2)).await.expect("queued");
        let (signed, signature) = signed_job(3, &device);
        tx.enqueue_job(&signed).await.expect("queued");
        tx.store_job_signature(&signed.id, &signature).await.expect("stored");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.require_signatures(true, T0).await.expect_err("no lock").kind(), ErrorKind::LockOrder);
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        tx.require_signatures(true, T0 + 10).await.expect("required");
        tx.commit().await.expect("commit");

        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        assert!(tx.enqueue_job(&plain(4)).await.is_err(), "none is made");
        let claimed = tx.claim_queued_jobs(&device, 4, T0 + 11, &keys()).await.expect("a claim").claimed;
        assert_eq!(claimed.iter().map(|offer| &offer.job_id).collect::<Vec<_>>(), [&new_id(3)], "none is sent");
        tx.commit().await.expect("commit");
        let mut tx = scope.begin_read(&db).await.expect("tx");
        let due = tx.devices_with_eligible_queued_jobs(std::slice::from_ref(&device), T0 + 12).await.expect("due");
        assert!(due.is_empty(), "nobody is woken for the one that stays");
        let work = tx.device_reconnect_work(&device, T0 + 12, &keys()).await.expect("work");
        assert_eq!(work.sent_offers.iter().map(|offer| &offer.job_id).collect::<Vec<_>>(), [&new_id(3)]);
        assert_eq!(work.reminders.iter().map(|due| &due.job_id).collect::<Vec<_>>(), [&new_id(1)], "it is asked about");
        drop(tx);

        // The PC does not have it, so it is over and holds no place.
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let unknown = JobAck::Refused { job_id: new_id(1), reason: AckReason::Unknown };
        assert_eq!(tx.record_job_ack(&device, &unknown, T0 + 13).await.expect("an ack"), JobAckOutcome::Lost);
        tx.commit().await.expect("commit");
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}

#[test]
fn mt_167_what_the_check_said_is_kept_when_it_is_final_and_only_then() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(2).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("a tenant");
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        for n in 1..=4 {
            let (job, signature) = signed_job(n, &device);
            tx.enqueue_job(&job).await.expect("queued");
            tx.store_job_signature(&job.id, &signature).await.expect("stored");
        }
        assert_eq!(tx.claim_queued_jobs(&device, 4, T0 + 1, &keys()).await.expect("a claim").claimed.len(), 4);
        tx.commit().await.expect("commit");
        // Each frame of an agent is a transaction of its own.
        macro_rules! begun {
            () => {{
                let mut tx = scope.begin(&db).await.expect("tx");
                tx.lock_tenant(Hold::Shared).await.expect("lock");
                tx
            }};
        }
        let check = |reason: &str, detail: Option<&str>| CheckRefusal {
            reason: reason.to_owned(),
            detail: detail.map(str::to_owned),
        };
        let told = |n, passes, check| JobAck::Unauthorized { job_id: new_id(n), passes, check };

        let mut tx = begun!();
        let later = told(1, true, check("no_key_list", None));
        assert_eq!(tx.record_job_ack(&device, &later, T0 + 2).await.expect("an ack"), JobAckOutcome::Requeued);
        let back = tx.job_record(&new_id(1)).await.expect("read").expect("a job");
        // MT-172: it waits, and says why, until something else is true.
        assert_eq!(
            (back.state, back.check, back.has_sealed_secret),
            (JobState::Queued, Some(check("no_key_list", None)), true)
        );
        tx.commit().await.expect("commit");
        let busy = JobAck::Refused { job_id: new_id(1), reason: AckReason::Busy };
        let accepted = JobAck::Accepted { job_id: new_id(1) };
        for (n, ack, outcome, kept) in [
            (
                0,
                told(1, true, check("clocks_differ", None)),
                JobAckOutcome::Requeued,
                Some(check("clocks_differ", None)),
            ),
            (1, busy, JobAckOutcome::Requeued, None),
            (2, told(1, true, check("no_time", None)), JobAckOutcome::Requeued, Some(check("no_time", None))),
            (3, accepted, JobAckOutcome::Acknowledged, None),
        ] {
            exec(&mut admin, "UPDATE app.jobs SET lease_until = NULL").await.expect("a lease that ran out");
            let mut tx = begun!();
            let offered = tx.claim_queued_jobs(&device, 4, T0 + 3 + n, &keys()).await.expect("a claim").claimed.len();
            assert_eq!(offered, 1, "{n}");
            tx.commit().await.expect("commit");
            let mut tx = begun!();
            assert_eq!(tx.record_job_ack(&device, &ack, T0 + 3 + n).await.expect("an ack"), outcome, "{n}");
            assert_eq!(tx.job_record(&new_id(1)).await.expect("read").expect("a job").check, kept, "{n}");
            tx.commit().await.expect("commit");
        }
        // Whatever else the PC answers later is why the job ended, or that it holds it (MT-172).
        exec(&mut admin, "UPDATE app.jobs SET check_reason = 'clocks_differ' WHERE state = 'sent'")
            .await
            .expect("reasons");
        for (state, ack) in [
            (JobState::Refused, JobAck::Refused { job_id: new_id(2), reason: AckReason::Unsupported }),
            (JobState::Expired, JobAck::Refused { job_id: new_id(2), reason: AckReason::Expired }),
            (JobState::Lost, JobAck::Refused { job_id: new_id(2), reason: AckReason::Unknown }),
            (JobState::Finished, JobAck::Duplicate { job_id: new_id(2), state: AgentJobState::Finished }),
            (JobState::Acknowledged, JobAck::Duplicate { job_id: new_id(2), state: AgentJobState::Accepted }),
        ] {
            // Rolled back each time: one job stands for five.
            let mut tx = begun!();
            tx.record_job_ack(&device, &ack, T0 + 2).await.expect("an ack");
            let job = tx.job_record(&new_id(2)).await.expect("read").expect("a job");
            assert_eq!((job.state, job.check), (state, None));
            tx.rollback().await;
        }
        let mut tx = begun!();

        let never = told(2, false, check("mismatch", Some("body")));
        assert_eq!(tx.record_job_ack(&device, &never, T0 + 2).await.expect("an ack"), JobAckOutcome::Unauthorized);
        assert_eq!(tx.record_job_ack(&device, &never, T0 + 3).await.expect("an ack"), JobAckOutcome::Unchanged);
        let refused = tx.job_record(&new_id(2)).await.expect("read").expect("a job");
        assert_eq!((refused.state, refused.refusal_reason.as_deref()), (JobState::Refused, Some("unauthorized")));
        assert_eq!((refused.check, refused.has_sealed_secret), (Some(check("mismatch", Some("body"))), false));
        tx.commit().await.expect("commit");

        // One that waited on the PC and is refused there, and one that the server saw start all the same.
        let result = |n| JobResult {
            job_id: new_id(n),
            state: AgentJobState::FailedToStart,
            exit_code: None,
            started_ms: None,
            finished_ms: T0 + 4,
            output_bytes: 0,
            output_kept_bytes: 0,
            output_sha256: Sha256Hex::of(b""),
            check: Some(check("unknown_signer", None)),
            updates: None,
            restart: None,
        };
        let status = JobStatus { job_id: new_id(4), state: AgentJobState::Running, started_ms: T0 + 3 };
        // An answer that was lost: what the PC says next takes the reason of the wait away as well (MT-172).
        exec(&mut admin, &format!("UPDATE app.jobs SET check_reason = 'not_yet' WHERE id = '{}'", new_id(4)))
            .await
            .expect("an old reason");
        let mut tx = begun!();
        tx.record_job_status(&device, &status, T0 + 3).await.expect("a status");
        tx.commit().await.expect("commit");
        for (n, kept) in [(3, Some(check("unknown_signer", None))), (4, None)] {
            let mut tx = begun!();
            let outcome = tx.record_job_result(&device, &result(n), T0 + 5).await.expect("a result");
            assert!(matches!(outcome, JobResultOutcome::Recorded { .. }));
            assert_eq!(tx.job_record(&new_id(n)).await.expect("read").expect("a job").check, kept, "{n}");
            tx.commit().await.expect("commit");
        }
        let told =
            "SELECT count(*) FROM app.audit_events WHERE detail::jsonb ->> 'check' IN ('mismatch', 'unknown_signer')";
        assert_eq!(count(&mut admin, told).await, 2);
        // The columns hold names and nothing else.
        for bad in ["check_reason = '<b>'", "check_reason = ''", "check_reason = NULL, check_detail = 'body'"] {
            exec(&mut admin, &format!("UPDATE app.jobs SET {bad} WHERE id = '{}'", new_id(2))).await.expect_err(bad);
        }
        db.close().await;
        drop(admin);
        database.destroy().await;
    });
}
