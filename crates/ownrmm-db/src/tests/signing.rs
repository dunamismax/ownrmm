//! What is stored beside a signed job, and what erases it (`SI-51`, `MT-163`, `MT-164`; `PR-144`, `TM-50`, `TM-53`).

use std::collections::BTreeMap;

use ownrmm_proto::encoding::Id;
use ownrmm_proto::job::{AckReason, Interpreter, JobAck};

use super::{ADMIN, T0, count, exec, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::credentials::{SealedPlace, SealingKeys};
use crate::maintenance;
use crate::testing::run;
use crate::{
    ErrorKind, Hold, JobSignature, NewJob, TenantScope, TenantSigning, seal_job_secret_env, seal_statement_salt,
};

fn keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys")
}

/// A job of a signed request, with a secret, and what is stored beside it.
fn signed_job(n: u32, device: &Id) -> (NewJob, JobSignature) {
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
    (job, JobSignature { statement: format!(r#"{{"statement":{n}}}"#), salt_sealed: Some(salt) })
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
        let other_version = JobSignature {
            salt_sealed: signature
                .salt_sealed
                .clone()
                .map(|sealed| crate::credentials::Sealed { key_version: 2, ..sealed }),
            ..signature.clone()
        };
        let no_salt = JobSignature { salt_sealed: None, ..signature.clone() };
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
        let refused = tx.store_tenant_signing(&signing, T0).await.err().map(|error| error.kind());
        assert_eq!(refused, Some(ErrorKind::LockOrder));
        tx.rollback().await;
        let mut tx = scope.begin(&db).await.expect("tx");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        assert_eq!(tx.tenant_signing().await.expect("read").and_then(|found| found.signing), None);
        tx.store_tenant_signing(&signing, T0).await.expect("stored");
        assert_eq!(tx.tenant_signing().await.expect("read").and_then(|found| found.signing), Some(signing));
        tx.commit().await.expect("commit");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.tenant_settings WHERE signing_root_key IS NOT NULL").await,
            1
        );
        let half = "UPDATE app.tenant_settings SET signing_root_key = NULL";
        assert_eq!(sqlstate(&exec(&mut admin, half).await.expect_err("refused")), "23514");
    });
}
