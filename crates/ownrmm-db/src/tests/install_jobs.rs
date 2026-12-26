//! Jobs that install updates by name, in PostgreSQL (`docs/spec/multi-tenancy.md`, `MT-195` to `MT-197`;
//! `docs/spec/protocol.md`, `PR-230`, `PR-231`; `docs/spec/patching.md`, `WU-145`). `ownrmm-server`'s `tests/installs.rs`
//! has the way of one from the operator to the PC and back.

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::install::{INSTALL_LIFE_MS, InstallAnswer, InstallEnd, MAX_INSTALL_UPDATES};
use ownrmm_proto::job::{StartNonce, StartRequest};
use ownrmm_proto::patch::{OutcomeState, UpdateIdentity};
use sqlx::postgres::PgConnection;

use super::{ADMIN, ADMIN_SESSION, T0, exec, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::TakenRequests;
use crate::credentials::SealingKeys;
use crate::testing::{TestDatabase, run};
use crate::{Db, EnqueueRequestOutcome, ErrorKind, Hold, NewInstallJob, StartGrantOutcome, TenantScope, TenantTx};

fn name(n: u32) -> UpdateIdentity {
    UpdateIdentity::new(new_id(n), 1).expect("a name")
}

fn request(n: u32, device: &Id) -> NewInstallJob {
    NewInstallJob {
        id: new_id(n),
        device: device.clone(),
        author: id(ADMIN),
        updates: vec![name(1), name(2)],
        created_ms: T0 + u64::from(n),
        expires_ms: T0 + 3_600_000,
        request_id: new_id(10_000 + n),
        request_fingerprint: [7; 32],
    }
}

struct Bench {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
    device: Id,
}

impl Bench {
    async fn open() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        must(&mut admin, "DELETE FROM app.job_output; DELETE FROM app.jobs; DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("the tenant");
        Some(Self { database, admin, db, scope, device })
    }

    /// A transaction that holds the author's row, the tenant's and the device's, as the route does.
    async fn begin(&self) -> TenantTx {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert!(tx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("the operator").is_some());
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
        assert_eq!(tx.lock_devices_for_run(std::slice::from_ref(&self.device)).await.expect("the device").len(), 1);
        tx
    }

    async fn queue(&self, job: &NewInstallJob) -> Result<EnqueueRequestOutcome, ErrorKind> {
        let mut tx = self.begin().await;
        let made = tx.enqueue_install_request(job).await.map_err(|error| error.kind())?;
        tx.commit().await.expect("commit");
        Ok(made)
    }

    async fn start(&self, job: &Id, nonce: u8) -> StartGrantOutcome {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
        let asked = StartRequest { job_id: job.clone(), nonce: StartNonce(FixedBytes([nonce; 32])) };
        let answer = tx.request_job_start(&self.device, &asked, T0 + 1_000).await.expect("an answer");
        tx.commit().await.expect("commit");
        answer
    }

    async fn close(self) {
        self.db.close().await;
        self.database.destroy().await;
    }
}

#[test]
fn mt_195_the_database_takes_no_row_that_is_half_of_each_kind() {
    run(async {
        let Some(mut bench) = Bench::open().await else { return };
        let job = request(1, &bench.device);
        assert_eq!(bench.queue(&job).await, Ok(EnqueueRequestOutcome::Created(vec![new_id(1)])));
        let one = r#"{"update_id":"x","revision":1}"#;
        let many = vec![one; 65].join(",");
        for (change, constraint) in [
            ("kind = 'reboot'", "jobs_kind"),
            ("kind = 'script'", "jobs_script_has_a_script"),
            ("body = 'Get-Date'", "jobs_install_has_names"),
            ("statement = '\\x00', statement_salt_sealed = '\\x00'", "jobs_"),
            ("stdin = 'x'", "jobs_install_has_names"),
            ("env = '{\"A\":\"b\"}'", "jobs_install_has_names"),
            ("args = '[\"b\"]'", "jobs_install_has_names"),
            ("output_cap_bytes = 1", "jobs_"),
            ("expires_at = created_at + interval '24 hours 1 millisecond'", "jobs_install_has_names"),
            ("request_id = NULL, request_fingerprint = NULL", "jobs_install_has_names"),
            ("updates = NULL", "jobs_"),
            ("updates = '[]'", "jobs_updates_form"),
            ("updates = '{}'", "jobs_updates_form"),
            (&format!("updates = '[{many}]'"), "jobs_updates_form"),
            ("update_results = '[]'", "jobs_update_results_form"),
            ("update_results = '{}'", "jobs_update_results_form"),
        ] {
            let error = exec(&mut bench.admin, &format!("UPDATE app.jobs SET {change}")).await.expect_err(change);
            assert_eq!(sqlstate(&error), "23514", "{change}: {error}");
            let broken = error.as_database_error().and_then(|error| error.constraint()).unwrap_or_default().to_owned();
            assert!(broken.starts_with(constraint), "{change}: {broken}");
        }
        must(&mut bench.admin, &format!("UPDATE app.jobs SET update_results = '[{one},{one}]'")).await;
        bench.close().await;
    });
}

#[test]
fn mt_195_only_a_request_that_the_protocol_knows_is_queued() {
    run(async {
        let Some(bench) = Bench::open().await else { return };
        let good = request(1, &bench.device);
        let with = |updates: Vec<UpdateIdentity>| NewInstallJob { updates, ..good.clone() };
        let life = |ms: u64| NewInstallJob { expires_ms: good.created_ms + ms, ..good.clone() };
        for bad in [
            with(Vec::new()),
            with(vec![name(2), name(1)]),
            with(vec![name(1), name(1)]),
            with((0..=u32::try_from(MAX_INSTALL_UPDATES).expect("few")).map(name).collect()),
            life(0),
            life(INSTALL_LIFE_MS + 1),
        ] {
            assert_eq!(bench.queue(&bad).await, Err(ErrorKind::Invalid), "{bad:?}");
        }
        // Without the device's row.
        let mut tx = bench.scope.begin(&bench.db).await.expect("begin");
        assert!(tx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("the operator").is_some());
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
        let error = tx.enqueue_install_request(&good).await.expect_err("no lock");
        assert_eq!(error.kind(), ErrorKind::LockOrder);
        drop(tx);
        // The most that there can be, and the longest.
        let most = (0..u32::try_from(MAX_INSTALL_UPDATES).expect("few")).map(name).collect();
        let most = NewInstallJob { expires_ms: good.created_ms + INSTALL_LIFE_MS, ..with(most) };
        assert!(matches!(bench.queue(&most).await, Ok(EnqueueRequestOutcome::Created(_))));
        bench.close().await;
    });
}

#[test]
fn mt_196_a_device_has_one_request_at_a_time_and_an_agent_that_cannot_has_none() {
    run(async {
        let Some(bench) = Bench::open().await else { return };
        let keys = SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys");
        for n in 1..=3 {
            bench.queue(&request(n, &bench.device)).await.expect("queued");
        }
        let claim = async |takes_installs| {
            let mut tx = bench.scope.begin(&bench.db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
            let claimed = tx
                .claim_jobs_for(
                    &bench.device,
                    32,
                    T0 + 100,
                    &keys,
                    TakenRequests { installs: takes_installs, restarts: false },
                )
                .await
                .expect("a claim");
            tx.commit().await.expect("commit");
            assert!(claimed.claimed.is_empty() && claimed.unreadable.is_empty());
            claimed.installs
        };
        assert!(claim(false).await.is_empty());
        let sent = claim(true).await;
        assert_eq!(sent.iter().map(|offer| offer.job_id.clone()).collect::<Vec<_>>(), [new_id(1)]);
        assert_eq!(sent[0].updates, [name(1), name(2)]);
        assert!(claim(true).await.is_empty(), "the others wait, and leave three places to scripts");

        // After a lost connection an agent that can is offered it again, and any other is asked about it.
        let mut tx = bench.scope.begin(&bench.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
        let work = tx.device_reconnect_work(&bench.device, T0 + 200, &keys).await.expect("the work");
        assert_eq!(work.sent_installs, sent);
        assert!(work.sent_offers.is_empty());
        tx.commit().await.expect("commit");

        // One that is taken back before its turn is passed over, and the last has its turn when the first is over.
        for n in [1, 2] {
            let mut tx = bench.scope.begin(&bench.db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
            tx.cancel_job(&new_id(n), &id(ADMIN), T0 + 300).await.expect("cancelled");
            tx.commit().await.expect("commit");
        }
        assert_eq!(claim(true).await.iter().map(|offer| offer.job_id.clone()).collect::<Vec<_>>(), [new_id(3)]);
        bench.close().await;
    });
}

#[test]
fn pr_145_the_sweep_wakes_a_device_for_a_request_only_if_its_agent_can() {
    run(async {
        let Some(mut bench) = Bench::open().await else { return };
        bench.queue(&request(1, &bench.device)).await.expect("queued");
        for (agent, wakes) in [("NULL", false), ("false", false), ("true", true)] {
            must(&mut bench.admin, &format!("UPDATE app.devices SET agent_installs = {agent}")).await;
            let mut tx = bench.scope.begin_read(&bench.db).await.expect("a read");
            let connected = std::slice::from_ref(&bench.device);
            let woken = tx.devices_with_eligible_queued_jobs(connected, T0 + 100).await.expect("a look");
            assert_eq!(woken.contains(&bench.device), wakes, "{agent}");
        }
        bench.close().await;
    });
}

#[test]
fn mt_198_an_outcome_counts_only_for_its_own_device_and_update() {
    run(async {
        let Some(mut bench) = Bench::open().await else { return };
        // A second PC of the same tenant reports under the same identifier.
        let other = new_id(900);
        must(
            &mut bench.admin,
            &format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname)
                     SELECT '{other}', tenant_id, site_id, now(), 'pc-other' FROM app.devices WHERE id = '{}';
                 DELETE FROM app.device_patch_outcomes",
                bench.device
            ),
        )
        .await;
        let row = |row: u32, device: &Id, update: u32, state: &str| {
            format!(
                "INSERT INTO app.device_patch_outcomes
                     (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state, started_at,
                      started_source, changed_at, changed_source, licence_accepted, first_received_at, last_received_at)
                 VALUES ('{}', '{}', '{device}', '{}', 'install', '{}', 1, '{state}', now(), 'server_estimate', now(),
                         'server_estimate', false, now(), now())",
                new_id(910 + row),
                fixture_id(1, 1),
                new_id(77),
                new_id(update)
            )
        };
        let answers = [InstallAnswer { update: name(1), end: InstallEnd::Began(new_id(77)) }];
        let look = async |bench: &Bench| {
            let mut tx = bench.scope.begin_read(&bench.db).await.expect("a read");
            tx.begun_outcomes(&bench.device, &answers)
                .await
                .expect("outcomes")
                .into_values()
                .next()
                .map(|one| one.state)
        };
        must(&mut bench.admin, &row(1, &other, 1, "verified")).await;
        assert_eq!(look(&bench).await, None, "another PC's");
        must(&mut bench.admin, &row(2, &bench.device, 2, "verified")).await;
        assert_eq!(look(&bench).await, None, "another update's");
        must(&mut bench.admin, "DELETE FROM app.device_patch_outcomes").await;
        must(&mut bench.admin, &row(3, &bench.device, 1, "failed")).await;
        assert_eq!(look(&bench).await, Some(OutcomeState::Failed));
        bench.close().await;
    });
}

#[test]
fn wu_145_a_grant_needs_the_policy_in_force_and_the_newest_global_one() {
    run(async {
        let Some(mut bench) = Bench::open().await else { return };
        let keys = SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys");
        let job = new_id(1);
        bench.queue(&request(1, &bench.device)).await.expect("queued");
        let mut tx = bench.scope.begin(&bench.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
        assert_eq!(
            tx.claim_jobs_for(&bench.device, 4, T0 + 100, &keys, TakenRequests { installs: true, restarts: false })
                .await
                .expect("a claim")
                .installs
                .len(),
            1
        );
        tx.commit().await.expect("commit");

        let device = bench.device.as_str().to_owned();
        let reports =
            |hash: &str| format!("UPDATE app.devices SET reported_policy_sha256 = {hash} WHERE id = '{device}'");
        let versions = "UPDATE app.compiled_policies SET
                            global_policy_version = (SELECT global_policy_version FROM app.platform_state),
                            builtin_policy_version = (SELECT builtin_policy_version FROM app.platform_state)";
        must(&mut bench.admin, versions).await;
        must(&mut bench.admin, &reports("NULL")).await;
        assert_eq!(bench.start(&job, 7).await, StartGrantOutcome::NotReady);
        must(&mut bench.admin, &reports("decode(repeat('ee', 32), 'hex')")).await;
        assert_eq!(bench.start(&job, 7).await, StartGrantOutcome::NotReady);
        must(&mut bench.admin, &reports("decode(repeat('1c', 32), 'hex')")).await;
        // It has what is stored, and what is stored is behind a global change: a hold for everybody, for example.
        for column in ["global_policy_version", "builtin_policy_version"] {
            must(&mut bench.admin, &format!("UPDATE app.platform_state SET {column} = {column} + 1")).await;
            assert_eq!(bench.start(&job, 7).await, StartGrantOutcome::NotReady, "{column}");
            must(&mut bench.admin, versions).await;
        }
        assert!(matches!(bench.start(&job, 7).await, StartGrantOutcome::Granted(_)));
        assert!(matches!(bench.start(&job, 7).await, StartGrantOutcome::GrantedAgain(_)));
        assert!(matches!(bench.start(&job, 8).await, StartGrantOutcome::Refused(_)));
        must(&mut bench.admin, &reports("NULL")).await;
        assert_eq!(bench.start(&job, 7).await, StartGrantOutcome::NotReady, "not even the same grant again");
        bench.close().await;
    });
}
