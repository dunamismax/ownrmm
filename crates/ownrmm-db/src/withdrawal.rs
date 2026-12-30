//! Withdrawing a script version's approval, and cancelling the jobs made from it that have no start grant yet
//! (`MT-99`, `MT-157`, `PR-156`, `Q-88`).
//!
//! The rows are taken in `MT-95`'s order: the tenants, the devices with a waiting job, those jobs, the version.
//! A job can be made while the withdrawal is on its way there, so it looks again once it holds the version's
//! row, when no other can be made. What it finds then lies above the version in the order, so it asks for it
//! without waiting. What it cannot have in a moment sends it back to a savepoint, to begin again in order.

use std::collections::BTreeMap;
use std::time::Duration;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::audit::AuditRecord;
use crate::authority::{Held, Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::library::{ApprovalChange, ScriptVersionRecord, lock_global_version, lock_tenant_version};
use crate::platform::PlatformTx;
use crate::scope::TenantTx;

/// How many times a withdrawal begins before it gives up (`MT-99`, items 5 and 8).
pub(crate) const TRIES: u32 = 5;
/// How many times, and how far apart, it asks for a row it may not wait for, before it goes back.
const ASKS: u32 = 50;
const ASK_AGAIN: Duration = Duration::from_millis(20);
/// The devices, and the jobs, that one statement takes (`MT-23`).
const BATCH: usize = 500;

/// A cancel that a device must still be told of: its job had been offered (`PR-156`, item 4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwedCancel {
    /// The job's device.
    pub device: Id,
    /// The job.
    pub job: Id,
    /// When the job expires, for its reminder (`PR-136`).
    pub expires_ms: u64,
    /// The output bytes the server has of it, for its reminder.
    pub received: u64,
}

/// What a withdrawal did to the jobs that waited (`MT-99`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WithdrawnJobs {
    /// How many it cancelled, in every tenant together.
    pub cancelled: u64,
    /// Those that had been offered, by device: at most four for each (`PR-145`).
    pub owed: Vec<OwedCancel>,
}

/// The library a version belongs to.
#[derive(Debug, Clone, Copy)]
enum Library {
    /// One tenant's, whose transaction this is.
    Tenant(Uuid),
    /// The global one, whose version may have jobs in any tenant.
    Global,
}

/// How one try ended.
enum Try {
    /// The approval is withdrawn, and no job of the version waits.
    Done(Box<ScriptVersionRecord>),
    /// Somebody else had withdrawn it.
    Unchanged(Box<ScriptVersionRecord>),
    /// Something changed on the way, or a row could not be had: begin again.
    Again,
}

/// Which rows a statement asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// In order, and waiting for each.
    Waiting,
    /// Those that can be had at once.
    AtOnce,
}

/// The next devices of tenant `$1`, after device `$3`, that have a waiting job of version `$2`.
macro_rules! lock_devices {
    ($version:literal, $mode:literal, $($value:expr),+) => {
        sqlx::query_scalar!(
            "SELECT d.id
             FROM app.devices AS d
             WHERE d.tenant_id = $1 AND d.id > $3
               AND d.id IN (
                   SELECT j.device_id
                   FROM app.jobs AS j
                   WHERE j.tenant_id = $1 AND j." + $version + " = $2
                     AND j.state IN ('queued', 'sent', 'acknowledged') AND j.start_nonce_sha256 IS NULL
                     AND j.started_at IS NULL AND j.cancelled_at IS NULL AND j.result_received_at IS NULL
                     AND j.output_kept_bytes = 0
               )
             ORDER BY d.id
             LIMIT $4
             FOR NO KEY UPDATE OF d" + $mode,
            $($value),+
        )
    };
}

struct Cancelled {
    id: Uuid,
    device_id: Uuid,
    offered: bool,
    expires_ms: i64,
    received: i64,
}

/// Cancels the next waiting jobs of version `$2` on the devices `$3`, as a cancel before any grant does
/// (`PR-156`, item 1).
macro_rules! cancel_jobs {
    ($version:literal, $mode:literal, $($value:expr),+) => {
        sqlx::query_as!(
            Cancelled,
            r#"WITH waiting AS MATERIALIZED (
                   SELECT j.id, j.state,
                          greatest(j.created_at, 'epoch'::timestamptz + $5::bigint * interval '1 millisecond') AS at
                   FROM app.jobs AS j
                   WHERE j.tenant_id = $1 AND j."# + $version + r#" = $2 AND j.device_id = ANY($3)
                     AND j.state IN ('queued', 'sent', 'acknowledged') AND j.start_nonce_sha256 IS NULL
                     AND j.started_at IS NULL AND j.cancelled_at IS NULL AND j.result_received_at IS NULL
                     AND j.output_kept_bytes = 0
                   ORDER BY j.id
                   LIMIT $6
                   FOR NO KEY UPDATE OF j"# + $mode + r#"
               )
               UPDATE app.jobs AS j
               SET state = 'cancelled', cancelled_by = $4, cancelled_at = waiting.at, finished_at = waiting.at,
                   cancel_resolved_at = CASE WHEN waiting.state = 'queued' THEN waiting.at END,
                   secret_env_sealed = NULL, secret_key_version = NULL, lease_until = NULL
               FROM waiting
               WHERE j.tenant_id = $1 AND j.id = waiting.id
               RETURNING j.id, j.device_id, waiting.state <> 'queued' AS "offered!",
                         (extract(epoch FROM j.expires_at) * 1000)::bigint AS "expires_ms!",
                         j.output_kept_bytes AS received"#,
            $($value),+
        )
    };
}

/// One withdrawal under way.
struct Withdrawal<'a> {
    tx: &'a mut PgConnection,
    held: &'a mut Held,
    library: Library,
    version: Uuid,
    actor: Uuid,
    now: i64,
    /// The jobs cancelled so far in each tenant.
    counts: BTreeMap<Uuid, u64>,
    owed: Vec<OwedCancel>,
}

impl Withdrawal<'_> {
    /// Withdraws the approval in at most `tries` tries. The caller has found that the version exists.
    async fn run(&mut self, tries: u32) -> Result<(ScriptVersionRecord, bool), Error> {
        let mark = self.held.mark();
        for _ in 0..tries {
            sqlx::query!("SAVEPOINT withdrawal").execute(&mut *self.tx).await?;
            match self.once().await? {
                Try::Done(version) => {
                    sqlx::query!("RELEASE SAVEPOINT withdrawal").execute(&mut *self.tx).await?;
                    self.owed.sort_unstable();
                    return Ok((*version, true));
                }
                Try::Unchanged(version) => {
                    self.go_back(mark).await?;
                    return Ok((*version, false));
                }
                Try::Again => self.go_back(mark).await?,
            }
        }
        Err(Error::new(ErrorKind::Unavailable, "a withdrawal could not have every waiting job"))
    }

    /// Gives up every row taken since the savepoint, and everything done to them.
    async fn go_back(&mut self, mark: usize) -> Result<(), Error> {
        sqlx::query!("ROLLBACK TO SAVEPOINT withdrawal").execute(&mut *self.tx).await?;
        sqlx::query!("RELEASE SAVEPOINT withdrawal").execute(&mut *self.tx).await?;
        self.held.rewind(mark);
        self.counts.clear();
        self.owed.clear();
        Ok(())
    }

    async fn once(&mut self) -> Result<Try, Error> {
        // A withdrawal that changes nothing cancels nothing, so the approval is read first, without a lock.
        let approved = self.approved().await?;
        if approved {
            self.first_look().await?;
        }
        let Some(mut version) = self.lock_version().await? else {
            return Err(Error::new(ErrorKind::Invalid, "a script version that existed is gone"));
        };
        match (approved, version.approved_for_technicians) {
            (_, false) => return Ok(Try::Unchanged(Box::new(version))),
            (false, true) => return Ok(Try::Again),
            (true, true) => {}
        }
        if !self.second_look().await? {
            return Ok(Try::Again);
        }
        self.withdraw().await?;
        version.approved_for_technicians = false;
        version.approved_by = None;
        version.approved_ms = None;
        Ok(Try::Done(Box::new(version)))
    }

    /// Everything that waits now: every row in order, waiting for each.
    async fn first_look(&mut self) -> Result<(), Error> {
        let result = self.first_look_inner().await;
        match result {
            Ok(()) => self.leave().await,
            Err(err) => {
                let _ = self.leave().await;
                Err(err)
            }
        }
    }

    async fn first_look_inner(&mut self) -> Result<(), Error> {
        let tenants = self.waiting_tenants().await?;
        if matches!(self.library, Library::Global) {
            for tenant in &tenants {
                self.held.take(Place::Tenant, *tenant, Hold::Shared)?;
                self.enter(*tenant).await?;
                sqlx::query!("SELECT id FROM app.tenants WHERE id = $1 FOR SHARE", *tenant)
                    .fetch_optional(&mut *self.tx)
                    .await?;
            }
        }
        self.held.take_batch(Place::Device, Hold::Exclusive)?;
        let mut devices = Vec::with_capacity(tenants.len());
        for tenant in tenants {
            self.enter(tenant).await?;
            devices.push((tenant, self.devices(tenant, Ask::Waiting).await?));
        }
        self.held.take_batch(Place::Job, Hold::Exclusive)?;
        for (tenant, devices) in devices {
            self.enter(tenant).await?;
            self.cancel(tenant, &devices, Ask::Waiting).await?;
        }
        Ok(())
    }

    /// What was made since, with the version's row held: nothing is waited for. `false` when some row could
    /// not be had. These locks are above the version's and are not in the record: they cannot wait.
    async fn second_look(&mut self) -> Result<bool, Error> {
        let result = self.second_look_inner().await;
        match result {
            Ok(done) => {
                self.leave().await?;
                Ok(done)
            }
            Err(err) => {
                let _ = self.leave().await;
                Err(err)
            }
        }
    }

    async fn second_look_inner(&mut self) -> Result<bool, Error> {
        for asked in 0..ASKS {
            let tenants = self.waiting_tenants().await?;
            if tenants.is_empty() {
                return Ok(true);
            }
            if asked > 0 {
                tokio::time::sleep(ASK_AGAIN).await;
            }
            for tenant in tenants {
                self.enter(tenant).await?;
                let had = sqlx::query!("SELECT id FROM app.tenants WHERE id = $1 FOR SHARE SKIP LOCKED", tenant)
                    .fetch_optional(&mut *self.tx)
                    .await?;
                if had.is_some() {
                    let devices = self.devices(tenant, Ask::AtOnce).await?;
                    self.cancel(tenant, &devices, Ask::AtOnce).await?;
                }
            }
            self.leave().await?;
        }
        Ok(self.waiting_tenants().await?.is_empty())
    }

    /// The tenants in which a job of the version waits, in ascending order.
    async fn waiting_tenants(&mut self) -> Result<Vec<Uuid>, Error> {
        match self.library {
            Library::Tenant(tenant) => {
                let waits = sqlx::query_scalar!(
                    r#"SELECT EXISTS (
                           SELECT 1
                           FROM app.jobs AS j
                           WHERE j.tenant_id = $1 AND j.tenant_script_version_id = $2
                             AND j.state IN ('queued', 'sent', 'acknowledged') AND j.start_nonce_sha256 IS NULL
                             AND j.started_at IS NULL AND j.cancelled_at IS NULL AND j.result_received_at IS NULL
                             AND j.output_kept_bytes = 0
                       ) AS "waits!""#,
                    tenant,
                    self.version,
                )
                .fetch_one(&mut *self.tx)
                .await?;
                Ok(if waits { vec![tenant] } else { Vec::new() })
            }
            Library::Global => crate::cross_tenant::waiting_job_tenants_on(self.tx, self.version).await,
        }
    }

    /// Locks the devices of one tenant that have a waiting job of the version.
    async fn devices(&mut self, tenant: Uuid, ask: Ask) -> Result<Vec<Uuid>, Error> {
        let mut devices = Vec::new();
        let limit = batch()?;
        loop {
            let after = devices.last().copied().unwrap_or(Uuid::nil());
            let version = self.version;
            let next: Vec<Uuid> = match (self.library, ask) {
                (Library::Tenant(_), Ask::Waiting) => {
                    lock_devices!("tenant_script_version_id", "", tenant, version, after, limit)
                        .fetch_all(&mut *self.tx)
                        .await?
                }
                (Library::Tenant(_), Ask::AtOnce) => {
                    lock_devices!("tenant_script_version_id", " SKIP LOCKED", tenant, version, after, limit)
                        .fetch_all(&mut *self.tx)
                        .await?
                }
                (Library::Global, Ask::Waiting) => {
                    lock_devices!("global_script_version_id", "", tenant, version, after, limit)
                        .fetch_all(&mut *self.tx)
                        .await?
                }
                (Library::Global, Ask::AtOnce) => {
                    lock_devices!("global_script_version_id", " SKIP LOCKED", tenant, version, after, limit)
                        .fetch_all(&mut *self.tx)
                        .await?
                }
            };
            let last = next.len() < BATCH;
            devices.extend(next);
            if last {
                return Ok(devices);
            }
        }
    }

    /// Cancels the waiting jobs of the version on devices whose rows are held.
    async fn cancel(&mut self, tenant: Uuid, devices: &[Uuid], ask: Ask) -> Result<(), Error> {
        let limit = batch()?;
        loop {
            let (version, actor, now) = (self.version, self.actor, self.now);
            let done = match (self.library, ask) {
                (Library::Tenant(_), Ask::Waiting) => {
                    cancel_jobs!("tenant_script_version_id", "", tenant, version, devices, actor, now, limit)
                        .fetch_all(&mut *self.tx)
                        .await?
                }
                (Library::Tenant(_), Ask::AtOnce) => {
                    cancel_jobs!(
                        "tenant_script_version_id",
                        " SKIP LOCKED",
                        tenant,
                        version,
                        devices,
                        actor,
                        now,
                        limit
                    )
                    .fetch_all(&mut *self.tx)
                    .await?
                }
                (Library::Global, Ask::Waiting) => {
                    cancel_jobs!("global_script_version_id", "", tenant, version, devices, actor, now, limit)
                        .fetch_all(&mut *self.tx)
                        .await?
                }
                (Library::Global, Ask::AtOnce) => {
                    cancel_jobs!(
                        "global_script_version_id",
                        " SKIP LOCKED",
                        tenant,
                        version,
                        devices,
                        actor,
                        now,
                        limit
                    )
                    .fetch_all(&mut *self.tx)
                    .await?
                }
            };
            if !done.is_empty() {
                let count = u64::try_from(done.len()).unwrap_or(u64::MAX);
                *self.counts.entry(tenant).or_default() += count;
            }
            // A cancelled job no longer waits, so the next statement finds the ones after it.
            let last = done.len() < BATCH;
            for job in done.into_iter().filter(|job| job.offered) {
                self.owed.push(OwedCancel {
                    device: convert::id(job.device_id),
                    job: convert::id(job.id),
                    expires_ms: convert::unsigned(job.expires_ms)?,
                    received: convert::unsigned(job.received)?,
                });
            }
            if last {
                return Ok(());
            }
        }
    }

    async fn approved(&mut self) -> Result<bool, Error> {
        let approved =
            match self.library {
                Library::Tenant(tenant) => sqlx::query_scalar!(
                    "SELECT approved_for_technicians FROM app.tenant_script_versions WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    self.version,
                )
                .fetch_one(&mut *self.tx)
                .await?,
                Library::Global => {
                    sqlx::query_scalar!(
                        "SELECT approved_for_technicians FROM app.global_script_versions WHERE id = $1",
                        self.version,
                    )
                    .fetch_one(&mut *self.tx)
                    .await?
                }
            };
        Ok(approved)
    }

    async fn lock_version(&mut self) -> Result<Option<ScriptVersionRecord>, Error> {
        match self.library {
            Library::Tenant(tenant) => lock_tenant_version(self.tx, self.held, tenant, self.version).await,
            Library::Global => lock_global_version(self.tx, self.held, self.version).await,
        }
    }

    async fn withdraw(&mut self) -> Result<(), Error> {
        match self.library {
            Library::Tenant(tenant) => {
                sqlx::query!(
                    "UPDATE app.tenant_script_versions
                     SET approved_for_technicians = false, approved_by = NULL, approved_at = NULL
                     WHERE tenant_id = $1 AND id = $2",
                    tenant,
                    self.version,
                )
                .execute(&mut *self.tx)
                .await?;
            }
            Library::Global => {
                sqlx::query!(
                    "UPDATE app.global_script_versions
                     SET approved_for_technicians = false, approved_by = NULL, approved_at = NULL
                     WHERE id = $1",
                    self.version,
                )
                .execute(&mut *self.tx)
                .await?;
            }
        }
        Ok(())
    }

    /// Sets the tenant whose rows the next statements reach (`MT-26`, `MT-31`). A tenant's own transaction is
    /// in its tenant already.
    async fn enter(&mut self, tenant: Uuid) -> Result<(), Error> {
        match self.library {
            Library::Tenant(_) => Ok(()),
            Library::Global => set_tenant(self.tx, Some(tenant)).await,
        }
    }

    async fn leave(&mut self) -> Result<(), Error> {
        match self.library {
            Library::Tenant(_) => Ok(()),
            Library::Global => set_tenant(self.tx, None).await,
        }
    }
}

fn batch() -> Result<i64, Error> {
    i64::try_from(BATCH).map_err(|_| Error::new(ErrorKind::Invalid, "a batch is out of range"))
}

/// Puts a transaction of the platform in one tenant, or in none (`MT-24`, `MT-26`, `MT-30`).
pub(crate) async fn set_tenant(connection: &mut PgConnection, tenant: Option<Uuid>) -> Result<(), Error> {
    let tenant = tenant.map(|tenant| convert::id(tenant).to_string()).unwrap_or_default();
    sqlx::query!("SELECT set_config('app.tenant_id', $1, true) AS tenant", tenant).fetch_one(connection).await?;
    Ok(())
}

impl TenantTx {
    /// Withdraws the approval of a version of this tenant's library and cancels its waiting jobs (`MT-99`).
    /// `None` when the tenant has no such version. The caller writes the entry, with
    /// [`WithdrawnJobs::cancelled`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when `tries` tries did not reach every job, and then the transaction is as it
    /// was before; [`ErrorKind::LockOrder`], or a database error.
    pub(crate) async fn withdraw_tenant_script_version(
        &mut self,
        version: &Id,
        actor: &Id,
        now_ms: u64,
        tries: u32,
    ) -> Result<Option<ApprovalChange>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let version = convert::uuid(version)?;
        let known = sqlx::query_scalar!(
            r#"SELECT true AS "known!" FROM app.tenant_script_versions WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            version,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if known.is_none() {
            return Ok(None);
        }
        let mut withdrawal = Withdrawal {
            tx: &mut self.tx,
            held: &mut self.held,
            library: Library::Tenant(self.tenant),
            version,
            actor: convert::uuid(actor)?,
            now: convert::ms(now_ms)?,
            counts: BTreeMap::new(),
            owed: Vec::new(),
        };
        let (version, changed) = withdrawal.run(tries).await?;
        let jobs = WithdrawnJobs { cancelled: withdrawal.counts.values().sum(), owed: withdrawal.owed };
        Ok(Some(ApprovalChange { version, changed, jobs }))
    }
}

impl PlatformTx {
    /// Withdraws the approval of a version of the global library and cancels its waiting jobs in every tenant
    /// (`MT-99`, item 10). `None` when there is no such version. It queues the entry of each tenant where it
    /// cancelled a job; the caller writes the platform's, with [`WithdrawnJobs::cancelled`].
    ///
    /// # Errors
    ///
    /// As [`TenantTx::withdraw_tenant_script_version`].
    pub(crate) async fn withdraw_global_script_version(
        &mut self,
        version: &Id,
        actor: &Id,
        now_ms: u64,
        tries: u32,
    ) -> Result<Option<ApprovalChange>, Error> {
        let version_uuid = convert::uuid(version)?;
        let known = sqlx::query_scalar!(
            r#"SELECT true AS "known!" FROM app.global_script_versions WHERE id = $1"#,
            version_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if known.is_none() {
            return Ok(None);
        }
        let mut withdrawal = Withdrawal {
            tx: &mut self.tx,
            held: &mut self.held,
            library: Library::Global,
            version: version_uuid,
            actor: convert::uuid(actor)?,
            now: convert::ms(now_ms)?,
            counts: BTreeMap::new(),
            owed: Vec::new(),
        };
        let (record, changed) = withdrawal.run(tries).await?;
        let Withdrawal { counts, owed, .. } = withdrawal;
        let cancelled = counts.values().sum();
        for (tenant, count) in counts {
            self.audit_in_tenant(
                tenant,
                AuditRecord {
                    time_ms: now_ms,
                    actor: AuditActor::Operator(actor.clone()),
                    action: "global_script_version.unapprove".to_owned(),
                    target: Some(("global_script_version".to_owned(), Some(version.clone()))),
                    detail: BTreeMap::from([
                        ("jobs_cancelled".to_owned(), Value::Int(convert::ms(count)?)),
                        ("script_id".to_owned(), Value::Str(record.script_id.as_str().to_owned())),
                        ("version".to_owned(), Value::Int(i64::from(record.version))),
                    ]),
                },
            );
        }
        Ok(Some(ApprovalChange { version: record, changed, jobs: WithdrawnJobs { cancelled, owed } }))
    }
}
