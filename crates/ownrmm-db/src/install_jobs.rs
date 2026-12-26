//! Jobs that install Windows updates by name (`docs/spec/multi-tenancy.md`, `MT-195` to `MT-197`; `docs/spec/protocol.md`,
//! `PR-230` to `PR-232`). They live in `app.jobs` beside the scripts, and `jobs.rs` has what the two share.

use std::collections::BTreeMap;

use ownrmm_proto::encoding::Id;
use ownrmm_proto::install::{INSTALL_LIFE_MS, InstallAnswer, InstallEnd, stored};
use ownrmm_proto::json::Value;
use ownrmm_proto::patch::{OutcomeOperation, OutcomeState, UpdateIdentity};
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::jobs::EnqueueRequestOutcome;
use crate::scope::TenantTx;

/// A request to install updates, to be queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInstallJob {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The device of this tenant it is for.
    pub device: Id,
    /// The operator it runs for.
    pub author: Id,
    /// Which updates: 1 to 64, ascending, none twice.
    pub updates: Vec<UpdateIdentity>,
    /// When it was made.
    pub created_ms: u64,
    /// When it ends. At most a day later.
    pub expires_ms: u64,
    /// The operator's request (`PR-158`).
    pub request_id: Id,
    /// What the request asked for.
    pub request_fingerprint: [u8; 32],
}

/// The names as an audit entry has them.
#[must_use]
pub fn names_value(names: &[UpdateIdentity]) -> Value {
    Value::Array(names.iter().map(|name| Value::Object(name_members(name))).collect())
}

fn name_members(name: &UpdateIdentity) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("revision".to_owned(), Value::Int(i64::from(name.revision()))),
        ("update_id".to_owned(), Value::Str(name.update_id().as_str().to_owned())),
    ])
}

/// The answers as an audit entry has them.
pub(crate) fn answers_value(answers: &[InstallAnswer]) -> Value {
    let row = |answer: &InstallAnswer| {
        let mut members = name_members(&answer.update);
        match &answer.end {
            InstallEnd::Began(outcome_id) => {
                members.insert("outcome_id".to_owned(), Value::Str(outcome_id.as_str().to_owned()));
            }
            InstallEnd::NotTried { reason, blocked } => {
                members.insert("reason".to_owned(), Value::Str(reason.clone()));
                if let Some(blocked) = blocked {
                    members.insert("blocked".to_owned(), Value::Str(blocked.clone()));
                }
            }
        }
        Value::Object(members)
    };
    Value::Array(answers.iter().map(row).collect())
}

/// How an outcome stands that a job began, by the device's last report of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BegunOutcome {
    /// What was done.
    pub operation: OutcomeOperation,
    /// What became of it.
    pub state: OutcomeState,
    /// The error, as Windows gave it.
    pub hresult: Option<u32>,
    /// When the state last changed.
    pub changed_ms: u64,
}

impl TenantTx {
    /// How the outcomes stand that a job's answers name (`MT-198`). Only one of the same device and the same update counts,
    /// and one that no report has named is left out.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that this version does not know.
    pub async fn begun_outcomes(
        &mut self,
        device: &Id,
        answers: &[InstallAnswer],
    ) -> Result<BTreeMap<UpdateIdentity, BegunOutcome>, Error> {
        let mut begun = BTreeMap::new();
        for answer in answers {
            if let InstallEnd::Began(outcome_id) = &answer.end {
                begun.insert(convert::uuid(outcome_id)?, &answer.update);
            }
        }
        let invalid = |what| Error::new(ErrorKind::Invalid, what);
        let rows = sqlx::query!(
            r#"SELECT outcome_id, operation, update_id, revision, state, hresult,
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1 AND device_id = $2 AND outcome_id = ANY($3)"#,
            self.tenant,
            convert::uuid(device)?,
            &begun.keys().copied().collect::<Vec<_>>(),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut found = BTreeMap::new();
        for row in rows {
            let Some(update) = begun.get(&row.outcome_id) else { continue };
            if convert::id(row.update_id) != *update.update_id()
                || i64::from(row.revision) != i64::from(update.revision())
            {
                continue;
            }
            let outcome = BegunOutcome {
                operation: OutcomeOperation::parse(&row.operation)
                    .ok_or_else(|| invalid("a stored operation is unknown"))?,
                state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("a stored state is unknown"))?,
                hresult: row
                    .hresult
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| invalid("a stored HRESULT is out of range"))?,
                changed_ms: convert::unsigned(row.changed_ms)?,
            };
            found.insert((*update).clone(), outcome);
        }
        Ok(found)
    }

    /// Whether the agent of a device announced with its last `hello` that it installs updates by name (`MT-195`). `None` for
    /// a device that is not this tenant's.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_installs(&mut self, device: &Id) -> Result<Option<bool>, Error> {
        let found = sqlx::query_scalar!(
            r#"SELECT coalesce(agent_installs, false) AS "installs!"
               FROM app.devices WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(device)?,
        );
        Ok(found.fetch_optional(&mut *self.tx).await?)
    }

    /// Queues one request to install updates, or finds the job that the same request made before (`PR-158`, `MT-197`). It
    /// needs no signature, also where scripts do (`MT-196`). The caller holds the author's row, the tenant's and the
    /// device's, and records the job with [`TenantTx::audit`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock is missing, [`ErrorKind::Invalid`] for names or a life that no request can have,
    /// or a database error.
    pub async fn enqueue_install_request(&mut self, job: &NewInstallJob) -> Result<EnqueueRequestOutcome, Error> {
        let device = convert::uuid(&job.device)?;
        self.held.require_exclusive(Place::Device, device)?;
        let life = job.expires_ms.checked_sub(job.created_ms);
        if !life.is_some_and(|life| (1..=INSTALL_LIFE_MS).contains(&life)) {
            return Err(Error::new(ErrorKind::Invalid, "a request to install updates lives for a day at most"));
        }
        let updates = stored::write_names(&job.updates)
            .map_err(|_| Error::new(ErrorKind::Invalid, "no request can have these names"))?;
        let devices = std::slice::from_ref(&job.device);
        let found = self.find_job_request(&job.author, &job.request_id, job.request_fingerprint, devices).await?;
        if let Some(found) = found {
            return Ok(found);
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        sqlx::query!(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, author_operator_id, kind, updates, output_cap_bytes, created_at, expires_at,
                  request_id, request_fingerprint)
             VALUES ($1, $2, $3, $4, 'install_updates', $5::text::jsonb, 0,
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $7::bigint * interval '1 millisecond', $8, $9)",
            convert::uuid(&job.id)?,
            self.tenant,
            device,
            convert::uuid(&job.author)?,
            updates,
            convert::ms(job.created_ms)?,
            convert::ms(job.expires_ms)?,
            convert::uuid(&job.request_id)?,
            &job.request_fingerprint[..],
        )
        .execute(&mut *self.tx)
        .await?;
        // PR-145, MT-23: as for a script.
        sqlx::query!("SELECT pg_notify($1, $2)", crate::listen::JOB_WAKE_CHANNEL, job.device.as_str())
            .execute(&mut *self.tx)
            .await?;
        Ok(EnqueueRequestOutcome::Created(vec![job.id.clone()]))
    }

    /// Whether the device has confirmed the policy that is in force for it, and that policy is not due to be compiled again
    /// (`WU-145`, `MT-86`). The caller holds the device's row exclusively, so no other policy comes in between.
    pub(crate) async fn has_confirmed_its_policy(&mut self, device: Uuid) -> Result<bool, Error> {
        self.held.require_exclusive(Place::Device, device)?;
        let confirmed = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1
                   FROM app.devices AS d
                   JOIN app.compiled_policies AS c ON c.tenant_id = d.tenant_id AND c.device_id = d.id
                   CROSS JOIN app.platform_state AS s
                   WHERE d.tenant_id = $1
                     AND d.id = $2
                     AND d.reported_policy_sha256 = c.sha256
                     AND c.global_policy_version >= s.global_policy_version
                     AND c.builtin_policy_version >= s.builtin_policy_version
               ) AS "confirmed!""#,
            self.tenant,
            device,
        );
        Ok(confirmed.fetch_one(&mut *self.tx).await?)
    }
}
