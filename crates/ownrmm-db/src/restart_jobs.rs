//! Jobs that restart a machine because an operator asked for it (`docs/spec/multi-tenancy.md`, `MT-260` to `MT-263`;
//! `docs/spec/protocol.md`, `PR-300` to `PR-302`). They live in `app.jobs` beside the scripts, and `jobs.rs` has what all
//! kinds share.

use std::collections::BTreeMap;

use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::AwaySessions;
use ownrmm_proto::restart::{RESTART_LIFE_MS, RestartEnd};

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::jobs::EnqueueRequestOutcome;
use crate::scope::TenantTx;

/// A request to restart, to be queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRestartJob {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The device of this tenant it is for.
    pub device: Id,
    /// The operator it runs for.
    pub author: Id,
    /// What somebody who is signed in and away does to it.
    pub away_sessions: AwaySessions,
    /// When it was made.
    pub created_ms: u64,
    /// When it ends. At most a day later.
    pub expires_ms: u64,
    /// The operator's request (`PR-158`).
    pub request_id: Id,
    /// What the request asked for.
    pub request_fingerprint: [u8; 32],
}

/// What came of a request as an audit entry has it.
pub(crate) fn end_value(end: &RestartEnd) -> Value {
    let text = |text: &str| Value::Str(text.to_owned());
    let mut members = BTreeMap::new();
    let result = match end {
        RestartEnd::Restarted => "restarted",
        RestartEnd::NotObserved => "not_observed",
        RestartEnd::NotRestarted { reason, blocked, error } => {
            members.insert("reason".to_owned(), text(reason));
            if let Some(blocked) = blocked {
                members.insert("blocked".to_owned(), text(blocked));
            }
            if let Some(error) = error {
                members.insert("error".to_owned(), Value::Int(i64::from(*error)));
            }
            "not_restarted"
        }
    };
    members.insert("result".to_owned(), text(result));
    Value::Object(members)
}

impl TenantTx {
    /// How many PCs of this tenant have an agent, and on how many of them it acts on policies for Windows updates (`PR-95`,
    /// `MT-265`).
    ///
    /// # Errors
    ///
    /// Any database error.
    pub async fn update_agents(&mut self) -> Result<(u64, u64), Error> {
        let row = sqlx::query!(
            r#"SELECT count(*) AS "pcs!", count(*) FILTER (WHERE policy_schemas ? 'windows_update') AS "acting!"
               FROM app.devices
               WHERE tenant_id = $1 AND revoked_at IS NULL AND agent_removed_at IS NULL"#,
            self.tenant,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok((convert::unsigned(row.pcs)?, convert::unsigned(row.acting)?))
    }

    /// Whether the agent of a device announced with its last `hello` that it restarts by request (`MT-260`). `None` for a
    /// device that is not this tenant's.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_restarts(&mut self, device: &Id) -> Result<Option<bool>, Error> {
        let found = sqlx::query_scalar!(
            r#"SELECT coalesce(agent_restarts, false) AS "restarts!"
               FROM app.devices WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(device)?,
        );
        Ok(found.fetch_optional(&mut *self.tx).await?)
    }

    /// Whether a request to restart this device is open: it has no end, nobody took it back and its time is not over
    /// (`MT-261`, item 3).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn has_open_restart(&mut self, device: &Id, now_ms: u64) -> Result<bool, Error> {
        let found = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1
                   FROM app.jobs
                   WHERE tenant_id = $1
                     AND device_id = $2
                     AND kind = 'restart'
                     AND cancelled_at IS NULL
                     AND CASE state
                             WHEN 'queued' THEN expires_at > 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                             ELSE state IN ('sent', 'acknowledged', 'granted', 'running')
                         END
               ) AS "open!""#,
            self.tenant,
            convert::uuid(device)?,
            convert::ms(now_ms)?,
        );
        Ok(found.fetch_one(&mut *self.tx).await?)
    }

    /// Queues one request to restart, or finds the job that the same request made before (`PR-158`, `MT-261`). It needs no
    /// signature, also where scripts do (`Q-156`). The caller holds the author's row, the tenant's and the device's, and
    /// records the job with [`TenantTx::audit`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock is missing, [`ErrorKind::Invalid`] for a life that no request can have, or a
    /// database error.
    pub async fn enqueue_restart_request(&mut self, job: &NewRestartJob) -> Result<EnqueueRequestOutcome, Error> {
        let device = convert::uuid(&job.device)?;
        self.held.require_exclusive(Place::Device, device)?;
        let life = job.expires_ms.checked_sub(job.created_ms);
        if !life.is_some_and(|life| (1..=RESTART_LIFE_MS).contains(&life)) {
            return Err(Error::new(ErrorKind::Invalid, "a request to restart lives for a day at most"));
        }
        let devices = std::slice::from_ref(&job.device);
        let found = self.find_job_request(&job.author, &job.request_id, job.request_fingerprint, devices).await?;
        if let Some(found) = found {
            return Ok(found);
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        sqlx::query!(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, author_operator_id, kind, away_sessions, output_cap_bytes, created_at,
                  expires_at, request_id, request_fingerprint)
             VALUES ($1, $2, $3, $4, 'restart', $5, 0,
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $7::bigint * interval '1 millisecond', $8, $9)",
            convert::uuid(&job.id)?,
            self.tenant,
            device,
            convert::uuid(&job.author)?,
            job.away_sessions.as_str(),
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
}
