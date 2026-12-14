//! Jobs, and the jobs table as a queue (MT-42).

use std::collections::BTreeMap;

use ownrmm_proto::encoding::{Id, sha256};
use ownrmm_proto::job::{Interpreter, Stream};
use ownrmm_proto::json::{self, Value};

use crate::authority::{Hold, ONE, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Where a job is (PR-77, PR-139).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobState {
    /// Waiting for its device.
    Queued,
    /// Offered to its device, and not yet acknowledged.
    Sent,
    /// The agent accepted it (PR-75).
    Acknowledged,
    /// The agent says its process started.
    Running,
    /// The process exited.
    Finished,
    /// It ran past its timeout.
    TimedOut,
    /// It was cancelled.
    Cancelled,
    /// The interpreter could not be started.
    FailedToStart,
    /// The agent or the machine stopped while it ran.
    Interrupted,
    /// Nobody acknowledged it in time, or it could not start in time.
    Expired,
    /// The agent refused it as unsupported or invalid.
    Refused,
    /// It was offered and the agent no longer knows of it.
    Lost,
    /// Its device was revoked before it had a result.
    Revoked,
}

impl JobState {
    /// The state's name, as it is stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Acknowledged => "acknowledged",
            Self::Running => "running",
            Self::Finished => "finished",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::FailedToStart => "failed_to_start",
            Self::Interrupted => "interrupted",
            Self::Expired => "expired",
            Self::Refused => "refused",
            Self::Lost => "lost",
            Self::Revoked => "revoked",
        }
    }

    fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "queued" => Self::Queued,
            "sent" => Self::Sent,
            "acknowledged" => Self::Acknowledged,
            "running" => Self::Running,
            "finished" => Self::Finished,
            "timed_out" => Self::TimedOut,
            "cancelled" => Self::Cancelled,
            "failed_to_start" => Self::FailedToStart,
            "interrupted" => Self::Interrupted,
            "expired" => Self::Expired,
            "refused" => Self::Refused,
            "lost" => Self::Lost,
            "revoked" => Self::Revoked,
            _ => return Err(Error::new(ErrorKind::Invalid, "a stored job state is not known")),
        })
    }
}

const fn interpreter_name(interpreter: Interpreter) -> &'static str {
    match interpreter {
        Interpreter::Powershell => "powershell",
        Interpreter::Cmd => "cmd",
        Interpreter::Bash => "bash",
        Interpreter::Sh => "sh",
        Interpreter::Zsh => "zsh",
        Interpreter::Python3 => "python3",
        Interpreter::Osascript => "osascript",
    }
}

fn parse_stream(text: &str) -> Result<Stream, Error> {
    match text {
        "stdout" => Ok(Stream::Stdout),
        "stderr" => Ok(Stream::Stderr),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored output stream is not known")),
    }
}

/// Maximum `job_output` chunks returned by one call to [`TenantTx::job_output`] (PR-90).
pub const JOB_OUTPUT_PAGE: u32 = 1_000;

/// One stored piece of a job's output (PR-86, PR-87).
///
/// `Debug` omits the raw `data` bytes because script output may hold personal or clinical data (Q-11).
#[derive(Clone, PartialEq, Eq)]
pub struct JobOutputChunk {
    /// Its identifier.
    pub id: Id,
    /// Byte offset of the first byte of `data` in the job's kept output.
    pub offset_bytes: u64,
    /// Which stream produced this piece.
    pub stream: Stream,
    /// Raw output bytes (data from an endpoint, never markup, PR-91).
    pub data: Vec<u8>,
    /// When the server received and stored this piece (milliseconds since epoch, PR-15).
    pub received_ms: u64,
}

impl std::fmt::Debug for JobOutputChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobOutputChunk")
            .field("id", &self.id)
            .field("offset_bytes", &self.offset_bytes)
            .field("stream", &self.stream)
            .field("data_bytes", &self.data.len())
            .field("received_ms", &self.received_ms)
            .finish()
    }
}

/// A job to queue. Its script is copied into the job, so a later edit of a library changes nothing here.
///
/// `Debug` shows names and sizes only: a script's text, arguments and environment can hold what must not reach
/// a log (PR-144).
#[derive(Clone, PartialEq, Eq)]
pub struct NewJob {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The device of this tenant it is for.
    pub device: Id,
    /// The operator it runs for. Every job has an author.
    pub author: Id,
    /// The version of this tenant's library script it came from, if it did (MT-15).
    pub tenant_script_version: Option<Id>,
    /// The version of a global library script it came from, if it did. Never both.
    pub global_script_version: Option<Id>,
    /// The interpreter.
    pub interpreter: Interpreter,
    /// The script's text.
    pub body: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// Its environment. No secret value goes here: P1.4 seals those separately (PR-144).
    pub env: BTreeMap<String, String>,
    /// How long it may run.
    pub timeout_s: u32,
    /// How much output is kept.
    pub output_cap_bytes: u32,
    /// When it was made.
    pub created_ms: u64,
    /// When it stops being offered.
    pub expires_ms: u64,
}

impl std::fmt::Debug for NewJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewJob")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("author", &self.author)
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// A job, as far as the queue is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Its identifier.
    pub id: Id,
    /// Its device.
    pub device: Id,
    /// Where it is.
    pub state: JobState,
    /// When it was made.
    pub created_ms: u64,
    /// When it stops being offered.
    pub expires_ms: u64,
}

impl TenantTx {
    /// Queues a job. The caller records it with [`TenantTx::audit`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ForeignKey`] when the device or the script version is not this tenant's,
    /// [`ErrorKind::Check`] when a value breaks one of the table's limits, [`ErrorKind::Invalid`] when an
    /// argument or an environment value holds a NUL character (PR-72), or another database error.
    pub async fn enqueue_job(&mut self, job: &NewJob) -> Result<(), Error> {
        let text = |value: Value| {
            String::from_utf8(json::to_canonical(&value))
                .map_err(|_| Error::new(ErrorKind::Invalid, "a job's parameters are not text"))
        };
        let args = text(Value::Array(job.args.iter().cloned().map(Value::Str).collect()))?;
        let env = text(Value::Object(
            job.env.iter().map(|(name, value)| (name.clone(), Value::Str(value.clone()))).collect(),
        ))?;
        sqlx::query!(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, tenant_script_version_id, global_script_version_id, author_operator_id,
                  interpreter, body, body_sha256, args, env, timeout_s, output_cap_bytes, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::jsonb, $11::text::jsonb, $12, $13,
                     'epoch'::timestamptz + $14::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $15::bigint * interval '1 millisecond')",
            convert::uuid(&job.id)?,
            self.tenant,
            convert::uuid(&job.device)?,
            job.tenant_script_version.as_ref().map(convert::uuid).transpose()?,
            job.global_script_version.as_ref().map(convert::uuid).transpose()?,
            convert::uuid(&job.author)?,
            interpreter_name(job.interpreter),
            job.body,
            &sha256(job.body.as_bytes())[..],
            args,
            env,
            i32::try_from(job.timeout_s).map_err(|_| Error::new(ErrorKind::Invalid, "a timeout is out of range"))?,
            i32::try_from(job.output_cap_bytes)
                .map_err(|_| Error::new(ErrorKind::Invalid, "an output cap is out of range"))?,
            convert::ms(job.created_ms)?,
            convert::ms(job.expires_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Takes up to `limit` (at most 4, PR-76) of one device's queued jobs that have not expired, oldest first,
    /// and marks them sent, in one statement (MT-42). Rows another transaction is taking are skipped, not
    /// waited for, so two connections of one device can never both take a job.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn claim_queued_jobs(&mut self, device: &Id, limit: u32, now_ms: u64) -> Result<Vec<Id>, Error> {
        // The claim skips a locked job and so waits for none, but the jobs it takes stay locked until this
        // transaction ends: they have their place in the order all the same (MT-95).
        self.held.take(Place::Job, ONE, Hold::Exclusive)?;
        // The claim is a materialized CTE, never a subquery in FROM: a subquery that locks rows can be run again
        // for each row of the join, and each run skips the rows this statement has already taken, so a LIMIT
        // inside it would bound nothing.
        let rows = sqlx::query!(
            r#"WITH claimed AS MATERIALIZED (
                   SELECT q.id
                   FROM app.jobs AS q
                   WHERE q.tenant_id = $1 AND q.device_id = $2 AND q.state = 'queued'
                     AND q.expires_at > 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
                   ORDER BY q.created_at, q.id
                   LIMIT $3
                   FOR UPDATE SKIP LOCKED
               )
               UPDATE app.jobs AS j
               SET state = 'sent', sent_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
               FROM claimed
               WHERE j.tenant_id = $1 AND j.id = claimed.id
               RETURNING j.id, (extract(epoch FROM j.created_at) * 1000000)::bigint AS "created_us!""#,
            self.tenant,
            convert::uuid(device)?,
            i64::from(limit.min(4)),
            convert::ms(now_ms)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut rows: Vec<_> = rows.into_iter().map(|row| (row.created_us, row.id)).collect();
        rows.sort_unstable();
        Ok(rows.into_iter().map(|(_, id)| convert::id(id)).collect())
    }

    /// Ends a job that nobody acknowledged by its expiry (PR-84): it becomes `expired`, and any sealed secret
    /// value it held is erased in the same statement (PR-144). Returns `false`, and changes nothing, for a job
    /// that is not this tenant's, is already acknowledged or final, or has not expired at `now_ms`: handling
    /// a claimed pair twice is therefore harmless (MT-41). The caller records it with [`TenantTx::audit`].
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn expire_job(&mut self, job: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.take(Place::Job, convert::uuid(job)?, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.jobs
             SET state = 'expired',
                 finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL
             WHERE tenant_id = $1 AND id = $2 AND state IN ('queued', 'sent')
               AND expires_at <= 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'",
            self.tenant,
            convert::uuid(job)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// One job of this tenant, or `None`: an identifier of another tenant's job finds nothing.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn job(&mut self, id: &Id) -> Result<Option<Job>, Error> {
        let row = sqlx::query!(
            r#"SELECT device_id, state,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!"
               FROM app.jobs
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(Job {
                id: id.clone(),
                device: convert::id(row.device_id),
                state: JobState::parse(&row.state)?,
                created_ms: convert::unsigned(row.created_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
            })
        })
        .transpose()
    }

    /// Reads a job's stored output chunks starting at or after `from_offset`, in ascending offset order,
    /// bounded by `limit` (at most [`JOB_OUTPUT_PAGE`] chunks per call) (PR-86, PR-90).
    ///
    /// Works in both read-write and read-only (`begin_read`, archived tenant) transactions. Returns an empty
    /// vector when the job has no stored output, belongs to another tenant, or its output has expired past
    /// retention (Q-11, MT-111).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn job_output(&mut self, job: &Id, from_offset: u64, limit: u32) -> Result<Vec<JobOutputChunk>, Error> {
        if limit == 0 || from_offset > 262_144 {
            return Ok(Vec::new());
        }
        let offset = i64::try_from(from_offset)
            .map_err(|_| Error::new(ErrorKind::Invalid, "an output offset is out of range"))?;
        let capped = i64::from(limit.min(JOB_OUTPUT_PAGE));
        let rows = sqlx::query!(
            r#"SELECT id, offset_bytes, stream, data,
                      (extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!"
               FROM app.job_output
               WHERE tenant_id = $1 AND job_id = $2 AND offset_bytes >= $3
               ORDER BY offset_bytes ASC
               LIMIT $4"#,
            self.tenant,
            convert::uuid(job)?,
            offset,
            capped,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(JobOutputChunk {
                    id: convert::id(row.id),
                    offset_bytes: convert::unsigned(row.offset_bytes)?,
                    stream: parse_stream(&row.stream)?,
                    data: row.data,
                    received_ms: convert::unsigned(row.received_ms)?,
                })
            })
            .collect()
    }
}
