//! Maintenance across tenants as the owner: run by the instance's administrator on the server through
//! `ownrmm-cli`, never by the running server (MT-22). Read-only checks (verifying audit chains) run in one
//! `READ ONLY` snapshot; pre-reopen retention reconciliation after a restore (MT-111, TM-53) delegates to
//! `crate::cross_tenant` (`app.x_roll_partitions` and `app.x_purge_expired_job_output`).

use std::collections::BTreeMap;
use std::str::FromStr;

use ownrmm_proto::audit::{AuditActor, AuditChain, ChainError, ChainVerifier};
use ownrmm_proto::json::Value;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::types::Uuid;

use crate::audit::{self, AuditRecord, Row};
use crate::convert;
use crate::cross_tenant;
use crate::error::{Error, ErrorKind};
use crate::migrate::become_owner;

/// How many entries a verifier reads at a time.
const PAGE: i64 = 1000;

/// What is wrong with a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainProblem {
    /// An entry was edited, removed, added or reordered (MT-91).
    Chain(ChainError),
    /// An entry's columns could not be read back into an entry at all.
    Unreadable {
        /// The position the verifier had reached.
        after_seq: u64,
    },
    /// The entries verify, and the row that records the chain's head disagrees with them, or is missing.
    Head,
}

/// What a verifier found for one chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// The chain: a tenant's, or the platform's.
    pub chain: AuditChain,
    /// How many entries verified, from the first, before any problem.
    pub entries: u64,
    /// The hash of the last entry that verified: what an anchor is compared with (Q-17).
    pub head: [u8; 32],
    /// `None` for a chain that verifies end to end.
    pub problem: Option<ChainProblem>,
}

async fn tenant_page(tx: &mut PgConnection, tenant: Uuid, after_seq: i64) -> Result<Vec<Row>, Error> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT seq, time_ms, actor_kind, actor_id, action, target_kind, target_id,
                  detail::text AS "detail!", prev_hash, entry_hash
           FROM app.audit_events
           WHERE tenant_id = $1 AND seq > $2
           ORDER BY seq
           LIMIT $3"#,
        tenant,
        after_seq,
        PAGE,
    )
    .fetch_all(&mut *tx)
    .await?)
}

async fn platform_page(tx: &mut PgConnection, after_seq: i64) -> Result<Vec<Row>, Error> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT seq, time_ms, actor_kind, actor_id, action, target_kind, target_id,
                  detail::text AS "detail!", prev_hash, entry_hash
           FROM app.platform_audit_events
           WHERE seq > $1
           ORDER BY seq
           LIMIT $2"#,
        after_seq,
        PAGE,
    )
    .fetch_all(&mut *tx)
    .await?)
}

/// Verifies one chain, a page at a time, and compares it with its recorded head.
async fn verify_one(
    tx: &mut PgConnection,
    chain: AuditChain,
    tenant: Option<Uuid>,
    recorded: Option<(i64, Vec<u8>)>,
) -> Result<ChainReport, Error> {
    let mut verifier = ChainVerifier::new(chain.clone());
    let mut problem = None;
    // Rows are read by position, so a removed entry shows as a gap and an added one as a repeat.
    let mut after_seq = 0i64;
    'pages: loop {
        let page = match tenant {
            Some(tenant) => tenant_page(tx, tenant, after_seq).await?,
            None => platform_page(tx, after_seq).await?,
        };
        let Some(last) = page.last() else {
            break;
        };
        after_seq = last.seq;
        for row in page {
            let Ok(stored) = audit::stored(&chain, row) else {
                problem = Some(ChainProblem::Unreadable { after_seq: verifier.finish().0 });
                break 'pages;
            };
            if let Err(error) = verifier.push(&stored) {
                problem = Some(ChainProblem::Chain(error));
                break 'pages;
            }
        }
    }
    let (entries, head) = verifier.finish();
    if problem.is_none() {
        let agrees = recorded
            .is_some_and(|(seq, hash)| u64::try_from(seq).is_ok_and(|seq| seq == entries) && hash.as_slice() == head);
        if !agrees {
            problem = Some(ChainProblem::Head);
        }
    }
    Ok(ChainReport { chain, entries, head, problem })
}

/// Verifies every audit chain end to end: the platform's first, then each tenant's by identifier, archived
/// tenants included. Any edited, removed, added or reordered entry is reported for its chain (MT-79, R-10).
///
/// `url` is the migration role's connection string. The function becomes the owner, which row-level security
/// does not bind (MT-32), and does all its reading in one `READ ONLY` transaction at one snapshot (MT-22).
///
/// A chain that verifies here was not rewritten in part. A whole chain rewritten consistently by someone who
/// holds the owner role verifies too: that is what anchoring the head off the host is for (Q-17, `P6.3`).
///
/// # Errors
///
/// A database error. A broken chain is a report, not an error.
pub async fn verify_audit_chains(url: &str) -> Result<Vec<ChainReport>, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    verify_audit_chains_with(options).await
}

pub(crate) async fn verify_audit_chains_with(options: PgConnectOptions) -> Result<Vec<ChainReport>, Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;

    let mut reports = Vec::new();
    let platform = sqlx::query!("SELECT seq, head_hash FROM app.platform_audit_chain_head")
        .fetch_optional(&mut *tx)
        .await?
        .map(|row| (row.seq, row.head_hash));
    reports.push(verify_one(&mut tx, AuditChain::Platform, None, platform).await?);

    let tenants = sqlx::query!(
        r#"SELECT t.id, h.seq AS "seq?", h.head_hash AS "head_hash?"
           FROM app.tenants AS t
           LEFT JOIN app.audit_chain_heads AS h ON h.tenant_id = t.id
           ORDER BY t.id"#
    )
    .fetch_all(&mut *tx)
    .await?;
    for tenant in tenants {
        let recorded = tenant.seq.zip(tenant.head_hash);
        let chain = AuditChain::Tenant(convert::id(tenant.id));
        reports.push(verify_one(&mut tx, chain, Some(tenant.id), recorded).await?);
    }
    tx.rollback().await?;
    connection.close().await?;
    Ok(reports)
}

/// [`verify_audit_chains`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`verify_audit_chains`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn verify_audit_chains_blocking(url: &str) -> Result<Vec<ChainReport>, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(verify_audit_chains(url))
}

/// [`crate::migrate`] for a caller with no async runtime of its own.
///
/// # Errors
///
/// What [`crate::migrate`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn migrate_blocking(url: &str) -> Result<(), Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(crate::migrate(url))
}

/// Summary of a maintenance job-output retention run (MT-22, MT-84, MT-97, MT-111, Q-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputRetentionReport {
    /// Partitions created or dropped by `app.x_roll_partitions()`.
    pub partitions_changed: u32,
    /// Total expired `job_output` rows deleted across all batches (active and archived tenants).
    pub rows_deleted: u64,
    /// Number of non-zero purge batches executed.
    pub batches: u32,
}

/// Runs job-output retention as the migration role (becoming the owner): rolls monthly partitions first so
/// whole expired months drop in O(1), then drains expired boundary rows in bounded batches of at most
/// `batch_limit` (clamped to `1..=OUTPUT_PURGE_BATCH`) until none remain (MT-84, MT-97, MT-111, Q-11).
///
/// Intended for pre-reopen restore reconciliation (TM-53) before operator and agent access is reopened,
/// preserving `jobs.output_sha256` and both audit chains.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `batch_limit == 0`, [`ErrorKind::Unavailable`] for a bad URL, or a database
/// error.
pub async fn purge_expired_job_output(url: &str, batch_limit: u32) -> Result<OutputRetentionReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    purge_expired_job_output_with(options, batch_limit).await
}

pub(crate) async fn purge_expired_job_output_with(
    options: PgConnectOptions,
    batch_limit: u32,
) -> Result<OutputRetentionReport, Error> {
    if batch_limit == 0 {
        return Err(Error::new(ErrorKind::Invalid, "a purge batch limit must be at least 1"));
    }
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;

    let partitions_changed = cross_tenant::roll_partitions_on(&mut connection).await?;

    let mut rows_deleted = 0u64;
    let mut batches = 0u32;
    loop {
        let deleted = cross_tenant::purge_expired_job_output_on(&mut connection, batch_limit).await?;
        if deleted == 0 {
            break;
        }
        rows_deleted = rows_deleted.saturating_add(deleted);
        batches = batches.saturating_add(1);
    }

    connection.close().await?;
    Ok(OutputRetentionReport { partitions_changed, rows_deleted, batches })
}

/// [`purge_expired_job_output`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`purge_expired_job_output`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn purge_expired_job_output_blocking(url: &str, batch_limit: u32) -> Result<OutputRetentionReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(purge_expired_job_output(url, batch_limit))
}

/// Summary of a restored-database unfinished-job quarantine run (PR-139, PR-148, Q-56, TM-53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreQuarantineReport {
    /// Number of tenants that had at least one unfinished job ended as `lost`.
    pub tenants_affected: u64,
    /// Total unfinished jobs ended as `lost` across all tenants, with all sealed secrets erased.
    pub jobs_lost: u64,
}

/// Ends every unfinished job (`queued`, `sent`, `acknowledged`, `granted`, `running`) across every tenant in
/// a restored database as `lost`, erases every `secret_env_sealed`, marks each ended job for reminder
/// reconciliation, and appends one `job.restore_quarantined` audit entry to each affected tenant's chain
/// (MT-22, PR-139, PR-148, Q-56, TM-53).
///
/// Runs as the migration role (becoming the owner) before agent or operator listeners reopen.
///
/// # Errors
///
/// [`ErrorKind::Unavailable`] for a bad URL, [`ErrorKind::Audit`] if a tenant's audit chain head is missing,
/// or a database error.
pub async fn quarantine_restored_jobs(url: &str, now_ms: u64) -> Result<RestoreQuarantineReport, Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    quarantine_restored_jobs_with(options, now_ms).await
}

pub(crate) async fn quarantine_restored_jobs_with(
    options: PgConnectOptions,
    now_ms: u64,
) -> Result<RestoreQuarantineReport, Error> {
    let now = convert::ms(now_ms)?;
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-cli")).await?;
    become_owner(&mut connection).await?;
    let mut tx = connection.begin().await?;

    let tenants =
        sqlx::query_scalar!("SELECT id FROM app.tenants ORDER BY id FOR NO KEY UPDATE").fetch_all(&mut *tx).await?;

    let mut tenants_affected = 0u64;
    let mut jobs_lost = 0u64;
    for tenant in tenants {
        let ended = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT j.id
                 FROM app.jobs AS j
                 WHERE j.tenant_id = $1
                   AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
                 ORDER BY j.id
                 FOR NO KEY UPDATE OF j
             )
             UPDATE app.jobs AS j
             SET state = 'lost',
                 finished_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 restore_lost_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 restore_reconcile_needed = true,
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL
             FROM targets
             WHERE j.tenant_id = $1 AND j.id = targets.id",
            tenant,
            now,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if ended > 0 {
            let tenant_id = convert::id(tenant);
            let record = AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::System,
                action: "job.restore_quarantined".to_owned(),
                target: Some(("tenant".to_owned(), Some(tenant_id.clone()))),
                detail: BTreeMap::from([("jobs_lost".to_owned(), Value::Int(convert::ms(ended)?))]),
            };
            audit::append_tenant(&mut tx, tenant, &tenant_id, &[record]).await?;
            tenants_affected = tenants_affected.saturating_add(1);
            jobs_lost = jobs_lost.saturating_add(ended);
        }
    }

    tx.commit().await?;
    connection.close().await?;
    Ok(RestoreQuarantineReport { tenants_affected, jobs_lost })
}

/// [`quarantine_restored_jobs`] for a caller with no async runtime of its own: `ownrmm-cli`.
///
/// # Errors
///
/// What [`quarantine_restored_jobs`] returns, and [`ErrorKind::Unavailable`] if no runtime could be started.
pub fn quarantine_restored_jobs_blocking(url: &str, now_ms: u64) -> Result<RestoreQuarantineReport, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::new(ErrorKind::Unavailable, "no runtime could be started"))?
        .block_on(quarantine_restored_jobs(url, now_ms))
}
