//! The paths that run before the server knows the tenant, or across tenants (MT-35 to MT-44, MT-84, MT-86).
//!
//! Each function here calls one `SECURITY DEFINER` function of schema `app` whose name begins `x_`. They are
//! the complete list of ways the web role reaches across tenants, and this is the one module that calls them.
//! `docs/schema.md` lists them. A step that needs a new one adds it to the spec's section 7 first (MT-36).

use std::collections::BTreeMap;

use ownrmm_proto::alert::{AlertCursor, AlertEffectiveStatus, AlertSeverity, AlertState};
use ownrmm_proto::api::{
    AlertListResponse, AlertStatusCounts, ComplianceRollupCounts, ComplianceStaleReason, ComplianceStatus,
    ComplianceUnknownReason,
};
use ownrmm_proto::audit::AuditActor;
use std::time::{Duration, Instant};

use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::metrics::{METRIC_ROLLUP_HOURS_MAX, METRIC_SAMPLE_BATCH_MAX, MetricSampleValues};
use ownrmm_proto::policy_report::{ComplianceState, DefenderRunningMode, PolicyOwner};
use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::alerts::{ALERTS_PAGE_MAX, build_alert_summary};
use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::compliance::{
    COMPLIANCE_PAGE_MAX, COMPLIANCE_SUMMARY_SITES_MAX, ComplianceDeviceRow, ComplianceDiffRow, ComplianceSiteRollupRow,
    ComplianceSummaryRows, build_df56_counts_i32, build_rollup_counts, parse_drift_minutes, parse_non_negative_i32_u64,
    parse_owners, parse_unmet_deps_json,
};
use crate::convert;
use crate::db::Db;
use crate::error::{Error, ErrorKind};
use crate::platform::PlatformTx;
use crate::policy::parse_ring;
use crate::scope::{Role, SuperAdminView};

/// Default page size for `GET /api/v1/tenants` (MT-103).
pub const TENANTS_PAGE: u32 = 100;

/// Default page size for `GET /api/v1/fleet/devices` (MT-103).
pub const FLEET_PAGE: u32 = 100;

/// Maximum `job_output` rows deleted per call to [`purge_expired_job_output`] (MT-23, MT-111).
pub const OUTPUT_PURGE_BATCH: u32 = 10_000;

/// A tenant an operator may open, and the role they hold there (MT-37).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorTenant {
    /// The tenant.
    pub tenant: Id,
    /// Its name.
    pub name: String,
    /// The operator's role in it.
    pub role: Role,
}

/// MT-37: the tenants an operator holds a role in, by name. An archived tenant is left out, and a disabled
/// operator gets none. The server asks on every request and never keeps the answer in a session.
///
/// # Errors
///
/// A database error.
pub async fn operator_tenants(db: &Db, operator: &Id) -> Result<Vec<OperatorTenant>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", tenant_name AS "tenant_name!", role AS "role!"
           FROM app.x_operator_tenants($1)"#,
        convert::uuid(operator)?
    )
    .fetch_all(&db.pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(OperatorTenant {
                tenant: convert::id(row.tenant_id),
                name: row.tenant_name,
                role: Role::from_tenant_role(&row.role)?,
            })
        })
        .collect()
}

/// MT-38. One statement of its own, before any transaction; reached through
/// [`crate::TenantScope::for_enrollment_token`].
pub(crate) async fn enrollment_token_tenant(db: &Db, token_sha256: &[u8; 32]) -> Result<Option<Id>, Error> {
    let tenant =
        sqlx::query_scalar!("SELECT app.x_enrollment_token_tenant($1)", &token_sha256[..]).fetch_one(&db.pool).await?;
    Ok(tenant.map(convert::id))
}

/// MT-39. Reached through [`crate::TenantScope::for_device`].
pub(crate) async fn device_tenant(db: &Db, device: &Id) -> Result<Option<Id>, Error> {
    let tenant =
        sqlx::query_scalar!("SELECT app.x_device_tenant($1)", convert::uuid(device)?).fetch_one(&db.pool).await?;
    Ok(tenant.map(convert::id))
}

/// MT-40: takes a new presence epoch, as the server does each time it starts. A device counts as connected
/// only while its flag is set and its epoch is the current one, so a server that died leaves none looking
/// connected. This reads and writes a platform row, not a tenant's. The server takes its own on the connection that holds the
/// fence, by [`crate::JobWakeListener::take_presence_epoch`].
///
/// # Errors
///
/// A database error.
pub async fn take_presence_epoch(db: &Db) -> Result<u64, Error> {
    let epoch = sqlx::query_scalar!(
        "UPDATE app.platform_state SET presence_epoch = presence_epoch + 1 WHERE singleton RETURNING presence_epoch"
    )
    .fetch_one(&db.pool)
    .await?;
    convert::unsigned(epoch)
}

/// MT-86, MT-121: monotonically advances `app.platform_state.builtin_policy_version` to at least `version`
/// (`GREATEST(builtin_policy_version, $1)`) at active server startup, and returns the resulting stored version.
/// Never downgrades the database row if an older binary starts against a newer database.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `version` is `0` or exceeds `2^53 - 1`, or a database error.
pub async fn sync_builtin_policy_version(db: &Db, version: u64) -> Result<u64, Error> {
    if version == 0 {
        return Err(Error::new(ErrorKind::Invalid, "builtin policy version must be at least 1"));
    }
    let stored = sqlx::query_scalar!(
        "UPDATE app.platform_state
         SET builtin_policy_version = GREATEST(builtin_policy_version, $1)
         WHERE singleton
         RETURNING builtin_policy_version",
        convert::ms(version)?,
    )
    .fetch_one(&db.pool)
    .await?;
    convert::unsigned(stored)
}

/// MT-121: read-only lookup of `app.platform_state.builtin_policy_version` (used by `ServerMode::Candidate`
/// readiness checks so candidate mode never writes to PostgreSQL).
///
/// # Errors
///
/// A database error.
pub async fn builtin_policy_version(db: &Db) -> Result<u64, Error> {
    let stored = sqlx::query_scalar!("SELECT builtin_policy_version FROM app.platform_state WHERE singleton")
        .fetch_one(&db.pool)
        .await?;
    convert::unsigned(stored)
}

/// One device's presence, from the server's own record of authenticated connections (MT-40).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    /// The device's tenant, as the handshake found it.
    pub tenant: Id,
    /// The device.
    pub device: Id,
    /// When the server last heard from it.
    pub seen_ms: u64,
    /// Whether its connection is open.
    pub connected: bool,
}

/// MT-40: writes a batch of presence, at most 5,000 devices, in one statement. It touches the last-seen time,
/// the connected flag and the epoch of each device whose tenant and identifier match a pair it was given, and
/// creates no row. Returns how many devices it updated.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] for a batch over 5,000, or a database error.
pub async fn presence_flush(db: &Db, epoch: u64, batch: &[Presence]) -> Result<u64, Error> {
    if batch.is_empty() {
        return Ok(0);
    }
    if batch.len() > 5000 {
        return Err(Error::new(ErrorKind::Invalid, "a presence batch holds more than 5000 devices"));
    }
    let tenants = batch.iter().map(|presence| convert::uuid(&presence.tenant)).collect::<Result<Vec<Uuid>, _>>()?;
    let devices = batch.iter().map(|presence| convert::uuid(&presence.device)).collect::<Result<Vec<Uuid>, _>>()?;
    let seen = batch.iter().map(|presence| convert::ms(presence.seen_ms)).collect::<Result<Vec<i64>, _>>()?;
    let connected: Vec<bool> = batch.iter().map(|presence| presence.connected).collect();
    let updated = sqlx::query_scalar!(
        r#"SELECT app.x_presence_flush(
               $1,
               $2,
               $3,
               ARRAY(
                   SELECT 'epoch'::timestamptz + t.ms * interval '1 millisecond'
                   FROM unnest($4::bigint[]) WITH ORDINALITY AS t (ms, position)
                   ORDER BY t.position
               ),
               $5
           ) AS "updated!""#,
        convert::ms(epoch)?,
        &tenants,
        &devices,
        &seen,
        &connected,
    )
    .fetch_one(&db.pool)
    .await?;
    convert::unsigned(i64::from(updated))
}

/// A row that a sweep claimed: the work is then done inside that tenant's own scope
/// ([`crate::TenantScope::for_claimed`]). The claim is a lease of five minutes (one for rules, MT-154), not a lock: it can expire and
/// be claimed again, so handling a pair twice must be harmless (MT-41).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    /// The tenant.
    pub tenant: Id,
    /// The row: a job, an alert or a device, by the sweep.
    pub id: Id,
}

fn sweep_limit(limit: u32) -> i32 {
    i32::try_from(limit.min(500)).unwrap_or(500)
}

/// MT-41: claims up to `limit` (at most 500) jobs that nobody acknowledged by their expiry (PR-84). The
/// statement commits by itself before any pair is handled.
///
/// # Errors
///
/// A database error.
pub async fn due_job_expiry(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_job_expiry($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// PR-146, PR-157, TM-56: claims up to `limit` (at most 500) due expired jobs on startup under the active
/// fence, reclaiming stale predecessor leases immediately instead of waiting for `lease_until`.
///
/// # Errors
///
/// A database error.
pub async fn due_job_expiry_startup(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_job_expiry_startup($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// PR-146, PR-157: reports whether ANY non-archived job is still due for expiry or 30-day reconciliation,
/// ignoring `lease_until`, so neither startup nor periodic sweeps declare readiness prematurely.
///
/// # Errors
///
/// A database error.
pub async fn has_due_job_expiry(db: &Db) -> Result<bool, Error> {
    let has_due = sqlx::query_scalar!(r#"SELECT app.x_has_due_job_expiry() AS "has_due!""#).fetch_one(&db.pool).await?;
    Ok(has_due)
}

/// MT-41: claims up to `limit` alerts that are waiting to be sent (`P2.6d` fans them out into
/// `app.alert_deliveries`).
///
/// # Errors
///
/// A database error.
pub async fn due_alert_delivery(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_alert_delivery($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-41, MT-137: claims up to `limit` (clamped `0..=500`) non-archived `app.alert_deliveries` rows ready for
/// outbound dispatch or retry.
///
/// # Errors
///
/// A database error.
pub async fn due_alert_delivery_attempts(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_alert_delivery_attempts($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-35, MT-304.3: returns up to `limit` (clamped `0..=100`) active non-archived tenant IDs for the
/// periodic `BackupMonitorSweeper` pass, skipping `'off'` tenants with no open `backup_status` monitors.
///
/// # Errors
///
/// A database error.
pub async fn backup_sweep_tenants(db: &Db, after_id: Option<&Id>, limit: u32) -> Result<Vec<Id>, Error> {
    let after_uuid = after_id.map(convert::uuid).transpose()?;
    let lim = i32::try_from(limit.min(100)).unwrap_or(100);
    let rows = sqlx::query_scalar!(
        r#"SELECT tenant_id AS "tenant_id!" FROM app.x_backup_sweep_tenants($1, $2)"#,
        after_uuid,
        lim,
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(convert::id).collect())
}

/// MT-41, MT-132.2: claims up to `limit` (clamped `0..=500`) non-archived sites with pending device-offline
/// drops, recoveries, or zero-member/flapping reconciliation.
///
/// # Errors
///
/// A database error.
pub async fn due_offline_sites(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_offline_sites($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-41, MT-132.3: claims up to `limit` (clamped `0..=500`) non-archived `monitor_states` rows whose
/// `stale_due_at <= now()`.
///
/// # Errors
///
/// A database error.
pub async fn due_stale_monitors(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_stale_monitors($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-41, MT-147: claims up to `limit` (clamped `0..=500`) schedule rules that are due, for
/// [`crate::TenantTx::record_due_schedule`].
///
/// # Errors
///
/// A database error.
pub async fn due_schedules(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_schedules($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-41, MT-148: claims up to `limit` (clamped `0..=500`) occurrences of rules that wait for their jobs, for
/// [`crate::TenantTx::begin_rule_run`].
///
/// # Errors
///
/// A database error.
pub async fn due_rule_occurrences(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_rule_occurrences($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-170: claims up to `limit` enabled rules whose signature has ended, is missing where one is required, or was made
/// with a key that is no longer on the tenant's list.
///
/// # Errors
///
/// A database error.
pub async fn due_rule_signatures(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_rule_signatures($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// An open terminal that the look of `MT-160`, item 4, found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LostTerminal {
    /// Its tenant and its name.
    pub claimed: Claimed,
    /// The epoch of the server that opened it.
    pub epoch: u64,
}

/// MT-161: up to `limit` open terminals of `epoch` or a lower one, and nothing at all when `epoch` is not the platform's current
/// one. It locks and changes nothing.
///
/// # Errors
///
/// A database error.
pub async fn due_lost_terminals(db: &Db, epoch: u64, limit: u32) -> Result<Vec<LostTerminal>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!", epoch AS "epoch!" FROM app.x_due_lost_terminals($1, $2)"#,
        convert::ms(epoch)?,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            let claimed = Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) };
            Ok(LostTerminal { claimed, epoch: convert::unsigned(row.epoch)? })
        })
        .collect()
}

/// MT-41, MT-86: claims up to `limit` devices whose compiled policy is missing, or older than the global
/// policy or the built-in defaults (`P2.1` builds the compiler).
///
/// # Errors
///
/// A database error.
pub async fn due_recompile(db: &Db, limit: u32) -> Result<Vec<Claimed>, Error> {
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", id AS "id!" FROM app.x_due_recompile($1)"#,
        sweep_limit(limit)
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows.into_iter().map(|row| Claimed { tenant: convert::id(row.tenant_id), id: convert::id(row.id) }).collect())
}

/// MT-84: makes the partitioned tables' (`metric_samples`, `metric_rollups`, `job_output`) partitions ahead
/// of time and drops the ones past their retention (Q-11, Q-12). The server calls it when it starts and once
/// a day. Returns how many partitions it made or dropped.
///
/// # Errors
///
/// A database error.
pub async fn roll_partitions(db: &Db) -> Result<u32, Error> {
    let changed = sqlx::query_scalar!(r#"SELECT app.x_roll_partitions() AS "changed!""#).fetch_one(&db.pool).await?;
    u32::try_from(changed).map_err(|_| Error::new(ErrorKind::Invalid, "a stored number is negative"))
}

/// Calls `app.x_roll_partitions()` on an existing connection (used by `maintenance` to keep every `app.x_*`
/// invocation inside this module per MT-35).
pub(crate) async fn roll_partitions_on(connection: &mut PgConnection) -> Result<u32, Error> {
    let changed =
        sqlx::query_scalar!(r#"SELECT app.x_roll_partitions() AS "changed!""#).fetch_one(&mut *connection).await?;
    u32::try_from(changed).map_err(|_| Error::new(ErrorKind::Invalid, "a stored number is negative"))
}

/// One metric sample submitted to [`insert_metric_samples`] (`MT-124.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSampleInput {
    /// Fresh caller-generated UUID for this sample (`MT-12`, `MT-84`).
    pub id: Id,
    /// Owning tenant, resolved by the server from the device's authenticated channel.
    pub tenant: Id,
    /// Owning device.
    pub device: Id,
    /// UTC sample timestamp in Unix milliseconds.
    pub sampled_ms: u64,
    /// Validated CPU, memory and disk figures (`MT-124.3`).
    pub values: MetricSampleValues,
}

/// Counts returned by [`insert_metric_samples`] (`MT-124.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricSampleInsertReport {
    /// Rows newly inserted into `app.metric_samples`.
    pub inserted: u32,
    /// Rows skipped because `(tenant_id, device_id, sampled_at)` duplicated another row in the batch or DB.
    pub skipped_duplicate: u32,
    /// Rows skipped because the device is unknown/revoked or its tenant is archived (`MT-7`, `PR-110`).
    pub skipped_inactive: u32,
    /// Rows skipped because no daily `app.metric_samples_YYYYMMDD` partition is attached for `sampled_ms`.
    pub skipped_out_of_window: u32,
}

/// Counts returned by [`rollup_metrics`] (`MT-125.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricRollupReport {
    /// Completed UTC hours whose `rolled_seq` advanced in `app.metric_rollup_hours` (including expired hours).
    pub hours_rolled: u32,
    /// Rows newly inserted or modified in `app.metric_rollups` (`0` on unchanged idempotent re-runs).
    pub rows_upserted: u32,
    /// Dirty completed hours skipped because their target `app.metric_rollups_YYYYMM` partition is missing.
    pub skipped_missing_partition: u32,
}

fn metric_i64(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "metric byte count exceeds i64::MAX"))
}

fn non_negative_u32(value: i32) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored number is negative"))
}

/// MT-124.4: inserts up to [`METRIC_SAMPLE_BATCH_MAX`] (5,000) metric samples in one statement, skipping
/// revoked devices, archived tenants, timestamps without an attached daily partition, and duplicate
/// `(tenant_id, device_id, sampled_at)` rows, while atomically bumping `app.metric_rollup_hours.dirty_seq`
/// for each UTC hour that received a new row.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] for batches over 5,000, invalid metric ranges, duplicate sample IDs, or
/// out-of-range timestamps, or a database error.
pub async fn insert_metric_samples(db: &Db, batch: &[MetricSampleInput]) -> Result<MetricSampleInsertReport, Error> {
    if batch.is_empty() {
        return Ok(MetricSampleInsertReport::default());
    }
    if batch.len() > METRIC_SAMPLE_BATCH_MAX {
        return Err(Error::new(ErrorKind::Invalid, "a metric sample batch holds more than 5000 rows"));
    }

    let mut ids = Vec::with_capacity(batch.len());
    let mut tenants = Vec::with_capacity(batch.len());
    let mut devices = Vec::with_capacity(batch.len());
    let mut sampled_ms = Vec::with_capacity(batch.len());
    let mut cpu = Vec::with_capacity(batch.len());
    let mut mem_used = Vec::with_capacity(batch.len());
    let mut mem_total = Vec::with_capacity(batch.len());
    let mut disk_used = Vec::with_capacity(batch.len());
    let mut disk_total = Vec::with_capacity(batch.len());

    for item in batch {
        item.values.validate().map_err(|_| Error::new(ErrorKind::Invalid, "metric sample values are out of range"))?;
        ids.push(convert::uuid(&item.id)?);
        tenants.push(convert::uuid(&item.tenant)?);
        devices.push(convert::uuid(&item.device)?);
        sampled_ms.push(convert::ms(item.sampled_ms)?);
        cpu.push(i32::from(item.values.cpu_per_mille));
        mem_used.push(metric_i64(item.values.memory_used_bytes)?);
        mem_total.push(metric_i64(item.values.memory_total_bytes)?);
        disk_used.push(metric_i64(item.values.disk_used_bytes)?);
        disk_total.push(metric_i64(item.values.disk_total_bytes)?);
    }

    let row = sqlx::query!(
        r#"SELECT inserted AS "inserted!",
                  skipped_duplicate AS "skipped_duplicate!",
                  skipped_inactive AS "skipped_inactive!",
                  skipped_out_of_window AS "skipped_out_of_window!"
           FROM app.x_insert_metric_samples(
               $1,
               $2,
               $3,
               ARRAY(
                   SELECT timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => (t.ms / 86400000)::integer)
                           + (t.ms % 86400000) * interval '1 millisecond'
                   )
                   FROM unnest($4::bigint[]) WITH ORDINALITY AS t (ms, position)
                   ORDER BY t.position
               ),
               $5,
               $6,
               $7,
               $8,
               $9
           )"#,
        &ids,
        &tenants,
        &devices,
        &sampled_ms,
        &cpu,
        &mem_used,
        &mem_total,
        &disk_used,
        &disk_total,
    )
    .fetch_one(&db.pool)
    .await?;

    Ok(MetricSampleInsertReport {
        inserted: non_negative_u32(row.inserted)?,
        skipped_duplicate: non_negative_u32(row.skipped_duplicate)?,
        skipped_inactive: non_negative_u32(row.skipped_inactive)?,
        skipped_out_of_window: non_negative_u32(row.skipped_out_of_window)?,
    })
}

/// MT-125.1, MT-125.2: idempotently rolls up at most `max_hours` (clamped to `0..=24`) dirty completed
/// UTC hours from `app.metric_samples` into `app.metric_rollups` oldest-first across all tenants.
///
/// # Errors
///
/// A database error.
pub async fn rollup_metrics(db: &Db, max_hours: u32) -> Result<MetricRollupReport, Error> {
    let clamped = i32::try_from(max_hours.min(METRIC_ROLLUP_HOURS_MAX)).unwrap_or(24);
    let row = sqlx::query!(
        r#"SELECT hours_rolled AS "hours_rolled!",
                  rows_upserted AS "rows_upserted!",
                  skipped_missing_partition AS "skipped_missing_partition!"
           FROM app.x_rollup_metrics($1)"#,
        clamped,
    )
    .fetch_one(&db.pool)
    .await?;

    Ok(MetricRollupReport {
        hours_rolled: non_negative_u32(row.hours_rolled)?,
        rows_upserted: non_negative_u32(row.rows_upserted)?,
        skipped_missing_partition: non_negative_u32(row.skipped_missing_partition)?,
    })
}

/// MT-124.2: read-only count of dirty completed UTC hours awaiting rollup in `app.metric_rollup_hours`.
///
/// # Errors
///
/// A database error.
pub async fn pending_metric_rollup_hours(db: &Db) -> Result<u64, Error> {
    let count = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!"
           FROM app.metric_rollup_hours
           WHERE rolled_seq < dirty_seq
             AND hour < date_trunc('hour', now(), 'UTC')"#
    )
    .fetch_one(&db.pool)
    .await?;
    convert::unsigned(count)
}

/// MT-157: the tenants in which a job made from one version of the global library waits, in ascending order.
/// Its one caller is the withdrawal of that version's approval, inside its transaction (MT-99).
pub(crate) async fn waiting_job_tenants_on(connection: &mut PgConnection, version: Uuid) -> Result<Vec<Uuid>, Error> {
    let tenants =
        sqlx::query_scalar!(r#"SELECT tenant_id AS "tenant_id!" FROM app.x_waiting_job_tenants($1)"#, version)
            .fetch_all(connection)
            .await?;
    Ok(tenants)
}

/// Default batch size for `app.x_purge_expired_patch_evidence` (`WU-108`, `MT-292`).
pub const PATCH_EVIDENCE_PURGE_BATCH: u32 = 10_000;

/// Maximum primary rows deleted per call to [`purge_stale_auth_data`] (`MT-313`, `MT-314`).
pub const STALE_AUTH_PURGE_BATCH: u32 = 1_000;

/// Maximum dependent child rows (`ceremonies` or `sa_view_uses`) deleted per stage of
/// `app.x_purge_stale_auth_data` (`MT-23`, `MT-313`, `MT-314`).
pub const STALE_AUTH_CHILD_LIMIT: u32 = 10_000;

/// Counts returned by one call to `app.x_purge_stale_auth_data` (`MT-313`, `MT-314`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StaleAuthPurgeReport {
    /// Expired ceremonies deleted (standalone plus dependent rows removed before expired parents).
    pub ceremonies_deleted: u64,
    /// Hourly `super_admin.view` deduplication rows removed alongside long-expired sessions.
    pub sa_view_uses_deleted: u64,
    /// Long-expired operator sessions (> 30 days) deleted.
    pub sessions_deleted: u64,
    /// Long-expired setup tokens (> 30 days) deleted.
    pub setup_tokens_deleted: u64,
}

impl StaleAuthPurgeReport {
    /// Primary auth rows deleted (ceremonies + sessions + setup tokens).
    #[must_use]
    pub const fn primary_deleted(self) -> u64 {
        self.ceremonies_deleted.saturating_add(self.sessions_deleted).saturating_add(self.setup_tokens_deleted)
    }

    /// Total rows deleted across all four tables in this pass.
    #[must_use]
    pub const fn total_deleted(self) -> u64 {
        self.primary_deleted().saturating_add(self.sa_view_uses_deleted)
    }
}

/// MT-97, MT-111: deletes up to `limit` (at most [`OUTPUT_PURGE_BATCH`]) expired `job_output` rows across all
/// tenants — active and archived alike — honoring each tenant's `output_retention_days` (default 90 days,
/// Q-11) on the database's clock. Preserves `jobs` (including `output_sha256`) and both audit chains.
///
/// Call [`roll_partitions`] first so whole expired monthly partitions are dropped in O(1), then call this
/// function in a loop until it returns `0`.
///
/// # Errors
///
/// A database error.
pub async fn purge_expired_job_output(db: &Db, limit: u32) -> Result<u64, Error> {
    let clamped = i32::try_from(limit.min(OUTPUT_PURGE_BATCH)).unwrap_or(10_000);
    let deleted = sqlx::query_scalar!(r#"SELECT app.x_purge_expired_job_output($1) AS "deleted!""#, clamped)
        .fetch_one(&db.pool)
        .await?;
    convert::unsigned(i64::from(deleted))
}

/// Calls `app.x_purge_expired_job_output($1)` on an existing connection (used by `maintenance` to keep every
/// `app.x_*` invocation inside this module per MT-35).
pub(crate) async fn purge_expired_job_output_on(connection: &mut PgConnection, limit: u32) -> Result<u64, Error> {
    let clamped = i32::try_from(limit.min(OUTPUT_PURGE_BATCH)).unwrap_or(10_000);
    let deleted = sqlx::query_scalar!(r#"SELECT app.x_purge_expired_job_output($1) AS "deleted!""#, clamped)
        .fetch_one(&mut *connection)
        .await?;
    convert::unsigned(i64::from(deleted))
}

/// `WU-108`, `MT-292`: deletes up to `limit` (at most [`PATCH_EVIDENCE_PURGE_BATCH`]) expired (> 400 days)
/// rows from `device_patch_evidence` (never `state = 'missing'` or rows with a missing sibling revision),
/// `device_patch_outcomes` (never rows of a missing update), `update_exceptions` (never rows referenced by
/// retained evidence), `update_decision_history`, and `global_update_decision_history` across active and
/// archived tenants alike.
///
/// # Errors
///
/// A database error.
pub async fn purge_expired_patch_evidence(db: &Db, limit: u32) -> Result<u64, Error> {
    let clamped = i32::try_from(limit.min(PATCH_EVIDENCE_PURGE_BATCH)).unwrap_or(10_000);
    let deleted = sqlx::query_scalar!(r#"SELECT app.x_purge_expired_patch_evidence($1) AS "deleted!""#, clamped)
        .fetch_one(&db.pool)
        .await?;
    convert::unsigned(i64::from(deleted))
}

/// Calls `app.x_purge_expired_patch_evidence($1)` on an existing connection (`MT-35`, `MT-292`, `TM-53`).
pub(crate) async fn purge_expired_patch_evidence_on(connection: &mut PgConnection, limit: u32) -> Result<u64, Error> {
    let clamped = i32::try_from(limit.min(PATCH_EVIDENCE_PURGE_BATCH)).unwrap_or(10_000);
    let deleted = sqlx::query_scalar!(r#"SELECT app.x_purge_expired_patch_evidence($1) AS "deleted!""#, clamped)
        .fetch_one(&mut *connection)
        .await?;
    convert::unsigned(i64::from(deleted))
}

/// `MT-313`, `MT-314`: deletes up to `limit` (clamped `0..=1,000`) primary stale authentication rows on
/// PostgreSQL's own clock (`ceremonies` past 24 h, `sessions` past 30 d with their dependent ceremonies and
/// `sa_view_uses` hourly deduplication rows, and `operator_setup_tokens` past 30 d with their dependent
/// ceremonies), preserving `audit_events`, `platform_audit_events`, RBAC roles, enrollment tokens, and jobs.
///
/// # Errors
///
/// A database error.
pub async fn purge_stale_auth_data(db: &Db, limit: u32) -> Result<StaleAuthPurgeReport, Error> {
    let clamped = i32::try_from(limit.min(STALE_AUTH_PURGE_BATCH)).unwrap_or(1_000);
    let row = sqlx::query!(
        r#"SELECT ceremonies_deleted AS "ceremonies_deleted!",
                  sa_view_uses_deleted AS "sa_view_uses_deleted!",
                  sessions_deleted AS "sessions_deleted!",
                  setup_tokens_deleted AS "setup_tokens_deleted!"
           FROM app.x_purge_stale_auth_data($1)"#,
        clamped
    )
    .fetch_one(&db.pool)
    .await?;
    Ok(StaleAuthPurgeReport {
        ceremonies_deleted: convert::unsigned(i64::from(row.ceremonies_deleted))?,
        sa_view_uses_deleted: convert::unsigned(i64::from(row.sa_view_uses_deleted))?,
        sessions_deleted: convert::unsigned(i64::from(row.sessions_deleted))?,
        setup_tokens_deleted: convert::unsigned(i64::from(row.setup_tokens_deleted))?,
    })
}

/// Calls `app.x_purge_stale_auth_data($1)` on an existing connection (`MT-35`, `MT-313`, `MT-314`, `TM-53`).
pub(crate) async fn purge_stale_auth_data_on(
    connection: &mut PgConnection,
    limit: u32,
) -> Result<StaleAuthPurgeReport, Error> {
    let clamped = i32::try_from(limit.min(STALE_AUTH_PURGE_BATCH)).unwrap_or(1_000);
    let row = sqlx::query!(
        r#"SELECT ceremonies_deleted AS "ceremonies_deleted!",
                  sa_view_uses_deleted AS "sa_view_uses_deleted!",
                  sessions_deleted AS "sessions_deleted!",
                  setup_tokens_deleted AS "setup_tokens_deleted!"
           FROM app.x_purge_stale_auth_data($1)"#,
        clamped
    )
    .fetch_one(&mut *connection)
    .await?;
    Ok(StaleAuthPurgeReport {
        ceremonies_deleted: convert::unsigned(i64::from(row.ceremonies_deleted))?,
        sa_view_uses_deleted: convert::unsigned(i64::from(row.sa_view_uses_deleted))?,
        sessions_deleted: convert::unsigned(i64::from(row.sessions_deleted))?,
        setup_tokens_deleted: convert::unsigned(i64::from(row.setup_tokens_deleted))?,
    })
}

/// Aggregate cross-tenant job and alert-delivery queue metrics (`MT-316`, `MT-317`, `P6.3b`).
///
/// Contains strictly non-secret aggregate counts and non-negative lag durations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ServiceQueueMetrics {
    /// Total rows in `app.jobs` with `state = 'queued'` across all tenants.
    pub job_queue_depth: u64,
    /// Overdue/stalled lag in seconds across queued jobs (`GREATEST` of un-swept expired lag and oldest
    /// queued job targeting a connected non-revoked device of an active tenant at the current `presence_epoch`).
    pub job_queue_oldest_age_seconds: f64,
    /// Total rows in `app.alert_deliveries` with `status IN ('pending', 'retrying')` across all tenants.
    pub alert_delivery_queue_depth: u64,
    /// Overdue lag in seconds for due `pending`/`retrying` alert deliveries (`next_attempt_at <= now()`).
    pub alert_delivery_oldest_age_seconds: f64,
}

/// `MT-317`: reads aggregate cross-tenant job and alert-delivery queue metrics via `app.x_service_queue_metrics()`
/// inside a bounded `READ ONLY` transaction (`SET TRANSACTION READ ONLY` strictly before transaction-local
/// `statement_timeout`, computed from the remaining budget after pool acquisition so stalled databases cancel
/// cleanly without stranding pooled backends).
///
/// # Errors
///
/// [`ErrorKind::Unavailable`] on pool/query timeout or database unavailability, or any other database error.
pub async fn service_queue_metrics(db: &Db, timeout: Duration) -> Result<ServiceQueueMetrics, Error> {
    let deadline = Instant::now() + timeout;
    let query = async {
        let mut tx = db.pool.begin().await?;
        // PostgreSQL 18 requires `SET TRANSACTION READ ONLY` before any query in the transaction (SQLSTATE 25001).
        sqlx::query!("SET TRANSACTION READ ONLY").execute(&mut *tx).await?;
        let remaining_ms = u64::try_from(deadline.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(0);
        if remaining_ms == 0 {
            let _ = tx.rollback().await;
            return Err(Error::new(ErrorKind::Unavailable, "metrics database probe timed out"));
        }
        let stmt_timeout_ms = remaining_ms.clamp(50, 10_000);
        let timeout_text = format!("{stmt_timeout_ms}ms");
        let _ = sqlx::query_scalar!(r#"SELECT pg_catalog.set_config('statement_timeout', $1, true)"#, timeout_text)
            .fetch_one(&mut *tx)
            .await?;
        let row = sqlx::query!(
            r#"SELECT job_queue_depth AS "job_queue_depth!",
                      job_queue_oldest_age_seconds AS "job_queue_oldest_age_seconds!",
                      alert_delivery_queue_depth AS "alert_delivery_queue_depth!",
                      alert_delivery_oldest_age_seconds AS "alert_delivery_oldest_age_seconds!"
               FROM app.x_service_queue_metrics()"#
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let clamp_non_neg = |v: f64| if !v.is_finite() || v <= 0.0 { 0.0 } else { v };
        Ok(ServiceQueueMetrics {
            job_queue_depth: convert::unsigned(row.job_queue_depth)?,
            job_queue_oldest_age_seconds: clamp_non_neg(row.job_queue_oldest_age_seconds),
            alert_delivery_queue_depth: convert::unsigned(row.alert_delivery_queue_depth)?,
            alert_delivery_oldest_age_seconds: clamp_non_neg(row.alert_delivery_oldest_age_seconds),
        })
    };
    tokio::time::timeout(timeout, query)
        .await
        .map_err(|_| Error::new(ErrorKind::Unavailable, "metrics database probe timed out"))?
}

/// `MT-173`: erases the statement of trust changes that can do no more: ended, or for a device that is gone. Gives how many,
/// at most 500. Whoever gets that many calls again.
///
/// # Errors
///
/// A database error.
pub async fn erase_trust_changes(db: &Db) -> Result<u64, Error> {
    let erased =
        sqlx::query_scalar!(r#"SELECT app.x_erase_trust_changes(500) AS "erased!""#).fetch_one(&db.pool).await?;
    convert::unsigned(i64::from(erased))
}

/// `MT-176`, item 4: deletes withdrawals that are of no more use, with what each device said about them. Gives how many, at
/// most 500. Whoever gets that many calls again.
///
/// # Errors
///
/// A database error.
pub async fn drop_signature_withdrawals(db: &Db) -> Result<u64, Error> {
    let dropped = sqlx::query_scalar!(r#"SELECT app.x_drop_signature_withdrawals(500) AS "dropped!""#)
        .fetch_one(&db.pool)
        .await?;
    convert::unsigned(i64::from(dropped))
}

/// One tenant in a `super_admin`'s list of all of them (MT-44, MT-277).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSummary {
    /// The tenant.
    pub tenant: Id,
    /// Its name.
    pub name: String,
    /// Whether it is archived.
    pub archived: bool,
    /// How many sites it has.
    pub sites: u64,
    /// How many devices it has that are not revoked.
    pub devices: u64,
    /// Whether this tenant requires signed scripts (`MT-166`, `MT-277`).
    pub signed_script_mode: bool,
}

/// One device in a `super_admin`'s fleet table over every tenant (MT-44).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetDevice {
    /// The device's tenant.
    pub tenant: Id,
    /// The tenant's name.
    pub tenant_name: String,
    /// The device.
    pub device: Id,
    /// Its site.
    pub site: Id,
    /// What the agent says the machine is called: text from an endpoint (PR-66).
    pub hostname: Option<String>,
    /// Its ring.
    pub ring: String,
    /// Whether it is connected now: its flag is set and its epoch is the server's current one (MT-40).
    pub connected: bool,
    /// When the server last heard from it.
    pub last_seen_ms: Option<u64>,
    /// Whether it is revoked.
    pub revoked: bool,
    /// When a confirmed agent uninstall was recorded, or `None` (`MT-139.1`, `MT-142.5`).
    pub agent_removed_ms: Option<u64>,
}

/// Query parameters for [`PlatformTx::sa_defender_compliance_matrix`] (`MT-127`, `MT-128`).
#[derive(Debug, Clone, Default)]
pub struct SaComplianceMatrixQuery<'a> {
    /// Optional tenant filter (`None` for all active tenants).
    pub tenant_id: Option<&'a Id>,
    /// Optional site filter.
    pub site_id: Option<&'a Id>,
    /// Optional 6-bucket status filter.
    pub status: Option<ComplianceStatus>,
    /// Optional `DF-56` state drilldown filter.
    pub df56_state: Option<ComplianceState>,
    /// Optional `DF-39` controlling authority filter.
    pub owner: Option<PolicyOwner>,
    /// Optional case-insensitive literal hostname substring (`1..=64` UTF-8 bytes).
    pub query: Option<&'a str>,
    /// Keyset cursor (`device_id > after`).
    pub after: Option<&'a Id>,
    /// Maximum device rows to return (`1..=200`).
    pub limit: u32,
}

/// Complete `super_admin` fleet Defender compliance matrix slice (`MT-127`, `MT-128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaComplianceMatrixResult {
    /// Exact fleet/scope totals and capped per-site rollups.
    pub summary: ComplianceSummaryRows,
    /// Paginated devices ordered by `device_id ASC`.
    pub devices: Vec<ComplianceDeviceRow>,
    /// Differing `app.compliance` rows for `devices`.
    pub diffs: Vec<ComplianceDiffRow>,
}

/// Query parameters for [`PlatformTx::sa_list_alerts`] (`AL-19`, `MT-133`, `MT-134`).
#[derive(Debug, Clone, Default)]
pub struct SaAlertsQuery<'a> {
    /// Optional tenant filter (`None` for all active tenants).
    pub tenant_id: Option<&'a Id>,
    /// Optional site filter.
    pub site_id: Option<&'a Id>,
    /// Optional device filter.
    pub device_id: Option<&'a Id>,
    /// Optional lifecycle state filter (`open | acknowledged | resolved`).
    pub state: Option<AlertState>,
    /// Optional derived effective status filter (`open | acknowledged | suppressed | resolved`).
    pub status: Option<AlertEffectiveStatus>,
    /// Optional severity filter.
    pub severity: Option<AlertSeverity>,
    /// Optional exact kind filter.
    pub kind: Option<&'a str>,
    /// Keyset cursor (`(opened_at, id) < (opened_ms, alert_id)`).
    pub after: Option<&'a AlertCursor>,
    /// Page size (`1..=200`, clamped to [`ALERTS_PAGE_MAX`]).
    pub limit: u32,
}

impl PlatformTx {
    /// Records the use of a view across tenants in `sa_view_uses` (place 7) and queues `super_admin.view`
    /// on this transaction when this is the first call for `(session, view, UTC hour)` (MT-45, MT-94,
    /// MT-105). The caller commits this transaction under the actor's turn and locked rows.
    async fn note_view_use(&mut self, view: &SuperAdminView, name: &'static str, now_ms: u64) -> Result<(), Error> {
        let first = sqlx::query!(
            "INSERT INTO app.sa_view_uses (session_id, view, hour)
             VALUES ($1, $2, date_trunc('hour', 'epoch'::timestamptz + $3::bigint * interval '1 millisecond', 'UTC'))
             ON CONFLICT DO NOTHING",
            convert::uuid(&view.session)?,
            name,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected()
            == 1;
        if first {
            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(view.operator.clone()),
                action: "super_admin.view".to_owned(),
                target: Some(("session".to_owned(), Some(view.session.clone()))),
                detail: BTreeMap::from([("view".to_owned(), Value::Str(name.to_owned()))]),
            });
        }
        Ok(())
    }

    /// Records the use of a view that reads through each tenant's own scope afterwards (`MT-94`).
    pub(crate) async fn note_view(
        &mut self,
        view: &SuperAdminView,
        name: &'static str,
        now_ms: u64,
    ) -> Result<(), Error> {
        let session = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, convert::uuid(&view.operator)?)?;
        self.held.require_exclusive(Place::Session, session)?;
        self.held.take(Place::SaViewUse, session, Hold::Exclusive)?;
        self.note_view_use(view, name, now_ms).await
    }

    /// Records a cross-tenant `super_admin` view (`sa_view_uses` at place 7 + `super_admin.view` audit
    /// once per `(session, view, UTC hour)`, `MT-94`, `MT-298` item 5, `MT-303` item 1).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when operator/session rows are not held exclusively or a lock below
    /// place 7 is held, or a database error.
    pub async fn record_super_admin_view(
        &mut self,
        view: &SuperAdminView,
        name: &'static str,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.note_view(view, name, now_ms).await
    }

    /// Reads `(global_policy_version, builtin_policy_version)` from `app.platform_state` on this
    /// transaction's snapshot (`MT-303` item 1).
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn global_and_builtin_policy_versions(&mut self) -> Result<(u64, u64), Error> {
        let row = sqlx::query!(
            r#"SELECT global_policy_version AS "global_policy_version!",
                      builtin_policy_version AS "builtin_policy_version!"
               FROM app.platform_state
               WHERE singleton"#
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok((convert::unsigned(row.global_policy_version)?, convert::unsigned(row.builtin_policy_version)?))
    }

    /// Read-only resolution of active (non-archived) tenant scope for a `super_admin` export via
    /// `app.x_sa_active_tenant_scope` with **0** `sa_view_uses` / audit writes (`MT-94`, `MT-298` item 4,
    /// `MT-303` item 1). Refused exports never leave a `super_admin.view` audit entry; successful exports
    /// record `sa_view_uses` in the pre-send commit transaction (`MT-298` item 5).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Denied`] when the operator is not an active `super_admin`, or another database error.
    pub async fn sa_active_tenant_scope_read(
        &mut self,
        operator_id: &Id,
        tenant_id: Option<&Id>,
        site_id: Option<&Id>,
        max_tenants: usize,
    ) -> Result<SaPatchComplianceScope, Error> {
        let operator_uuid = convert::uuid(operator_id)?;
        let tenant_uuid = tenant_id.map(convert::uuid).transpose()?;
        let site_uuid = site_id.map(convert::uuid).transpose()?;
        let probe_limit = i32::try_from(max_tenants.saturating_add(1).min(501)).unwrap_or(501);

        let rows = match sqlx::query_scalar!(
            r#"SELECT tenant_id AS "tenant_id!"
               FROM app.x_sa_active_tenant_scope($1, $2, $3, $4)"#,
            operator_uuid,
            tenant_uuid,
            site_uuid,
            probe_limit,
        )
        .fetch_all(&mut *self.tx)
        .await
        {
            Ok(rows) => rows,
            Err(err) => {
                let mapped = Error::from(err);
                if mapped.sqlstate() == Some("P0002") {
                    return Ok(SaPatchComplianceScope::NotFound);
                }
                return Err(mapped);
            }
        };

        if rows.len() > max_tenants {
            return Ok(SaPatchComplianceScope::TooManyTenants);
        }
        Ok(SaPatchComplianceScope::Ready(rows.into_iter().map(convert::id).collect()))
    }

    /// MT-44, MT-95, MT-103, MT-105: every tenant with its counts, ordered `(name ASC, id ASC)`, after the
    /// tenant `after` names (UUID cursor; unknown UUID returns empty), at most 200 at a time.
    ///
    /// Runs inside the caller's [`PlatformTx`] under the actor's turn and locked operator (place 2) and
    /// session (place 3) rows, noting `sa_view_uses` at place 7 and queueing `super_admin.view` when this
    /// is the first view in the UTC hour. The database itself still refuses an operator who is no longer an
    /// active `super_admin` (`ErrorKind::Denied`), recording nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the actor's operator and session rows are not held exclusively or a
    /// lock below place 7 is held, [`ErrorKind::Denied`] when the operator is not an active `super_admin`,
    /// or another database error.
    pub async fn sa_tenants(
        &mut self,
        view: &SuperAdminView,
        after: Option<&Id>,
        limit: u32,
        now_ms: u64,
    ) -> Result<Vec<TenantSummary>, Error> {
        let operator_uuid = convert::uuid(&view.operator)?;
        let session_uuid = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, operator_uuid)?;
        self.held.require_exclusive(Place::Session, session_uuid)?;
        self.held.take(Place::SaViewUse, session_uuid, Hold::Exclusive)?;

        let rows = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!", name AS "name!", archived AS "archived!", sites AS "sites!",
                      devices AS "devices!", signed_script_mode AS "signed_script_mode!"
               FROM app.x_sa_tenants_v2($1, NULL, $2, $3)"#,
            operator_uuid,
            after.map(convert::uuid).transpose()?,
            i32::try_from(limit.min(200)).unwrap_or(200),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        self.note_view_use(view, "tenants", now_ms).await?;
        rows.into_iter()
            .map(|row| {
                Ok(TenantSummary {
                    tenant: convert::id(row.tenant_id),
                    name: row.name,
                    archived: row.archived,
                    sites: convert::unsigned(row.sites)?,
                    devices: convert::unsigned(row.devices)?,
                    signed_script_mode: row.signed_script_mode,
                })
            })
            .collect()
    }

    /// MT-44, MT-95, MT-103, MT-105: one fleet table over every non-archived tenant, ordered by device
    /// identifier ascending (`device_id > after`), optionally including revoked devices, at most 200 at a
    /// time.
    ///
    /// Runs inside the caller's [`PlatformTx`] under the actor's turn and locked operator (place 2) and
    /// session (place 3) rows, noting `sa_view_uses` at place 7 and queueing `super_admin.view` when this
    /// is the first view in the UTC hour.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the actor's operator and session rows are not held exclusively or a
    /// lock below place 7 is held, [`ErrorKind::Denied`] when the operator is not an active `super_admin`,
    /// or another database error.
    pub async fn sa_devices(
        &mut self,
        view: &SuperAdminView,
        include_revoked: bool,
        after: Option<&Id>,
        limit: u32,
        now_ms: u64,
    ) -> Result<Vec<FleetDevice>, Error> {
        let operator_uuid = convert::uuid(&view.operator)?;
        let session_uuid = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, operator_uuid)?;
        self.held.require_exclusive(Place::Session, session_uuid)?;
        self.held.take(Place::SaViewUse, session_uuid, Hold::Exclusive)?;

        let rows = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!", tenant_name AS "tenant_name!", device_id AS "device_id!",
                      site_id AS "site_id!", hostname, ring AS "ring!", connected AS "connected!",
                      (extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms,
                      revoked AS "revoked!",
                      (extract(epoch FROM agent_removed_at) * 1000)::bigint AS agent_removed_ms
               FROM app.x_sa_fleet_devices($1, $2, $3, $4)"#,
            operator_uuid,
            include_revoked,
            after.map(convert::uuid).transpose()?,
            i32::try_from(limit.min(200)).unwrap_or(200),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        self.note_view_use(view, "devices", now_ms).await?;
        rows.into_iter()
            .map(|row| {
                Ok(FleetDevice {
                    tenant: convert::id(row.tenant_id),
                    tenant_name: row.tenant_name,
                    device: convert::id(row.device_id),
                    site: convert::id(row.site_id),
                    hostname: row.hostname,
                    ring: row.ring,
                    connected: row.connected,
                    last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                    revoked: row.revoked,
                    agent_removed_ms: row.agent_removed_ms.map(convert::unsigned).transpose()?,
                })
            })
            .collect()
    }

    /// MT-44, MT-94, MT-95, MT-127, MT-128: `super_admin` cross-tenant Defender compliance matrix over active
    /// (non-archived) tenants and non-revoked devices.
    ///
    /// Validates `tenant_id`/`site_id` scope first via `app.x_sa_defender_compliance_summary`: returns
    /// `Ok(None)` when an explicit `tenant_id` or `site_id` does not match an active tenant/site (`P0002`),
    /// recording zero `sa_view_uses` and zero `super_admin.view` audit entries (`MT-94`). On success, records
    /// `sa_view_uses` (`view = "defender_compliance"`) once at place 7 and loads the paginated device page and
    /// its differing `app.compliance` rows.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Denied`] when not an active `super_admin`, or another DB error.
    pub async fn sa_defender_compliance_matrix(
        &mut self,
        view: &SuperAdminView,
        query: &SaComplianceMatrixQuery<'_>,
        now_ms: u64,
    ) -> Result<Option<SaComplianceMatrixResult>, Error> {
        let operator_uuid = convert::uuid(&view.operator)?;
        let session_uuid = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, operator_uuid)?;
        self.held.require_exclusive(Place::Session, session_uuid)?;

        let now_i64 = convert::ms(now_ms)?;
        let tenant_uuid = query.tenant_id.map(convert::uuid).transpose()?;
        let site_uuid = query.site_id.map(convert::uuid).transpose()?;

        let summary_rows = match sqlx::query!(
            r#"SELECT is_total AS "is_total!",
                      tenant_id,
                      tenant_name AS "tenant_name!",
                      site_id,
                      site_name AS "site_name!",
                      total_devices AS "total_devices!",
                      compliant AS "compliant!",
                      drifting AS "drifting!",
                      failing AS "failing!",
                      not_applicable AS "not_applicable!",
                      stale AS "stale!",
                      unknown AS "unknown!",
                      df56_not_applicable AS "df56_not_applicable!",
                      df56_not_enforced AS "df56_not_enforced!",
                      df56_defender_off AS "df56_defender_off!",
                      df56_managed_elsewhere AS "df56_managed_elsewhere!",
                      df56_not_auditable AS "df56_not_auditable!",
                      df56_error AS "df56_error!",
                      df56_compliant AS "df56_compliant!",
                      df56_repaired AS "df56_repaired!",
                      df56_drift AS "df56_drift!"
               FROM app.x_sa_defender_compliance_summary(
                   $1,
                   timezone('UTC', 'epoch'::timestamp
                       + make_interval(days => ($2::bigint / 86400000)::integer)
                       + ($2::bigint % 86400000) * interval '1 millisecond'),
                   $3,
                   $4
               )"#,
            operator_uuid,
            now_i64,
            tenant_uuid,
            site_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await
        {
            Ok(rows) => rows,
            Err(err) => {
                let mapped = Error::from(err);
                if mapped.sqlstate() == Some("P0002") {
                    return Ok(None);
                }
                return Err(mapped);
            }
        };

        // Record `sa_view_uses` strictly after active `super_admin` and scope checks succeed (MT-94).
        self.held.take(Place::SaViewUse, session_uuid, Hold::Exclusive)?;
        self.note_view_use(view, "defender_compliance", now_ms).await?;

        let mut totals = ComplianceRollupCounts::default();
        let mut raw_sites = Vec::new();
        for row in summary_rows {
            let counts = build_rollup_counts(
                row.total_devices,
                row.compliant,
                row.drifting,
                row.failing,
                row.not_applicable,
                row.stale,
                row.unknown,
                row.df56_not_applicable,
                row.df56_not_enforced,
                row.df56_defender_off,
                row.df56_managed_elsewhere,
                row.df56_not_auditable,
                row.df56_error,
                row.df56_compliant,
                row.df56_repaired,
                row.df56_drift,
            )?;
            if row.is_total {
                totals = counts;
            } else {
                let tid = row
                    .tenant_id
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "site summary row missing tenant_id"))?;
                let sid =
                    row.site_id.ok_or_else(|| Error::new(ErrorKind::Invalid, "site summary row missing site_id"))?;
                raw_sites.push(ComplianceSiteRollupRow {
                    tenant_id: convert::id(tid),
                    tenant_name: row.tenant_name,
                    site_id: convert::id(sid),
                    site_name: row.site_name,
                    counts,
                });
            }
        }
        let sites_truncated = raw_sites.len() > COMPLIANCE_SUMMARY_SITES_MAX;
        raw_sites.truncate(COMPLIANCE_SUMMARY_SITES_MAX);

        let status_str = query.status.map(ComplianceStatus::as_str);
        let df56_str = query.df56_state.map(ComplianceState::as_str);
        let owner_str = query.owner.map(PolicyOwner::as_str);
        let after_uuid = query.after.map(convert::uuid).transpose()?;
        let limit = i32::try_from(query.limit.clamp(1, COMPLIANCE_PAGE_MAX)).unwrap_or(200);

        let device_rows = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!",
                      tenant_name AS "tenant_name!",
                      site_id AS "site_id!",
                      site_name AS "site_name!",
                      device_id AS "device_id!",
                      hostname,
                      ring AS "ring!",
                      connected AS "connected!",
                      (extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms,
                      status AS "status!",
                      stale_reason,
                      unknown_reason,
                      drift_interval_minutes AS "drift_interval_minutes!",
                      (extract(epoch FROM collected_at) * 1000)::bigint AS collected_ms,
                      (extract(epoch FROM received_at) * 1000)::bigint AS received_ms,
                      time_source,
                      policy_sha256_matches AS "policy_sha256_matches!",
                      running_mode,
                      tamper_protected,
                      tamper_protection_source,
                      signature_age_hours,
                      signature_never_updated AS "signature_never_updated!",
                      cnt_not_applicable AS "cnt_not_applicable!",
                      cnt_not_enforced AS "cnt_not_enforced!",
                      cnt_defender_off AS "cnt_defender_off!",
                      cnt_managed_elsewhere AS "cnt_managed_elsewhere!",
                      cnt_not_auditable AS "cnt_not_auditable!",
                      cnt_error AS "cnt_error!",
                      cnt_compliant AS "cnt_compliant!",
                      cnt_repaired AS "cnt_repaired!",
                      cnt_drift AS "cnt_drift!",
                      owners AS "owners!",
                      differing_count AS "differing_count!"
               FROM app.x_sa_defender_compliance_devices(
                   $1,
                   timezone('UTC', 'epoch'::timestamp
                       + make_interval(days => ($2::bigint / 86400000)::integer)
                       + ($2::bigint % 86400000) * interval '1 millisecond'),
                   $3, $4, $5, $6, $7, $8, $9, $10
               )"#,
            operator_uuid,
            now_i64,
            tenant_uuid,
            site_uuid,
            status_str,
            df56_str,
            owner_str,
            query.query,
            after_uuid,
            limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut devices = Vec::with_capacity(device_rows.len());
        let mut diff_tenants = Vec::with_capacity(device_rows.len());
        let mut diff_devices = Vec::with_capacity(device_rows.len());
        for row in device_rows {
            let status = ComplianceStatus::parse(&row.status)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "computed compliance status is invalid"))?;
            let stale_reason = row
                .stale_reason
                .as_deref()
                .map(|s| {
                    ComplianceStaleReason::parse(s)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "computed stale_reason is invalid"))
                })
                .transpose()?;
            let unknown_reason = row
                .unknown_reason
                .as_deref()
                .map(|s| {
                    ComplianceUnknownReason::parse(s)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "computed unknown_reason is invalid"))
                })
                .transpose()?;
            let time_source = row
                .time_source
                .as_deref()
                .map(|s| {
                    InventoryTimeSource::parse(s)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored time_source is invalid"))
                })
                .transpose()?;
            let running_mode = row.running_mode.as_deref().and_then(DefenderRunningMode::parse);
            let signature_age_hours = row.signature_age_hours.and_then(|v| u64::try_from(v).ok());
            let differing_count = parse_non_negative_i32_u64(row.differing_count)?;
            if differing_count > 0 {
                diff_tenants.push(row.tenant_id);
                diff_devices.push(row.device_id);
            }
            devices.push(ComplianceDeviceRow {
                tenant_id: convert::id(row.tenant_id),
                tenant_name: row.tenant_name,
                site_id: convert::id(row.site_id),
                site_name: row.site_name,
                device_id: convert::id(row.device_id),
                hostname: row.hostname,
                ring: parse_ring(&row.ring)?,
                connected: row.connected,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                revoked_ms: None,
                status,
                stale_reason,
                unknown_reason,
                drift_interval_minutes: parse_drift_minutes(row.drift_interval_minutes)?,
                received_ms: row.received_ms.and_then(|v| u64::try_from(v).ok()),
                collected_ms: row.collected_ms.and_then(|v| u64::try_from(v).ok()),
                time_source,
                policy_sha256_matches: row.policy_sha256_matches,
                running_mode,
                tamper_protected: row.tamper_protected,
                tamper_protection_source: row.tamper_protection_source,
                signature_age_hours,
                signature_never_updated: row.signature_never_updated,
                df56_counts: build_df56_counts_i32(
                    row.cnt_not_applicable,
                    row.cnt_not_enforced,
                    row.cnt_defender_off,
                    row.cnt_managed_elsewhere,
                    row.cnt_not_auditable,
                    row.cnt_error,
                    row.cnt_compliant,
                    row.cnt_repaired,
                    row.cnt_drift,
                )?,
                owners: parse_owners(&row.owners)?,
                differing_count,
            });
        }

        let diffs = if diff_devices.is_empty() {
            Vec::new()
        } else {
            let diff_rows = sqlx::query!(
                r#"SELECT tenant_id AS "tenant_id!",
                          device_id AS "device_id!",
                          setting AS "setting!",
                          state AS "state!",
                          reason,
                          owner,
                          desired_json,
                          actual_json,
                          unmet_deps_json AS "unmet_deps_json!"
                   FROM app.x_sa_defender_compliance_diffs($1, $2, $3)"#,
                operator_uuid,
                &diff_tenants,
                &diff_devices,
            )
            .fetch_all(&mut *self.tx)
            .await?;

            let mut out = Vec::with_capacity(diff_rows.len());
            for row in diff_rows {
                let state = ComplianceState::parse(&row.state)
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored compliance state is invalid"))?;
                let owner = row
                    .owner
                    .as_deref()
                    .map(|o| {
                        PolicyOwner::parse(o).ok_or_else(|| Error::new(ErrorKind::Invalid, "stored owner is invalid"))
                    })
                    .transpose()?;
                out.push(ComplianceDiffRow {
                    tenant_id: convert::id(row.tenant_id),
                    device_id: convert::id(row.device_id),
                    setting: row.setting,
                    state,
                    reason: row.reason,
                    owner,
                    desired_json: row.desired_json,
                    actual_json: row.actual_json,
                    unmet_dependencies: parse_unmet_deps_json(&row.unmet_deps_json)?,
                });
            }
            out
        };

        Ok(Some(SaComplianceMatrixResult {
            summary: ComplianceSummaryRows { totals, sites: raw_sites, sites_truncated },
            devices,
            diffs,
        }))
    }

    /// MT-44, MT-94, MT-95, MT-133, MT-134: `super_admin` cross-tenant alert list over active (non-archived)
    /// tenants, ordered by `(opened_at DESC, id DESC)` with exact effective-status totals.
    ///
    /// Validates active `super_admin` and explicit `(tenant_id, site_id, device_id)` scope first via
    /// `app.x_sa_alert_totals`: returns `Ok(None)` on `P0002` (recording zero `sa_view_uses` and zero
    /// `super_admin.view` audit entries per `MT-94`). On success, records `sa_view_uses` (`view = "alerts"`)
    /// once at place 7 and fetches one paginated slice via `app.x_sa_alerts`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Denied`] when not an active `super_admin`, or another DB error.
    pub async fn sa_list_alerts(
        &mut self,
        view: &SuperAdminView,
        query: &SaAlertsQuery<'_>,
        now_ms: u64,
    ) -> Result<Option<AlertListResponse>, Error> {
        let operator_uuid = convert::uuid(&view.operator)?;
        let session_uuid = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, operator_uuid)?;
        self.held.require_exclusive(Place::Session, session_uuid)?;

        let tenant_uuid = query.tenant_id.map(convert::uuid).transpose()?;
        let site_uuid = query.site_id.map(convert::uuid).transpose()?;
        let device_uuid = query.device_id.map(convert::uuid).transpose()?;
        let state_str = query.state.map(AlertState::as_str);
        let status_str = query.status.map(AlertEffectiveStatus::as_str);
        let severity_str = query.severity.map(AlertSeverity::as_str);
        let after_ms = query.after.map(|c| convert::ms(c.opened_ms)).transpose()?;
        let after_id = query.after.map(|c| convert::uuid(&c.id)).transpose()?;
        let page_size = query.limit.clamp(1, ALERTS_PAGE_MAX);
        let fetch_limit = i32::try_from(page_size.saturating_add(1)).unwrap_or(201);

        let totals_row = match sqlx::query!(
            r#"SELECT open_count AS "open_count!",
                      acknowledged_count AS "acknowledged_count!",
                      suppressed_count AS "suppressed_count!",
                      resolved_count AS "resolved_count!"
               FROM app.x_sa_alert_totals($1, $2, $3, $4, $5, $6)"#,
            operator_uuid,
            tenant_uuid,
            site_uuid,
            device_uuid,
            severity_str,
            query.kind,
        )
        .fetch_one(&mut *self.tx)
        .await
        {
            Ok(row) => row,
            Err(err) => {
                let mapped = Error::from(err);
                if mapped.sqlstate() == Some("P0002") {
                    return Ok(None);
                }
                return Err(mapped);
            }
        };

        // Record `sa_view_uses` strictly after active `super_admin` and scope checks succeed (MT-94, MT-133).
        self.held.take(Place::SaViewUse, session_uuid, Hold::Exclusive)?;
        self.note_view_use(view, "alerts", now_ms).await?;

        let rows = sqlx::query!(
            r#"SELECT id AS "id!",
                      tenant_id AS "tenant_id!",
                      tenant_name AS "tenant_name!",
                      site_id,
                      site_name,
                      device_id,
                      device_hostname,
                      kind AS "kind!",
                      severity AS "severity!",
                      state AS "state!",
                      flapping AS "flapping!",
                      (extract(epoch FROM flapping_since) * 1000)::bigint AS flapping_since_ms,
                      observation_stale AS "observation_stale!",
                      (extract(epoch FROM observation_stale_at) * 1000)::bigint AS observation_stale_ms,
                      title AS "title!",
                      occurrences AS "occurrences!",
                      reopen_count AS "reopen_count!",
                      (extract(epoch FROM opened_at) * 1000)::bigint AS "opened_ms!",
                      (extract(epoch FROM last_seen_at) * 1000)::bigint AS "last_seen_ms!",
                      acknowledged_by,
                      (extract(epoch FROM acknowledged_at) * 1000)::bigint AS acknowledged_ms,
                      (extract(epoch FROM resolved_at) * 1000)::bigint AS resolved_ms,
                      resolved_reason,
                      last_event_id,
                      last_event_seq AS "last_event_seq!",
                      version AS "version!",
                      offline_member_count AS "offline_member_count!"
               FROM app.x_sa_alerts(
                   $1, $2, $3, $4, $5, $6, $7, $8,
                   CASE
                       WHEN $9::bigint IS NULL THEN NULL
                       ELSE 'epoch'::timestamptz + $9::bigint * interval '1 millisecond'
                   END,
                   $10, $11
               )"#,
            operator_uuid,
            tenant_uuid,
            site_uuid,
            device_uuid,
            state_str,
            status_str,
            severity_str,
            query.kind,
            after_ms,
            after_id,
            fetch_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let cap = usize::try_from(page_size).unwrap_or(200);
        let has_more = rows.len() > cap;
        let mut alerts = Vec::with_capacity(rows.len().min(cap));
        for r in rows.into_iter().take(cap) {
            alerts.push(build_alert_summary(
                r.id,
                r.tenant_id,
                r.tenant_name,
                r.site_id,
                r.site_name,
                r.device_id,
                r.device_hostname,
                r.kind,
                &r.severity,
                &r.state,
                r.flapping,
                r.flapping_since_ms,
                r.observation_stale,
                r.observation_stale_ms,
                r.title,
                r.occurrences,
                r.reopen_count,
                r.opened_ms,
                r.last_seen_ms,
                r.acknowledged_by,
                r.acknowledged_ms,
                r.resolved_ms,
                r.resolved_reason,
                r.last_event_id,
                r.last_event_seq,
                r.version,
                r.offline_member_count,
            )?);
        }
        let next_cursor = if has_more {
            alerts.last().map(|last| AlertCursor { opened_ms: last.opened_ms, id: last.id.clone() }.format())
        } else {
            None
        };
        let totals = AlertStatusCounts {
            open: convert::unsigned(totals_row.open_count)?,
            acknowledged: convert::unsigned(totals_row.acknowledged_count)?,
            suppressed: convert::unsigned(totals_row.suppressed_count)?,
            resolved: convert::unsigned(totals_row.resolved_count)?,
        };
        Ok(Some(AlertListResponse { alerts, totals, next_cursor }))
    }

    /// MT-37, MT-95: the active (non-archived) tenants an enabled operator holds a role in, read on this
    /// transaction's snapshot. Used by global library read routes to resolve the operator's effective
    /// `ReadScriptText` role atomically on the same `REPEATABLE READ, READ ONLY` snapshot as `read_actor`
    /// and the global script query.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn operator_tenants(&mut self, operator: &Id) -> Result<Vec<OperatorTenant>, Error> {
        let rows = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!", tenant_name AS "tenant_name!", role AS "role!"
               FROM app.x_operator_tenants($1)"#,
            convert::uuid(operator)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(OperatorTenant {
                    tenant: convert::id(row.tenant_id),
                    name: row.tenant_name,
                    role: Role::from_tenant_role(&row.role)?,
                })
            })
            .collect()
    }

    /// MT-44, MT-94, MT-95, MT-294, MT-295, MT-297: resolves active (non-archived) tenant scope for a
    /// `super_admin` fleet patch-compliance or pending-reboots view via `app.x_sa_active_tenant_scope`
    /// and records `sa_view_uses` (`view = "patch_compliance"`) + `super_admin.view` in the same
    /// transaction strictly after active `super_admin`, scope (`P0002`), and tenant-cap checks pass.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Denied`] when not an active `super_admin`, or another DB error.
    pub async fn sa_patch_compliance_scope(
        &mut self,
        view: &SuperAdminView,
        tenant_id: Option<&Id>,
        site_id: Option<&Id>,
        max_tenants: usize,
        now_ms: u64,
    ) -> Result<SaPatchComplianceScope, Error> {
        let operator_uuid = convert::uuid(&view.operator)?;
        let session_uuid = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, operator_uuid)?;
        self.held.require_exclusive(Place::Session, session_uuid)?;

        let tenant_uuid = tenant_id.map(convert::uuid).transpose()?;
        let site_uuid = site_id.map(convert::uuid).transpose()?;
        let probe_limit = i32::try_from(max_tenants.saturating_add(1).min(501)).unwrap_or(501);

        let rows = match sqlx::query_scalar!(
            r#"SELECT tenant_id AS "tenant_id!"
               FROM app.x_sa_active_tenant_scope($1, $2, $3, $4)"#,
            operator_uuid,
            tenant_uuid,
            site_uuid,
            probe_limit,
        )
        .fetch_all(&mut *self.tx)
        .await
        {
            Ok(rows) => rows,
            Err(err) => {
                let mapped = Error::from(err);
                if mapped.sqlstate() == Some("P0002") {
                    return Ok(SaPatchComplianceScope::NotFound);
                }
                return Err(mapped);
            }
        };

        if rows.len() > max_tenants {
            return Ok(SaPatchComplianceScope::TooManyTenants);
        }

        // Record `sa_view_uses` strictly after active `super_admin`, scope, and cap checks pass (`MT-94`).
        self.held.take(Place::SaViewUse, session_uuid, Hold::Exclusive)?;
        self.note_view_use(view, "patch_compliance", now_ms).await?;

        Ok(SaPatchComplianceScope::Ready(rows.into_iter().map(convert::id).collect()))
    }

    /// MT-44, MT-94, MT-95, MT-306: resolves active (non-archived) tenant scope for a `super_admin`
    /// fleet backup summary or device drilldown view via `app.x_sa_active_tenant_scope` and records
    /// `sa_view_uses` (`view = "backups"`) + `super_admin.view` in the same transaction strictly after
    /// active `super_admin`, scope (`P0002`), and tenant-cap checks pass.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Denied`] when not an active `super_admin`, or another DB error.
    pub async fn sa_backup_scope(
        &mut self,
        view: &SuperAdminView,
        tenant_id: Option<&Id>,
        site_id: Option<&Id>,
        max_tenants: usize,
        now_ms: u64,
    ) -> Result<SaPatchComplianceScope, Error> {
        let operator_uuid = convert::uuid(&view.operator)?;
        let session_uuid = convert::uuid(&view.session)?;
        self.held.require_exclusive(Place::Operator, operator_uuid)?;
        self.held.require_exclusive(Place::Session, session_uuid)?;

        let tenant_uuid = tenant_id.map(convert::uuid).transpose()?;
        let site_uuid = site_id.map(convert::uuid).transpose()?;
        let probe_limit = i32::try_from(max_tenants.saturating_add(1).min(501)).unwrap_or(501);

        let rows = match sqlx::query_scalar!(
            r#"SELECT tenant_id AS "tenant_id!"
               FROM app.x_sa_active_tenant_scope($1, $2, $3, $4)"#,
            operator_uuid,
            tenant_uuid,
            site_uuid,
            probe_limit,
        )
        .fetch_all(&mut *self.tx)
        .await
        {
            Ok(rows) => rows,
            Err(err) => {
                let mapped = Error::from(err);
                if mapped.sqlstate() == Some("P0002") {
                    return Ok(SaPatchComplianceScope::NotFound);
                }
                return Err(mapped);
            }
        };

        if rows.len() > max_tenants {
            return Ok(SaPatchComplianceScope::TooManyTenants);
        }

        self.held.take(Place::SaViewUse, session_uuid, Hold::Exclusive)?;
        self.note_view_use(view, "backups", now_ms).await?;

        Ok(SaPatchComplianceScope::Ready(rows.into_iter().map(convert::id).collect()))
    }
}

/// Outcome of [`PlatformTx::sa_patch_compliance_scope`] (`MT-294`, `MT-295`, `MT-297`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaPatchComplianceScope {
    /// Scope validated and `sa_view_uses` (`view = "patch_compliance"`) recorded in this transaction.
    Ready(Vec<Id>),
    /// Explicit `tenant_id` or `site_id` did not match an active tenant/site (`404`, `0` audit).
    NotFound,
    /// Unscoped fleet query exceeded `max_tenants` (`409`, `0` audit).
    TooManyTenants,
}
