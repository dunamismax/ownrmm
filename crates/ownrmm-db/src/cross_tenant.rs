//! The paths that run before the server knows the tenant, or across tenants (MT-35 to MT-44, MT-84, MT-86).
//!
//! Each function here calls one `SECURITY DEFINER` function of schema `app` whose name begins `x_`. They are
//! the complete list of ways the web role reaches across tenants, and this is the one module that calls them.
//! `docs/schema.md` lists them. A step that needs a new one adds it to the spec's section 7 first (MT-36).

use std::collections::BTreeMap;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::metrics::{METRIC_ROLLUP_HOURS_MAX, METRIC_SAMPLE_BATCH_MAX, MetricSampleValues};
use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::db::Db;
use crate::error::{Error, ErrorKind};
use crate::platform::PlatformTx;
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
/// connected. This reads and writes a platform row, not a tenant's.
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
/// ([`crate::TenantScope::for_claimed`]). The claim is a lease of five minutes, not a lock: it can expire and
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

/// MT-41: claims up to `limit` alerts that are waiting to be sent (`P2.6` builds the sender).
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

/// One tenant in a `super_admin`'s list of all of them (MT-44).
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
                      devices AS "devices!"
               FROM app.x_sa_tenants($1, NULL, $2, $3)"#,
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
                      (extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms, revoked AS "revoked!"
               FROM app.x_sa_devices($1, $2, $3, $4)"#,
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
                })
            })
            .collect()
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
}
