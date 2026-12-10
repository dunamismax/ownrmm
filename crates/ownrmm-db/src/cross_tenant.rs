//! The paths that run before the server knows the tenant, or across tenants (MT-35 to MT-44, MT-84, MT-86).
//!
//! Each function here calls one `SECURITY DEFINER` function of schema `app` whose name begins `x_`. They are
//! the complete list of ways the web role reaches across tenants, and this is the one module that calls them.
//! `docs/schema.md` lists them. A step that needs a new one adds it to the spec's section 7 first (MT-36).

use std::collections::BTreeMap;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use sqlx::types::Uuid;

use crate::audit::{self, AuditRecord};
use crate::convert;
use crate::db::Db;
use crate::error::{Error, ErrorKind};
use crate::scope::{Role, SuperAdminView};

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

/// MT-84: makes the metric tables' partitions ahead of time and drops the ones past their retention (Q-12).
/// The server calls it when it starts and once a day. Returns how many partitions it made or dropped.
///
/// # Errors
///
/// A database error.
pub async fn roll_partitions(db: &Db) -> Result<u32, Error> {
    let changed = sqlx::query_scalar!(r#"SELECT app.x_roll_partitions() AS "changed!""#).fetch_one(&db.pool).await?;
    u32::try_from(changed).map_err(|_| Error::new(ErrorKind::Invalid, "a stored number is negative"))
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

/// Records the use of a view across tenants in the platform's chain: once for each session, view and hour, not
/// once for each call (MT-45). The row in `sa_view_uses` is what "once" rests on.
async fn note_view_use(
    connection: &mut sqlx::postgres::PgConnection,
    view: &SuperAdminView,
    name: &'static str,
    now_ms: u64,
) -> Result<(), Error> {
    let first = sqlx::query!(
        "INSERT INTO app.sa_view_uses (session_id, view, hour)
         VALUES ($1, $2, date_trunc('hour', 'epoch'::timestamptz + $3::bigint * interval '1 millisecond', 'UTC'))
         ON CONFLICT DO NOTHING",
        convert::uuid(&view.session)?,
        name,
        convert::ms(now_ms)?,
    )
    .execute(&mut *connection)
    .await?
    .rows_affected()
        == 1;
    if first {
        let record = AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(view.operator.clone()),
            action: "super_admin.view".to_owned(),
            target: Some(("session".to_owned(), Some(view.session.clone()))),
            detail: BTreeMap::from([("view".to_owned(), Value::Str(name.to_owned()))]),
        };
        audit::append_platform(connection, &[record]).await?;
    }
    Ok(())
}

/// MT-44: every tenant with its counts, by name and then identifier, after the tenant `after` names, at most
/// 200 at a time. The database refuses an operator who is not an active `super_admin`, whatever `view` says.
///
/// # Errors
///
/// [`ErrorKind::Denied`] when the operator is no longer an active `super_admin`, or a database error. Nothing
/// is recorded then.
pub async fn sa_tenants(
    db: &Db,
    view: &SuperAdminView,
    after: Option<(&str, &Id)>,
    limit: u32,
    now_ms: u64,
) -> Result<Vec<TenantSummary>, Error> {
    let mut tx = db.pool.begin().await?;
    let (after_name, after_id) = match after {
        Some((name, id)) => (Some(name), Some(convert::uuid(id)?)),
        None => (None, None),
    };
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", name AS "name!", archived AS "archived!", sites AS "sites!",
                  devices AS "devices!"
           FROM app.x_sa_tenants($1, $2, $3, $4)"#,
        convert::uuid(&view.operator)?,
        after_name,
        after_id,
        i32::try_from(limit.min(200)).unwrap_or(200),
    )
    .fetch_all(&mut *tx)
    .await?;
    note_view_use(&mut tx, view, "tenants", now_ms).await?;
    tx.commit().await?;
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

/// MT-44: one fleet table over every tenant that is not archived, by device identifier, after `after`, at most
/// 200 at a time.
///
/// # Errors
///
/// [`ErrorKind::Denied`] when the operator is no longer an active `super_admin`, or a database error. Nothing
/// is recorded then.
pub async fn sa_devices(
    db: &Db,
    view: &SuperAdminView,
    after: Option<&Id>,
    limit: u32,
    now_ms: u64,
) -> Result<Vec<FleetDevice>, Error> {
    let mut tx = db.pool.begin().await?;
    let rows = sqlx::query!(
        r#"SELECT tenant_id AS "tenant_id!", tenant_name AS "tenant_name!", device_id AS "device_id!",
                  site_id AS "site_id!", hostname, ring AS "ring!", connected AS "connected!",
                  (extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms, revoked AS "revoked!"
           FROM app.x_sa_devices($1, $2, $3)"#,
        convert::uuid(&view.operator)?,
        after.map(convert::uuid).transpose()?,
        i32::try_from(limit.min(200)).unwrap_or(200),
    )
    .fetch_all(&mut *tx)
    .await?;
    note_view_use(&mut tx, view, "devices", now_ms).await?;
    tx.commit().await?;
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
