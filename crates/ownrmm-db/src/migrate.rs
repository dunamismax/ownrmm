//! Applying the migrations, as the owner role (MT-19, MT-22, TM-56).

use std::str::FromStr;
use std::time::Duration;

use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};

use crate::error::{Error, ErrorKind};

/// The migrations under `migrations/`, embedded in the build. Forward-only: an applied file is never edited.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Default PostgreSQL `lock_timeout` enforced on every migration session so a blocked migration fails fast
/// instead of queuing behind a long transaction and stalling live traffic (`TM-56`, `P1.9c`).
pub const DEFAULT_MIGRATE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Shortest configurable migration lock timeout in milliseconds.
pub const MIGRATE_LOCK_TIMEOUT_MIN_MS: u64 = 100;

/// Longest configurable migration lock timeout in milliseconds (5 minutes).
pub const MIGRATE_LOCK_TIMEOUT_MAX_MS: u64 = 300_000;

/// Returns the ordered list of embedded migration versions shipped in this build.
#[must_use]
pub fn migration_versions() -> Vec<i64> {
    MIGRATOR.iter().map(|migration| migration.version).collect()
}

/// Applies every pending migration using [`DEFAULT_MIGRATE_LOCK_TIMEOUT`].
///
/// `url` is the migration role's connection string. The function becomes the owner role for the session, as a
/// deploy does with `SET ROLE`, so that the owner creates every object and its default privileges apply
/// (MT-19). The owner's name is built from the database's name (MT-18). sqlx's bookkeeping table lands in
/// schema `app`, and the first migration takes every privilege on it from the web role.
///
/// # Errors
///
/// [`ErrorKind::Migration`] when a migration fails, times out waiting for a lock (`SQLSTATE 55P03`), or an
/// applied migration was edited; [`ErrorKind::Unavailable`] or [`ErrorKind::Denied`] when the role cannot
/// connect or cannot become the owner.
pub async fn migrate(url: &str) -> Result<(), Error> {
    migrate_with_lock_timeout(url, DEFAULT_MIGRATE_LOCK_TIMEOUT).await
}

/// Applies every pending migration with an explicit PostgreSQL session `lock_timeout` (`TM-56`).
///
/// The session `lock_timeout` bounds both `sqlx`'s migration advisory lock (serializing concurrent
/// migrations) and any DDL table lock so a blocked migration fails cleanly (`SQLSTATE 55P03`) without
/// hanging or leaving a half-applied state.
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `lock_timeout` is outside
/// [`MIGRATE_LOCK_TIMEOUT_MIN_MS`]..=[`MIGRATE_LOCK_TIMEOUT_MAX_MS`]; [`ErrorKind::Migration`] when a
/// migration fails or times out waiting for a lock; [`ErrorKind::Unavailable`] or [`ErrorKind::Denied`] when
/// the role cannot connect or cannot become the owner.
pub async fn migrate_with_lock_timeout(url: &str, lock_timeout: Duration) -> Result<(), Error> {
    let lock_timeout_ms = validate_lock_timeout(lock_timeout)?;
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    migrate_with_timeout(options, lock_timeout_ms).await
}

fn validate_lock_timeout(lock_timeout: Duration) -> Result<u64, Error> {
    let ms = u64::try_from(lock_timeout.as_millis())
        .map_err(|_| Error::new(ErrorKind::Invalid, "migration lock timeout is out of range"))?;
    if !(MIGRATE_LOCK_TIMEOUT_MIN_MS..=MIGRATE_LOCK_TIMEOUT_MAX_MS).contains(&ms) {
        return Err(Error::new(ErrorKind::Invalid, "migration lock timeout is out of range"));
    }
    Ok(ms)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn migrate_with(options: PgConnectOptions) -> Result<(), Error> {
    let default_ms = u64::try_from(DEFAULT_MIGRATE_LOCK_TIMEOUT.as_millis()).unwrap_or(5_000);
    migrate_with_timeout(options, default_ms).await
}

async fn migrate_with_timeout(options: PgConnectOptions, lock_timeout_ms: u64) -> Result<(), Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-migrate")).await?;
    become_owner(&mut connection).await?;
    set_lock_timeout(&mut connection, lock_timeout_ms).await?;
    MIGRATOR.run(&mut connection).await?;
    connection.close().await?;
    Ok(())
}

/// Applies only embedded migrations with `version <= max_version` using the exact embedded sqlx checksums.
/// Used by upgrade-rehearsal tests to construct every historical schema state (`0001`..`0008`) before running
/// the full migrator forward to current.
///
/// # Errors
///
/// Same as [`migrate_with_lock_timeout`].
#[cfg(any(test, feature = "test-support"))]
pub async fn migrate_up_to(url: &str, max_version: i64, lock_timeout: Duration) -> Result<(), Error> {
    let lock_timeout_ms = validate_lock_timeout(lock_timeout)?;
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    let selected: Vec<sqlx::migrate::Migration> =
        MIGRATOR.iter().filter(|migration| migration.version <= max_version).cloned().collect();
    let partial = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(selected),
        ignore_missing: MIGRATOR.ignore_missing,
        locking: MIGRATOR.locking,
        no_tx: MIGRATOR.no_tx,
        create_schemas: MIGRATOR.create_schemas.clone(),
        table_name: MIGRATOR.table_name.clone(),
    };
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-migrate")).await?;
    become_owner(&mut connection).await?;
    set_lock_timeout(&mut connection, lock_timeout_ms).await?;
    partial.run(&mut connection).await?;
    connection.close().await?;
    Ok(())
}

async fn set_lock_timeout(connection: &mut PgConnection, lock_timeout_ms: u64) -> Result<(), Error> {
    let setting = format!("{lock_timeout_ms}ms");
    sqlx::query!("SELECT set_config('lock_timeout', $1, false) AS lock_timeout", setting).fetch_one(connection).await?;
    Ok(())
}

/// `SET ROLE <db>_owner` and the search path, for this session. `role` is an ordinary setting, so the name can
/// be passed as a value and no statement is built from text.
pub(crate) async fn become_owner(connection: &mut PgConnection) -> Result<(), Error> {
    sqlx::query!(
        "SELECT set_config('role', current_database() || '_owner', false) AS role,
                set_config('search_path', 'app, pg_catalog', false) AS search_path"
    )
    .fetch_one(connection)
    .await?;
    Ok(())
}
