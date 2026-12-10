//! Applying the migrations, as the owner role (MT-19, MT-22).

use std::str::FromStr;

use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};

use crate::error::{Error, ErrorKind};

/// The migrations under `migrations/`, embedded in the build. Forward-only: an applied file is never edited.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Applies every pending migration.
///
/// `url` is the migration role's connection string. The function becomes the owner role for the session, as a
/// deploy does with `SET ROLE`, so that the owner creates every object and its default privileges apply
/// (MT-19). The owner's name is built from the database's name (MT-18). sqlx's bookkeeping table lands in
/// schema `app`, and the first migration takes every privilege on it from the web role.
///
/// # Errors
///
/// [`ErrorKind::Migration`] when a migration fails or an applied one was edited, and
/// [`ErrorKind::Unavailable`] or [`ErrorKind::Denied`] when the role cannot connect or cannot become the owner.
pub async fn migrate(url: &str) -> Result<(), Error> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
    migrate_with(options).await
}

pub(crate) async fn migrate_with(options: PgConnectOptions) -> Result<(), Error> {
    let mut connection = PgConnection::connect_with(&options.application_name("ownrmm-migrate")).await?;
    become_owner(&mut connection).await?;
    MIGRATOR.run(&mut connection).await?;
    connection.close().await?;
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
