//! The connection pool, which no other crate can reach (MT-25).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};

use crate::error::{Error, ErrorKind};

/// How an awaited rollback returned (MT-95, "How an awaited rollback returns"). In each case the
/// transaction's work is over as far as its caller can know, and the rows it held are let go or about to be.
#[derive(Debug)]
pub enum RolledBack {
    /// The database answered the `ROLLBACK`, after it had answered whatever statement was in flight.
    Answered,
    /// The statement that was in flight when the transaction was abandoned failed, by the statement limit
    /// above all, and its error came back in the rollback's place. No `ROLLBACK` was sent yet: PostgreSQL
    /// let the transaction's rows go when the statement failed, and the pool sends the `ROLLBACK` as it
    /// takes the connection back.
    StatementFailed(Error),
    /// The connection failed before an answer came. PostgreSQL ends the transaction when it notices that
    /// its client has gone, and nothing here can say when.
    Unanswered(Error),
}

impl RolledBack {
    pub(crate) fn from_sqlx(result: Result<(), sqlx::Error>) -> Self {
        match result {
            Ok(()) => Self::Answered,
            Err(error) => {
                // A database's error about the connection itself, as when an administrator ends the
                // session, is no answer about the statement.
                let about_the_connection = match &error {
                    sqlx::Error::Database(database) => {
                        database.code().is_some_and(|code| code.starts_with("08") || code.starts_with("57P"))
                    }
                    _ => true,
                };
                if about_the_connection { Self::Unanswered(error.into()) } else { Self::StatementFailed(error.into()) }
            }
        }
    }
}

/// A pool of connections to the database, as the web role (MT-22).
///
/// It has no method that reads or writes a table: that goes through a [`crate::TenantScope`], a
/// [`crate::SuperAdminView`] or a function of [`crate::cross_tenant`]. [`Db::ping`] asks the database for a
/// constant and touches no table.
#[derive(Clone)]
pub struct Db {
    pub(crate) pool: PgPool,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The connection settings hold a password.
        f.debug_struct("Db").field("size", &self.pool.size()).finish_non_exhaustive()
    }
}

impl Db {
    /// Opens a pool of at most `max_connections` connections, which must be between 1 and
    /// [`crate::MAX_POOL_CONNECTIONS`]. `url` is the web role's connection string; it is a secret and is never
    /// logged.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when the settings are not valid or the database cannot be reached.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
        Self::connect_with(options, max_connections).await
    }

    pub(crate) async fn connect_with(options: PgConnectOptions, max_connections: u32) -> Result<Self, Error> {
        let pool = Self::pool_options(max_connections)?.connect_with(options.application_name("ownrmm-server")).await?;
        Ok(Self { pool })
    }

    /// Makes a pool as [`Db::connect`] does, without opening a connection: the first is opened when one is
    /// first needed. The server starts this way, so that it comes up whether or not the database is up yet,
    /// and says which through [`Db::ping`]. It must be called inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when the settings are not valid, and [`ErrorKind::Invalid`] when the pool
    /// size is out of range.
    pub fn connect_lazy(url: &str, max_connections: u32) -> Result<Self, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?;
        let pool = Self::pool_options(max_connections)?.connect_lazy_with(options.application_name("ownrmm-server"));
        Ok(Self { pool })
    }

    fn pool_options(max_connections: u32) -> Result<PgPoolOptions, Error> {
        if !(1..=crate::MAX_POOL_CONNECTIONS).contains(&max_connections) {
            return Err(Error::new(ErrorKind::Invalid, "the pool size is out of range"));
        }
        Ok(PgPoolOptions::new().max_connections(max_connections).acquire_timeout(Duration::from_secs(10)))
    }

    /// Asks the database one real question, `SELECT 1`, on a connection from the pool: what `GET /healthz`
    /// reports. It reads no table, so it says that the database answers the web role, not that the schema
    /// is current.
    ///
    /// A pool waits up to 10 seconds for a connection, so a caller that must answer sooner bounds this with
    /// its own timeout.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when no connection could be had, and whatever else the database reported.
    pub async fn ping(&self) -> Result<(), Error> {
        let one = sqlx::query_scalar!(r#"SELECT 1 AS "one!""#).fetch_one(&self.pool).await?;
        if one == 1 { Ok(()) } else { Err(Error::new(ErrorKind::Invalid, "the database did not answer 1 to SELECT 1")) }
    }

    /// Closes every connection. A pool that is dropped closes them too; this waits for it.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
