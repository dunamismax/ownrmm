//! The connection pool, which no other crate can reach (MT-25).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};

use crate::error::{Error, ErrorKind};

/// A pool of connections to the database, as the web role (MT-22).
///
/// It has no method that runs a statement: reading or writing goes through a [`crate::TenantScope`], a
/// [`crate::SuperAdminView`] or a function of [`crate::cross_tenant`].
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
        if !(1..=crate::MAX_POOL_CONNECTIONS).contains(&max_connections) {
            return Err(Error::new(ErrorKind::Invalid, "the pool size is out of range"));
        }
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options.application_name("ownrmm-server"))
            .await?;
        Ok(Self { pool })
    }

    /// Closes every connection. A pool that is dropped closes them too; this waits for it.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
