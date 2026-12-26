//! Single dedicated PostgreSQL `LISTEN` + active-server fence connection outside the pool (`MT-23`, `D-4`,
//! `PR-145`, `TM-56`, `P1.9c`).
//!
//! `ownrmm-server` keeps at most one [`JobWakeListener`] connection (identified in `pg_stat_activity` as
//! [`LISTENER_APPLICATION_NAME`]) beside its bounded pool (`<= 10` connections, total `<= 11 <= 12`). That
//! single connection also holds the database-scoped PostgreSQL session advisory lock
//! ([`ACTIVE_FENCE_KEY_HI`], [`ACTIVE_FENCE_KEY_LO`]) so an active server fences off any second active
//! process without consuming an extra connection from `<db>_web`'s 12-connection budget.
//! Every notification is only a hint naming a `device_id` whose channel should check for queued work; lost
//! notifications are recovered on reconnect and by the 30-second per-tenant reconcile (`PR-145`).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use ownrmm_proto::encoding::Id;
use sqlx::postgres::{PgConnectOptions, PgListener, PgPool, PgPoolOptions};

use crate::convert;
use crate::error::{Error, ErrorKind};

/// PostgreSQL `LISTEN`/`NOTIFY` channel name for job dispatch wakeup hints (`PR-145`).
pub const JOB_WAKE_CHANNEL: &str = "ownrmm_job_wake";

/// PostgreSQL `application_name` set on the single dedicated `LISTEN` + fence connection (`MT-23`).
pub const LISTENER_APPLICATION_NAME: &str = "ownrmm-server-listen";

/// Upper 32 bits (`"OWNR"`) of the PostgreSQL session advisory lock fencing the single active server (`TM-56`).
pub const ACTIVE_FENCE_KEY_HI: i32 = 0x4f57_4e52;

/// Lower 32 bits (`"MM\0\x01"`) of the PostgreSQL session advisory lock fencing the single active server (`TM-56`).
pub const ACTIVE_FENCE_KEY_LO: i32 = 0x4d4d_0001;

/// Result of attempting to acquire the single-active-server PostgreSQL fence lock (`TM-56`, `P1.9c`).
#[derive(Debug)]
pub enum FenceAttempt {
    /// This process exclusively holds the active-server advisory lock and is subscribed to [`JOB_WAKE_CHANNEL`].
    Acquired(JobWakeListener),
    /// Another active `ownrmm-server` process currently holds the fence lock.
    Busy,
}

/// One event yielded by [`JobWakeListener::next`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeEvent {
    /// A wakeup hint naming the device that received newly eligible work.
    Device(Id),
    /// The `LISTEN` connection dropped; the caller should close this listener, reconnect with bounded
    /// backoff, and reconcile connected devices once re-established (`PR-145`).
    Disconnected,
}

/// One dedicated PostgreSQL connection outside [`crate::Db`] holding the active-server session advisory lock
/// and listening on [`JOB_WAKE_CHANNEL`] (`MT-23`, `TM-56`).
pub struct JobWakeListener {
    pool: PgPool,
    listener: PgListener,
}

impl fmt::Debug for JobWakeListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobWakeListener").field("channel", &JOB_WAKE_CHANNEL).finish_non_exhaustive()
    }
}

impl JobWakeListener {
    /// Opens one dedicated connection outside [`crate::Db`]'s pool, tries to acquire the active-server
    /// PostgreSQL session advisory lock without blocking, and subscribes to [`JOB_WAKE_CHANNEL`].
    ///
    /// Returns [`FenceAttempt::Busy`] immediately (closing the connection) if another active server already
    /// holds the session advisory lock. `url` is the web role's connection string; it is never logged or
    /// included in errors.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when the settings are invalid or the database cannot be reached, or a
    /// database error if locking or `LISTEN` fails.
    pub async fn try_connect_fenced(url: &str) -> Result<FenceAttempt, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?
            .application_name(LISTENER_APPLICATION_NAME);
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .max_lifetime(None)
            .idle_timeout(None)
            .test_before_acquire(false)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await?;

        let acquired = {
            let mut conn = match pool.acquire().await {
                Ok(conn) => conn,
                Err(error) => {
                    pool.close().await;
                    return Err(error.into());
                }
            };
            match sqlx::query_scalar!(
                r#"SELECT pg_try_advisory_lock($1, $2) AS "acquired!""#,
                ACTIVE_FENCE_KEY_HI,
                ACTIVE_FENCE_KEY_LO,
            )
            .fetch_one(&mut *conn)
            .await
            {
                Ok(acquired) => acquired,
                Err(error) => {
                    drop(conn);
                    pool.close().await;
                    return Err(error.into());
                }
            }
        };

        if !acquired {
            pool.close().await;
            return Ok(FenceAttempt::Busy);
        }

        // Returning `conn` above kept the exact backend session (with its session advisory lock) idle in the
        // 1-connection pool; `PgListener::connect_with` re-acquires that same session and runs `LISTEN`.
        let mut listener = match PgListener::connect_with(&pool).await {
            Ok(listener) => listener,
            Err(error) => {
                pool.close().await;
                return Err(error.into());
            }
        };
        listener.eager_reconnect(false);
        if let Err(error) = listener.listen(JOB_WAKE_CHANNEL).await {
            drop(listener);
            pool.close().await;
            return Err(error.into());
        }
        Ok(FenceAttempt::Acquired(Self { pool, listener }))
    }

    /// Opens one dedicated connection outside [`crate::Db`]'s pool, acquires the active-server fence lock,
    /// and subscribes to [`JOB_WAKE_CHANNEL`]. Fails with [`ErrorKind::Unavailable`] if another active
    /// server already holds the fence.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when the settings are invalid, the database cannot be reached, or another
    /// active server already holds the fence lock.
    pub async fn connect(url: &str) -> Result<Self, Error> {
        match Self::try_connect_fenced(url).await? {
            FenceAttempt::Acquired(listener) => Ok(listener),
            FenceAttempt::Busy => Err(Error::new(ErrorKind::Unavailable, "another active server holds the fence")),
        }
    }

    /// Takes a new presence epoch (`MT-40`) on the connection that holds the fence, and only while it does: a server that has
    /// lost the fence can then never take the epoch from the one that has it now, however late its statement runs (`MT-241`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when this session does not hold the fence, or a database error.
    pub async fn take_presence_epoch(&mut self) -> Result<u64, Error> {
        let epoch = sqlx::query_scalar!(
            r#"UPDATE app.platform_state SET presence_epoch = presence_epoch + 1
               WHERE singleton AND EXISTS (
                   SELECT 1 FROM pg_locks AS l
                   WHERE l.locktype = 'advisory' AND l.granted AND l.pid = pg_backend_pid()
                     AND l.classid = $1::bigint::oid AND l.objid = $2::bigint::oid AND l.objsubid = 2
               )
               RETURNING presence_epoch"#,
            i64::from(ACTIVE_FENCE_KEY_HI),
            i64::from(ACTIVE_FENCE_KEY_LO),
        )
        .fetch_optional(&mut self.listener)
        .await?;
        epoch
            .map(convert::unsigned)
            .transpose()?
            .ok_or_else(|| Error::new(ErrorKind::Unavailable, "this session does not hold the fence"))
    }

    /// Waits for the next wakeup hint or disconnect signal from PostgreSQL.
    ///
    /// Returns [`WakeEvent::Disconnected`] when the underlying connection dropped on I/O, or `Err` if
    /// PostgreSQL terminated the session (e.g. `57P01`). In either case the caller closes this listener,
    /// reconnects with bounded backoff, and triggers a full reconcile once re-established (`PR-145`).
    ///
    /// # Errors
    ///
    /// A database or transport error when the listener cannot continue on its current connection.
    pub async fn next(&mut self) -> Result<WakeEvent, Error> {
        loop {
            match self.listener.try_recv().await? {
                None => return Ok(WakeEvent::Disconnected),
                Some(notification) => {
                    if notification.channel() != JOB_WAKE_CHANNEL {
                        continue;
                    }
                    if let Ok(device_id) = Id::parse(notification.payload()) {
                        return Ok(WakeEvent::Device(device_id));
                    }
                }
            }
        }
    }

    /// Releases the active-server session advisory lock and closes the dedicated connection cleanly (bounded
    /// so a half-open socket never hangs shutdown).
    pub async fn close(self) {
        let Self { pool, listener } = self;
        drop(listener);
        if let Ok(Ok(mut conn)) = tokio::time::timeout(Duration::from_secs(1), pool.acquire()).await {
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                sqlx::query_scalar!(
                    r#"SELECT pg_advisory_unlock($1, $2) AS "unlocked!""#,
                    ACTIVE_FENCE_KEY_HI,
                    ACTIVE_FENCE_KEY_LO,
                )
                .fetch_one(&mut *conn),
            )
            .await;
            drop(conn);
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), pool.close()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestDatabase, run};

    /// MT-241: only a session that holds the fence takes an epoch.
    #[test]
    fn mt_241_an_epoch_is_taken_on_the_connection_that_holds_the_fence() {
        run(async {
            let Some(database) = TestDatabase::create().await else { return };
            let mut listener = JobWakeListener::connect(&database.web_url()).await.expect("the fence");
            let first = listener.take_presence_epoch().await.expect("an epoch");
            assert_eq!(listener.take_presence_epoch().await.expect("another"), first + 1);
            sqlx::query("SELECT pg_advisory_unlock_all()").execute(&mut listener.listener).await.expect("unlocked");
            let refused = listener.take_presence_epoch().await.expect_err("without the fence");
            assert_eq!(refused.kind(), ErrorKind::Unavailable);
            listener.close().await;
            database.destroy().await;
        });
    }
}
