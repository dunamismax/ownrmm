//! Single dedicated PostgreSQL `LISTEN` connection outside the pool (`MT-23`, `D-4`, `PR-145`).
//!
//! `ownrmm-server` keeps at most one [`JobWakeListener`] connection (identified in `pg_stat_activity` as
//! [`LISTENER_APPLICATION_NAME`]) beside its bounded pool (`<= 10` connections, total `<= 11 <= 12`).
//! Every notification is only a hint naming a `device_id` whose channel should check for queued work; lost
//! notifications are recovered on reconnect and by the 30-second per-tenant reconcile (`PR-145`).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use ownrmm_proto::encoding::Id;
use sqlx::postgres::{PgConnectOptions, PgListener, PgPool, PgPoolOptions};

use crate::error::{Error, ErrorKind};

/// PostgreSQL `LISTEN`/`NOTIFY` channel name for job dispatch wakeup hints (`PR-145`).
pub const JOB_WAKE_CHANNEL: &str = "ownrmm_job_wake";

/// PostgreSQL `application_name` set on the single dedicated `LISTEN` connection (`MT-23`).
pub const LISTENER_APPLICATION_NAME: &str = "ownrmm-server-listen";

/// One event yielded by [`JobWakeListener::next`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeEvent {
    /// A wakeup hint naming the device that received newly eligible work.
    Device(Id),
    /// The `LISTEN` connection dropped; the caller should close this listener, reconnect with bounded
    /// backoff, and reconcile connected devices once re-established (`PR-145`).
    Disconnected,
}

/// One dedicated PostgreSQL connection outside [`crate::Db`] listening on [`JOB_WAKE_CHANNEL`] (`MT-23`).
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
    /// Opens one dedicated connection outside [`crate::Db`]'s pool and subscribes to [`JOB_WAKE_CHANNEL`].
    ///
    /// `url` is the web role's connection string; it is never logged or included in errors.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when the settings are invalid or the database cannot be reached, or a
    /// database error if `LISTEN` fails.
    pub async fn connect(url: &str) -> Result<Self, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Unavailable, "the connection settings are not valid"))?
            .application_name(LISTENER_APPLICATION_NAME);
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .max_lifetime(None)
            .idle_timeout(None)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await?;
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
        Ok(Self { pool, listener })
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

    /// Closes the dedicated `LISTEN` connection cleanly (bounded so a half-open socket never hangs shutdown).
    pub async fn close(self) {
        let Self { pool, listener } = self;
        drop(listener);
        let _ = tokio::time::timeout(Duration::from_secs(2), pool.close()).await;
    }
}
