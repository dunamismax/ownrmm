//! Starting the server, and stopping it.
//!
//! [`start`] brings up both listeners and returns at once with where they are; [`Running::stop`] ends them
//! and waits for requests in flight. [`run`] is what `ownrmm-server serve` does: start, wait for `SIGTERM`
//! or `SIGINT`, stop.
//!
//! When `OWNRMM_STATE_DIR` is configured, startup checks the TM-53 quarantine latch (`quarantine.json`) and
//! compares PostgreSQL's platform audit chain against the local out-of-database watermark
//! (`audit-watermark.json`) BEFORE binding either listener, taking a presence epoch or starting any worker.
//! If quarantine is armed or a database rewind/divergence is detected, both listeners stay closed (including
//! `GET /healthz`) and startup returns [`StartError::Quarantined`] (exit code 3).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ownrmm_db::credentials::{Decoy, PasswordHash};
use ownrmm_db::recovery::{AuditWatermark, QuarantineReason, QuarantineState, StateDir};
use ownrmm_db::{Db, FenceAttempt, JobWakeListener, cross_tenant, platform};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::access::Access;
use crate::backups;
use crate::client::Salt;
use crate::config::Config;
use crate::delivery;
use crate::entropy::{EntropyError, random_bytes};
use crate::guard;
use crate::health;
use crate::listener::{self, Serving};
use crate::log::{Log, Value};
use crate::metrics_export;
use crate::metrics_ingest;
use crate::metrics_maintenance;
use crate::monitor_worker;
use crate::presence;
use crate::recompiler;
use crate::releases;
use crate::remote_access;
use crate::rollout_worker;
use crate::room::{Room, Stage};
use crate::routes::{self, Verb};
use crate::rule_worker;
use crate::scheduler;
use crate::state::{AppState, Bounds, Listener, ServerMode, build_revision};
use crate::stream::OutputHub;
use crate::terminal_sweep;
use crate::turns::Turns;

/// Why the server did not start.
#[derive(Debug)]
pub enum StartError {
    /// The operating system gave no random bytes.
    Entropy(EntropyError),
    /// The database's settings are not usable. Its text never holds the connection string.
    Database(ownrmm_db::Error),
    /// A listener's address could not be bound.
    Bind {
        /// Which listener.
        listener: Listener,
        /// What the operating system said.
        kind: std::io::ErrorKind,
    },
    /// The optional loopback metrics listener could not be bound (`MT-315`).
    MetricsBind {
        /// What the operating system said.
        kind: std::io::ErrorKind,
    },
    /// The signal handlers could not be installed.
    Signals,
    /// The password parameters cannot make a hash.
    Password,
    /// `OWNRMM_STATE_DIR` could not be created or accessed.
    StateDir(&'static str),
    /// `audit-watermark.json` exists in `OWNRMM_STATE_DIR`, so listeners cannot open until PostgreSQL
    /// answers the startup rewind check (TM-53).
    WatermarkDatabaseUnavailable,
    /// The instance is in TM-53 quarantine: both listeners stay closed and no worker starts until released
    /// by `ownrmm-cli restore release`.
    Quarantined {
        /// Why quarantine is active.
        reason: QuarantineReason,
    },
    /// Another active `ownrmm-server` still holds the PostgreSQL active-server session advisory lock beyond
    /// `Bounds::active_fence_timeout` (`TM-56`, `P1.9c`).
    ActiveFenceBusy,
    /// Candidate readiness check failed (database unreachable, schema behind current build, or sealing keys
    /// unable to open stored `operator_totp` rows; `TM-56`, `P1.9c`).
    CandidateNotReady(&'static str),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy(error) => write!(f, "{error}"),
            Self::Database(error) => write!(f, "{error}"),
            Self::Bind { listener, kind } => {
                write!(f, "the {} listener's address could not be bound: {kind}", listener.name())
            }
            Self::MetricsBind { kind } => {
                write!(f, "the metrics listener's address could not be bound: {kind}")
            }
            Self::Signals => f.write_str("the signal handlers could not be installed"),
            Self::Password => f.write_str("the password parameters cannot make a hash"),
            Self::StateDir(problem) => write!(f, "state directory error: {problem}"),
            Self::WatermarkDatabaseUnavailable => {
                f.write_str("database unavailable during TM-53 audit watermark check; refusing to open listeners")
            }
            Self::Quarantined { reason } => write!(
                f,
                "instance is in TM-53 quarantine ({}); listeners and workers remain closed until released by ownrmm-cli restore release",
                reason.as_str()
            ),
            Self::ActiveFenceBusy => f.write_str(
                "another active server still holds the PostgreSQL fence lock; stop the incumbent before activating a new release",
            ),
            Self::CandidateNotReady(problem) => write!(f, "candidate readiness check failed: {problem}"),
        }
    }
}

impl std::error::Error for StartError {}

/// A server that is listening.
pub struct Running {
    /// Where the agent API is listening.
    pub agent: SocketAddr,
    /// Where the operator API is listening.
    pub operator: SocketAddr,
    /// Where the optional loopback Prometheus metrics listener is listening (active mode only; `MT-315`).
    pub metrics: Option<SocketAddr>,
    mode: ServerMode,
    closing: watch::Sender<bool>,
    listeners: Vec<JoinHandle<()>>,
    scheduler_stop: watch::Sender<bool>,
    scheduler_tasks: Vec<JoinHandle<()>>,
    listener_task: Option<JoinHandle<Option<JobWakeListener>>>,
    presence_stop: watch::Sender<bool>,
    presence_flusher: Option<JoinHandle<()>>,
    metrics_ingest_flusher: Option<JoinHandle<()>>,
    heartbeat_monitors_flusher: Option<JoinHandle<()>>,
    watermark_stop: watch::Sender<bool>,
    watermark_task: Option<JoinHandle<()>>,
    state_dir: Option<StateDir>,
    db: Db,
    log: Log,
    drain_timeout: Duration,
    turns: Arc<Turns>,
    preview_turns: Arc<Turns>,
    output_hub: Arc<OutputHub>,
    terminals: Arc<crate::terminal_registry::Terminals>,
    #[cfg(test)]
    pub(crate) state: AppState,
}

impl fmt::Debug for Running {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Running").field("agent", &self.agent).field("operator", &self.operator).finish_non_exhaustive()
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

async fn bound(listener: Listener, address: SocketAddr) -> Result<(tokio::net::TcpListener, SocketAddr), StartError> {
    let failed = |error: std::io::Error| StartError::Bind { listener, kind: error.kind() };
    let socket = listener::bind(address).await.map_err(failed)?;
    let local = socket.local_addr().map_err(failed)?;
    Ok((socket, local))
}

async fn latch_quarantine(
    state_dir: &StateDir,
    reason: QuarantineReason,
    watermark_seq: Option<u64>,
    observed_seq: Option<u64>,
    log: &Log,
) {
    let dir = state_dir.clone();
    let quarantine = QuarantineState { reason, entered_at_ms: system_now_ms(), watermark_seq, observed_seq };
    let write_res = tokio::task::spawn_blocking(move || dir.write_quarantine(&quarantine)).await;
    if !matches!(write_res, Ok(Ok(()))) {
        log.error("quarantine_latch_write_failed", &[("reason", Value::Text(reason.as_str()))]);
    }
    log.error(
        "quarantine_entered",
        &[
            ("reason", Value::Text(reason.as_str())),
            ("watermark_seq", Value::Number(watermark_seq.unwrap_or(0))),
            ("observed_seq", Value::Number(observed_seq.unwrap_or(0))),
        ],
    );
    log.error("quarantine_active", &[("reason", Value::Text(reason.as_str()))]);
}

/// Checks `OWNRMM_STATE_DIR` for a latched TM-53 quarantine or a database rewind/divergence against
/// `audit-watermark.json` BEFORE binding listeners or starting any worker.
async fn verify_state_dir_at_start(
    state_dir: &StateDir,
    db: &Db,
    bounds: &Bounds,
    log: &Log,
) -> Result<(), StartError> {
    let dir = state_dir.clone();
    let init = tokio::task::spawn_blocking(move || -> Result<Option<QuarantineReason>, &'static str> {
        dir.ensure_dir().map_err(|_| "directory could not be prepared")?;
        if dir.has_quarantine_file() {
            let reason = match dir.read_quarantine() {
                Ok(Some(state)) => state.reason,
                Ok(None) | Err(_) => QuarantineReason::StateCorrupt,
            };
            return Ok(Some(reason));
        }
        Ok(None)
    })
    .await
    .map_err(|_| StartError::StateDir("state directory check failed"))?
    .map_err(StartError::StateDir)?;

    if let Some(reason) = init {
        log.error("quarantine_active", &[("reason", Value::Text(reason.as_str()))]);
        return Err(StartError::Quarantined { reason });
    }

    let dir = state_dir.clone();
    let watermark = tokio::task::spawn_blocking(move || dir.read_watermark())
        .await
        .map_err(|_| StartError::StateDir("watermark read failed"))?;

    let watermark = match watermark {
        Ok(watermark) => watermark,
        Err(_) => {
            latch_quarantine(state_dir, QuarantineReason::StateCorrupt, None, None, log).await;
            return Err(StartError::Quarantined { reason: QuarantineReason::StateCorrupt });
        }
    };

    if let Some(expected) = watermark {
        let db_head = match tokio::time::timeout(bounds.health_timeout, platform::platform_audit_head(db)).await {
            Ok(Ok(head)) => head,
            Ok(Err(error)) => {
                log.error(
                    "database_unavailable_for_watermark_check",
                    &[("kind", Value::Text(&format!("{:?}", error.kind())))],
                );
                return Err(StartError::WatermarkDatabaseUnavailable);
            }
            Err(_) => {
                log.error("database_unavailable_for_watermark_check", &[("kind", Value::Text("Timeout"))]);
                return Err(StartError::WatermarkDatabaseUnavailable);
            }
        };

        if db_head.seq < expected.platform_seq {
            latch_quarantine(
                state_dir,
                QuarantineReason::DatabaseRewind,
                Some(expected.platform_seq),
                Some(db_head.seq),
                log,
            )
            .await;
            return Err(StartError::Quarantined { reason: QuarantineReason::DatabaseRewind });
        }

        if db_head.seq == expected.platform_seq {
            if db_head.hash != expected.platform_head {
                latch_quarantine(
                    state_dir,
                    QuarantineReason::DatabaseDiverged,
                    Some(expected.platform_seq),
                    Some(db_head.seq),
                    log,
                )
                .await;
                return Err(StartError::Quarantined { reason: QuarantineReason::DatabaseDiverged });
            }
            return Ok(());
        }

        // db_head.seq > expected.platform_seq: confirm history at expected.platform_seq matches (not rewritten).
        if expected.platform_seq > 0 {
            let hash_at_mark = match tokio::time::timeout(
                bounds.health_timeout,
                platform::platform_audit_entry_hash(db, expected.platform_seq),
            )
            .await
            {
                Ok(Ok(found)) => found,
                Ok(Err(error)) => {
                    log.error(
                        "database_unavailable_for_watermark_check",
                        &[("kind", Value::Text(&format!("{:?}", error.kind())))],
                    );
                    return Err(StartError::WatermarkDatabaseUnavailable);
                }
                Err(_) => {
                    log.error("database_unavailable_for_watermark_check", &[("kind", Value::Text("Timeout"))]);
                    return Err(StartError::WatermarkDatabaseUnavailable);
                }
            };
            if hash_at_mark != Some(expected.platform_head) {
                latch_quarantine(
                    state_dir,
                    QuarantineReason::DatabaseDiverged,
                    Some(expected.platform_seq),
                    Some(db_head.seq),
                    log,
                )
                .await;
                return Err(StartError::Quarantined { reason: QuarantineReason::DatabaseDiverged });
            }
        }

        let dir = state_dir.clone();
        let next = AuditWatermark::from_head(db_head);
        if !matches!(tokio::task::spawn_blocking(move || dir.advance_watermark(next)).await, Ok(Ok(_))) {
            log.error("audit_watermark_write_failed", &[]);
            return Err(StartError::StateDir("watermark could not be written"));
        }
    } else if let Ok(Ok(head)) = tokio::time::timeout(bounds.health_timeout, platform::platform_audit_head(db)).await {
        let dir = state_dir.clone();
        let initial = AuditWatermark::from_head(head);
        if !matches!(tokio::task::spawn_blocking(move || dir.advance_watermark(initial)).await, Ok(Ok(_))) {
            log.error("audit_watermark_write_failed", &[]);
            return Err(StartError::StateDir("watermark could not be written"));
        }
    }

    Ok(())
}

async fn sync_watermark_once(db: &Db, state_dir: &StateDir, log: &Log) {
    let Ok(Ok(head)) = tokio::time::timeout(Duration::from_secs(2), platform::platform_audit_head(db)).await else {
        return;
    };
    let dir = state_dir.clone();
    let watermark = AuditWatermark::from_head(head);
    if !matches!(tokio::task::spawn_blocking(move || dir.advance_watermark(watermark)).await, Ok(Ok(_))) {
        log.warn("audit_watermark_sync_failed", &[]);
    }
}

async fn run_watermark_sync(
    db: Db,
    state_dir: StateDir,
    notify: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
    log: Log,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick; startup already wrote the initial watermark.
    interval.tick().await;
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            () = notify.notified() => {
                sync_watermark_once(&db, &state_dir, &log).await;
            }
            _ = interval.tick() => {
                sync_watermark_once(&db, &state_dir, &log).await;
            }
        }
    }
}

/// Read-only TM-53 state-directory check for candidate mode (`TM-53`, `TM-56`, `P1.9c`).
///
/// Never creates, writes, advances, or latches files in `OWNRMM_STATE_DIR` so a candidate running alongside
/// an active incumbent never races on the incumbent's state files. Still refuses to start (`Quarantined` /
/// exit 3) if `quarantine.json` exists or the database is rewound/diverged relative to `audit-watermark.json`.
async fn verify_state_dir_read_only_for_candidate(
    state_dir: &StateDir,
    db: &Db,
    bounds: &Bounds,
    log: &Log,
) -> Result<(), StartError> {
    let dir = state_dir.clone();
    let quarantine = tokio::task::spawn_blocking(move || -> Option<QuarantineReason> {
        if dir.has_quarantine_file() {
            return Some(match dir.read_quarantine() {
                Ok(Some(state)) => state.reason,
                Ok(None) | Err(_) => QuarantineReason::StateCorrupt,
            });
        }
        None
    })
    .await
    .map_err(|_| StartError::StateDir("state directory check failed"))?;

    if let Some(reason) = quarantine {
        log.error("quarantine_active", &[("reason", Value::Text(reason.as_str()))]);
        return Err(StartError::Quarantined { reason });
    }

    let dir = state_dir.clone();
    let watermark = tokio::task::spawn_blocking(move || dir.read_watermark())
        .await
        .map_err(|_| StartError::StateDir("watermark read failed"))?;

    let watermark = match watermark {
        Ok(watermark) => watermark,
        Err(_) => {
            log.error("quarantine_active", &[("reason", Value::Text(QuarantineReason::StateCorrupt.as_str()))]);
            return Err(StartError::Quarantined { reason: QuarantineReason::StateCorrupt });
        }
    };

    if let Some(expected) = watermark {
        let db_head = match tokio::time::timeout(bounds.health_timeout, platform::platform_audit_head(db)).await {
            Ok(Ok(head)) => head,
            Ok(Err(error)) => {
                log.error(
                    "database_unavailable_for_watermark_check",
                    &[("kind", Value::Text(&format!("{:?}", error.kind())))],
                );
                return Err(StartError::WatermarkDatabaseUnavailable);
            }
            Err(_) => {
                log.error("database_unavailable_for_watermark_check", &[("kind", Value::Text("Timeout"))]);
                return Err(StartError::WatermarkDatabaseUnavailable);
            }
        };
        if db_head.seq < expected.platform_seq {
            log.error("quarantine_active", &[("reason", Value::Text(QuarantineReason::DatabaseRewind.as_str()))]);
            return Err(StartError::Quarantined { reason: QuarantineReason::DatabaseRewind });
        }
        if db_head.seq == expected.platform_seq && db_head.hash != expected.platform_head {
            log.error("quarantine_active", &[("reason", Value::Text(QuarantineReason::DatabaseDiverged.as_str()))]);
            return Err(StartError::Quarantined { reason: QuarantineReason::DatabaseDiverged });
        }
        if db_head.seq > expected.platform_seq && expected.platform_seq > 0 {
            let hash_at_mark = match tokio::time::timeout(
                bounds.health_timeout,
                platform::platform_audit_entry_hash(db, expected.platform_seq),
            )
            .await
            {
                Ok(Ok(found)) => found,
                Ok(Err(error)) => {
                    log.error(
                        "database_unavailable_for_watermark_check",
                        &[("kind", Value::Text(&format!("{:?}", error.kind())))],
                    );
                    return Err(StartError::WatermarkDatabaseUnavailable);
                }
                Err(_) => {
                    log.error("database_unavailable_for_watermark_check", &[("kind", Value::Text("Timeout"))]);
                    return Err(StartError::WatermarkDatabaseUnavailable);
                }
            };
            if hash_at_mark != Some(expected.platform_head) {
                log.error("quarantine_active", &[("reason", Value::Text(QuarantineReason::DatabaseDiverged.as_str()))]);
                return Err(StartError::Quarantined { reason: QuarantineReason::DatabaseDiverged });
            }
        }
    }

    Ok(())
}

/// Acquires the PostgreSQL single-active-server session advisory lock before the new active server takes a
/// presence epoch, runs sweeps, or binds listeners (`TM-56`, `P1.9c`).
///
/// - Returns `Ok(Some(listener))` once the lock is held.
/// - Returns `Ok(None)` if PostgreSQL itself is unreachable from the start (preserving DB-down startup without
///   `OWNRMM_STATE_DIR` watermark).
/// - Once `FenceAttempt::Busy` has been observed (proving an incumbent holds the fence), transient DB errors
///   are retried until `timeout` and never fall through to unfenced startup (`Ok(None)`), returning
///   `Err(StartError::ActiveFenceBusy)` on timeout.
async fn acquire_active_fence(
    database_url: &str,
    timeout: Duration,
    log: &Log,
) -> Result<Option<JobWakeListener>, StartError> {
    acquire_active_fence_with(timeout, log, || async {
        match JobWakeListener::try_connect_fenced(database_url).await {
            Ok(FenceAttempt::Acquired(listener)) => Ok(Some(listener)),
            Ok(FenceAttempt::Busy) => Ok(None),
            Err(_) => Err(()),
        }
    })
    .await
}

async fn acquire_active_fence_with<T, F, Fut>(
    timeout: Duration,
    log: &Log,
    mut try_acquire: F,
) -> Result<Option<T>, StartError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Option<T>, ()>>,
{
    let deadline = Instant::now() + timeout;
    let mut seen_busy = false;
    loop {
        match try_acquire().await {
            Ok(Some(listener)) => {
                log.info("active_fence_acquired", &[]);
                return Ok(Some(listener));
            }
            Ok(None) => {
                if !seen_busy {
                    log.info("active_fence_waiting", &[]);
                    seen_busy = true;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    log.error("active_fence_busy", &[]);
                    return Err(StartError::ActiveFenceBusy);
                }
                tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
            }
            Err(()) => {
                if !seen_busy {
                    return Ok(None);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    log.error("active_fence_busy", &[]);
                    return Err(StartError::ActiveFenceBusy);
                }
                tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
            }
        }
    }
}

/// Brings the server up in active mode: verifies TM-53 quarantine/watermark if `OWNRMM_STATE_DIR` is set,
/// acquires the PostgreSQL active-server fence lock, then binds both listeners and starts background tasks.
///
/// Without `OWNRMM_STATE_DIR`, a database that is down does not stop the server from starting: it starts,
/// says so in the log, and answers `503` on `GET /healthz` until the database answers.
///
/// # Errors
///
/// A [`StartError`] when the server cannot listen, is fenced off by an incumbent, or is quarantined.
pub async fn start(config: &Config, bounds: Bounds, log: Log) -> Result<Running, StartError> {
    start_with_routes(config, bounds, log, routes::agent_routes(), routes::operator_routes()).await
}

/// Brings the server up in isolated candidate mode (`ownrmm-server serve --candidate`; `TM-56`, `P1.9c`).
///
/// Clamps the DB pool to 1 connection (so active 11 + candidate 1 <= 12 per `MT-23`/`Q-15`), verifies
/// read-only TM-53 quarantine/watermark state (never mutating `OWNRMM_STATE_DIR`), proves DB connectivity,
/// schema migration readiness (`0001`..`0009`) and sealing-key readiness before binding, serves ONLY
/// `GET /healthz` on the operator listener and `404` on every route of the agent listener, and starts ZERO
/// background workers (never takes presence epoch, dispatches jobs, runs sweeps, or opens a `LISTEN`
/// connection).
///
/// # Errors
///
/// A [`StartError`] when the database/schema/sealing readiness fails, quarantine is active, or a listener
/// cannot be bound.
pub async fn start_candidate(config: &Config, bounds: Bounds, log: Log) -> Result<Running, StartError> {
    start_candidate_with_builtins(config, bounds, DefenderBuiltins::v1(), log).await
}

/// Variant of [`start_candidate`] accepting explicit [`DefenderBuiltins`] (`MT-121.2`).
pub(crate) async fn start_candidate_with_builtins(
    config: &Config,
    bounds: Bounds,
    builtins: DefenderBuiltins,
    log: Log,
) -> Result<Running, StartError> {
    let salt = Salt::new(random_bytes().map_err(StartError::Entropy)?);
    // Clamp candidate pool to 1 connection so it always fits inside `<db>_web`'s 12-connection limit beside
    // a saturated active server (<= 10 pool + 1 LISTEN/fence + 1 candidate <= 12; MT-23, Q-15).
    let db = Db::connect_lazy(config.database_url.expose(), 1).map_err(StartError::Database)?;

    if let Some(path) = &config.state_dir {
        let dir = StateDir::new(path.clone()).map_err(|_| StartError::StateDir("path must be absolute"))?;
        if let Err(error) = verify_state_dir_read_only_for_candidate(&dir, &db, &bounds, &log).await {
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(error);
        }
    }

    // Prove DB connectivity, schema readiness (migrations 0001..0011), and sealing-key readiness BEFORE
    // binding candidate listeners so a broken candidate fails fast with exit 1.
    match tokio::time::timeout(bounds.health_timeout, db.check_candidate_readiness(&config.sealing_keys)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            log.error("candidate_readiness_failed", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(StartError::CandidateNotReady(match error.kind() {
                ownrmm_db::ErrorKind::Invalid => "schema or sealing keys not ready",
                ownrmm_db::ErrorKind::Denied => "database role permission denied",
                _ => "database unavailable",
            }));
        }
        Err(_) => {
            log.error("candidate_readiness_failed", &[("kind", Value::Text("Timeout"))]);
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(StartError::CandidateNotReady("database readiness check timed out"));
        }
    }

    // MT-121.2: read-only check that `platform_state.builtin_policy_version <= builtins.version` so a
    // downgraded candidate fails before stopping the incumbent.
    match tokio::time::timeout(bounds.health_timeout, cross_tenant::builtin_policy_version(&db)).await {
        Ok(Ok(db_builtin)) if db_builtin > builtins.version => {
            log.error(
                "policy_builtin_version_ahead",
                &[("db_version", Value::Number(db_builtin)), ("server_version", Value::Number(builtins.version))],
            );
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(StartError::CandidateNotReady("database built-in policy version is ahead of this build"));
        }
        Ok(Ok(_)) => {
            log.info("candidate_ready", &[("revision", Value::Text(build_revision()))]);
        }
        Ok(Err(error)) => {
            log.error("candidate_readiness_failed", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(StartError::CandidateNotReady("database unavailable"));
        }
        Err(_) => {
            log.error("candidate_readiness_failed", &[("kind", Value::Text("Timeout"))]);
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(StartError::CandidateNotReady("database readiness check timed out"));
        }
    }

    let decoy_password: [u8; 32] = random_bytes().map_err(StartError::Entropy)?;
    let decoy_salt = random_bytes().map_err(StartError::Entropy)?;
    let params = bounds.password_params;
    let decoy_hash = tokio::task::spawn_blocking(move || PasswordHash::create(&decoy_password, decoy_salt, params))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(StartError::Password)?;
    let passkey_decoy = Decoy::new(&random_bytes().map_err(StartError::Entropy)?);
    let handshake_dummy_key =
        SigningKey::from_seed(KeyFamily::Device, &random_bytes().map_err(StartError::Entropy)?).public_key();
    let state = AppState::new_with_mode_and_builtins(
        config,
        bounds,
        db.clone(),
        log.clone(),
        salt,
        decoy_hash,
        passkey_decoy,
        handshake_dummy_key,
        ServerMode::Candidate,
        builtins,
    );

    let (agent_socket, agent) = bound(Listener::Agent, config.agent_listen).await?;
    let (operator_socket, operator) = bound(Listener::Operator, config.operator_listen).await?;

    // Candidate exposes ZERO routes on the agent listener (every path answers 404) and ONLY `GET /healthz`
    // on the operator listener (every `/api/*` path answers 404).
    let agent_routes = Vec::new();
    let operator_routes = vec![routes::route(Verb::Get, "/healthz", Access::Open, health::healthz)];

    let (closing, closing_seen) = watch::channel(false);
    let mut listeners = Vec::with_capacity(2);
    for (listener, socket, local, routes, max_connections) in [
        (Listener::Agent, agent_socket, agent, agent_routes, bounds.agent_connections),
        (Listener::Operator, operator_socket, operator, operator_routes, bounds.operator_connections),
    ] {
        let app = guard::app(routes, listener, state.clone());
        let upgrade_timeout = match listener {
            Listener::Agent => bounds.agent_upgrade_timeout,
            Listener::Operator => bounds.upgrade_timeout,
        };
        let serving = Serving {
            listener_name: listener.name(),
            max_connections,
            header_timeout: bounds.header_timeout,
            response_time: bounds.response_time,
            response_idle: bounds.response_idle,
            waiting: state.room(Stage::Headers, listener).clone(),
            upgrade_timeout,
            upgrades: state.room(Stage::Upgrade, listener).clone(),
            open_connections: None,
            closing: closing_seen.clone(),
            log: log.clone(),
        };
        listeners.push(tokio::spawn(listener::serve(socket, app, serving)));
        log.info(
            "listening",
            &[
                ("listener", Value::Text(listener.name())),
                ("address", Value::Text(&local.to_string())),
                ("max_connections", Value::Number(u64::try_from(max_connections).unwrap_or(u64::MAX))),
            ],
        );
    }

    let (scheduler_stop, _) = watch::channel(false);
    let (presence_stop, _) = watch::channel(false);
    let (watermark_stop, _) = watch::channel(false);

    log.info(
        "started",
        &[("mode", Value::Text(ServerMode::Candidate.as_str())), ("revision", Value::Text(build_revision()))],
    );

    Ok(Running {
        agent,
        operator,
        metrics: None,
        mode: ServerMode::Candidate,
        closing,
        listeners,
        scheduler_stop,
        scheduler_tasks: Vec::new(),
        listener_task: None,
        presence_stop,
        presence_flusher: None,
        metrics_ingest_flusher: None,
        heartbeat_monitors_flusher: None,
        watermark_stop,
        watermark_task: None,
        state_dir: None,
        db,
        log,
        drain_timeout: bounds.drain_timeout,
        turns: state.0.turns.clone(),
        preview_turns: state.0.preview_turns.clone(),
        output_hub: state.0.output_hub.clone(),
        terminals: state.0.terminals.clone(),
        #[cfg(test)]
        state,
    })
}

/// [`start`], with each listener's routes given: the two tables in production, and a test's own besides.
pub(crate) async fn start_with_routes(
    config: &Config,
    bounds: Bounds,
    log: Log,
    agent_routes: Vec<routes::Route>,
    operator_routes: Vec<routes::Route>,
) -> Result<Running, StartError> {
    start_with_routes_and_builtins(config, bounds, DefenderBuiltins::v1(), log, agent_routes, operator_routes).await
}

/// [`start`], with explicit [`DefenderBuiltins`] (`MT-121`) for testing built-in defaults upgrades and downgrades.
#[cfg(test)]
pub(crate) async fn start_with_builtins(
    config: &Config,
    bounds: Bounds,
    builtins: DefenderBuiltins,
    log: Log,
) -> Result<Running, StartError> {
    start_with_routes_and_builtins(config, bounds, builtins, log, routes::agent_routes(), routes::operator_routes())
        .await
}

async fn start_with_routes_and_builtins(
    config: &Config,
    bounds: Bounds,
    builtins: DefenderBuiltins,
    log: Log,
    agent_routes: Vec<routes::Route>,
    operator_routes: Vec<routes::Route>,
) -> Result<Running, StartError> {
    let salt = Salt::new(random_bytes().map_err(StartError::Entropy)?);
    let db = Db::connect_lazy(config.database_url.expose(), config.pool_size).map_err(StartError::Database)?;

    // TM-53: check quarantine latch and out-of-database audit watermark BEFORE binding either listener,
    // advancing presence_epoch, or starting any worker.
    let state_dir = match &config.state_dir {
        Some(path) => {
            let dir = StateDir::new(path.clone()).map_err(|_| StartError::StateDir("path must be absolute"))?;
            if let Err(error) = verify_state_dir_at_start(&dir, &db, &bounds, &log).await {
                let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
                return Err(error);
            }
            Some(dir)
        }
        None => None,
    };

    // TM-56: acquire the single-active-server PostgreSQL session advisory lock BEFORE taking the presence
    // epoch, running startup sweeps, or binding listeners so an old active process is fenced off completely
    // before the new one activates.
    let mut initial_listener =
        match acquire_active_fence(config.database_url.expose(), bounds.active_fence_timeout, &log).await {
            Ok(listener) => listener,
            Err(error) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
                return Err(error);
            }
        };

    // A sign-in that names no account is checked against the hash of a password nobody knows: 32 random
    // bytes that are dropped here. Hashing is slow by design, so it runs off the async runtime.
    let decoy_password: [u8; 32] = random_bytes().map_err(StartError::Entropy)?;
    let decoy_salt = random_bytes().map_err(StartError::Entropy)?;
    let params = bounds.password_params;
    let decoy_hash = tokio::task::spawn_blocking(move || PasswordHash::create(&decoy_password, decoy_salt, params))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(StartError::Password)?;
    // An assertion whose checks end before its signature costs one verification all the same, against a key
    // that is nobody's (OA-42).
    let passkey_decoy = Decoy::new(&random_bytes().map_err(StartError::Entropy)?);
    // An agent channel handshake claiming an unknown device still verifies against a fixed dummy key (PR-48).
    let handshake_dummy_key =
        SigningKey::from_seed(KeyFamily::Device, &random_bytes().map_err(StartError::Entropy)?).public_key();
    let state = AppState::new_with_mode_and_builtins(
        config,
        bounds,
        db.clone(),
        log.clone(),
        salt,
        decoy_hash,
        passkey_decoy,
        handshake_dummy_key,
        ServerMode::Active,
        builtins,
    );

    // MT-121.2: synchronize `app.platform_state.builtin_policy_version` BEFORE binding either listener so
    // arriving operator requests and agent `hello` frames observe the current version immediately.
    let (db_ready_at_start, startup_db_err) = match tokio::time::timeout(bounds.health_timeout, db.ping()).await {
        Ok(Ok(())) => {
            log.info("database_ready", &[("pool", Value::Number(u64::from(config.pool_size)))]);
            // Only with the fence, and on its connection. Without it, whoever listens takes an epoch when it gets the fence
            // (MT-241).
            if let Some(listener) = &mut initial_listener {
                match tokio::time::timeout(bounds.health_timeout, listener.take_presence_epoch()).await {
                    Ok(Ok(epoch)) => {
                        state.0.presence.begin_epoch(epoch);
                        log.info("presence_epoch", &[("epoch", Value::Number(epoch))]);
                    }
                    Ok(Err(error)) => {
                        log.warn("presence_epoch_deferred", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
                    }
                    Err(_) => {
                        log.warn("presence_epoch_deferred", &[("kind", Value::Text("Timeout"))]);
                    }
                }
            }
            match tokio::time::timeout(bounds.health_timeout, recompiler::sync_builtin_version(&state.0)).await {
                Ok(Ok(stored)) if stored > state.0.builtins.version => {
                    log.error(
                        "policy_builtin_version_ahead",
                        &[
                            ("db_version", Value::Number(stored)),
                            ("server_version", Value::Number(state.0.builtins.version)),
                        ],
                    );
                }
                Ok(Ok(stored)) => {
                    log.info("policy_builtin_version", &[("version", Value::Number(stored))]);
                }
                Ok(Err(error)) => {
                    log.warn(
                        "policy_builtin_version_deferred",
                        &[("kind", Value::Text(&format!("{:?}", error.kind())))],
                    );
                }
                Err(_) => {
                    log.warn("policy_builtin_version_deferred", &[("kind", Value::Text("Timeout"))]);
                }
            }
            // MT-84, MT-126.2: ensure upcoming partitions exist BEFORE serving listeners so reconnecting
            // agents after downtime immediately have today's partition; defers cleanly on transient failure.
            match tokio::time::timeout(bounds.health_timeout, metrics_maintenance::run_startup_roll(&state.0)).await {
                Ok(Ok(changed)) => {
                    log.info("partitions_rolled", &[("changed", Value::Number(u64::from(changed)))]);
                }
                Ok(Err(error)) => {
                    state.0.metrics_maintenance.record_partition_roll_failure();
                    log.warn("partitions_roll_deferred", &[("kind", Value::Text(&format!("{:?}", error.kind())))]);
                }
                Err(_) => {
                    state.0.metrics_maintenance.record_partition_roll_failure();
                    log.warn("partitions_roll_deferred", &[("kind", Value::Text("Timeout"))]);
                }
            }
            (true, None)
        }
        Ok(Err(error)) => (false, Some(format!("{:?}", error.kind()))),
        Err(_) => (false, Some("Timeout".to_owned())),
    };

    // All addresses are bound before any is served, so a port that is taken stops the start whole.
    let (agent_socket, agent) = match bound(Listener::Agent, config.agent_listen).await {
        Ok(pair) => pair,
        Err(error) => {
            if let Some(listener) = initial_listener {
                listener.close().await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(error);
        }
    };
    let (operator_socket, operator) = match bound(Listener::Operator, config.operator_listen).await {
        Ok(pair) => pair,
        Err(error) => {
            drop(agent_socket);
            if let Some(listener) = initial_listener {
                listener.close().await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
            return Err(error);
        }
    };
    let metrics_bound = match config.metrics_listen {
        Some(address) => {
            let bind_res = async {
                let socket = listener::bind(address).await?;
                let local = socket.local_addr()?;
                Ok::<_, std::io::Error>((socket, local))
            }
            .await;
            match bind_res {
                Ok(pair) => Some(pair),
                Err(error) => {
                    drop(operator_socket);
                    drop(agent_socket);
                    if let Some(listener) = initial_listener {
                        listener.close().await;
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(2), db.close()).await;
                    return Err(StartError::MetricsBind { kind: error.kind() });
                }
            }
        }
        None => None,
    };
    let metrics = metrics_bound.as_ref().map(|(_, local)| *local);

    let (scheduler_stop, scheduler_stop_seen) = watch::channel(false);
    let mut scheduler_tasks = Vec::with_capacity(8);

    if db_ready_at_start {
        // PR-146, PR-157: record any jobs that expired while the server was stopped BEFORE dispatching.
        // Run in a dedicated non-cancelable task so a `health_timeout` wait never cancels an active sweep.
        scheduler_tasks.push(scheduler::spawn_startup_expiry(state.clone(), scheduler_stop_seen.clone()));
        let _ = scheduler::wait_for_startup_expiry(&state.0, bounds.health_timeout).await;
    } else {
        if let Some(kind) = startup_db_err {
            log.error("database_unavailable_at_start", &[("kind", Value::Text(&kind))]);
        }
        scheduler_tasks.push(scheduler::spawn_startup_expiry(state.clone(), scheduler_stop_seen.clone()));
    }

    let (closing, closing_seen) = watch::channel(false);
    let mut listeners = Vec::with_capacity(if metrics_bound.is_some() { 3 } else { 2 });
    for (listener, socket, local, routes, max_connections) in [
        (Listener::Agent, agent_socket, agent, agent_routes, bounds.agent_connections),
        (Listener::Operator, operator_socket, operator, operator_routes, bounds.operator_connections),
    ] {
        let app = guard::app(routes, listener, state.clone());
        let upgrade_timeout = match listener {
            Listener::Agent => bounds.agent_upgrade_timeout,
            Listener::Operator => bounds.upgrade_timeout,
        };
        let serving = Serving {
            listener_name: listener.name(),
            max_connections,
            header_timeout: bounds.header_timeout,
            response_time: bounds.response_time,
            response_idle: bounds.response_idle,
            waiting: state.room(Stage::Headers, listener).clone(),
            upgrade_timeout,
            upgrades: state.room(Stage::Upgrade, listener).clone(),
            open_connections: (listener == Listener::Agent).then(|| state.0.agent_open_connections.clone()),
            closing: closing_seen.clone(),
            log: log.clone(),
        };
        listeners.push(tokio::spawn(listener::serve(socket, app, serving)));
        log.info(
            "listening",
            &[
                ("listener", Value::Text(listener.name())),
                ("address", Value::Text(&local.to_string())),
                ("max_connections", Value::Number(u64::try_from(max_connections).unwrap_or(u64::MAX))),
            ],
        );
    }
    if let Some((metrics_socket, local)) = metrics_bound {
        let app = metrics_export::router(state.clone());
        let waiting =
            Room::new_named(Stage::Headers, "metrics", bounds.metrics_waiting, log.clone(), state.0.clock.clone());
        let upgrades = Room::new_named(Stage::Upgrade, "metrics", 1, log.clone(), state.0.clock.clone());
        let serving = Serving {
            listener_name: "metrics",
            max_connections: bounds.metrics_connections,
            header_timeout: bounds.metrics_header_timeout,
            response_time: bounds.metrics_request_timeout,
            response_idle: bounds.metrics_request_timeout,
            waiting,
            upgrade_timeout: Duration::from_secs(1),
            upgrades,
            open_connections: None,
            closing: closing_seen.clone(),
            log: log.clone(),
        };
        listeners.push(tokio::spawn(listener::serve(metrics_socket, app, serving)));
        log.info(
            "listening",
            &[
                ("listener", Value::Text("metrics")),
                ("address", Value::Text(&local.to_string())),
                ("max_connections", Value::Number(u64::try_from(bounds.metrics_connections).unwrap_or(u64::MAX))),
            ],
        );
    }

    let listener_task = Some(tokio::spawn(scheduler::run_listener(
        state.clone(),
        config.database_url.clone(),
        initial_listener,
        scheduler_stop_seen.clone(),
    )));
    scheduler_tasks.push(tokio::spawn(scheduler::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(recompiler::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(metrics_maintenance::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(monitor_worker::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks
        .push(tokio::spawn(monitor_worker::run_site_offline_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(remote_access::run_reevaluator(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(backups::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(rule_worker::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(rollout_worker::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(releases::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(terminal_sweep::run_periodic(state.clone(), scheduler_stop_seen.clone())));
    scheduler_tasks.push(tokio::spawn(delivery::run_periodic(state.clone(), scheduler_stop_seen)));

    let (presence_stop, presence_stop_seen) = watch::channel(false);
    let presence_flusher = Some(tokio::spawn(presence::run_flusher(state.clone(), presence_stop_seen.clone())));
    let metrics_ingest_flusher =
        Some(tokio::spawn(metrics_ingest::run_flusher(state.clone(), presence_stop_seen.clone())));
    let heartbeat_monitors_flusher =
        Some(tokio::spawn(monitor_worker::run_heartbeat_monitors(state.clone(), presence_stop_seen)));

    let (watermark_stop, watermark_stop_seen) = watch::channel(false);
    let watermark_task = match (&state_dir, &state.0.watermark_notify) {
        (Some(dir), Some(notify)) => Some(tokio::spawn(run_watermark_sync(
            db.clone(),
            dir.clone(),
            notify.clone(),
            watermark_stop_seen,
            log.clone(),
        ))),
        _ => None,
    };

    log.info(
        "started",
        &[("mode", Value::Text(ServerMode::Active.as_str())), ("revision", Value::Text(build_revision()))],
    );

    Ok(Running {
        agent,
        operator,
        metrics,
        mode: ServerMode::Active,
        closing,
        listeners,
        scheduler_stop,
        scheduler_tasks,
        listener_task,
        presence_stop,
        presence_flusher,
        metrics_ingest_flusher,
        heartbeat_monitors_flusher,
        watermark_stop,
        watermark_task,
        state_dir,
        db,
        log,
        drain_timeout: bounds.drain_timeout,
        turns: state.0.turns.clone(),
        preview_turns: state.0.preview_turns.clone(),
        output_hub: state.0.output_hub.clone(),
        terminals: state.0.terminals.clone(),
        #[cfg(test)]
        state,
    })
}

impl Running {
    /// Stops the server: no new connection is accepted, every request in flight is answered, pending presence
    /// disconnects are flushed, the TM-53 audit watermark is synced, the pool is closed, and finally the
    /// PostgreSQL active-server fence lock is released. Returns `true` when every connection finished inside
    /// the drain timeout, and `false` when the wait ran out and the rest were cut off.
    pub async fn stop(self) -> bool {
        let Self {
            mode,
            closing,
            listeners,
            scheduler_stop,
            scheduler_tasks,
            listener_task,
            presence_stop,
            presence_flusher,
            metrics_ingest_flusher,
            heartbeat_monitors_flusher,
            watermark_stop,
            watermark_task,
            state_dir,
            db,
            log,
            drain_timeout,
            turns,
            preview_turns,
            output_hub,
            terminals,
            ..
        } = self;
        // Before anything else, so that what ends them is the stop, and their judgements are still answered (RT-42).
        terminals.stop();
        let _ = closing.send(true);
        output_hub.stop();
        let _ = scheduler_stop.send(true);
        // A request that waits for its operator's turn is answered now: a drain is for what is in flight.
        turns.stop();
        preview_turns.stop();
        let aborts: Vec<_> = listeners.iter().map(JoinHandle::abort_handle).collect();
        let all = async {
            for listener in listeners {
                let _ = listener.await;
            }
            // Each end is in the record before the database is closed.
            terminals.all_gone().await;
        };
        let drained = tokio::time::timeout(drain_timeout, all).await.is_ok();
        if !drained {
            for abort in aborts {
                abort.abort();
            }
        }
        // Wait for the scheduler tasks and recover the held active-fence connection WITHOUT releasing it yet.
        let sched_aborts: Vec<_> = scheduler_tasks.iter().map(JoinHandle::abort_handle).collect();
        let sched_all = async {
            for task in scheduler_tasks {
                let _ = task.await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(5), sched_all).await.is_err() {
            for abort in sched_aborts {
                abort.abort();
            }
        }
        let held_fence = if let Some(task) = listener_task {
            let abort = task.abort_handle();
            match tokio::time::timeout(Duration::from_secs(5), task).await {
                Ok(Ok(fence)) => fence,
                Ok(Err(_)) => None,
                Err(_) => {
                    abort.abort();
                    None
                }
            }
        } else {
            None
        };
        // Stop the presence, metric-ingest, and heartbeat-monitor flushers after listeners drain so clean
        // disconnects and recently received heartbeats persist before the pool closes. All three share one
        // 5-second budget so a stalled database never stalls or multiplies shutdown time.
        let _ = presence_stop.send(true);
        let presence_abort = presence_flusher.as_ref().map(JoinHandle::abort_handle);
        let metrics_abort = metrics_ingest_flusher.as_ref().map(JoinHandle::abort_handle);
        let monitors_abort = heartbeat_monitors_flusher.as_ref().map(JoinHandle::abort_handle);
        let flushers = async {
            let p = async {
                if let Some(handle) = presence_flusher {
                    let _ = handle.await;
                }
            };
            let m = async {
                if let Some(handle) = metrics_ingest_flusher {
                    let _ = handle.await;
                }
            };
            let h = async {
                if let Some(handle) = heartbeat_monitors_flusher {
                    let _ = handle.await;
                }
            };
            tokio::join!(p, m, h);
        };
        if tokio::time::timeout(Duration::from_secs(5), flushers).await.is_err() {
            if let Some(abort) = presence_abort {
                abort.abort();
            }
            if let Some(abort) = metrics_abort {
                abort.abort();
            }
            if let Some(abort) = monitors_abort {
                abort.abort();
            }
        }
        // Stop background watermark sync and perform one final flush before closing the pool (TM-53).
        let _ = watermark_stop.send(true);
        if let Some(task) = watermark_task {
            let abort = task.abort_handle();
            if tokio::time::timeout(Duration::from_secs(5), task).await.is_err() {
                abort.abort();
            }
        }
        if mode == ServerMode::Active
            && let Some(dir) = &state_dir
        {
            sync_watermark_once(&db, dir, &log).await;
        }
        // Closing the pool waits for connections that are in use, so it is bounded too.
        let _ = tokio::time::timeout(Duration::from_secs(5), db.close()).await;
        // Release the active-server PostgreSQL session advisory lock LAST so a waiting successor cannot take
        // the next presence epoch or dispatch jobs until every drain, flush, watermark, and pool close is done.
        if let Some(fence) = held_fence {
            fence.close().await;
        }
        log.info("stopped", &[("drained", Value::Flag(drained))]);
        drained
    }
}

#[cfg(unix)]
async fn stop_signal() -> Result<&'static str, StartError> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| StartError::Signals)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| StartError::Signals)?;
    Ok(tokio::select! {
        _ = terminate.recv() => "SIGTERM",
        _ = interrupt.recv() => "SIGINT",
    })
}

#[cfg(not(unix))]
async fn stop_signal() -> Result<&'static str, StartError> {
    tokio::signal::ctrl_c().await.map_err(|_| StartError::Signals)?;
    Ok("ctrl-c")
}

/// Runs the server until it is told to stop: `SIGTERM` (what systemd sends) or `SIGINT`.
///
/// # Errors
///
/// A [`StartError`] when the server could not start, is fenced off, or is in quarantine.
pub async fn run(config: &Config, bounds: Bounds, log: Log) -> Result<(), StartError> {
    run_in_mode(config, bounds, log, ServerMode::Active).await
}

/// Runs the server in an explicit [`ServerMode`] (`Active` or `Candidate`) until `SIGTERM` or `SIGINT`.
///
/// # Errors
///
/// A [`StartError`] when the server could not start, is fenced off, fails candidate readiness, or is in
/// quarantine.
pub async fn run_in_mode(config: &Config, bounds: Bounds, log: Log, mode: ServerMode) -> Result<(), StartError> {
    let running = match mode {
        ServerMode::Active => start(config, bounds, log.clone()).await?,
        ServerMode::Candidate => start_candidate(config, bounds, log.clone()).await?,
    };
    let signal = stop_signal().await;
    log.info("stopping", &[("signal", Value::Text(signal.as_ref().copied().unwrap_or("none")))]);
    running.stop().await;
    signal.map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::time::Duration;

    use super::{StartError, acquire_active_fence_with};
    use crate::log::Log;

    #[tokio::test]
    async fn tm_56_acquire_active_fence_with_retries_transient_errors_after_busy_and_preserves_db_down_start() {
        // 1. Immediate initial DB error (!seen_busy) preserves DB-down startup (`Ok(None)`).
        let (log, _) = Log::captured();
        let mut seq1 = VecDeque::from([Err(())]);
        let res1: Result<Option<u32>, StartError> = acquire_active_fence_with(Duration::from_millis(200), &log, || {
            let next = seq1.pop_front().unwrap_or(Err(()));
            async move { next }
        })
        .await;
        assert!(matches!(res1, Ok(None)), "initial DB error must preserve Ok(None), got {res1:?}");

        // 2. Busy followed by transient errors until deadline must return `Err(ActiveFenceBusy)`, never `Ok(None)`.
        let (log, _) = Log::captured();
        let mut seq2 = VecDeque::from([Ok(None), Err(()), Err(())]);
        let res2: Result<Option<u32>, StartError> = acquire_active_fence_with(Duration::from_millis(120), &log, || {
            let next = seq2.pop_front().unwrap_or(Err(()));
            async move { next }
        })
        .await;
        assert!(
            matches!(res2, Err(StartError::ActiveFenceBusy)),
            "must fail closed with ActiveFenceBusy, got {res2:?}"
        );

        // 3. Busy -> transient error -> Acquired within deadline succeeds with `Ok(Some(_))`.
        let (log, _) = Log::captured();
        let mut seq3 = VecDeque::from([Ok(None), Err(()), Ok(Some(7u32))]);
        let res3: Result<Option<u32>, StartError> = acquire_active_fence_with(Duration::from_millis(500), &log, || {
            let next = seq3.pop_front().unwrap_or(Err(()));
            async move { next }
        })
        .await;
        assert!(matches!(res3, Ok(Some(7))), "must retry and acquire after transient error, got {res3:?}");
    }
}
