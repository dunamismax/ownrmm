//! Job dispatch wakeups, single-statement-per-tenant reconcile, and expiry sweep (`P1.4e`;
//! `docs/spec/protocol.md`, `PR-75`, `PR-76`, `PR-84`, `PR-139`, `PR-144` to `PR-149`, `PR-156`, `PR-157`;
//! `docs/spec/multi-tenancy.md`, `MT-23`, `MT-41`, `MT-42`, `MT-93`, `MT-95`).
//!
//! - **Wakeup hint (`MT-23`, `PR-145`):** [`run_listener`] holds at most one [`JobWakeListener`] connection
//!   outside the database pool and wakes the named device's live channel in memory via
//!   [`crate::registry::ChannelRegistry::wake_device`] without blocking or touching the pool.
//! - **Recovery (`PR-145`):** whenever the `LISTEN` connection connects or re-establishes, and every
//!   `Bounds::job_reconcile_interval` (30 seconds) regardless, [`reconcile_once`] runs **one** read-only
//!   statement per tenant that has connected, eligible devices (`hello` received, `job.start-grant`
//!   negotiated, not backed off) and wakes each device with eligible queued work and a free slot.
//! - **Startup and periodic expiry (`PR-84`, `PR-144`, `PR-146`, `PR-156`, `PR-157`):** before dispatching any
//!   job after startup and periodically every `Bounds::job_expiry_sweep_interval` (60 seconds),
//!   [`run_expiry_sweep_once`] drains `app.x_due_job_expiry` and reconciles each job under its exclusive lock
//!   against the server's clock, erasing sealed secrets and freeing slots of expired jobs.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ownrmm_db::{FenceAttempt, Hold, JobState, JobSweepOutcome, JobWakeListener, TenantScope, WakeEvent, cross_tenant};
use ownrmm_proto::encoding::Id;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use crate::config::Secret;
use crate::entropy::new_id;
use crate::log::Value as Logged;
use crate::state::{AppState, Shared};

/// Maximum `app.x_due_job_expiry` batches per pass (500 rows/batch = 10,000 jobs/pass).
const MAX_EXPIRY_BATCHES_PER_PASS: usize = 20;

/// Maximum rows claimed per `app.x_due_job_expiry` call (`MT-93`).
const EXPIRY_SWEEP_BATCH_LIMIT: u32 = 500;

/// Maximum unreadable-secret job IDs cached in memory to avoid repeating `app.alerts` writes every 30 s.
const MAX_ALERTED_UNREADABLE: usize = 65_536;

/// Summary of one `run_expiry_sweep_once` pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpirySweepReport {
    /// Ungranted jobs ended as `expired` (`PR-84`, `PR-156`).
    pub expired: u64,
    /// Granted/running jobs ended as `lost` 30 days past expiry (`PR-139`, `PR-148`).
    pub lost: u64,
    /// Number of claimed jobs whose reconciliation or commit failed during this pass.
    pub errors: u64,
    /// `true` when the pass stopped at [`MAX_EXPIRY_BATCHES_PER_PASS`] with a full batch still remaining.
    pub truncated: bool,
}

impl ExpirySweepReport {
    /// Whether the pass drained every due job without hitting the batch cap or any per-job error.
    #[must_use]
    pub const fn completed_cleanly(self) -> bool {
        !self.truncated && self.errors == 0
    }
}

/// Summary of one per-tenant reconcile pass (`PR-145`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReconcileReport {
    /// Number of tenants queried (one statement per tenant with connected eligible devices).
    pub tenants_queried: usize,
    /// Number of connected devices woken with eligible queued work.
    pub devices_woken: usize,
}

/// Process-wide job scheduler coordination state.
pub struct JobScheduler {
    startup_expiry_tx: watch::Sender<bool>,
    startup_expiry_started: AtomicBool,
    quarantined: AtomicBool,
    reconcile_notify: Notify,
    reconcile_count: AtomicU64,
    listener_connects: AtomicU64,
    alerted_unreadable: Mutex<HashSet<Id>>,
    #[cfg(test)]
    pause_listener: watch::Sender<bool>,
}

impl fmt::Debug for JobScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobScheduler")
            .field("startup_expiry_done", &*self.startup_expiry_tx.borrow())
            .field("quarantined", &self.quarantined.load(Ordering::Acquire))
            .field("reconcile_count", &self.reconcile_count.load(Ordering::Acquire))
            .field("listener_connects", &self.listener_connects.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl JobScheduler {
    /// Creates initial scheduler coordination state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (startup_expiry_tx, _) = watch::channel(false);
        #[cfg(test)]
        let (pause_listener, _) = watch::channel(false);
        Arc::new(Self {
            startup_expiry_tx,
            startup_expiry_started: AtomicBool::new(false),
            quarantined: AtomicBool::new(false),
            reconcile_notify: Notify::new(),
            reconcile_count: AtomicU64::new(0),
            listener_connects: AtomicU64::new(0),
            alerted_unreadable: Mutex::new(HashSet::new()),
            #[cfg(test)]
            pause_listener,
        })
    }

    /// Whether the startup expiry sweep (`PR-146`) has succeeded cleanly at least once since process start.
    #[must_use]
    pub fn is_startup_expiry_done(&self) -> bool {
        *self.startup_expiry_tx.borrow()
    }

    /// Marks the startup expiry sweep complete and wakes any waiters.
    pub(crate) fn mark_startup_expiry_done(&self) {
        if !*self.startup_expiry_tx.borrow() {
            self.startup_expiry_tx.send_replace(true);
            self.request_reconcile();
        }
    }

    /// Subscribes to startup-expiry completion notifications.
    pub(crate) fn subscribe_startup_expiry(&self) -> watch::Receiver<bool> {
        self.startup_expiry_tx.subscribe()
    }

    /// Whether dispatch is frozen for post-restore quarantine (`TM-53`, `PR-145`).
    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.quarantined.load(Ordering::Acquire)
    }

    /// Sets or clears post-restore dispatch quarantine (`TM-53`, `PR-145`).
    pub fn set_quarantined(&self, quarantined: bool) {
        self.quarantined.store(quarantined, Ordering::Release);
    }

    /// Requests an immediate per-tenant reconcile pass (`PR-145`). Non-blocking and coalescing.
    pub fn request_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    /// Number of completed reconcile passes since startup.
    #[must_use]
    pub fn reconcile_count(&self) -> u64 {
        self.reconcile_count.load(Ordering::Acquire)
    }

    /// Number of times the single `LISTEN` connection has been established or re-established.
    #[must_use]
    pub fn listener_connects(&self) -> u64 {
        self.listener_connects.load(Ordering::Acquire)
    }

    /// Test-only switch to hold the `LISTEN` reconnect loop paused after a disconnect so tests can prove
    /// the 30-second periodic reconcile recovers queued work even while `LISTEN` stays down, and then
    /// resume to prove reconnect-reconcile too.
    #[cfg(test)]
    pub(crate) fn set_pause_listener(&self, paused: bool) {
        let _ = self.pause_listener.send_replace(paused);
    }

    /// Returns `true` if `job_id` has already had an unreadable-secret alert committed in this process.
    fn is_unreadable_alerted(&self, job_id: &Id) -> bool {
        self.alerted_unreadable.lock().unwrap_or_else(PoisonError::into_inner).contains(job_id)
    }

    /// Records that an unreadable-secret alert for `job_id` was durably committed (`PR-148`).
    fn mark_unreadable_alerted(&self, job_id: &Id) {
        let mut set = self.alerted_unreadable.lock().unwrap_or_else(PoisonError::into_inner);
        if set.len() >= MAX_ALERTED_UNREADABLE {
            set.clear();
        }
        let _ = set.insert(job_id.clone());
    }
}

/// Spawns the process's single non-cancelable startup expiry task (`PR-146`, `PR-157`), marking it started
/// synchronously before returning the join handle so concurrent callers never spawn a duplicate task.
pub(crate) fn spawn_startup_expiry(state: AppState, stop: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    state.0.scheduler.startup_expiry_started.store(true, Ordering::Release);
    tokio::spawn(run_startup_expiry(state, stop))
}

/// Runs the process's single non-cancelable startup expiry sweep (`PR-146`, `PR-157`) until it completes
/// cleanly (all due batches drained with zero per-job errors) or the server stops.
///
/// Running the sweep inside one dedicated task ensures a caller timeout or disconnecting agent channel never
/// cancels an in-flight `app.x_due_job_expiry` transaction or strands leased rows.
pub async fn run_startup_expiry(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    shared.scheduler.startup_expiry_started.store(true, Ordering::Release);
    let mut backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.job_listen_reconnect_max.max(backoff);

    while !*stop.borrow() && !shared.scheduler.is_startup_expiry_done() {
        let sweep = tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            res = run_expiry_sweep_once_mode(shared, true) => res,
        };
        match sweep {
            Ok(report) if report.completed_cleanly() => {
                let remaining_check = tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                        continue;
                    }
                    res = cross_tenant::has_due_job_expiry(&shared.db) => res,
                };
                match remaining_check {
                    Ok(false) => {
                        if report.expired > 0 || report.lost > 0 {
                            shared.log.info(
                                "job_startup_expiry",
                                &[("expired", Logged::Number(report.expired)), ("lost", Logged::Number(report.lost))],
                            );
                        }
                        shared.scheduler.mark_startup_expiry_done();
                        return;
                    }
                    Ok(true) => {
                        shared.log.warn(
                            "job_startup_expiry_incomplete",
                            &[("errors", Logged::Number(0)), ("truncated", Logged::Text("false"))],
                        );
                    }
                    Err(error) => {
                        shared.log.warn(
                            "job_startup_expiry_deferred",
                            &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                        );
                    }
                }
            }
            Ok(report) => {
                shared.log.warn(
                    "job_startup_expiry_incomplete",
                    &[
                        ("errors", Logged::Number(report.errors)),
                        ("truncated", Logged::Text(if report.truncated { "true" } else { "false" })),
                    ],
                );
                if report.truncated && report.errors == 0 {
                    continue;
                }
            }
            Err(error) => {
                shared
                    .log
                    .warn("job_startup_expiry_deferred", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            }
        }

        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            () = &mut sleep => {}
        }
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
}

/// Waits up to `timeout` for the process's startup expiry sweep (`PR-146`, `PR-157`) to finish cleanly.
///
/// Cancelling this future only cancels the caller's wait; the sweep itself continues uninterrupted.
pub(crate) async fn wait_for_startup_expiry(state: &Arc<Shared>, timeout: Duration) -> bool {
    if state.scheduler.is_startup_expiry_done() {
        return true;
    }
    if !state.scheduler.startup_expiry_started.swap(true, Ordering::AcqRel) {
        let (_stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(run_startup_expiry(AppState(state.clone()), stop_rx));
    }
    let mut rx = state.scheduler.subscribe_startup_expiry();
    tokio::time::timeout(timeout, rx.wait_for(|done| *done)).await.is_ok_and(|res| res.is_ok())
}

/// Emergency `PR-144` / `TM-50` secret-erasure fallback when an expiry transition's audited `commit()` fails.
async fn emergency_erase_job_secret(state: &Shared, scope: &TenantScope, job_id: &Id) {
    let Ok(mut tx) = scope.begin(&state.db).await else {
        return;
    };
    if !matches!(tx.lock_tenant(Hold::Shared).await, Ok(Some(false))) {
        let _ = tx.rollback().await;
        return;
    }
    match tx.erase_job_secret(job_id).await {
        Ok(true) => {
            if let Err(error) = tx.commit().await {
                state
                    .log
                    .warn("job_secret_erase_commit_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            }
        }
        Ok(false) => {
            let _ = tx.rollback().await;
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("job_secret_erase_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        }
    }
}

/// Drains due ungranted expiries (`PR-84`, `PR-144`, `PR-156`) and 30-day granted/running reconciliations
/// (`PR-139`, `PR-148`). Wakes any connected device whose active slot was freed by expiry or loss.
///
/// # Errors
///
/// A database error from `app.x_due_job_expiry`. Individual per-job errors are logged, counted in
/// [`ExpirySweepReport::errors`], and skipped so one failing tenant or row never halts the sweep.
pub(crate) async fn run_expiry_sweep_once(state: &Shared) -> Result<ExpirySweepReport, ownrmm_db::Error> {
    run_expiry_sweep_once_mode(state, false).await
}

/// Runs one expiry sweep pass in either startup mode (`app.x_due_job_expiry_startup`, reclaiming stale
/// predecessor leases under the active fence) or periodic mode (`app.x_due_job_expiry`).
async fn run_expiry_sweep_once_mode(state: &Shared, startup: bool) -> Result<ExpirySweepReport, ownrmm_db::Error> {
    let mut report = ExpirySweepReport::default();
    let batch_cap = usize::try_from(EXPIRY_SWEEP_BATCH_LIMIT).unwrap_or(500);
    let mut failed_ids = HashSet::new();
    for batch_idx in 0..MAX_EXPIRY_BATCHES_PER_PASS {
        let due = if startup {
            cross_tenant::due_job_expiry_startup(&state.db, EXPIRY_SWEEP_BATCH_LIMIT).await?
        } else {
            cross_tenant::due_job_expiry(&state.db, EXPIRY_SWEEP_BATCH_LIMIT).await?
        };
        let batch_len = due.len();
        let mut attempted_new = false;
        for claimed in &due {
            if startup && failed_ids.contains(&claimed.id) {
                continue;
            }
            attempted_new = true;
            let Ok(scope) = TenantScope::for_claimed(claimed) else {
                report.errors = report.errors.saturating_add(1);
                if startup {
                    let _ = failed_ids.insert(claimed.id.clone());
                }
                continue;
            };
            let Ok(mut tx) = scope.begin(&state.db).await else {
                report.errors = report.errors.saturating_add(1);
                if startup {
                    let _ = failed_ids.insert(claimed.id.clone());
                }
                continue;
            };
            match tx.lock_tenant(Hold::Shared).await {
                Ok(Some(false)) => {}
                Ok(Some(true) | None) => {
                    let _ = tx.rollback().await;
                    continue;
                }
                Err(error) => {
                    let _ = tx.rollback().await;
                    report.errors = report.errors.saturating_add(1);
                    if startup {
                        let _ = failed_ids.insert(claimed.id.clone());
                    }
                    state
                        .log
                        .warn("job_expiry_reconcile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    continue;
                }
            }
            // Read pre-transition device and state before reconciling so we only wake devices whose
            // active slot (`sent`/`acknowledged`/`granted`/`running`) was actually freed.
            let pre = tx.job(&claimed.id).await.ok().flatten();
            let now_ms = state.wall.now_ms();
            let outcome = match tx.reconcile_due_job(&claimed.id, now_ms).await {
                Ok(outcome) => outcome,
                Err(error) => {
                    let _ = tx.rollback().await;
                    report.errors = report.errors.saturating_add(1);
                    if startup {
                        let _ = failed_ids.insert(claimed.id.clone());
                    }
                    state
                        .log
                        .warn("job_expiry_reconcile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    continue;
                }
            };
            match outcome {
                JobSweepOutcome::NotDue => {
                    let _ = tx.rollback().await;
                }
                JobSweepOutcome::Expired | JobSweepOutcome::LostAfterThirtyDays => match tx.commit().await {
                    Ok(()) => {
                        if outcome == JobSweepOutcome::Expired {
                            report.expired = report.expired.saturating_add(1);
                        } else {
                            report.lost = report.lost.saturating_add(1);
                        }
                        state.output_hub.notify_job_ended(scope.tenant(), &claimed.id);
                        if let Some(job) = pre
                            && matches!(
                                job.state,
                                JobState::Sent | JobState::Acknowledged | JobState::Granted | JobState::Running
                            )
                        {
                            // PR-76, PR-145: wake only if not backed off (`busy` clears on `job.result` or 5m).
                            let _ = state.channels.wake_device(&job.device);
                        }
                    }
                    Err(error) => {
                        report.errors = report.errors.saturating_add(1);
                        if startup {
                            let _ = failed_ids.insert(claimed.id.clone());
                        }
                        state.log.warn(
                            "job_expiry_commit_failed",
                            &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                        );
                        emergency_erase_job_secret(state, &scope, &claimed.id).await;
                    }
                },
            }
        }
        if batch_len < batch_cap {
            break;
        }
        if startup && !attempted_new {
            report.truncated = true;
            break;
        }
        if batch_idx + 1 == MAX_EXPIRY_BATCHES_PER_PASS {
            report.truncated = true;
        }
    }
    Ok(report)
}

/// Runs one per-tenant reconcile pass (`PR-145`): executes **one** read-only statement per tenant that has
/// connected, dispatch-eligible devices, and wakes every device that has queued work and a free slot.
pub(crate) async fn reconcile_once(state: &Arc<Shared>) -> ReconcileReport {
    let mut report = ReconcileReport::default();
    if state.scheduler.is_quarantined() {
        return report;
    }
    if !wait_for_startup_expiry(state, state.bounds.health_timeout).await {
        return report;
    }
    let tenants = state.channels.connected_tenants_for_reconcile(Instant::now());
    for (scope, device_ids) in tenants {
        let Ok(mut tx) = scope.begin_read(&state.db).await else {
            state.log.warn("job_reconcile_db_error", &[("stage", Logged::Text("begin_read"))]);
            continue;
        };
        report.tenants_queried = report.tenants_queried.saturating_add(1);
        let due = tx.devices_with_eligible_queued_jobs(&device_ids, state.wall.now_ms()).await;
        let _ = tx.rollback().await;
        match due {
            Ok(devices) => {
                for device_id in devices {
                    if state.channels.wake_device(&device_id) {
                        report.devices_woken = report.devices_woken.saturating_add(1);
                    }
                }
            }
            Err(error) => {
                state.log.warn("job_reconcile_db_error", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            }
        }
    }
    state.scheduler.reconcile_count.fetch_add(1, Ordering::Release);
    report
}

/// Records deduplicated `job_secret_unreadable` alerts (`PR-148`), one transaction per unreadable job so
/// `Place::Alert` key ordering holds.
pub(crate) async fn record_unreadable_alerts(state: &Shared, scope: &TenantScope, device_id: &Id, job_ids: &[Id]) {
    if scope.is_read_only() {
        return;
    }
    for job_id in job_ids {
        if state.scheduler.is_unreadable_alerted(job_id) {
            continue;
        }
        let Ok(alert_id) = new_id() else {
            continue;
        };
        let Ok(mut tx) = scope.begin(&state.db).await else {
            continue;
        };
        if !matches!(tx.lock_tenant(Hold::Shared).await, Ok(Some(false))) {
            let _ = tx.rollback().await;
            continue;
        }
        if let Ok(opened) = tx.record_unreadable_secret_alert(&alert_id, device_id, job_id, state.wall.now_ms()).await {
            if tx.commit().await.is_ok() {
                state.scheduler.mark_unreadable_alerted(job_id);
                // AL-29.2: a new alert does not wait for the delivery sweep.
                if opened {
                    state.delivery.request_fanout();
                }
            }
        } else {
            let _ = tx.rollback().await;
        }
    }
}

/// How long a new epoch may take on the fence's connection.
const EPOCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs the server's single dedicated PostgreSQL `LISTEN` + active-fence connection outside the pool
/// (`MT-23`, `PR-145`, `TM-56`).
///
/// Wakes each notified device in memory without blocking. Whenever the connection establishes or
/// re-establishes after a drop, requests an immediate per-tenant reconcile so no notification lost while
/// disconnected can strand a job.
///
/// On shutdown (`stop` becomes `true`), returns the held [`JobWakeListener`] WITHOUT closing it so
/// [`crate::serve::Running::stop`] can drain presence flushes, sync the TM-53 watermark, close the DB pool,
/// and release the active-server fence lock LAST.
pub async fn run_listener(
    state: AppState,
    database_url: Secret,
    mut initial_listener: Option<JobWakeListener>,
    mut stop: watch::Receiver<bool>,
) -> Option<JobWakeListener> {
    let shared = &state.0;
    let mut backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.job_listen_reconnect_max.max(backoff);
    let mut is_first = initial_listener.is_some();

    while !*stop.borrow() {
        let mut listener = if let Some(existing) = initial_listener.take() {
            backoff = shared.bounds.job_listen_reconnect_initial;
            let count = shared.scheduler.listener_connects.fetch_add(1, Ordering::Release) + 1;
            shared.log.info("job_listener_connected", &[("connects", Logged::Number(count))]);
            shared.scheduler.request_reconcile();
            existing
        } else {
            #[cfg(test)]
            {
                let mut pause_rx = shared.scheduler.pause_listener.subscribe();
                while *pause_rx.borrow() {
                    tokio::select! {
                        biased;
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                return None;
                            }
                        }
                        changed = pause_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                    }
                }
            }

            let connected = tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return None;
                    }
                    continue;
                }
                res = JobWakeListener::try_connect_fenced(database_url.expose()) => res,
            };

            match connected {
                Ok(FenceAttempt::Acquired(listener)) => {
                    let count = shared.scheduler.listener_connects.fetch_add(1, Ordering::Release) + 1;
                    shared.log.info("job_listener_connected", &[("connects", Logged::Number(count))]);
                    shared.scheduler.request_reconcile();
                    listener
                }
                Ok(FenceAttempt::Busy) => {
                    shared.log.warn("active_fence_lost", &[]);
                    let sleep = tokio::time::sleep(backoff);
                    tokio::pin!(sleep);
                    tokio::select! {
                        biased;
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                return None;
                            }
                        }
                        () = &mut sleep => {}
                    }
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                    continue;
                }
                Err(error) => {
                    shared
                        .log
                        .warn("job_listener_connect_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    let sleep = tokio::time::sleep(backoff);
                    tokio::pin!(sleep);
                    tokio::select! {
                        biased;
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                return None;
                            }
                        }
                        () = &mut sleep => {}
                    }
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                    continue;
                }
            }
        };

        // MT-241: a new epoch each time that the fence was taken, before anything else is done with it. The first one may have
        // been taken at the start.
        let epoch = match shared.presence.epoch().filter(|_| is_first) {
            Some(epoch) => Some(epoch),
            None => tokio::select! {
                biased;
                // The connection that has the fence is closed last, also when the stop comes now.
                _ = stop.wait_for(|stops| *stops) => return Some(listener),
                epoch = take_epoch(shared, &mut listener) => epoch,
            },
        };
        is_first = false;
        // Without an epoch the connection is given up at once.
        if let Some(epoch) = epoch {
            backoff = shared.bounds.job_listen_reconnect_initial;
            shared.terminals.fence_is_held(epoch);
            loop {
                let next = tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            // Return the fenced connection so `Running::stop` releases the active fence LAST,
                            // after presence flush, watermark sync, and pool close have all completed.
                            return Some(listener);
                        }
                        continue;
                    }
                    ev = listener.next() => ev,
                };
                match next {
                    Ok(WakeEvent::Device(device_id)) => {
                        let _ = shared.channels.wake_device(&device_id);
                    }
                    Ok(WakeEvent::Disconnected) => {
                        shared.log.warn("job_listener_disconnected", &[("kind", Logged::Text("Io"))]);
                        break;
                    }
                    Err(error) => {
                        shared.log.warn(
                            "job_listener_disconnected",
                            &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                        );
                        break;
                    }
                }
            }
        }

        shared.terminals.fence_is_lost();
        shared.presence.end_epoch();
        listener.close().await;

        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return None;
                }
            }
            () = &mut sleep => {}
        }
        backoff = backoff.saturating_mul(2).min(max_backoff);
    }
    initial_listener
}

/// Takes the epoch on the connection that has just got the fence. `None` when it could not: the connection is given up then.
async fn take_epoch(shared: &Shared, listener: &mut JobWakeListener) -> Option<u64> {
    let taken = tokio::time::timeout(EPOCH_TIMEOUT, listener.take_presence_epoch()).await;
    let kind = match taken {
        Ok(Ok(epoch)) => {
            shared.presence.begin_epoch(epoch);
            shared.log.info("presence_epoch", &[("epoch", Logged::Number(epoch))]);
            return Some(epoch);
        }
        Ok(Err(error)) => format!("{:?}", error.kind()),
        Err(_) => "Timeout".to_owned(),
    };
    shared.log.warn("presence_epoch_deferred", &[("kind", Logged::Text(&kind))]);
    None
}

/// Runs the periodic 30-second per-tenant reconcile (`PR-145`) and periodic expiry sweep (`PR-84`, `PR-144`,
/// `PR-157`), plus immediate reconciles requested when the `LISTEN` connection establishes or reconnects.
pub async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let reconcile_interval = shared.bounds.job_reconcile_interval;
    let expiry_interval = shared.bounds.job_expiry_sweep_interval;
    let mut next_reconcile = Instant::now() + reconcile_interval;
    let mut next_expiry = Instant::now() + expiry_interval;

    while !*stop.borrow() {
        let reconcile_sleep = tokio::time::sleep_until(next_reconcile);
        let expiry_sleep = tokio::time::sleep_until(next_expiry);
        tokio::pin!(reconcile_sleep);
        tokio::pin!(expiry_sleep);

        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            () = shared.scheduler.reconcile_notify.notified() => {
                tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                    }
                    _ = reconcile_once(shared) => {}
                }
                next_reconcile = Instant::now() + reconcile_interval;
            }
            () = &mut reconcile_sleep => {
                tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                    }
                    _ = reconcile_once(shared) => {}
                }
                next_reconcile = Instant::now() + reconcile_interval;
            }
            () = &mut expiry_sleep => {
                tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                    }
                    res = run_expiry_sweep_once(shared) => {
                        if let Ok(report) = res
                            && !shared.scheduler.is_startup_expiry_done()
                            && report.completed_cleanly()
                            && matches!(cross_tenant::has_due_job_expiry(&shared.db).await, Ok(false))
                        {
                            shared.scheduler.mark_startup_expiry_done();
                        }
                    }
                }
                next_expiry = Instant::now() + expiry_interval;
            }
        }
    }
}
