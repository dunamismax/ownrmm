//! Cross-tenant policy recompilation sweep worker (`P2.5g`; `docs/spec/multi-tenancy.md`,
//! `MT-41`, `MT-55`, `MT-62`, `MT-86`, `MT-93`, `MT-95`, `MT-114`, `MT-115`, `MT-121` to `MT-123`;
//! `docs/spec/protocol.md`, `PR-92` to `PR-96`).
//!
//! One sequential background task drains `app.x_due_recompile(limit)` using at most one database
//! pool connection at a time (`MT-23`, `Q-15`). It wakes immediately after startup built-in
//! synchronization, immediately after any non-no-op `PUT /api/v1/policies/global/{family}` commit
//! via a non-losing coalescing [`Notify`], and periodically every
//! `Bounds::policy_recompile_sweep_interval`.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ownrmm_db::{Hold, RecompileDeviceCheck, SaveCompiledPolicyInput, TenantScope, cross_tenant};
use ownrmm_proto::policy::DEFENDER_FAMILY;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use crate::entropy::new_id;
use crate::log::Value as Logged;
use crate::policy::{PolicyServiceError, compile_from_cascade_with_builtins, limit_detail_from_compile_error};
use crate::state::{AppState, Shared};

/// Test-only hook invoked after one claimed batch finishes inside [`run_recompile_sweep_once`] so tests can
/// pause or stop the sweep deterministically between batches while editing local policies concurrently.
#[cfg(test)]
pub(crate) type RecompileBatchHook = Arc<dyn Fn(RecompileSweepReport) + Send + Sync>;

/// Summary of one [`run_recompile_sweep_once`] pass (`MT-122`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecompileSweepReport {
    /// Total `(tenant_id, device_id)` rows claimed from `app.x_due_recompile`.
    pub claimed: u64,
    /// Devices successfully recompiled and persisted in `app.compiled_policies`.
    pub compiled: u64,
    /// Subset of `compiled` whose `compiled_policies.sha256` changed and whose live channels were woken.
    pub changed: u64,
    /// Claimed devices already at `>= platform_state.{global,builtin}_policy_version` (`MT-41` idempotency).
    pub already_current: u64,
    /// Claimed devices that hit `MT-55`/`PR-92` limits, kept their existing document, and upserted an alert.
    pub limit_overflowed: u64,
    /// Claimed devices skipped because their tenant was archived or the device was revoked/deleted.
    pub skipped_inactive: u64,
    /// Per-device errors (database, invalid stored document, entropy, or unsynced built-in version).
    pub errors: u64,
    /// `true` if `app.platform_state.builtin_policy_version > server.builtins.version` (`MT-121.3`).
    pub builtin_behind: bool,
    /// `true` if shutdown was requested before the pass drained every batch.
    pub stopped: bool,
    /// `true` if the pass stopped at `Bounds::policy_recompile_max_batches_per_pass` with a full last batch.
    pub truncated: bool,
}

/// Process-wide cross-tenant policy recompilation coordinator (`MT-121`, `MT-122`).
pub struct PolicyRecompiler {
    sweep_notify: Notify,
    builtin_synced: AtomicBool,
    sweeps_completed: AtomicU64,
    #[cfg(test)]
    pause_sweep: watch::Sender<bool>,
    #[cfg(test)]
    batch_hook: Mutex<Option<RecompileBatchHook>>,
}

impl fmt::Debug for PolicyRecompiler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyRecompiler")
            .field("builtin_synced", &self.builtin_synced.load(Ordering::Acquire))
            .field("sweeps_completed", &self.sweeps_completed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl PolicyRecompiler {
    /// Creates initial recompiler coordination state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        #[cfg(test)]
        let (pause_sweep, _) = watch::channel(false);
        Arc::new(Self {
            sweep_notify: Notify::new(),
            builtin_synced: AtomicBool::new(false),
            sweeps_completed: AtomicU64::new(0),
            #[cfg(test)]
            pause_sweep,
            #[cfg(test)]
            batch_hook: Mutex::new(None),
        })
    }

    /// Requests an immediate recompile sweep pass (`MT-122.1`). Non-blocking and non-losing: a call arriving
    /// while a pass is in flight stores a permit so the worker immediately runs a follow-up pass.
    pub fn request_sweep(&self) {
        self.sweep_notify.notify_one();
    }

    /// Marks `platform_state.builtin_policy_version` synchronized with `server.builtins.version`.
    pub(crate) fn mark_builtin_synced(&self, synced: bool) {
        self.builtin_synced.store(synced, Ordering::Release);
    }

    /// Whether startup/worker built-in version synchronization has matched `server.builtins.version`.
    #[must_use]
    pub fn is_builtin_synced(&self) -> bool {
        self.builtin_synced.load(Ordering::Acquire)
    }

    /// Number of completed sweep passes since startup.
    #[must_use]
    pub fn sweeps_completed(&self) -> u64 {
        self.sweeps_completed.load(Ordering::Acquire)
    }

    /// Test-only switch to hold the background recompile loop paused between passes.
    #[cfg(test)]
    pub(crate) fn set_paused(&self, paused: bool) {
        let _ = self.pause_sweep.send_replace(paused);
    }

    /// Test-only hook fired after each batch inside [`run_recompile_sweep_once`].
    #[cfg(test)]
    pub(crate) fn set_batch_hook(&self, hook: Option<RecompileBatchHook>) {
        *self.batch_hook.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }
}

/// Monotonically synchronizes `app.platform_state.builtin_policy_version` with `state.builtins.version`
/// (`MT-121.2`). Never downgrades the database row.
///
/// # Errors
///
/// A database error from `app.platform_state`.
pub(crate) async fn sync_builtin_version(state: &Shared) -> Result<u64, ownrmm_db::Error> {
    let stored = cross_tenant::sync_builtin_policy_version(&state.db, state.builtins.version).await?;
    let synced = stored == state.builtins.version;
    state.recompiler.mark_builtin_synced(synced);
    Ok(stored)
}

fn log_builtin_ahead(state: &Shared, db_version: u64) {
    state.log.error(
        "policy_builtin_version_ahead",
        &[("db_version", Logged::Number(db_version)), ("server_version", Logged::Number(state.builtins.version))],
    );
}

enum DeviceStep {
    Compiled { hash_changed: bool },
    AlreadyCurrent,
    LimitOverflowed,
    SkippedInactive,
    BuiltinBehind(u64),
    BuiltinUnsynced,
    Error,
}

async fn recompile_one_device(state: &Shared, claimed: &ownrmm_db::cross_tenant::Claimed) -> DeviceStep {
    let Ok(scope) = TenantScope::for_claimed(claimed) else {
        return DeviceStep::Error;
    };
    let Ok(mut tx) = scope.begin(&state.db).await else {
        state.log.warn("policy_recompile_failed", &[("stage", Logged::Text("begin"))]);
        return DeviceStep::Error;
    };

    // Place 8 (Hold::Shared): serializes against concurrent tenant policy/assignment/tag/placement edits
    // (Hold::Exclusive) and skips archived tenants (MT-7, MT-97, MT-122.3).
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return DeviceStep::SkippedInactive;
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return DeviceStep::Error;
        }
    }

    // Place 11 (FOR NO KEY UPDATE on app.devices): serializes against agent `hello` and lease-expired workers,
    // and checks compiled_policies freshness strictly after holding places 8 and 11 (MT-122.3).
    let check = match tx.lock_device_for_recompile(&claimed.id).await {
        Ok(check) => check,
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return DeviceStep::Error;
        }
    };

    match check {
        RecompileDeviceCheck::RevokedOrMissing => {
            let _ = tx.rollback().await;
            return DeviceStep::SkippedInactive;
        }
        RecompileDeviceCheck::AlreadyCurrent { has_lease, builtin_policy_version, .. } => {
            if builtin_policy_version > state.builtins.version {
                let _ = tx.rollback().await;
                return DeviceStep::BuiltinBehind(builtin_policy_version);
            }
            if has_lease {
                if let Err(error) = tx.clear_device_policy_lease(&claimed.id).await {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    return DeviceStep::Error;
                }
                if let Err(error) = tx.commit().await {
                    state
                        .log
                        .warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    return DeviceStep::Error;
                }
            } else {
                let _ = tx.rollback().await;
            }
            return DeviceStep::AlreadyCurrent;
        }
        RecompileDeviceCheck::Due { builtin_policy_version, .. } => {
            if builtin_policy_version > state.builtins.version {
                let _ = tx.rollback().await;
                return DeviceStep::BuiltinBehind(builtin_policy_version);
            }
            if builtin_policy_version < state.builtins.version {
                let _ = tx.rollback().await;
                return DeviceStep::BuiltinUnsynced;
            }
        }
    }

    let cascade = match tx.load_device_policy_cascade(&claimed.id).await {
        Ok(Some(cascade)) => cascade,
        Ok(None) => {
            let _ = tx.rollback().await;
            return DeviceStep::SkippedInactive;
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return DeviceStep::Error;
        }
    };

    if cascade.global.builtin_policy_version > state.builtins.version {
        let _ = tx.rollback().await;
        return DeviceStep::BuiltinBehind(cascade.global.builtin_policy_version);
    }
    if cascade.global.builtin_policy_version < state.builtins.version {
        let _ = tx.rollback().await;
        return DeviceStep::BuiltinUnsynced;
    }

    let now_ms = state.wall.now_ms();
    match compile_from_cascade_with_builtins(&cascade, scope.tenant(), &state.builtins) {
        Ok(output) => {
            let Ok(row_id) = new_id() else {
                let _ = tx.rollback().await;
                return DeviceStep::Error;
            };
            let saved = match tx
                .save_compiled_policy(&SaveCompiledPolicyInput {
                    row_id,
                    device_id: claimed.id.clone(),
                    sha256: output.compiled.sha256.0,
                    document: &output.compiled.canonical_bytes,
                    unsupported_families: &output.unsupported_families,
                    global_policy_version: output.global_policy_version,
                    builtin_policy_version: output.builtin_policy_version,
                    compiled_ms: now_ms,
                })
                .await
            {
                Ok(saved) => saved,
                Err(error) => {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    return DeviceStep::Error;
                }
            };
            // MT-123.2: resolve an open `policy_compile_limit` alert ONLY when `defender` actually compiled
            // into `families` (never when omitted into `unsupported_families`).
            let defender_compiled = !output.unsupported_families.iter().any(|f| f == DEFENDER_FAMILY);
            if defender_compiled && let Err(error) = tx.resolve_policy_compile_limit_alert(&claimed.id, now_ms).await {
                let _ = tx.rollback().await;
                state.log.warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                return DeviceStep::Error;
            }
            #[cfg(test)]
            let commit_fault = state.policy_commit_fault.lock().unwrap_or_else(PoisonError::into_inner).take();
            #[cfg(test)]
            let commit_err = match commit_fault {
                None => tx.commit().await.err().map(|error| format!("{:?}", error.kind())),
                Some(crate::channel::CommitFault::CommitThenError) => {
                    let _ = tx.commit().await;
                    Some("Unavailable".to_owned())
                }
                Some(crate::channel::CommitFault::RollbackAndError) => {
                    let _ = tx.rollback().await;
                    Some("Unavailable".to_owned())
                }
            };
            #[cfg(not(test))]
            let commit_err = tx.commit().await.err().map(|error| format!("{:?}", error.kind()));
            if let Some(kind) = commit_err {
                // MT-62, MT-115, PR-95, PR-175.3: wake on uncertain commit too; `wake_policy` is a
                // cheap read-only no-op if PostgreSQL actually rolled back, and prevents stranding a
                // connected PC on its old policy when the commit ACK was lost.
                if saved.hash_changed {
                    state.channels.wake_policy(&claimed.id);
                }
                state.log.warn("policy_recompile_failed", &[("kind", Logged::Text(&kind))]);
                return DeviceStep::Error;
            }
            if saved.hash_changed {
                state.channels.wake_policy(&claimed.id);
            }
            DeviceStep::Compiled { hash_changed: saved.hash_changed }
        }
        Err(PolicyServiceError::Compile(ref err))
            if limit_detail_from_compile_error(
                err,
                cascade.global.global_policy_version,
                cascade.global.builtin_policy_version,
            )
            .is_some() =>
        {
            let Some(detail) = limit_detail_from_compile_error(
                err,
                cascade.global.global_policy_version,
                cascade.global.builtin_policy_version,
            ) else {
                let _ = tx.rollback().await;
                return DeviceStep::Error;
            };
            let Ok(alert_id) = new_id() else {
                let _ = tx.rollback().await;
                return DeviceStep::Error;
            };
            // MT-55, MT-123.1: keep any existing compiled_policies row untouched and keep policy_lease_until
            // set so the 5-minute lease prevents tight-loop retries; upsert deduplicated alert in Place::Alert.
            let opened = match tx.record_policy_compile_limit_alert(&alert_id, &claimed.id, &detail, now_ms).await {
                Ok(opened) => opened,
                Err(error) => {
                    let _ = tx.rollback().await;
                    state.log.warn(
                        "policy_recompile_alert_failed",
                        &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                    );
                    return DeviceStep::Error;
                }
            };
            if let Err(error) = tx.commit().await {
                state
                    .log
                    .warn("policy_recompile_alert_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                return DeviceStep::Error;
            }
            // AL-29.2: a new alert does not wait for the delivery sweep.
            if opened {
                state.delivery.request_fanout();
            }
            DeviceStep::LimitOverflowed
        }
        Err(PolicyServiceError::BuiltinVersionMismatch { db_version, .. }) => {
            let _ = tx.rollback().await;
            if db_version > state.builtins.version {
                DeviceStep::BuiltinBehind(db_version)
            } else {
                DeviceStep::BuiltinUnsynced
            }
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.warn("policy_recompile_failed", &[("kind", Logged::Text(&format!("{err:?}")))]);
            DeviceStep::Error
        }
    }
}

/// Runs one bounded cross-tenant recompilation pass over `app.x_due_recompile` (`MT-41`, `MT-86`, `MT-122`).
///
/// # Errors
///
/// A database error from `sync_builtin_policy_version` or `app.x_due_recompile`. Per-device errors are logged,
/// counted in [`RecompileSweepReport::errors`], and skipped so one failing tenant or row never stalls others.
pub(crate) async fn run_recompile_sweep_once(
    state: &Shared,
    stop: &watch::Receiver<bool>,
) -> Result<RecompileSweepReport, ownrmm_db::Error> {
    let mut report = RecompileSweepReport::default();

    if !state.recompiler.is_builtin_synced() {
        let stored = sync_builtin_version(state).await?;
        if stored > state.builtins.version {
            log_builtin_ahead(state, stored);
            report.builtin_behind = true;
            state.recompiler.sweeps_completed.fetch_add(1, Ordering::Release);
            return Ok(report);
        }
    }

    let batch_limit = state.bounds.policy_recompile_batch_limit.clamp(1, 500);
    let batch_cap = usize::try_from(batch_limit).unwrap_or(100);
    let max_batches = state.bounds.policy_recompile_max_batches_per_pass.max(1);

    for batch_idx in 0..max_batches {
        if *stop.borrow() {
            report.stopped = true;
            break;
        }
        let due = cross_tenant::due_recompile(&state.db, batch_limit).await?;
        let batch_len = due.len();
        report.claimed = report.claimed.saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));

        for claimed in &due {
            if *stop.borrow() {
                report.stopped = true;
                break;
            }
            match recompile_one_device(state, claimed).await {
                DeviceStep::Compiled { hash_changed } => {
                    report.compiled = report.compiled.saturating_add(1);
                    if hash_changed {
                        report.changed = report.changed.saturating_add(1);
                    }
                }
                DeviceStep::AlreadyCurrent => {
                    report.already_current = report.already_current.saturating_add(1);
                }
                DeviceStep::LimitOverflowed => {
                    report.limit_overflowed = report.limit_overflowed.saturating_add(1);
                }
                DeviceStep::SkippedInactive => {
                    report.skipped_inactive = report.skipped_inactive.saturating_add(1);
                }
                DeviceStep::BuiltinBehind(db_version) => {
                    state.recompiler.mark_builtin_synced(false);
                    log_builtin_ahead(state, db_version);
                    report.builtin_behind = true;
                    break;
                }
                DeviceStep::BuiltinUnsynced => {
                    state.recompiler.mark_builtin_synced(false);
                    state.recompiler.request_sweep();
                    report.errors = report.errors.saturating_add(1);
                    break;
                }
                DeviceStep::Error => {
                    report.errors = report.errors.saturating_add(1);
                }
            }
        }

        #[cfg(test)]
        {
            let hook = state.recompiler.batch_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(hook) = hook {
                hook(report);
            }
        }

        if report.stopped || report.builtin_behind {
            break;
        }
        if batch_len < batch_cap {
            break;
        }
        if batch_idx + 1 == max_batches {
            report.truncated = true;
        }
    }

    if report.compiled > 0 || report.limit_overflowed > 0 || report.errors > 0 {
        state.log.info(
            "policy_recompile_sweep",
            &[
                ("claimed", Logged::Number(report.claimed)),
                ("compiled", Logged::Number(report.compiled)),
                ("changed", Logged::Number(report.changed)),
                ("already_current", Logged::Number(report.already_current)),
                ("limit_overflowed", Logged::Number(report.limit_overflowed)),
                ("errors", Logged::Number(report.errors)),
            ],
        );
    }

    state.recompiler.sweeps_completed.fetch_add(1, Ordering::Release);
    Ok(report)
}

/// How long the worker waits between passes (`MT-122`, item 7). A pass cannot tell that `SKIP LOCKED` left a device
/// out, so after each request it looks again soon, and then after waits that double up to the periodic one.
#[derive(Debug, Clone, Copy)]
struct Waits {
    first: Duration,
    most: Duration,
    next: Duration,
}

impl Waits {
    fn new(first: Duration, most: Duration) -> Self {
        Self { first, most, next: first }
    }

    /// The series starts again: a pass was asked for.
    fn restart(&mut self) {
        self.next = self.first;
    }

    /// The wait after the pass that has just ended.
    fn take(&mut self) -> Duration {
        let wait = self.next.min(self.most);
        self.next = wait.saturating_mul(2);
        wait
    }
}

/// Runs the server's single sequential cross-tenant policy recompilation loop (`MT-121`, `MT-122`).
pub async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let sweep_interval = shared.bounds.policy_recompile_sweep_interval;
    let mut backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.job_listen_reconnect_max.max(backoff);
    let mut waits = Waits::new(shared.bounds.policy_recompile_first_wait, sweep_interval);
    let mut run_now = true;
    let mut next_sweep = Instant::now() + sweep_interval;

    while !*stop.borrow() {
        #[cfg(test)]
        {
            let mut pause_rx = shared.recompiler.pause_sweep.subscribe();
            while *pause_rx.borrow() {
                tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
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

        if !run_now {
            let sleep = tokio::time::sleep_until(next_sweep);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                    continue;
                }
                () = shared.recompiler.sweep_notify.notified() => waits.restart(),
                () = &mut sleep => {}
            }
        }
        run_now = false;

        if *stop.borrow() {
            return;
        }

        let sweep_stop = stop.clone();
        let sweep = tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            res = run_recompile_sweep_once(shared, &sweep_stop) => res,
        };

        match sweep {
            Ok(report) => {
                backoff = shared.bounds.job_listen_reconnect_initial;
                // MT-122.2: yield and continue immediately ONLY when a pass hit the batch ceiling cleanly
                // AND actually compiled at least one device forward (preventing spin loops on fleet-wide
                // MT-55 overflows or BuiltinVersionBehind).
                if report.truncated
                    && report.errors == 0
                    && !report.builtin_behind
                    && !report.stopped
                    && report.compiled > 0
                {
                    run_now = true;
                    tokio::task::yield_now().await;
                } else {
                    // MT-121.3: a built-in version ahead of this binary's does not pass soon.
                    let wait = if report.builtin_behind { sweep_interval } else { waits.take() };
                    next_sweep = Instant::now() + wait;
                }
            }
            Err(error) => {
                shared
                    .log
                    .warn("policy_recompile_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                let delay = if shared.recompiler.is_builtin_synced() {
                    waits.take()
                } else {
                    let d = backoff;
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                    d
                };
                next_sweep = Instant::now() + delay;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_122_the_waits_double_from_the_first_to_the_periodic_one_and_start_again_at_a_request() {
        let ms = Duration::from_millis;
        let mut waits = Waits::new(ms(250), ms(60_000));
        let taken: Vec<_> = (0..10).map(|_| waits.take().as_millis()).collect();
        assert_eq!(taken, [250, 500, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]);
        waits.restart();
        assert_eq!((waits.take(), waits.take()), (ms(250), ms(500)));
        // An interval below the first wait is never exceeded.
        let mut short = Waits::new(ms(250), ms(50));
        assert_eq!((short.take(), short.take()), (ms(50), ms(50)));
    }
}
