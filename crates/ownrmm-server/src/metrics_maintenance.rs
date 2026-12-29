//! Metric partition lifecycle and hourly rollup worker (`P2.6a`; `docs/spec/multi-tenancy.md`,
//! `MT-23`, `MT-84`, `MT-124`, `MT-125`, `MT-126`; `Q-12`, `Q-41`).
//!
//! One sequential background task (`ServerMode::Active` only; never started in `ServerMode::Candidate`)
//! uses at most one pool connection at a time (`MT-23`, `Q-15`):
//! - At startup (bounded by `Bounds::health_timeout` before serving listeners when the database is up,
//!   retried with bounded backoff inside the background task when deferred) and every
//!   `Bounds::partition_roll_interval` (24 hours), runs a full maintenance pass:
//!   1. `cross_tenant::roll_partitions(&db)` — creates upcoming/current partitions plus any missing
//!      non-expired `metric_rollups_YYYYMM` partition needed by dirty hours, while deferring drops of
//!      expiring `metric_samples` partitions that still hold unrolled data.
//!   2. Drains `cross_tenant::rollup_metrics(&db, bounds.metric_rollup_hours_per_call)` in bounded
//!      batches oldest-first until clean or capped.
//!   3. Re-calls `cross_tenant::roll_partitions(&db)` when any hours were rolled up or any missing
//!      target partition was observed, immediately dropping deferred expiring `metric_samples`
//!      partitions now that their rollups have committed.
//! - Every `Bounds::metric_rollup_interval` (15 minutes), drains due completed hourly rollups
//!   (escalating to a full pass if a missing target rollup partition is encountered).
//! - After the first successful partition roll and every 15 minutes, deletes expired script output
//!   in the retained months, one bounded batch at a time (MT-111, MT-126.7).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ownrmm_db::cross_tenant;
use ownrmm_proto::metrics::METRIC_ROLLUP_HOURS_MAX;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::entropy::{Clock, Wall};
use crate::log::Value as Logged;
use crate::state::{AppState, Shared};

/// Summary of one maintenance pass (`MT-126.2`, `MT-126.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MaintenancePassReport {
    /// Partitions created or dropped by the initial `app.x_roll_partitions()` call.
    pub partitions_changed: u32,
    /// Completed UTC hours rolled up across all batches in this pass.
    pub hours_rolled: u32,
    /// Metric rollup rows inserted or updated across all batches in this pass.
    pub rows_upserted: u32,
    /// Dirty completed hours skipped because their target `app.metric_rollups_YYYYMM` partition was missing.
    pub skipped_missing_partition: u32,
    /// Partitions created or dropped by the post-rollup `app.x_roll_partitions()` call.
    pub deferred_drop_changed: u32,
    /// `true` when the pass hit `Bounds::metric_rollup_max_batches_per_pass` cleanly with more hours due.
    pub truncated: bool,
    /// `true` when shutdown was signaled before the pass completed.
    pub stopped: bool,
}

/// Process-wide coordinator for metric partition rolling and hourly rollups (`MT-126`, `MT-316`).
pub struct MetricsMaintenance {
    initial_roll_done: AtomicBool,
    daily_passes_completed: AtomicU64,
    rollup_passes_completed: AtomicU64,
    /// Monotonic ms of the most recent successful `app.x_roll_partitions()` call (`0` = process start).
    last_partition_roll_mono_ms: AtomicU64,
    /// Wall Unix epoch seconds of the most recent successful `app.x_roll_partitions()` call (`0` = never).
    last_partition_roll_wall_s: AtomicU64,
    /// Cumulative failed partition-roll / daily maintenance attempts since process start.
    partition_roll_failures: AtomicU64,
    /// Wall Unix epoch seconds of the most recent successful `app.x_purge_stale_auth_data` call (`0` = never).
    last_stale_auth_purge_wall_s: AtomicU64,
    /// Cumulative failed `app.x_purge_stale_auth_data` attempts since process start.
    stale_auth_purge_failures: AtomicU64,
}

impl fmt::Debug for MetricsMaintenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricsMaintenance")
            .field("initial_roll_done", &self.initial_roll_done.load(Ordering::Acquire))
            .field("daily_passes_completed", &self.daily_passes_completed.load(Ordering::Acquire))
            .field("rollup_passes_completed", &self.rollup_passes_completed.load(Ordering::Acquire))
            .field("last_partition_roll_wall_s", &self.last_partition_roll_wall_s.load(Ordering::Acquire))
            .field("partition_roll_failures", &self.partition_roll_failures.load(Ordering::Acquire))
            .field("last_stale_auth_purge_wall_s", &self.last_stale_auth_purge_wall_s.load(Ordering::Acquire))
            .field("stale_auth_purge_failures", &self.stale_auth_purge_failures.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl MetricsMaintenance {
    /// Creates initial maintenance coordinator state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            initial_roll_done: AtomicBool::new(false),
            daily_passes_completed: AtomicU64::new(0),
            rollup_passes_completed: AtomicU64::new(0),
            last_partition_roll_mono_ms: AtomicU64::new(0),
            last_partition_roll_wall_s: AtomicU64::new(0),
            partition_roll_failures: AtomicU64::new(0),
            last_stale_auth_purge_wall_s: AtomicU64::new(0),
            stale_auth_purge_failures: AtomicU64::new(0),
        })
    }

    /// Whether `app.x_roll_partitions()` has succeeded at least once since process start.
    #[must_use]
    pub fn is_initial_roll_done(&self) -> bool {
        self.initial_roll_done.load(Ordering::Acquire)
    }

    /// Marks a successful `app.x_roll_partitions()` pass on both monotonic and wall clocks (`MT-316`).
    pub(crate) fn record_partition_roll_success(&self, clock: &Clock, wall: &Wall) {
        self.last_partition_roll_mono_ms.store(clock.monotonic_ms(), Ordering::Release);
        self.last_partition_roll_wall_s.store(wall.now_ms() / 1_000, Ordering::Release);
        self.initial_roll_done.store(true, Ordering::Release);
    }

    /// Increments the failed partition-roll attempt counter (`MT-316`).
    pub(crate) fn record_partition_roll_failure(&self) {
        self.partition_roll_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Marks a successful `app.x_purge_stale_auth_data` pass (`MT-316`).
    pub(crate) fn record_stale_auth_purge_success(&self, wall: &Wall) {
        self.last_stale_auth_purge_wall_s.store(wall.now_ms() / 1_000, Ordering::Release);
    }

    /// Increments the failed `app.x_purge_stale_auth_data` attempt counter (`MT-316`).
    pub(crate) fn record_stale_auth_purge_failure(&self) {
        self.stale_auth_purge_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Unix epoch seconds of the last successful `app.x_roll_partitions()` call (`0` if none yet).
    #[must_use]
    pub fn partition_roll_last_success_timestamp_seconds(&self) -> u64 {
        self.last_partition_roll_wall_s.load(Ordering::Acquire)
    }

    /// Monotonic age in seconds since the last successful partition roll (or since server start when none
    /// has succeeded yet; `MT-316`).
    #[must_use]
    pub fn partition_roll_age_seconds(&self, clock: &Clock) -> f64 {
        let last_mono = self.last_partition_roll_mono_ms.load(Ordering::Acquire);
        let elapsed_ms = clock.monotonic_ms().saturating_sub(last_mono);
        #[expect(clippy::cast_precision_loss, reason = "monotonic uptime ms fits well within f64 mantissa")]
        let seconds = elapsed_ms as f64 / 1_000.0;
        seconds
    }

    /// Cumulative failed partition-roll attempts since process start (`MT-316`).
    #[must_use]
    pub fn partition_roll_failures_total(&self) -> u64 {
        self.partition_roll_failures.load(Ordering::Relaxed)
    }

    /// Unix epoch seconds of the last successful `app.x_purge_stale_auth_data` call (`0` if none yet).
    #[must_use]
    pub fn stale_auth_purge_last_success_timestamp_seconds(&self) -> u64 {
        self.last_stale_auth_purge_wall_s.load(Ordering::Acquire)
    }

    /// Cumulative failed `app.x_purge_stale_auth_data` attempts since process start (`MT-316`).
    #[must_use]
    pub fn stale_auth_purge_failures_total(&self) -> u64 {
        self.stale_auth_purge_failures.load(Ordering::Relaxed)
    }

    /// Number of completed full (startup/daily) maintenance passes since process start.
    #[must_use]
    pub fn daily_passes_completed(&self) -> u64 {
        self.daily_passes_completed.load(Ordering::Acquire)
    }

    /// Number of completed rollup passes since process start.
    #[must_use]
    pub fn rollup_passes_completed(&self) -> u64 {
        self.rollup_passes_completed.load(Ordering::Acquire)
    }
}

/// Runs the pre-listener active-startup `app.x_roll_partitions()` call (`MT-126.2`, `MT-316`).
///
/// # Errors
///
/// A database error from `app.x_roll_partitions()`.
pub(crate) async fn run_startup_roll(state: &Shared) -> Result<u32, ownrmm_db::Error> {
    let changed = cross_tenant::roll_partitions(&state.db).await?;
    state.metrics_maintenance.record_partition_roll_success(&state.clock, &state.wall);
    Ok(changed)
}

/// Erases what no trust change needs any more (`MT-173`, item 1), up to 5,000 in a pass.
///
/// A failure is logged and ends nothing else: the next pass tries again.
async fn erase_trust_changes(state: &Shared) {
    for _ in 0..10 {
        match cross_tenant::erase_trust_changes(&state.db).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let kind = format!("{:?}", error.kind());
                state.log.warn("trust_changes_sweep_failed", &[("kind", Logged::Text(&kind))]);
                break;
            }
        }
    }
}

/// Drops the withdrawals that are of no more use (`MT-176`, item 4), as [`erase_trust_changes`] does.
async fn drop_signature_withdrawals(state: &Shared) {
    for _ in 0..10 {
        match cross_tenant::drop_signature_withdrawals(&state.db).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let kind = format!("{:?}", error.kind());
                state.log.warn("signature_withdrawals_sweep_failed", &[("kind", Logged::Text(&kind))]);
                break;
            }
        }
    }
}

async fn drain_rollup_batches(
    state: &Shared,
    stop: &watch::Receiver<bool>,
) -> Result<(u32, u32, u32, bool, bool), ownrmm_db::Error> {
    let hours_per_call = state.bounds.metric_rollup_hours_per_call.clamp(1, METRIC_ROLLUP_HOURS_MAX);
    let max_batches = state.bounds.metric_rollup_max_batches_per_pass.max(1);
    // Every 15 minutes, beside the rollups.
    erase_trust_changes(state).await;
    drop_signature_withdrawals(state).await;
    let mut total_hours = 0u32;
    let mut total_rows = 0u32;
    let mut total_missing = 0u32;

    for batch_idx in 0..max_batches {
        if *stop.borrow() {
            return Ok((total_hours, total_rows, total_missing, false, true));
        }
        let rep = cross_tenant::rollup_metrics(&state.db, hours_per_call).await?;
        total_hours = total_hours.saturating_add(rep.hours_rolled);
        total_rows = total_rows.saturating_add(rep.rows_upserted);
        total_missing = total_missing.saturating_add(rep.skipped_missing_partition);

        // Break immediately when drained or blocked by missing target partitions (MT-126.2).
        if rep.hours_rolled < hours_per_call || rep.skipped_missing_partition > 0 {
            return Ok((total_hours, total_rows, total_missing, false, false));
        }
        if batch_idx + 1 == max_batches {
            return Ok((total_hours, total_rows, total_missing, true, false));
        }
    }
    Ok((total_hours, total_rows, total_missing, false, false))
}

/// Executes one full maintenance pass: `roll_partitions` -> bounded `rollup_metrics` -> post-rollup
/// `roll_partitions` when rollups ran or missing partitions were observed (`MT-126.2`).
///
/// # Errors
///
/// A database error from `roll_partitions` or `rollup_metrics`.
pub(crate) async fn run_full_maintenance_pass(
    state: &Shared,
    stop: &watch::Receiver<bool>,
) -> Result<MaintenancePassReport, ownrmm_db::Error> {
    if *stop.borrow() {
        return Ok(MaintenancePassReport { stopped: true, ..MaintenancePassReport::default() });
    }

    let partitions_changed = cross_tenant::roll_partitions(&state.db).await?;
    state.metrics_maintenance.record_partition_roll_success(&state.clock, &state.wall);

    let (hours_rolled, rows_upserted, skipped_missing_partition, truncated, stopped) =
        drain_rollup_batches(state, stop).await?;

    let mut deferred_drop_changed = 0u32;
    if !stopped && (hours_rolled > 0 || skipped_missing_partition > 0) {
        deferred_drop_changed = cross_tenant::roll_partitions(&state.db).await?;
        state.metrics_maintenance.record_partition_roll_success(&state.clock, &state.wall);
    }

    if !stopped {
        state.metrics_maintenance.daily_passes_completed.fetch_add(1, Ordering::AcqRel);
        state.metrics_maintenance.rollup_passes_completed.fetch_add(1, Ordering::AcqRel);
    }

    if partitions_changed > 0 || deferred_drop_changed > 0 || hours_rolled > 0 || skipped_missing_partition > 0 {
        state.log.info(
            "metrics_maintenance_pass",
            &[
                ("partitions_changed", Logged::Number(u64::from(partitions_changed + deferred_drop_changed))),
                ("hours_rolled", Logged::Number(u64::from(hours_rolled))),
                ("rows_upserted", Logged::Number(u64::from(rows_upserted))),
                ("skipped_missing_partition", Logged::Number(u64::from(skipped_missing_partition))),
            ],
        );
    }

    Ok(MaintenancePassReport {
        partitions_changed,
        hours_rolled,
        rows_upserted,
        skipped_missing_partition,
        deferred_drop_changed,
        truncated,
        stopped,
    })
}

/// Executes one periodic rollup pass, escalating to a full pass if any target rollup partition is missing
/// (`MT-126.3`).
///
/// # Errors
///
/// A database error from `rollup_metrics` or escalated `roll_partitions`.
pub(crate) async fn run_rollup_only_pass(
    state: &Shared,
    stop: &watch::Receiver<bool>,
) -> Result<MaintenancePassReport, ownrmm_db::Error> {
    if *stop.borrow() {
        return Ok(MaintenancePassReport { stopped: true, ..MaintenancePassReport::default() });
    }

    let (hours_rolled, rows_upserted, skipped_missing_partition, truncated, stopped) =
        drain_rollup_batches(state, stop).await?;
    if !stopped && skipped_missing_partition > 0 {
        return run_full_maintenance_pass(state, stop).await;
    }

    if !stopped {
        state.metrics_maintenance.rollup_passes_completed.fetch_add(1, Ordering::AcqRel);
    }

    if hours_rolled > 0 {
        state.log.info(
            "metrics_rollup_pass",
            &[
                ("hours_rolled", Logged::Number(u64::from(hours_rolled))),
                ("rows_upserted", Logged::Number(u64::from(rows_upserted))),
            ],
        );
    }

    Ok(MaintenancePassReport {
        partitions_changed: 0,
        hours_rolled,
        rows_upserted,
        skipped_missing_partition,
        deferred_drop_changed: 0,
        truncated,
        stopped,
    })
}

/// Runs the active server's sequential metric partition and rollup loop until `stop` becomes `true`
/// (`MT-126.1` to `MT-126.3`).
pub(crate) async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let initial_backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.metric_rollup_interval.max(initial_backoff);
    let mut backoff = initial_backoff;

    // Startup full maintenance pass (retries with bounded backoff if DB was unavailable at startup).
    let mut next_daily = Instant::now();
    let mut next_rollup = Instant::now();
    let mut next_purge = Instant::now();
    // Schedule the first stale-auth purge one interval after startup (`MT-314`) so rolling-upgrade cutover
    // does not add write/lock work during initial partition roll and fake-clock tests stay deterministic.
    let mut next_stale_auth_purge = Instant::now() + shared.bounds.stale_auth_purge_interval;
    let mut next_patch_purge = Instant::now();
    let mut pending_post_catchup_drop = false;

    loop {
        if *stop.borrow() {
            return;
        }

        let now = Instant::now();
        let due_daily = now >= next_daily;
        let due_rollup = now >= next_rollup;

        if due_daily || due_rollup {
            let stop_for_pass = stop.clone();
            let result = tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                    continue;
                }
                res = async {
                    if due_daily {
                        run_full_maintenance_pass(shared, &stop_for_pass).await
                    } else {
                        run_rollup_only_pass(shared, &stop_for_pass).await
                    }
                } => res,
            };

            match result {
                Ok(report) => {
                    if report.stopped || *stop.borrow() {
                        return;
                    }
                    backoff = initial_backoff;
                    let after = Instant::now();
                    if due_daily {
                        next_daily = after + shared.bounds.partition_roll_interval;
                    }
                    next_rollup = after + shared.bounds.metric_rollup_interval;

                    // Continue draining cleanly if a catch-up pass hit the batch cap with real progress
                    // and no missing-partition stall (MT-126.2). Remember to re-run roll_partitions
                    // once a truncated daily catch-up finishes so deferred expiring drops complete at once.
                    if report.truncated && report.hours_rolled > 0 && report.skipped_missing_partition == 0 {
                        if due_daily {
                            pending_post_catchup_drop = true;
                        }
                        tokio::task::yield_now().await;
                        next_rollup = Instant::now();
                    } else if pending_post_catchup_drop && report.skipped_missing_partition == 0 {
                        pending_post_catchup_drop = false;
                        let drop_res = tokio::select! {
                            biased;
                            changed = stop.changed() => {
                                if changed.is_err() || *stop.borrow() {
                                    return;
                                }
                                continue;
                            }
                            res = cross_tenant::roll_partitions(&shared.db) => res,
                        };
                        match drop_res {
                            Ok(_) => {
                                shared.metrics_maintenance.record_partition_roll_success(&shared.clock, &shared.wall);
                            }
                            Err(error) => {
                                shared.metrics_maintenance.record_partition_roll_failure();
                                shared.log.warn(
                                    "metrics_maintenance_failed",
                                    &[
                                        ("kind", Logged::Text(&format!("{:?}", error.kind()))),
                                        ("daily", Logged::Text("true")),
                                    ],
                                );
                                next_daily = Instant::now() + backoff;
                                backoff = backoff.saturating_mul(2).min(max_backoff);
                            }
                        }
                    }
                }
                Err(error) => {
                    if due_daily {
                        shared.metrics_maintenance.record_partition_roll_failure();
                    }
                    shared.log.warn(
                        "metrics_maintenance_failed",
                        &[
                            ("kind", Logged::Text(&format!("{:?}", error.kind()))),
                            ("daily", Logged::Text(if due_daily { "true" } else { "false" })),
                        ],
                    );
                    let retry_at = Instant::now() + backoff;
                    if due_daily {
                        // Retry failed daily roll after bounded backoff (<= metric_rollup_interval) rather
                        // than waiting another 24 hours (MT-126.2).
                        next_daily = retry_at;
                    } else {
                        next_rollup = retry_at;
                    }
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                }
            }
        }

        let mut next_tick = next_daily.min(next_rollup);
        let mut yield_for_backlog = false;
        if shared.metrics_maintenance.is_initial_roll_done() {
            // MT-111: give every backlog a turn without starving others.
            if Instant::now() >= next_purge {
                let result = tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                        continue;
                    }
                    res = cross_tenant::purge_expired_job_output(&shared.db, cross_tenant::OUTPUT_PURGE_BATCH) => res,
                };
                match result {
                    Ok(n) if n == u64::from(cross_tenant::OUTPUT_PURGE_BATCH) => {
                        yield_for_backlog = true;
                    }
                    Ok(_) => {
                        next_purge = Instant::now() + shared.bounds.metric_rollup_interval;
                    }
                    Err(error) => {
                        let kind = format!("{:?}", error.kind());
                        shared.log.warn("job_output_purge_failed", &[("kind", Logged::Text(&kind))]);
                        next_purge = Instant::now() + shared.bounds.metric_rollup_interval;
                    }
                }
            }
            next_tick = next_tick.min(next_purge);

            // MT-313 / MT-314: bounded stale auth data purge (ceremonies > 24h, sessions/sa_view_uses/setup tokens > 30d).
            if Instant::now() >= next_stale_auth_purge {
                let effective_batch =
                    shared.bounds.stale_auth_purge_batch.clamp(1, cross_tenant::STALE_AUTH_PURGE_BATCH);
                let result = tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                        continue;
                    }
                    res = cross_tenant::purge_stale_auth_data(&shared.db, effective_batch) => res,
                };
                match result {
                    Ok(report) => {
                        shared.metrics_maintenance.record_stale_auth_purge_success(&shared.wall);
                        if report.total_deleted() > 0 {
                            shared.log.info(
                                "stale_auth_purge_pass",
                                &[
                                    ("ceremonies_deleted", Logged::Number(report.ceremonies_deleted)),
                                    ("sa_view_uses_deleted", Logged::Number(report.sa_view_uses_deleted)),
                                    ("sessions_deleted", Logged::Number(report.sessions_deleted)),
                                    ("setup_tokens_deleted", Logged::Number(report.setup_tokens_deleted)),
                                ],
                            );
                        }
                        if report.primary_deleted() >= u64::from(effective_batch)
                            || report.sa_view_uses_deleted >= u64::from(cross_tenant::STALE_AUTH_CHILD_LIMIT)
                        {
                            yield_for_backlog = true;
                        } else {
                            next_stale_auth_purge = Instant::now() + shared.bounds.stale_auth_purge_interval;
                        }
                    }
                    Err(error) => {
                        shared.metrics_maintenance.record_stale_auth_purge_failure();
                        let kind = format!("{:?}", error.kind());
                        shared.log.warn("stale_auth_purge_failed", &[("kind", Logged::Text(&kind))]);
                        next_stale_auth_purge = Instant::now() + shared.bounds.stale_auth_purge_interval;
                    }
                }
            }
            next_tick = next_tick.min(next_stale_auth_purge);
        }
        // MT-292 / WU-108: 400-day patch evidence retention purge on its own independent timer.
        if Instant::now() >= next_patch_purge {
            let result = tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                    continue;
                }
                res = cross_tenant::purge_expired_patch_evidence(
                    &shared.db,
                    cross_tenant::PATCH_EVIDENCE_PURGE_BATCH,
                ) => res,
            };
            match result {
                Ok(n) if n == u64::from(cross_tenant::PATCH_EVIDENCE_PURGE_BATCH) => {
                    yield_for_backlog = true;
                }
                Ok(_) => {
                    next_patch_purge = Instant::now() + shared.bounds.metric_rollup_interval;
                }
                Err(error) => {
                    let kind = format!("{:?}", error.kind());
                    shared.log.warn("patch_evidence_purge_failed", &[("kind", Logged::Text(&kind))]);
                    next_patch_purge = Instant::now() + shared.bounds.metric_rollup_interval;
                }
            }
        }
        next_tick = next_tick.min(next_patch_purge);
        if yield_for_backlog {
            tokio::task::yield_now().await;
            continue;
        }
        let sleep = tokio::time::sleep_until(next_tick);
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
    }
}
