//! Asynchronous bounded metric sample ingester and batched database flusher (`P2.6b`; `PR-59`, `PR-60`,
//! `PR-110`, `MT-23`, `MT-84`, `MT-124`, `TM-56`).
//!
//! Authenticated agent channels convert accepted `heartbeat` frames into bounded [`MetricSampleValues`] and
//! enqueue them in memory in O(1) without ever touching PostgreSQL on the WebSocket path (`PR-61`, `PR-63`).
//! A single sequential background task (`ServerMode::Active` only; never started in `ServerMode::Candidate`)
//! drains queued samples in batches of up to `Bounds::metric_sample_batch_max` (5,000) through
//! [`ownrmm_db::cross_tenant::insert_metric_samples`]:
//!
//! - Device liveness (`PresenceTracker` / `devices.connected`) is completely independent of metric freshness
//!   or persistence: a stalled database or full metric queue never blocks `heartbeat.ack`, disconnects agents,
//!   or marks a live device offline.
//! - Memory is strictly bounded by `Bounds::metric_ingest_queue_max` (default 10,000 samples ≈ 4 minutes at
//!   2,500 devices): on overflow, the oldest sample is evicted so the freshest fleet metrics are retained and
//!   a rate-limited warning (`metric_samples_dropped`) is logged with zero endpoint data.
//! - Unacknowledged batches remain queued for retry on transient database errors; duplicate `(tenant_id,
//!   device_id, sampled_at)` rows are deduplicated idempotently by `app.x_insert_metric_samples`
//!   (`ON CONFLICT DO NOTHING`).

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ownrmm_db::Db;
use ownrmm_db::cross_tenant::{self, MetricSampleInput, MetricSampleInsertReport};
use ownrmm_proto::channel::Heartbeat;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::metrics::{METRIC_SAMPLE_BATCH_MAX, MetricSampleValues};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::time::{Duration, Instant};

use crate::entropy::new_id;
use crate::log::{Log, Value};
use crate::state::AppState;

/// Default bounded in-memory sample queue capacity (4 minutes at 2,500 devices; `Q-104`).
pub const DEFAULT_METRIC_INGEST_QUEUE_MAX: usize = 10_000;

/// Default periodic flush interval for queued metric samples (`Q-104`).
pub const DEFAULT_METRIC_INGEST_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum spacing between `metric_samples_dropped` warning log lines.
const DROP_LOG_MIN_INTERVAL_MS: u64 = 10_000;

/// Summary of one batched metric ingestion flush pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricIngestFlushReport {
    /// Number of `app.x_insert_metric_samples` batches executed.
    pub batches: usize,
    /// Total samples submitted across all batches in this pass.
    pub attempted: usize,
    /// Newly inserted sample rows.
    pub inserted: u32,
    /// Duplicate `(tenant_id, device_id, sampled_at)` rows skipped.
    pub skipped_duplicate: u32,
    /// Samples skipped because the device was revoked/unknown or its tenant was archived (`PR-110`).
    pub skipped_inactive: u32,
    /// Samples skipped because no daily partition was attached for their UTC day.
    pub skipped_out_of_window: u32,
}

impl MetricIngestFlushReport {
    fn accumulate(&mut self, attempted: usize, rep: MetricSampleInsertReport) {
        self.batches += 1;
        self.attempted += attempted;
        self.inserted = self.inserted.saturating_add(rep.inserted);
        self.skipped_duplicate = self.skipped_duplicate.saturating_add(rep.skipped_duplicate);
        self.skipped_inactive = self.skipped_inactive.saturating_add(rep.skipped_inactive);
        self.skipped_out_of_window = self.skipped_out_of_window.saturating_add(rep.skipped_out_of_window);
    }
}

/// Cumulative process-wide ingestion counters (zero endpoint identifiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricIngestStats {
    /// Samples accepted into the in-memory queue since process start.
    pub enqueued: u64,
    /// Oldest samples evicted due to hitting `queue_max` (e.g. during a prolonged DB stall).
    pub dropped_overflow: u64,
    /// Samples durably inserted into `app.metric_samples`.
    pub inserted: u64,
    /// Duplicate samples skipped by `app.x_insert_metric_samples`.
    pub skipped_duplicate: u64,
    /// Inactive-device or archived-tenant samples skipped by `app.x_insert_metric_samples`.
    pub skipped_inactive: u64,
    /// Out-of-window samples skipped by `app.x_insert_metric_samples`.
    pub skipped_out_of_window: u64,
    /// Failed `app.x_insert_metric_samples` flush attempts.
    pub flush_errors: u64,
}

struct QueuedSample {
    seq: u64,
    input: MetricSampleInput,
}

struct QueueState {
    next_seq: u64,
    items: VecDeque<QueuedSample>,
}

/// Process-wide bounded metric sample queue flushed to PostgreSQL in batches (`P2.6b`, `MT-124`).
pub struct MetricIngester {
    queue_max: usize,
    batch_max: usize,
    queue: Mutex<QueueState>,
    wake: Notify,
    flush_gate: AsyncMutex<()>,
    enqueued_total: AtomicU64,
    dropped_overflow_total: AtomicU64,
    inserted_total: AtomicU64,
    skipped_duplicate_total: AtomicU64,
    skipped_inactive_total: AtomicU64,
    skipped_out_of_window_total: AtomicU64,
    flush_errors_total: AtomicU64,
    last_drop_log_ms: AtomicU64,
}

impl fmt::Debug for MetricIngester {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self.queue.lock().unwrap_or_else(PoisonError::into_inner).items.len();
        f.debug_struct("MetricIngester")
            .field("queue_max", &self.queue_max)
            .field("batch_max", &self.batch_max)
            .field("pending", &pending)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl MetricIngester {
    /// Creates an empty bounded metric ingester (`queue_max >= 1`, `batch_max` clamped to `1..=5_000`).
    #[must_use]
    pub fn new(queue_max: usize, batch_max: usize) -> Arc<Self> {
        let queue_max = queue_max.max(1);
        let batch_max = batch_max.clamp(1, METRIC_SAMPLE_BATCH_MAX);
        Arc::new(Self {
            queue_max,
            batch_max,
            queue: Mutex::new(QueueState { next_seq: 1, items: VecDeque::new() }),
            wake: Notify::new(),
            flush_gate: AsyncMutex::new(()),
            enqueued_total: AtomicU64::new(0),
            dropped_overflow_total: AtomicU64::new(0),
            inserted_total: AtomicU64::new(0),
            skipped_duplicate_total: AtomicU64::new(0),
            skipped_inactive_total: AtomicU64::new(0),
            skipped_out_of_window_total: AtomicU64::new(0),
            flush_errors_total: AtomicU64::new(0),
            last_drop_log_ms: AtomicU64::new(0),
        })
    }

    /// Number of metric samples currently queued in memory awaiting flush.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).items.len()
    }

    /// Snapshot of process-wide ingestion counters.
    #[must_use]
    pub fn stats(&self) -> MetricIngestStats {
        MetricIngestStats {
            enqueued: self.enqueued_total.load(Ordering::Acquire),
            dropped_overflow: self.dropped_overflow_total.load(Ordering::Acquire),
            inserted: self.inserted_total.load(Ordering::Acquire),
            skipped_duplicate: self.skipped_duplicate_total.load(Ordering::Acquire),
            skipped_inactive: self.skipped_inactive_total.load(Ordering::Acquire),
            skipped_out_of_window: self.skipped_out_of_window_total.load(Ordering::Acquire),
            flush_errors: self.flush_errors_total.load(Ordering::Acquire),
        }
    }

    /// Converts an authenticated `heartbeat` frame into a bounded [`MetricSampleInput`] and enqueues it
    /// non-blockingly (`PR-60`, `MT-124.3`).
    ///
    /// Never awaits, never touches PostgreSQL, and never blocks WebSocket channel handlers. Returns `false`
    /// only if conversion fails or OS entropy fails to generate a UUID.
    pub fn enqueue_heartbeat(
        &self,
        tenant: Id,
        device: Id,
        sampled_ms: u64,
        heartbeat: &Heartbeat,
        now_mono_ms: u64,
        log: &Log,
    ) -> bool {
        let Ok(values) = MetricSampleValues::from_heartbeat(heartbeat) else {
            return false;
        };
        let Ok(id) = new_id() else {
            return false;
        };
        self.enqueue_sample(MetricSampleInput { id, tenant, device, sampled_ms, values }, now_mono_ms, log)
    }

    /// Enqueues a pre-validated [`MetricSampleInput`] in O(1), evicting the oldest sample when at capacity.
    pub fn enqueue_sample(&self, input: MetricSampleInput, now_mono_ms: u64, log: &Log) -> bool {
        let (dropped_total, should_wake) = {
            let mut state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            let dropped = if state.items.len() >= self.queue_max {
                let _ = state.items.pop_front();
                Some(self.dropped_overflow_total.fetch_add(1, Ordering::AcqRel) + 1)
            } else {
                None
            };
            let seq = state.next_seq;
            state.next_seq = seq.saturating_add(1);
            state.items.push_back(QueuedSample { seq, input });
            self.enqueued_total.fetch_add(1, Ordering::Release);
            let should_wake = state.items.len() >= self.batch_max;
            (dropped, should_wake)
        };

        if let Some(total) = dropped_total
            && self.should_log_drop(now_mono_ms)
        {
            log.warn(
                "metric_samples_dropped",
                &[
                    ("dropped_total", Value::Number(total)),
                    ("queue_max", Value::Number(u64::try_from(self.queue_max).unwrap_or(u64::MAX))),
                ],
            );
        }

        if should_wake {
            self.wake.notify_one();
        }
        true
    }

    fn should_log_drop(&self, now_mono_ms: u64) -> bool {
        // Reserve `0` for "never logged"; map `0` to `1` so the first drop at t = 0 still logs once.
        let stamp = now_mono_ms.max(1);
        let prev = self.last_drop_log_ms.load(Ordering::Acquire);
        if prev != 0 && stamp.saturating_sub(prev) < DROP_LOG_MIN_INTERVAL_MS {
            return false;
        }
        self.last_drop_log_ms.compare_exchange(prev, stamp, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    fn peek_batch(&self) -> Option<(u64, Vec<MetricSampleInput>)> {
        let state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if state.items.is_empty() {
            return None;
        }
        let count = state.items.len().min(self.batch_max);
        let mut batch = Vec::with_capacity(count);
        let mut last_seq = 0u64;
        for item in state.items.iter().take(count) {
            last_seq = item.seq;
            batch.push(item.input.clone());
        }
        Some((last_seq, batch))
    }

    fn ack_up_to(&self, last_seq: u64) {
        let mut state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        while state.items.front().is_some_and(|item| item.seq <= last_seq) {
            let _ = state.items.pop_front();
        }
    }

    /// Test-only helper that acquires the serialized flush gate to simulate an in-flight stalled
    /// `app.x_insert_metric_samples` write deterministically while the rest of the server stays live.
    #[cfg(test)]
    pub(crate) async fn hold_flush_gate_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.flush_gate.lock().await
    }

    /// Flushes queued samples to PostgreSQL in batches of at most `batch_max` (`<= 5,000`, `MT-124.4`).
    ///
    /// Serialized per ingester so periodic ticks, threshold wakeups, shutdown flushes, and tests never
    /// overlap on the database pool. On error, unacknowledged samples stay in the bounded queue for retry.
    ///
    /// # Errors
    ///
    /// A database error from [`cross_tenant::insert_metric_samples`].
    pub async fn flush_once(&self, db: &Db) -> Result<MetricIngestFlushReport, ownrmm_db::Error> {
        let _guard = self.flush_gate.lock().await;
        let max_batches = self.queue_max.div_ceil(self.batch_max).max(1) + 1;
        let mut report = MetricIngestFlushReport::default();

        for _ in 0..max_batches {
            let Some((last_seq, batch)) = self.peek_batch() else {
                break;
            };
            let batch_len = batch.len();
            match cross_tenant::insert_metric_samples(db, &batch).await {
                Ok(rep) => {
                    self.ack_up_to(last_seq);
                    self.inserted_total.fetch_add(u64::from(rep.inserted), Ordering::Release);
                    self.skipped_duplicate_total.fetch_add(u64::from(rep.skipped_duplicate), Ordering::Release);
                    self.skipped_inactive_total.fetch_add(u64::from(rep.skipped_inactive), Ordering::Release);
                    self.skipped_out_of_window_total.fetch_add(u64::from(rep.skipped_out_of_window), Ordering::Release);
                    report.accumulate(batch_len, rep);
                    if batch_len < self.batch_max {
                        break;
                    }
                }
                Err(err) => {
                    self.flush_errors_total.fetch_add(1, Ordering::Release);
                    return Err(err);
                }
            }
        }

        Ok(report)
    }
}

/// Runs the active server's sequential batched metric sample flusher until `stop` becomes `true`, then
/// performs one final flush of any remaining queued samples (after listeners have drained).
///
/// Uses at most one pool connection at a time (`MT-23`, `Q-15`) and backs off on transient database errors
/// without spinning or blocking WebSocket channels or `PresenceTracker`.
pub(crate) async fn run_flusher(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let tick = shared.bounds.metric_ingest_interval.max(Duration::from_millis(10));
    let initial_backoff = shared.bounds.job_listen_reconnect_initial.min(tick);
    let max_backoff = tick.max(initial_backoff);
    let mut backoff = initial_backoff;
    let mut in_backoff = false;
    let mut next_flush = Instant::now() + tick;
    let mut last_error_log_ms: Option<u64> = None;

    loop {
        if *stop.borrow() {
            break;
        }

        let sleep = tokio::time::sleep_until(next_flush);
        tokio::pin!(sleep);
        let woken = tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
                continue;
            }
            () = shared.metrics_ingest.wake.notified(), if !in_backoff => true,
            () = &mut sleep => false,
        };

        if woken && shared.metrics_ingest.pending_len() == 0 {
            continue;
        }

        match shared.metrics_ingest.flush_once(&shared.db).await {
            Ok(_) => {
                backoff = initial_backoff;
                in_backoff = false;
                next_flush = Instant::now() + tick;
            }
            Err(error) => {
                let now_mono = shared.clock.monotonic_ms();
                if last_error_log_ms.is_none_or(|prev| now_mono.saturating_sub(prev) >= DROP_LOG_MIN_INTERVAL_MS) {
                    last_error_log_ms = Some(now_mono);
                    shared.log.warn(
                        "metric_ingest_failed",
                        &[
                            ("kind", Value::Text(&format!("{:?}", error.kind()))),
                            (
                                "pending",
                                Value::Number(u64::try_from(shared.metrics_ingest.pending_len()).unwrap_or(u64::MAX)),
                            ),
                        ],
                    );
                }
                in_backoff = true;
                next_flush = Instant::now() + backoff;
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
        }
    }

    // Final flush after listeners have drained so recently received heartbeats persist cleanly before pool close.
    if shared.metrics_ingest.pending_len() > 0 {
        let _ = shared.metrics_ingest.flush_once(&shared.db).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(tag: u8) -> Id {
        Id::from_bytes([tag; 16])
    }

    fn sample(tag: u8, sampled_ms: u64, cpu: u16) -> MetricSampleInput {
        MetricSampleInput {
            id: id(tag),
            tenant: id(1),
            device: id(2),
            sampled_ms,
            values: MetricSampleValues {
                cpu_per_mille: cpu,
                memory_used_bytes: 1_000,
                memory_total_bytes: 4_000,
                disk_used_bytes: 2_000,
                disk_total_bytes: 10_000,
            },
        }
    }

    #[test]
    fn mt_124_queue_bounds_evict_oldest_rate_limit_logs_and_preserve_newer_items_across_inflight_ack() {
        let ingester = MetricIngester::new(3, 2);
        let (log, captured) = Log::captured();

        assert!(ingester.enqueue_sample(sample(1, 1_000, 100), 10, &log));
        assert!(ingester.enqueue_sample(sample(2, 2_000, 200), 20, &log));
        assert!(ingester.enqueue_sample(sample(3, 3_000, 300), 30, &log));
        assert_eq!(ingester.pending_len(), 3);
        assert_eq!(ingester.stats().dropped_overflow, 0);

        // Simulate a batch in flight peeking samples 1 and 2 (seqs 1..=2).
        let (last_seq, peeked) = ingester.peek_batch().expect("batch");
        assert_eq!(peeked.len(), 2);
        assert_eq!(peeked[0].sampled_ms, 1_000);
        assert_eq!(peeked[1].sampled_ms, 2_000);

        // While that batch is in flight (e.g. stalled DB), two more arrivals overflow queue_max=3,
        // evicting oldest items (1 and 2) and keeping freshest (3, 4, 5).
        assert!(ingester.enqueue_sample(sample(4, 4_000, 400), 40, &log));
        assert!(ingester.enqueue_sample(sample(5, 5_000, 500), 50, &log));
        assert_eq!(ingester.pending_len(), 3);
        assert_eq!(ingester.stats().dropped_overflow, 2);

        // Only one rate-limited drop warning inside the 10-second window.
        let drop_logs: Vec<_> =
            captured.lines().into_iter().filter(|l| l.contains("\"event\":\"metric_samples_dropped\"")).collect();
        assert_eq!(drop_logs.len(), 1);
        assert!(drop_logs[0].contains("\"queue_max\":3"));

        // When the in-flight batch (last_seq=2) completes, ack_up_to(2) must NOT remove newer items (3, 4, 5)!
        ingester.ack_up_to(last_seq);
        assert_eq!(ingester.pending_len(), 3);
        let (_, remaining) = ingester.peek_batch().expect("remaining");
        assert_eq!(remaining[0].sampled_ms, 3_000);
        assert_eq!(remaining[1].sampled_ms, 4_000);
    }
}
