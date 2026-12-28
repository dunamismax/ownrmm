//! In-memory device presence tracker and batched database flusher (`MT-40`, `MT-104`, `P1.3`).
//!
//! Authenticated agent channels record connects, heartbeats/frames and disconnects in memory without touching
//! PostgreSQL per frame. A single background task drains changed entries in batches of at most 5,000 through
//! [`ownrmm_db::cross_tenant::presence_flush`] under the server's current `presence_epoch`:
//!
//! - Connect and disconnect transitions always flush in the next batch tick (`Bounds::presence_batch_interval`).
//! - A connected device's `last_seen_at` writes at most once per `Bounds::presence_flush_interval` (60 s by
//!   default), and only when its `seen_ms` actually changed since the last committed flush.
//! - Once a disconnect has been durably flushed and no newer connection arrived while the flush was in flight,
//!   its in-memory entry is pruned so disconnected devices never accumulate in memory.
//! - Each entry tracks the active `session_id`, so a displaced connection closing late after a newer session
//!   took over never overwrites the newer session's connected state.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ownrmm_db::Db;
use ownrmm_db::cross_tenant::{self, Presence};
use ownrmm_proto::encoding::Id;
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::log::Value;
use crate::state::AppState;

/// Hard SQL ceiling of `app.x_presence_flush` (`MT-40`, `MT-104`).
pub const MAX_PRESENCE_BATCH: usize = 5_000;

/// Summary of one presence flush pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlushReport {
    /// Presence epoch used for the flush (`0` if no epoch has been acquired yet).
    pub epoch: u64,
    /// Number of `app.x_presence_flush` batches executed.
    pub batches: usize,
    /// Total device presence updates sent to PostgreSQL across all batches.
    pub attempted: usize,
    /// Total device rows updated by PostgreSQL.
    pub updated: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlushedSnapshot {
    connected: bool,
    seen_ms: u64,
    flushed_mono_ms: u64,
}

#[derive(Debug, Clone)]
struct DevicePresence {
    tenant_id: Id,
    session_id: Id,
    generation: u64,
    connected: bool,
    seen_ms: u64,
    flushed: Option<FlushedSnapshot>,
}

#[cfg(test)]
type AfterBatchHook = Box<dyn FnMut(u64, usize) + Send>;

/// Process-wide in-memory presence table flushed to PostgreSQL in bounded batches.
pub struct PresenceTracker {
    /// `0` until the server took one, on the connection that holds its fence.
    epoch: AtomicU64,
    flush_interval_ms: u64,
    batch_max: usize,
    entries: Mutex<HashMap<Id, DevicePresence>>,
    flush_gate: AsyncMutex<()>,
    #[cfg(test)]
    after_batch_hook: Mutex<Option<AfterBatchHook>>,
}

impl fmt::Debug for PresenceTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked = self.entries.lock().unwrap_or_else(PoisonError::into_inner).len();
        f.debug_struct("PresenceTracker")
            .field("epoch", &self.epoch.load(Ordering::Acquire))
            .field("flush_interval_ms", &self.flush_interval_ms)
            .field("batch_max", &self.batch_max)
            .field("tracked", &tracked)
            .finish_non_exhaustive()
    }
}

impl PresenceTracker {
    /// Creates an empty tracker bounded by `flush_interval` (minimum steady-state interval between
    /// `last_seen_at` writes for one connected device) and `batch_max` (clamped to `1..=5_000`).
    #[must_use]
    pub fn new(flush_interval: Duration, batch_max: usize) -> Arc<Self> {
        let flush_interval_ms = u64::try_from(flush_interval.as_millis()).unwrap_or(u64::MAX);
        Arc::new(Self {
            epoch: AtomicU64::new(0),
            flush_interval_ms,
            batch_max: batch_max.clamp(1, MAX_PRESENCE_BATCH),
            entries: Mutex::new(HashMap::new()),
            flush_gate: AsyncMutex::new(()),
            #[cfg(test)]
            after_batch_hook: Mutex::new(None),
        })
    }

    /// Returns the server's acquired presence epoch, or `None` if it has not been acquired from the database
    /// yet.
    #[must_use]
    pub fn epoch(&self) -> Option<u64> {
        match self.epoch.load(Ordering::Acquire) {
            0 => None,
            epoch => Some(epoch),
        }
    }

    /// Goes on under a new epoch: what was flushed under an older one counts for nothing, so every entry is due again (`MT-241`,
    /// item 2).
    pub fn begin_epoch(&self, epoch: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.epoch.store(epoch, Ordering::Release);
        entries.values_mut().for_each(|entry| entry.flushed = None);
    }

    /// The fence is lost, and the epoch with it: nothing is written until there is another one (`MT-241`, item 1).
    pub fn end_epoch(&self) {
        let _entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.epoch.store(0, Ordering::Release);
    }

    /// Number of devices currently tracked in memory (active connections plus disconnects awaiting flush).
    #[must_use]
    pub fn tracked_len(&self) -> usize {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Whether any device currently has an un-flushed state or pending disconnect in memory.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.values().any(|entry| match entry.flushed {
            None => true,
            Some(flushed) => entry.connected != flushed.connected || entry.seen_ms != flushed.seen_ms,
        })
    }

    /// Records that `device_id` established an authenticated channel with `session_id` and monotonic
    /// registry `generation` at `now_wall_ms`.
    ///
    /// Ignores out-of-order calls whose `generation` is lower than an already-recorded generation for this
    /// device so a displaced connection finishing `welcome` late never overwrites its replacement (`MT-40`).
    pub fn note_connected(&self, tenant_id: Id, device_id: Id, session_id: Id, generation: u64, now_wall_ms: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&device_id) {
            if generation < entry.generation {
                return;
            }
            entry.tenant_id = tenant_id;
            entry.session_id = session_id;
            entry.generation = generation;
            entry.connected = true;
            entry.seen_ms = entry.seen_ms.max(now_wall_ms);
        } else {
            entries.insert(
                device_id,
                DevicePresence {
                    tenant_id,
                    session_id,
                    generation,
                    connected: true,
                    seen_ms: now_wall_ms,
                    flushed: None,
                },
            );
        }
    }

    /// Records activity from an established connection matching `(device_id, session_id)`.
    pub fn note_seen(&self, device_id: &Id, session_id: &Id, now_wall_ms: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(device_id)
            && entry.session_id == *session_id
            && entry.connected
        {
            entry.seen_ms = entry.seen_ms.max(now_wall_ms);
        }
    }

    /// Records that the connection `session_id` for `device_id` closed at `now_wall_ms`.
    ///
    /// Ignored if a newer `session_id` has already taken over this device, so a displaced connection closing
    /// late never marks the replacement disconnected.
    pub fn note_disconnected(&self, device_id: &Id, session_id: &Id, now_wall_ms: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(device_id)
            && entry.session_id == *session_id
        {
            entry.connected = false;
            entry.seen_ms = entry.seen_ms.max(now_wall_ms);
        }
    }

    /// Snapshots every entry due for database persistence at `now_mono_ms`.
    ///
    /// Returns only entries that changed:
    /// - never flushed in this process,
    /// - `connected` changed (connect or disconnect),
    /// - connected device whose `seen_ms` changed and at least `presence_flush_interval` has elapsed since
    ///   its last committed flush, or
    /// - disconnected device whose `seen_ms` changed after an earlier flush.
    #[must_use]
    pub fn collect_due(&self, now_mono_ms: u64) -> Vec<Presence> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut due = Vec::new();
        for (device_id, entry) in entries.iter() {
            let needs_flush = match entry.flushed {
                None => true,
                Some(flushed) if entry.connected != flushed.connected => true,
                Some(flushed) if !entry.connected => entry.seen_ms != flushed.seen_ms,
                Some(flushed) => {
                    entry.seen_ms != flushed.seen_ms
                        && now_mono_ms.saturating_sub(flushed.flushed_mono_ms) >= self.flush_interval_ms
                }
            };
            if needs_flush {
                due.push(Presence {
                    tenant: entry.tenant_id.clone(),
                    device: device_id.clone(),
                    seen_ms: entry.seen_ms,
                    connected: entry.connected,
                });
            }
        }
        due
    }

    /// Records that `chunk` was durably committed at `now_mono_ms` and prunes devices that are still
    /// disconnected with no newer activity since `chunk` was collected. What was written under an epoch that is not the
    /// server's any more counts for nothing. Returns `false` if the epoch has already been lost or changed.
    fn mark_flushed(&self, chunk: &[Presence], epoch: u64, now_mono_ms: u64) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if self.epoch() != Some(epoch) {
            return false;
        }
        for item in chunk {
            let should_remove = if let Some(entry) = entries.get_mut(&item.device) {
                entry.flushed = Some(FlushedSnapshot {
                    connected: item.connected,
                    seen_ms: item.seen_ms,
                    flushed_mono_ms: now_mono_ms,
                });
                !entry.connected && !item.connected && entry.seen_ms == item.seen_ms
            } else {
                false
            };
            if should_remove {
                let _ = entries.remove(&item.device);
            }
        }
        true
    }

    /// Flushes every due entry in batches of at most `batch_max` (`<= 5,000`, `MT-40`, `MT-104`), under the server's epoch, and
    /// nothing at all while it has none.
    ///
    /// Serialized per tracker so periodic ticks, shutdown flushes and test triggers never overlap. Writes
    /// nothing to PostgreSQL when no entry is due.
    ///
    /// # Errors
    ///
    /// A database error from `presence_flush`. On error, un-flushed entries stay
    /// dirty in memory for the next flush.
    pub async fn flush_once(&self, db: &Db, now_mono_ms: u64) -> Result<FlushReport, ownrmm_db::Error> {
        let _guard = self.flush_gate.lock().await;
        let Some(epoch) = self.epoch() else {
            return Ok(FlushReport { epoch: 0, batches: 0, attempted: 0, updated: 0 });
        };

        let due = self.collect_due(now_mono_ms);
        if due.is_empty() {
            return Ok(FlushReport { epoch, batches: 0, attempted: 0, updated: 0 });
        }

        let mut report = FlushReport { epoch, batches: 0, attempted: 0, updated: 0 };
        for chunk in due.chunks(self.batch_max) {
            if self.epoch() != Some(epoch) {
                break;
            }
            let updated = cross_tenant::presence_flush(db, epoch, chunk).await?;
            #[cfg(test)]
            if let Some(hook) = self.after_batch_hook.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
                hook(epoch, chunk.len());
            }
            let kept = self.mark_flushed(chunk, epoch, now_mono_ms);
            report.batches += 1;
            report.attempted += chunk.len();
            report.updated += updated;
            if !kept || self.epoch() != Some(epoch) {
                break;
            }
        }
        Ok(report)
    }
}

/// Runs the background batched presence flusher until `stop` becomes `true`, then performs one final
/// flush if any entries are pending (after listeners have drained).
///
/// An in-flight `app.x_presence_flush` is never cancelled by a short client-side timeout or tick: PostgreSQL's
/// 30-second statement timeout and sqlx's pool timeout bound it, and holding `flush_gate` until the database
/// answers prevents overlapping flush statements from accumulating behind a slow lock (`MT-23`, `MT-40`).
pub(crate) async fn run_flusher(state: AppState, mut stop: watch::Receiver<bool>) {
    let tick = state.0.bounds.presence_batch_interval.max(Duration::from_millis(10));
    let mut interval = tokio::time::interval(tick);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so startup does not double-flush at t = 0.
    interval.tick().await;

    let mut last_error_log_ms: Option<u64> = None;
    loop {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            _ = interval.tick() => {
                let now_mono = state.0.clock.monotonic_ms();
                // Without an epoch there is nothing to write under: whoever gets the fence takes one (MT-241).
                if state.0.presence.epoch().is_none() {
                    continue;
                }

                // Wait for the flush to finish without cancelling an in-flight `x_presence_flush` statement.
                if let Err(error) = state.0.presence.flush_once(&state.0.db, now_mono).await
                    && last_error_log_ms.is_none_or(|prev| now_mono.saturating_sub(prev) >= 10_000)
                {
                    last_error_log_ms = Some(now_mono);
                    state.0.log.warn(
                        "presence_flush_failed",
                        &[("kind", Value::Text(&format!("{:?}", error.kind())))],
                    );
                }
            }
        }
    }

    // Final flush after listeners drained so clean disconnects are persisted before the pool closes.
    if state.0.presence.has_pending() {
        let now_mono = state.0.clock.monotonic_ms();
        let _ = state.0.presence.flush_once(&state.0.db, now_mono).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(tag: u8) -> Id {
        Id::from_bytes([tag; 16])
    }

    /// MT-241, item 2: under a new epoch every device is due again, and a write that was on its way under the old one does not
    /// change that.
    #[test]
    fn mt_241_a_new_epoch_makes_every_device_due_again() {
        let tracker = PresenceTracker::new(Duration::from_secs(60), 5_000);
        assert_eq!(tracker.epoch(), None);
        tracker.begin_epoch(7);
        tracker.note_connected(id(1), id(2), id(3), 1, 1_000);
        let due = tracker.collect_due(0);
        tracker.mark_flushed(&due, 7, 0);
        assert_eq!(tracker.collect_due(10), []);
        tracker.begin_epoch(8);
        assert_eq!((tracker.epoch(), tracker.collect_due(10)), (Some(8), due.clone()));
        tracker.mark_flushed(&due, 7, 10);
        assert_eq!(tracker.collect_due(10), due, "that was the old epoch's");
        // Nor is a device forgotten whose end was written under the old one.
        tracker.note_disconnected(&id(2), &id(3), 2_000);
        let gone = tracker.collect_due(20);
        tracker.mark_flushed(&gone, 7, 20);
        assert_eq!(tracker.collect_due(20), gone);
        tracker.mark_flushed(&gone, 8, 20);
        assert_eq!(tracker.tracked_len(), 0);
    }

    #[test]
    fn mt_40_flush_writes_only_what_changed_and_throttles_steady_state_last_seen() {
        let tracker = PresenceTracker::new(Duration::from_secs(60), 5_000);
        tracker.begin_epoch(1);
        let tenant = id(1);
        let device = id(2);
        let session = id(3);

        // Connect is immediately due.
        tracker.note_connected(tenant.clone(), device.clone(), session.clone(), 1, 1_000);
        let due = tracker.collect_due(100);
        assert_eq!(
            due,
            vec![Presence { tenant: tenant.clone(), device: device.clone(), seen_ms: 1_000, connected: true }]
        );
        tracker.mark_flushed(&due, 1, 100);

        // Unchanged state produces zero writes even past the flush interval.
        assert!(tracker.collect_due(100).is_empty());
        assert!(tracker.collect_due(100 + 120_000).is_empty());

        // Heartbeats inside the 60-second interval update in-memory state without scheduling a write.
        tracker.note_seen(&device, &session, 30_000);
        tracker.note_seen(&device, &session, 59_000);
        assert!(tracker.collect_due(100 + 59_999).is_empty());

        // Once the full 60-second interval elapses, one batch entry flushes the latest seen_ms.
        let due = tracker.collect_due(100 + 60_000);
        assert_eq!(
            due,
            vec![Presence { tenant: tenant.clone(), device: device.clone(), seen_ms: 59_000, connected: true }]
        );
        tracker.mark_flushed(&due, 1, 100 + 60_000);
        assert!(tracker.collect_due(100 + 120_000).is_empty());

        // Disconnect goes into the very next batch immediately without waiting 60 seconds.
        tracker.note_disconnected(&device, &session, 65_000);
        let due = tracker.collect_due(100 + 60_001);
        assert_eq!(
            due,
            vec![Presence { tenant: tenant.clone(), device: device.clone(), seen_ms: 65_000, connected: false }]
        );
        tracker.mark_flushed(&due, 1, 100 + 60_001);

        // Disconnected entry is pruned once durably flushed.
        assert_eq!(tracker.tracked_len(), 0);
        assert!(tracker.collect_due(100 + 200_000).is_empty());
    }

    #[test]
    fn mt_40_displaced_session_disconnect_does_not_overwrite_newer_session_and_reconnect_during_flush_survives() {
        let tracker = PresenceTracker::new(Duration::from_secs(60), 5_000);
        tracker.begin_epoch(1);
        let tenant = id(1);
        let device = id(2);
        let s1 = id(10);
        let s2 = id(11);

        // Out-of-order handshake race: C2 (generation 2) calls note_connected BEFORE displaced C1 (generation 1).
        tracker.note_connected(tenant.clone(), device.clone(), s2.clone(), 2, 2_000);
        tracker.note_connected(tenant.clone(), device.clone(), s1.clone(), 1, 1_500);
        // C1 later drops and calls note_disconnected: must NOT overwrite C2!
        tracker.note_disconnected(&device, &s1, 3_000);
        let due = tracker.collect_due(0);
        assert_eq!(
            due,
            vec![Presence { tenant: tenant.clone(), device: device.clone(), seen_ms: 2_000, connected: true }]
        );
        tracker.mark_flushed(&due, 1, 0);

        // C2's subsequent heartbeat still updates seen_ms.
        tracker.note_seen(&device, &s2, 5_000);
        assert_eq!(
            tracker.collect_due(60_000),
            vec![Presence { tenant: tenant.clone(), device: device.clone(), seen_ms: 5_000, connected: true }]
        );

        // S2 disconnects; disconnect batch collected, then S3 (generation 3) reconnects BEFORE mark_flushed completes.
        tracker.note_disconnected(&device, &s2, 6_000);
        let disconnect_batch = tracker.collect_due(5_000);
        assert_eq!(disconnect_batch.len(), 1);
        assert!(!disconnect_batch[0].connected);

        let s3 = id(12);
        tracker.note_connected(tenant.clone(), device.clone(), s3, 3, 7_000);
        tracker.mark_flushed(&disconnect_batch, 1, 5_000);

        // Entry must NOT be pruned, and S3's connect must be due immediately on the next tick.
        assert_eq!(tracker.tracked_len(), 1);
        let next = tracker.collect_due(5_001);
        assert_eq!(next, vec![Presence { tenant, device, seen_ms: 7_000, connected: true }]);
    }

    #[test]
    fn mt_40_a_clock_that_goes_back_takes_no_time_from_a_pc_that_the_server_still_remembers() {
        let tracker = PresenceTracker::new(Duration::from_secs(60), 5_000);
        tracker.begin_epoch(1);
        let (tenant, device) = (id(1), id(2));
        let written =
            |connected| Presence { tenant: tenant.clone(), device: device.clone(), seen_ms: 9_000, connected };
        tracker.note_connected(tenant.clone(), device.clone(), id(10), 1, 9_000);
        let first = tracker.collect_due(0);
        assert_eq!(first, vec![written(true)]);
        tracker.mark_flushed(&first, 1, 0);

        // The clock is put back by 8 seconds. The PC goes on, a second connection replaces the first, and it drops.
        tracker.note_seen(&device, &id(10), 1_000);
        tracker.note_connected(tenant.clone(), device.clone(), id(11), 2, 1_100);
        tracker.note_seen(&device, &id(11), 1_200);
        assert_eq!(tracker.collect_due(60_000), vec![]);
        tracker.note_disconnected(&device, &id(10), 1_300);
        assert_eq!(tracker.collect_due(60_000), vec![]);
        tracker.note_disconnected(&device, &id(11), 1_400);
        assert_eq!(tracker.collect_due(60_000), vec![written(false)]);
    }

    /// `MT-241` items 1-2 (`F476`): losing the active fence during batch 1 of a multi-batch flush must stop
    /// batch 2+ immediately rather than issuing more writes with the revoked epoch, while keeping all items
    /// dirty for the next epoch.
    #[test]
    fn mt_241_fence_loss_stops_subsequent_presence_batches_and_keeps_entries_dirty() {
        ownrmm_db::testing::run(async {
            let Some(database) = ownrmm_db::testing::TestDatabase::create().await else { return };
            let db = database.connect(4).await;
            let epoch1 = cross_tenant::take_presence_epoch(&db).await.expect("epoch 1");

            let tracker = PresenceTracker::new(Duration::from_secs(60), 2);
            tracker.begin_epoch(epoch1);
            let tenant = id(1);
            for dev in 10u8..14 {
                tracker.note_connected(tenant.clone(), id(dev), id(dev + 100), 1, 1_000 + u64::from(dev));
            }
            assert_eq!(tracker.collect_due(0).len(), 4);

            let calls = Arc::new(Mutex::new(Vec::new()));
            {
                let calls = Arc::clone(&calls);
                let tracker_ref = Arc::clone(&tracker);
                *tracker.after_batch_hook.lock().expect("hook") = Some(Box::new(move |epoch, len| {
                    calls.lock().expect("calls").push((epoch, len));
                    // Fence loss while batch 1 was in flight.
                    tracker_ref.end_epoch();
                }));
            }

            let report = tracker.flush_once(&db, 0).await.expect("flush_once");
            *tracker.after_batch_hook.lock().expect("hook") = None;

            let recorded = calls.lock().expect("calls").clone();
            assert_eq!(report.batches, 1, "F476: must stop after batch 1 once fence is lost: {recorded:?}");
            assert_eq!(report.attempted, 2);
            assert_eq!(recorded, vec![(epoch1, 2)]);
            assert!(tracker.has_pending(), "entries must stay dirty after fence loss");
            assert_eq!(tracker.collect_due(10).len(), 4);

            // Re-acquiring a newer epoch flushes all 4 entries in 2 batches under epoch 2.
            let epoch2 = cross_tenant::take_presence_epoch(&db).await.expect("epoch 2");
            tracker.begin_epoch(epoch2);
            let report2 = tracker.flush_once(&db, 10).await.expect("flush_once epoch 2");
            assert_eq!((report2.epoch, report2.batches, report2.attempted), (epoch2, 2, 4));
            assert!(!tracker.has_pending());

            db.close().await;
            database.destroy().await;
        });
    }
}
