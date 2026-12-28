//! One turn for each operator, taken before a change asks the pool for its connection (MT-95, "A turn
//! before a connection"; Q-83).
//!
//! Every change takes its own operator's row exclusively (Q-79), and a transaction that waits for a row
//! holds a connection while it waits. Without turns, one operator's changes each waited on a connection of
//! their own, and ten of them were the whole pool. So a request that will take an operator's row as that
//! operator's act first takes that operator's turn, here, in memory:
//!
//! - **One holder, and the others wait in the order they asked,** holding no connection, no row and no
//!   other turn ([`Turns::take`]). The queue is tokio's semaphore, one for each operator who has a request
//!   here: it gives a permit that is released to whoever has waited longest, and a call that is dropped
//!   loses its place.
//! - **Bounded.** A request waits [`Bounds::turn_wait`] at most; [`Bounds::turn_waiting_per_operator`] may
//!   wait for one operator and [`Bounds::turn_waiting`] in all. At a bound the newcomer is refused: the one
//!   that has waited longest is next, so it is not the one to give way.
//! - **A turn is held until its transaction has ended** ([`Kept`]). A request can end while its transaction
//!   has not: its client hangs up, or its handler returns early. A transaction that is only dropped is
//!   rolled back later, by the pool, after the statement that was in flight has been answered, and nothing
//!   learns when. So a transaction that holds a turn is never left to be dropped: its guard hands both to a
//!   task that awaits the rollback and lets the turn go when that returns, however it returns. A commit
//!   runs in such a task from its start ([`Kept::commit`]).
//! - **A shutdown refuses whoever is waiting,** at once ([`Turns::stop`]). A turn that is held is held to
//!   the end of its transaction.
//!
//! A turn orders one server process. The operator's row orders everything else, and every judgement is
//! still made under it: a turn that were kept wrongly would cost fairness and connections, never authority.
//!
//! An operator with no turn held and no request waiting takes no memory here.
//!
//! [`Bounds::turn_wait`]: crate::state::Bounds::turn_wait
//! [`Bounds::turn_waiting_per_operator`]: crate::state::Bounds::turn_waiting_per_operator
//! [`Bounds::turn_waiting`]: crate::state::Bounds::turn_waiting

use std::collections::BTreeMap;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ownrmm_db::{PlatformTx, RolledBack, TenantTx};
use ownrmm_proto::encoding::Id;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore, watch};

use crate::entropy::Clock;
use crate::log::{Log, Value};
use crate::respond::Refusal;
use crate::session::database_refusal;
use crate::state::Shared;

/// How often, at most, the log says that a bound was met.
const LOG_EVERY_MS: u64 = 10_000;

/// The seconds a client is told to wait when its operator's queue is full. A queue is served in
/// milliseconds unless a change at its head is slow.
const RETRY_AFTER_S: u64 = 1;

/// A bound a request met. The name is what the log shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Met {
    /// As many as may were waiting for this operator's turn.
    Operator,
    /// As many as may were waiting for a turn, all operators together.
    Server,
    /// The wait for a turn ran out.
    Wait,
}

impl Met {
    #[cfg(test)]
    const ALL: [Self; 3] = [Self::Operator, Self::Server, Self::Wait];

    fn name(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Server => "server",
            Self::Wait => "wait",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Operator => 0,
            Self::Server => 1,
            Self::Wait => 2,
        }
    }
}

/// One operator's turn, and how many wait for it.
struct Queue {
    /// One permit: the turn.
    gate: Arc<Semaphore>,
    waiting: usize,
}

impl Queue {
    /// Whether nobody holds this operator's turn or waits for it, so that nothing need be kept.
    fn is_idle(&self) -> bool {
        self.waiting == 0 && self.gate.available_permits() == 1
    }
}

struct Table {
    operators: BTreeMap<Id, Queue>,
    /// How many requests wait for a turn, all operators together.
    waiting: usize,
    stopping: bool,
}

type Asking = Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

/// Every operator's turn.
pub(crate) struct Turns {
    table: Mutex<Table>,
    wait: Duration,
    per_operator: usize,
    in_all: usize,
    stopping: watch::Sender<bool>,
    log: Log,
    clock: Clock,
    /// How many requests met each bound since the last log line about it.
    refused: [AtomicU64; 3],
    /// When that line was written, on the monotonic clock. Zero is never.
    logged_ms: [AtomicU64; 3],
    /// What is going on with the transactions that hold a turn. Read by tests.
    seen: Seen,
}

/// Counts of what a client cannot see: read by tests, which must not guess with a sleep.
#[derive(Default)]
struct Seen {
    /// Transactions whose request ended without a commit, and whose rollback has not returned yet.
    ending: AtomicUsize,
    /// Commits whose task is running.
    committing: AtomicUsize,
    /// Requests that are waiting for their commit's answer. A request that went away is not one.
    answering: AtomicUsize,
}

/// One count of [`Seen`], held from when this is made until it is dropped.
struct Counted(Arc<Turns>, fn(&Seen) -> &AtomicUsize);

impl Counted {
    fn begin(turns: &Arc<Turns>, which: fn(&Seen) -> &AtomicUsize) -> Self {
        which(&turns.seen).fetch_add(1, Ordering::AcqRel);
        Self(turns.clone(), which)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        (self.1)(&self.0.seen).fetch_sub(1, Ordering::AcqRel);
    }
}

impl Turns {
    /// The turns of one server: a request waits `wait` at most, `per_operator` wait for one operator and
    /// `in_all` wait altogether.
    pub(crate) fn new(wait: Duration, per_operator: usize, in_all: usize, log: Log, clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            table: Mutex::new(Table { operators: BTreeMap::new(), waiting: 0, stopping: false }),
            wait,
            per_operator,
            in_all,
            stopping: watch::Sender::new(false),
            log,
            clock,
            refused: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            logged_ms: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            seen: Seen::default(),
        })
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes an operator's turn, waiting for it behind that operator's requests that asked before.
    ///
    /// `operator` is an identifier the server read from a row, never text a request sent. The caller holds
    /// no connection, no row and no other turn, and asks once: that is what keeps a wait for a turn off
    /// every cycle (MT-95, "A turn is not a row lock").
    ///
    /// # Errors
    ///
    /// [`Refusal::RateLimited`] when as many as may are already waiting for this operator's turn;
    /// [`Refusal::Unavailable`] when as many as may are waiting in all, when the wait ran out, and when
    /// the server is stopping and the turn is not free. In each case the request has no place and has
    /// changed nothing.
    pub(crate) async fn take(self: &Arc<Self>, operator: &Id) -> Result<Turn, Refusal> {
        let waiting = {
            let mut table = self.table();
            let (stopping, in_all) = (table.stopping, table.waiting);
            let queue = table
                .operators
                .entry(operator.clone())
                .or_insert_with(|| Queue { gate: Arc::new(Semaphore::new(1)), waiting: 0 });
            // A permit that is released while anyone waits is assigned to the first of them and is never
            // free, so this takes the turn only when nobody holds it and nobody waits.
            if let Ok(permit) = queue.gate.clone().try_acquire_owned() {
                return Ok(Turn::new(self, operator, permit));
            }
            let met = if stopping {
                Some((Refusal::Unavailable, None))
            } else if queue.waiting >= self.per_operator {
                Some((Refusal::RateLimited { retry_after_s: RETRY_AFTER_S }, Some((Met::Operator, queue.waiting))))
            } else if in_all >= self.in_all {
                Some((Refusal::Unavailable, Some((Met::Server, in_all))))
            } else {
                None
            };
            if let Some((refusal, met)) = met {
                drop(table);
                if let Some((met, waiting)) = met {
                    self.note(met, waiting);
                }
                return Err(refusal);
            }
            queue.waiting += 1;
            let mut asking: Asking = Box::pin(queue.gate.clone().acquire_owned());
            // Polled once here, under the table's lock, so that the place in the semaphore's queue is
            // taken in the same instant as it is counted: a request that is counted as waiting is in the
            // queue, behind every request that was counted before it.
            let first = asking.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            table.waiting += 1;
            let waiting = Waiting { turns: self.clone(), operator: operator.clone(), asking: Some(asking) };
            match first {
                Poll::Pending => waiting,
                // Every permit is given back under the table's lock, so none can have come free since the
                // attempt above. Were it to, the turn is this request's.
                Poll::Ready(permit) => {
                    drop(table);
                    drop(waiting);
                    return permit.map(|permit| Turn::new(self, operator, permit)).map_err(|_| Refusal::Internal);
                }
            }
        };
        waiting.wait().await
    }

    /// Tells every request that is waiting for a turn that the server is stopping, and refuses from now
    /// on a request that would have to wait. A turn that is held is not touched.
    pub(crate) fn stop(&self) {
        self.table().stopping = true;
        self.stopping.send_replace(true);
    }

    /// Subscribes to this turn table's stop signal so callers waiting on downstream semaphores (such as
    /// `update_previews` / `update_preview_of_all`, `MT-187`) fail promptly during shutdown.
    pub(crate) fn subscribe_stop(&self) -> watch::Receiver<bool> {
        self.stopping.subscribe()
    }

    /// Reserves one slot in this table's shared aggregate wait cap (`in_all`) for a caller that holds its
    /// operator turn and must now wait on a downstream semaphore (`MT-187`). The slot is released when the
    /// returned [`WaitSlot`] is dropped (on acquire, cancel, timeout, or shutdown).
    ///
    /// # Errors
    ///
    /// [`Refusal::Unavailable`] when stopping or when `in_all` waiters are already active across both
    /// per-operator waits and downstream semaphore waits.
    pub(crate) fn reserve_wait(self: &Arc<Self>) -> Result<WaitSlot, Refusal> {
        let mut table = self.table();
        if table.stopping {
            return Err(Refusal::Unavailable);
        }
        if table.waiting >= self.in_all {
            let waiting = table.waiting;
            drop(table);
            self.note(Met::Server, waiting);
            return Err(Refusal::Unavailable);
        }
        table.waiting += 1;
        Ok(WaitSlot { turns: self.clone() })
    }

    /// Records a wait-timeout refusal for a downstream wait that shares this table's aggregate cap (`MT-187`).
    pub(crate) fn note_wait_timeout(&self) {
        self.note(Met::Wait, self.table().waiting);
    }

    /// Gives a turn back: to whoever has waited longest for it, or to nobody. The permit is dropped under
    /// the table's lock, so that an operator's queue is found, made and removed under one lock, and no
    /// request can come to a second turn of the same operator.
    fn give_back(&self, operator: &Id, permit: Option<OwnedSemaphorePermit>) {
        let mut table = self.table();
        drop(permit);
        if table.operators.get(operator).is_some_and(Queue::is_idle) {
            table.operators.remove(operator);
        }
    }

    /// Counts a request that met a bound, and says so in the log at most once in [`LOG_EVERY_MS`] for each
    /// bound: whoever fills a queue must not be able to fill the log with it. The line names no operator.
    fn note(&self, met: Met, waiting: usize) {
        let index = met.index();
        self.refused[index].fetch_add(1, Ordering::Relaxed);
        // Zero means "never", so the first is logged at once.
        let now = self.clock.monotonic_ms().max(1);
        let last = self.logged_ms[index].load(Ordering::Relaxed);
        let due = last == 0 || now.saturating_sub(last) >= LOG_EVERY_MS;
        if due && self.logged_ms[index].compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            self.log.warn(
                "turn_refused",
                &[
                    ("bound", Value::Text(met.name())),
                    ("waiting", Value::Number(u64::try_from(waiting).unwrap_or(u64::MAX))),
                    ("refused", Value::Number(self.refused[index].swap(0, Ordering::Relaxed))),
                ],
            );
        }
    }

    /// How many requests wait for a turn now, all operators together.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.table().waiting
    }

    /// How many requests wait for one operator's turn now.
    #[cfg(test)]
    pub(crate) fn waiting_for(&self, operator: &Id) -> usize {
        self.table().operators.get(operator).map_or(0, |queue| queue.waiting)
    }

    /// How many operators' turns are held now.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.table().operators.values().filter(|queue| queue.gate.available_permits() == 0).count()
    }

    /// Whether one operator's turn is held now.
    #[cfg(test)]
    pub(crate) fn is_held(&self, operator: &Id) -> bool {
        self.table().operators.get(operator).is_some_and(|queue| queue.gate.available_permits() == 0)
    }

    /// How many operators the table remembers now: those with a turn held or a request waiting.
    #[cfg(test)]
    pub(crate) fn remembered(&self) -> usize {
        self.table().operators.len()
    }

    /// How many abandoned transactions are being rolled back now, each with its turn still held.
    #[cfg(test)]
    pub(crate) fn ending(&self) -> usize {
        self.seen.ending.load(Ordering::Acquire)
    }

    /// How many commits are running now, and how many requests are waiting for one's answer.
    #[cfg(test)]
    pub(crate) fn committing(&self) -> (usize, usize) {
        (self.seen.committing.load(Ordering::Acquire), self.seen.answering.load(Ordering::Acquire))
    }

    /// The names of the bounds, for a test of the log.
    #[cfg(test)]
    pub(crate) fn bound_names() -> [&'static str; 3] {
        Met::ALL.map(Met::name)
    }
}

/// One request that waits for a turn, from when it is counted until it has the turn or goes away.
struct Waiting {
    turns: Arc<Turns>,
    operator: Id,
    asking: Option<Asking>,
}

impl Waiting {
    async fn wait(mut self) -> Result<Turn, Refusal> {
        let turns = self.turns.clone();
        let mut stopping = turns.stopping.subscribe();
        let deadline = tokio::time::Instant::now() + turns.wait;
        let Some(asking) = self.asking.as_mut() else { return Err(Refusal::Internal) };
        let got = tokio::select! {
            biased;
            _ = stopping.wait_for(|stopping| *stopping) => None,
            () = tokio::time::sleep_until(deadline) => {
                turns.note(Met::Wait, turns.table().waiting);
                None
            }
            permit = asking => Some(permit),
        };
        match got {
            // The turn is made before this stops counting as waiting, so the operator's queue is never
            // seen idle in between.
            Some(Ok(permit)) => {
                let turn = Turn::new(&turns, &self.operator, permit);
                if *stopping.borrow() {
                    drop(turn);
                    return Err(Refusal::Unavailable);
                }
                if tokio::time::Instant::now() >= deadline {
                    turns.note(Met::Wait, turns.table().waiting);
                    drop(turn);
                    return Err(Refusal::Unavailable);
                }
                Ok(turn)
            }
            Some(Err(_)) => Err(Refusal::Internal),
            None => Err(Refusal::Unavailable),
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut table = self.turns.table();
        // Dropped under the table's lock: a permit that had been assigned to this request and not yet
        // taken goes to the next in the queue, or back.
        self.asking = None;
        table.waiting = table.waiting.saturating_sub(1);
        if let Some(queue) = table.operators.get_mut(&self.operator) {
            queue.waiting = queue.waiting.saturating_sub(1);
            if queue.is_idle() {
                table.operators.remove(&self.operator);
            }
        }
    }
}

/// One aggregate wait slot reserved in [`Turns::table`] for a downstream semaphore wait (`MT-187`).
pub(crate) struct WaitSlot {
    turns: Arc<Turns>,
}

impl Drop for WaitSlot {
    fn drop(&mut self) {
        let mut table = self.turns.table();
        table.waiting = table.waiting.saturating_sub(1);
    }
}

/// One operator's turn, held until this is dropped.
pub(crate) struct Turn {
    turns: Arc<Turns>,
    operator: Id,
    permit: Option<OwnedSemaphorePermit>,
}

impl Turn {
    fn new(turns: &Arc<Turns>, operator: &Id, permit: OwnedSemaphorePermit) -> Self {
        Self { turns: turns.clone(), operator: operator.clone(), permit: Some(permit) }
    }
}

impl std::fmt::Debug for Turn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Turn(..)")
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.turns.give_back(&self.operator, self.permit.take());
    }
}

/// A transaction that can be brought to its end where the request's end cannot drop it.
pub(crate) trait Ends: Send + 'static {
    /// Locks the audit chain heads the transaction will append to: its last locks.
    fn lock_heads(&mut self) -> impl Future<Output = Result<(), ownrmm_db::Error>> + Send;
    /// Appends the audit entries and commits.
    fn finish(self) -> impl Future<Output = Result<(), ownrmm_db::Error>> + Send;
    /// Rolls back, and returns when the database has said so or cannot.
    fn abandon(self) -> impl Future<Output = RolledBack> + Send;
}

impl Ends for PlatformTx {
    fn lock_heads(&mut self) -> impl Future<Output = Result<(), ownrmm_db::Error>> + Send {
        self.lock_pending_audit_chain()
    }

    fn finish(self) -> impl Future<Output = Result<(), ownrmm_db::Error>> + Send {
        self.commit()
    }

    fn abandon(self) -> impl Future<Output = RolledBack> + Send {
        self.rollback()
    }
}

impl Ends for TenantTx {
    fn lock_heads(&mut self) -> impl Future<Output = Result<(), ownrmm_db::Error>> + Send {
        self.lock_audit_chains()
    }

    fn finish(self) -> impl Future<Output = Result<(), ownrmm_db::Error>> + Send {
        self.commit()
    }

    fn abandon(self) -> impl Future<Output = RolledBack> + Send {
        self.rollback()
    }
}

/// A transaction and the turn it was begun under, which end together (MT-95, "A turn is held until its
/// transaction has ended").
///
/// The transaction is used through this as if it were held directly. When this is dropped with the
/// transaction still open, because the request's client went away or its handler returned without
/// committing, the transaction and the turn go to a task that awaits the rollback and lets the turn go
/// when that returns: answered, with the error of the statement that was in flight, or with a connection
/// that failed. Each is the end as far as the server can know. Such a task holds one of the pool's
/// connections, so there are never more of them than the pool has.
#[cfg(test)]
pub(crate) type CommitHook =
    std::sync::Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

pub(crate) struct Kept<T: Ends> {
    tx: Option<T>,
    turn: Option<Turn>,
}

impl<T: Ends> Kept<T> {
    /// A transaction that was begun under `turn`; `None` for one that takes no operator's row.
    pub(crate) fn new(tx: T, turn: Option<Turn>) -> Self {
        Self { tx: Some(tx), turn }
    }

    /// Appends the audit entries and commits, in a task that holds the transaction and the turn from the
    /// commit's start: sqlx's `commit` takes the transaction for itself, so one that ran in the request's
    /// own future could not be handed over when that future is dropped. The change is committed or not as
    /// the database answers, whatever becomes of the request meanwhile, and the turn is let go when the
    /// answer is in.
    ///
    /// # Errors
    ///
    /// A database failure, as [`database_refusal`] answers it, with nothing of the transaction kept; and
    /// [`Refusal::Internal`] when the task did not come back, which is the runtime going away.
    pub(crate) async fn commit(self, state: &Shared) -> Result<(), Refusal> {
        self.commit_then(state, || {}).await
    }

    /// As [`Kept::commit`], running a non-blocking `on_commit` callback inside the spawned commit task as
    /// soon as the database commits (before releasing the turn). Because the callback lives inside the
    /// commit task, an operator HTTP disconnect mid-commit can never commit a revocation or tenant archive
    /// without also closing the affected live agent channels (`PR-110`, `MT-97`, `TM-6`).
    ///
    /// # Errors
    ///
    /// As [`Kept::commit`]. On error, `on_commit` is not called.
    pub(crate) async fn commit_then<F>(self, state: &Shared, on_commit: F) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        self.commit_inner(state, on_commit, false).await
    }

    /// As [`Kept::commit_then`], also running `on_commit` when `tx.finish()` returns an uncertain failure
    /// (such as a lost `COMMIT` acknowledgment). Use ONLY for idempotent read-only wakeups (`wake_policy`,
    /// `request_sweep`) so an uncertain commit never strands a connected PC on an old policy (`MT-62`,
    /// `MT-115`, `PR-95`, `PR-175.3`).
    ///
    /// # Errors
    ///
    /// As [`Kept::commit`].
    pub(crate) async fn commit_then_or_uncertain<F>(self, state: &Shared, on_commit: F) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        self.commit_inner(state, on_commit, true).await
    }

    async fn commit_inner<F>(mut self, state: &Shared, on_commit: F, run_on_uncertain: bool) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        let (Some(tx), turn) = (self.tx.take(), self.turn.take()) else {
            return Err(Refusal::Internal);
        };
        let turns = turn.as_ref().map(|turn| turn.turns.clone());
        let counted = turns.as_ref().map(|turns| Counted::begin(turns, |seen| &seen.committing));
        #[cfg(test)]
        let hook = state.commit_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        #[cfg(test)]
        let commit_fault = state.policy_commit_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let watermark_notify = state.watermark_notify.clone();
        let committing = tokio::spawn(async move {
            #[cfg(test)]
            if let Some(hook) = hook {
                hook().await;
            }
            #[cfg(test)]
            let (committed, simulated_unavailable) = match commit_fault {
                None => (tx.finish().await, false),
                Some(crate::channel::CommitFault::CommitThenError) => (tx.finish().await, true),
                Some(crate::channel::CommitFault::RollbackAndError) => {
                    let _ = tx.abandon().await;
                    (Ok(()), true)
                }
            };
            #[cfg(not(test))]
            let (committed, simulated_unavailable) = (tx.finish().await, false);
            if committed.is_ok() && !simulated_unavailable {
                on_commit();
                if let Some(notify) = watermark_notify {
                    notify.notify_one();
                }
            } else if run_on_uncertain {
                on_commit();
            }
            // The count goes down before the turn is given back.
            drop(counted);
            drop(turn);
            (committed, simulated_unavailable)
        });
        let _answering = turns.as_ref().map(|turns| Counted::begin(turns, |seen| &seen.answering));
        match committing.await {
            Ok((Ok(()), false)) => Ok(()),
            Ok((Ok(()), true)) => Err(Refusal::Unavailable),
            Ok((Err(error), _)) => Err(database_refusal(state, &error)),
            Err(_) => Err(Refusal::Internal),
        }
    }
}

impl<T: Ends> Kept<T> {
    /// Gives the transaction up and returns when its rollback has returned, with the turn let go: for a
    /// request that must ask the pool for something more once this transaction has kept nothing. Until then
    /// the rows this held are held, and the pool is asked for nothing (MT-95). The rollback runs in a task,
    /// as a dropped transaction's does, so that it ends whatever becomes of the request meanwhile.
    pub(crate) async fn rolled_back(mut self) {
        let Some(tx) = self.tx.take() else { return };
        let turn = self.turn.take();
        let counted = turn.as_ref().map(|turn| Counted::begin(&turn.turns, |seen| &seen.ending));
        let ending = tokio::spawn(async move {
            let _ = tx.abandon().await;
            drop(counted);
            drop(turn);
        });
        let _ = ending.await;
    }

    /// Gives the transaction up and returns when its rollback has returned, keeping the turn this was begun
    /// under: for a request that must record a refusal in a fresh transaction after rolling back its first,
    /// without releasing its turn or asking for a second (MT-95). Until the rollback returns, the pool is
    /// asked for nothing; if the caller is cancelled while waiting, the rollback task still drops the turn
    /// once the database has answered.
    pub(crate) async fn rolled_back_keeping_turn(mut self) -> Option<Turn> {
        let Some(tx) = self.tx.take() else { return self.turn.take() };
        let turn = self.turn.take();
        let counted = turn.as_ref().map(|turn| Counted::begin(&turn.turns, |seen| &seen.ending));
        let ending = tokio::spawn(async move {
            let _ = tx.abandon().await;
            drop(counted);
            turn
        });
        ending.await.ok().flatten()
    }
}

impl<T: Ends> Deref for Kept<T> {
    type Target = T;

    #[expect(clippy::expect_used, reason = "the transaction is taken only by `commit` and `drop`, which consume this")]
    fn deref(&self) -> &T {
        self.tx.as_ref().expect("a transaction until it is committed")
    }
}

impl<T: Ends> DerefMut for Kept<T> {
    #[expect(clippy::expect_used, reason = "the transaction is taken only by `commit` and `drop`, which consume this")]
    fn deref_mut(&mut self) -> &mut T {
        self.tx.as_mut().expect("a transaction until it is committed")
    }
}

impl<T: Ends> Drop for Kept<T> {
    fn drop(&mut self) {
        let Some(tx) = self.tx.take() else { return };
        let turn = self.turn.take();
        // Outside a runtime there is nothing to await with: the process is ending, and PostgreSQL ends
        // the transaction when the connection closes.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let counted = turn.as_ref().map(|turn| Counted::begin(&turn.turns, |seen| &seen.ending));
        runtime.spawn(async move {
            // However the rollback returns, the transaction's work is over as far as the server can know,
            // and the rows it held are free or about to be.
            let _ = tx.abandon().await;
            drop(counted);
            drop(turn);
        });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::entropy::new_id;

    const PATIENCE: Duration = Duration::from_secs(20);

    fn turns(wait: Duration, per_operator: usize, in_all: usize) -> (Arc<Turns>, Arc<crate::log::Captured>) {
        let (log, captured) = Log::captured();
        (Turns::new(wait, per_operator, in_all, log, Clock::start()), captured)
    }

    async fn until(what: &str, mut holds: impl FnMut() -> bool) {
        let began = Instant::now();
        while !holds() {
            assert!(began.elapsed() < PATIENCE, "it never came about that {what}");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Asks for a turn in a task of its own, and says in `order` when it has it.
    fn asking(
        turns: &Arc<Turns>,
        operator: &Id,
        name: usize,
        order: &Arc<Mutex<Vec<usize>>>,
    ) -> tokio::task::JoinHandle<Result<Turn, Refusal>> {
        let (turns, operator, order) = (turns.clone(), operator.clone(), order.clone());
        tokio::spawn(async move {
            let turn = turns.take(&operator).await;
            if turn.is_ok() {
                order.lock().expect("the list").push(name);
            }
            turn
        })
    }

    #[test]
    fn mt_95_a_turn_goes_to_those_who_wait_in_the_order_they_asked_and_to_no_newcomer() {
        ownrmm_db::testing::run(async {
            let (turns, _log) = turns(PATIENCE, 64, 64);
            let operator = new_id().expect("an identifier");
            let order = Arc::new(Mutex::new(Vec::new()));
            let first = turns.take(&operator).await.expect("a free turn");
            assert!(turns.is_held(&operator));
            assert_eq!((turns.held(), turns.waiting(), turns.remembered()), (1, 0, 1));

            // Forty ask while the turn is held, each counted before the next asks.
            let mut waiters = Vec::new();
            for name in 0..40 {
                waiters.push(asking(&turns, &operator, name, &order));
                until("the request is counted", || turns.waiting_for(&operator) == name + 1).await;
            }
            // The turn is passed on forty times. Each time, a newcomer asks in the same instant as the turn
            // is given back, and is given it only after everyone who was waiting.
            let mut held = first;
            let mut newcomers = Vec::new();
            for (passed, waiter) in waiters.into_iter().enumerate() {
                newcomers.push(asking(&turns, &operator, 1_000 + passed, &order));
                drop(held);
                held =
                    tokio::time::timeout(PATIENCE, waiter).await.expect("in time").expect("the task").expect("a turn");
                assert_eq!(turns.held(), 1, "one holder at a time");
            }
            // The newcomers were spawned one after another, and tasks do not ask in the order they were
            // spawned: the turn goes to whichever of them asked first, so each is taken as it comes.
            until("the newcomers are all counted", || turns.waiting_for(&operator) == 40).await;
            while !newcomers.is_empty() {
                drop(held);
                until("a newcomer has the turn", || newcomers.iter().any(tokio::task::JoinHandle::is_finished)).await;
                let next = newcomers.iter().position(tokio::task::JoinHandle::is_finished).expect("one is finished");
                held = newcomers.remove(next).await.expect("the task").expect("a turn");
                assert_eq!(turns.held(), 1, "one holder at a time");
            }
            drop(held);
            let got = order.lock().expect("the list").clone();
            let waited: Vec<usize> = (0..40).collect();
            assert_eq!(got[..40], waited[..], "those who waited got the turn in the order they asked");
            assert!(got[40..].iter().all(|name| *name >= 1_000), "and every newcomer after them");
            // Nothing is kept for an operator with no turn held and nobody waiting.
            assert_eq!((turns.held(), turns.waiting(), turns.remembered()), (0, 0, 0));
        });
    }

    #[test]
    fn mt_95_operators_do_not_wait_for_each_other_and_a_place_given_up_moves_the_rest_up() {
        ownrmm_db::testing::run(async {
            let (turns, _log) = turns(PATIENCE, 8, 8);
            let (ada, bea) = (new_id().expect("an identifier"), new_id().expect("an identifier"));
            let order = Arc::new(Mutex::new(Vec::new()));
            let adas = turns.take(&ada).await.expect("a free turn");
            // Another operator's turn is free while the first is held.
            let beas = turns.take(&bea).await.expect("another operator's turn");
            assert_eq!((turns.held(), turns.remembered()), (2, 2));
            drop(beas);
            assert_eq!((turns.held(), turns.remembered()), (1, 1));

            let mut waiters = Vec::new();
            for name in 0..3 {
                waiters.push(asking(&turns, &ada, name, &order));
                until("the request is counted", || turns.waiting_for(&ada) == name + 1).await;
            }
            // The second goes away while it waits: its place is given up, and the count falls.
            waiters.remove(1).abort();
            until("the place is given up", || turns.waiting_for(&ada) == 2).await;
            assert_eq!(turns.waiting(), 2);
            drop(adas);
            let first = waiters.remove(0).await.expect("the task").expect("a turn");
            // The one that is next goes away in the instant it is given the turn, or just before: either
            // way the turn is not lost, and nothing is left behind.
            drop(first);
            let last = waiters.remove(0);
            last.abort();
            let _ = last.await;
            until("nothing is kept", || turns.remembered() == 0).await;
            assert_eq!((turns.held(), turns.waiting()), (0, 0));
            assert_eq!(order.lock().expect("the list").first(), Some(&0));
            // And the operator's turn can be taken again.
            drop(turns.take(&ada).await.expect("a free turn"));
        });
    }

    #[test]
    fn mt_95_the_wait_for_a_turn_meets_each_bound_at_its_number_and_the_log_names_no_operator() {
        ownrmm_db::testing::run(async {
            let wait = Duration::from_millis(400);
            let (turns, log) = turns(wait, 2, 3);
            let (ada, bea, cy) =
                (new_id().expect("an identifier"), new_id().expect("an identifier"), new_id().expect("an identifier"));
            let order = Arc::new(Mutex::new(Vec::new()));
            let adas = turns.take(&ada).await.expect("a free turn");
            let beas = turns.take(&bea).await.expect("a free turn");

            // Two may wait for one operator. The third is refused at once, with `429`, and takes no place.
            let asked = Instant::now();
            let mut waiters = Vec::new();
            for name in 0..2 {
                waiters.push(asking(&turns, &ada, name, &order));
                until("the request is counted", || turns.waiting_for(&ada) == name + 1).await;
            }
            assert_eq!(turns.take(&ada).await.err(), Some(Refusal::RateLimited { retry_after_s: 1 }));
            assert_eq!(turns.waiting_for(&ada), 2);
            // Three may wait in all. The fourth is refused at once, with `503`, though its own operator's
            // queue has room.
            waiters.push(asking(&turns, &bea, 2, &order));
            until("the request is counted", || turns.waiting() == 3).await;
            assert_eq!(turns.take(&bea).await.err(), Some(Refusal::Unavailable));
            assert_eq!((turns.waiting_for(&bea), turns.waiting()), (1, 3));
            // A request whose operator's turn is free waits for nothing and is not refused.
            drop(turns.take(&cy).await.expect("a free turn while the queues are full"));

            // Each of the three that wait is answered `503` when its wait runs out, and not before.
            for waiter in waiters {
                let answer = tokio::time::timeout(PATIENCE, waiter).await.expect("in time").expect("the task");
                assert_eq!(answer.err(), Some(Refusal::Unavailable));
            }
            assert!(asked.elapsed() >= wait, "a wait ran out after {:?}", asked.elapsed());
            assert_eq!((turns.waiting(), turns.held(), turns.remembered()), (0, 2, 2));
            drop((adas, beas));
            assert_eq!(turns.remembered(), 0);

            // One line for each bound, with numbers and a fixed word, and no identifier.
            let lines = log.lines();
            let refused: Vec<serde_json::Value> = lines
                .iter()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON object"))
                .filter(|line| line["event"] == "turn_refused")
                .collect();
            let mut bounds: Vec<&str> = refused.iter().filter_map(|line| line["bound"].as_str()).collect();
            bounds.sort_unstable();
            let mut names = Turns::bound_names();
            names.sort_unstable();
            assert_eq!(bounds, names, "{lines:?}");
            for line in &lines {
                for operator in [&ada, &bea, &cy] {
                    assert!(!line.contains(operator.as_str()), "a log line names an operator: {line}");
                }
            }
            let of = |bound: &str| refused.iter().find(|line| line["bound"] == bound).expect("a line").clone();
            assert_eq!((of("operator")["waiting"].as_u64(), of("server")["waiting"].as_u64()), (Some(2), Some(3)));
        });
    }

    #[test]
    fn mt_95_a_server_that_is_stopping_answers_whoever_waits_and_leaves_a_held_turn_alone() {
        ownrmm_db::testing::run(async {
            let (turns, _log) = turns(PATIENCE, 8, 8);
            let (ada, bea) = (new_id().expect("an identifier"), new_id().expect("an identifier"));
            let order = Arc::new(Mutex::new(Vec::new()));
            let adas = turns.take(&ada).await.expect("a free turn");
            let mut waiters = Vec::new();
            for name in 0..3 {
                waiters.push(asking(&turns, &ada, name, &order));
                until("the request is counted", || turns.waiting_for(&ada) == name + 1).await;
            }
            turns.stop();
            for waiter in waiters {
                let answer = tokio::time::timeout(PATIENCE, waiter).await.expect("at once").expect("the task");
                assert_eq!(answer.err(), Some(Refusal::Unavailable));
            }
            // The turn that is held is held still. A request that would have to wait is refused; one whose
            // operator's turn is free goes on, as anything in flight does.
            assert!(turns.is_held(&ada));
            assert_eq!(turns.take(&ada).await.err(), Some(Refusal::Unavailable));
            drop(turns.take(&bea).await.expect("a free turn"));
            drop(adas);
            assert_eq!((turns.held(), turns.waiting(), turns.remembered()), (0, 0, 0));
        });
    }

    /// `MT-95`, `P1.2q`, `Q-82`, `Q-83` (`F520`): when shutdown or wait timeout becomes ready simultaneously
    /// with a released semaphore permit before the waiter polls again, `Waiting::wait` must refuse with
    /// `Refusal::Unavailable` (503) rather than granting a new turn.
    #[test]
    fn mt_95_shutdown_and_timeout_take_priority_over_simultaneously_ready_permit() {
        ownrmm_db::testing::run(async {
            // 1. Shutdown vs simultaneously ready permit.
            let (t1, _log1) = turns(PATIENCE, 8, 8);
            let ada = new_id().expect("an identifier");
            let held = t1.take(&ada).await.expect("free turn");
            let mut waiter = std::pin::pin!(t1.take(&ada));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(waiter.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(t1.waiting_for(&ada), 1);

            // Signal stop AND release the permit before polling the waiter again.
            t1.stop();
            drop(held);
            let answer = waiter.await;
            assert_eq!(
                answer.err(),
                Some(Refusal::Unavailable),
                "F520: stop() must beat a simultaneously ready permit"
            );
            assert_eq!((t1.held(), t1.waiting(), t1.remembered()), (0, 0, 0));

            // 2. Timeout vs simultaneously ready permit.
            let (t2, log2) = turns(Duration::from_millis(40), 8, 8);
            let bea = new_id().expect("an identifier");
            let held2 = t2.take(&bea).await.expect("free turn");
            let mut waiter2 = std::pin::pin!(t2.take(&bea));
            assert!(matches!(waiter2.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(t2.waiting_for(&bea), 1);

            // Let deadline pass without polling waiter2, then drop held2 right before polling waiter2.
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(held2);
            let answer2 = waiter2.await;
            assert_eq!(
                answer2.err(),
                Some(Refusal::Unavailable),
                "F520: expired deadline must beat a simultaneously ready permit"
            );
            assert_eq!((t2.held(), t2.waiting(), t2.remembered()), (0, 0, 0));
            let saw_wait_log = log2
                .lines()
                .iter()
                .any(|line| line.contains("\"event\":\"turn_refused\"") && line.contains("\"bound\":\"wait\""));
            assert!(saw_wait_log, "F520: timeout refusal must log Met::Wait");
        });
    }
}
