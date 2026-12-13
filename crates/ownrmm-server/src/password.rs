//! Hashing and checking passwords without blocking the server or letting them exhaust it.
//!
//! Argon2 takes tens of megabytes and a noticeable fraction of a second for each hash, by design. So each
//! one runs on the blocking pool, off the async runtime, and no more than
//! [`crate::state::Bounds::password_checks_at_once`] run at once: a burst of sign-ins waits its turn; it does
//! not multiply the server's memory. The rules for a password and its hash are `ownrmm_db::credentials`'s.
//!
//! **A turn belongs to the hash, not to the request.** A hash that has started runs to its end whatever
//! becomes of the request that asked for it: a blocking worker cannot be stopped. A client that hangs up
//! while its password is being hashed therefore frees nothing. The turn goes into the worker with the work
//! and comes back when the worker has finished, so the number of workers hashing never passes the limit,
//! however many clients come and go ([`Turns`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use ownrmm_db::credentials::PasswordHash;
use tokio::sync::Semaphore;

use crate::entropy::random_bytes;
use crate::respond::Refusal;
use crate::state::Shared;

/// The turns at hashing a password: as many as may be computed at once.
pub(crate) struct Turns {
    gate: Arc<Semaphore>,
    /// How many blocking workers are computing a hash at this moment.
    running: AtomicUsize,
    /// The most that ever were at one moment. Read by tests.
    most: AtomicUsize,
    /// How many hashes a worker has begun to compute since the server started: a sign-in that names no
    /// account counts, and one that was refused before its turn does not. Read by tests.
    begun: AtomicU64,
    /// How many requests are waiting for a turn at this moment. Read by tests.
    waiting: AtomicUsize,
}

/// One request that is waiting for a turn, from when it begins to wait until it has one or goes away.
struct Waiting<'a>(&'a Turns);

impl<'a> Waiting<'a> {
    fn begin(turns: &'a Turns) -> Self {
        turns.waiting.fetch_add(1, Ordering::AcqRel);
        Self(turns)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One blocking worker that is computing a hash, from when it starts to when it has finished.
struct Running(Arc<Turns>);

impl Running {
    fn begin(turns: Arc<Turns>) -> Self {
        let now = turns.running.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        turns.most.fetch_max(now, Ordering::AcqRel);
        turns.begun.fetch_add(1, Ordering::AcqRel);
        Self(turns)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Turns {
    /// `at_once` turns, and never fewer than one.
    pub(crate) fn new(at_once: usize) -> Arc<Self> {
        Arc::new(Self {
            gate: Arc::new(Semaphore::new(at_once.max(1))),
            running: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
            begun: AtomicU64::new(0),
            waiting: AtomicUsize::new(0),
        })
    }

    /// How many blocking workers are computing a hash now.
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::Acquire)
    }

    /// The most that have computed one at the same moment since the server started.
    #[cfg(test)]
    pub(crate) fn most(&self) -> usize {
        self.most.load(Ordering::Acquire)
    }

    /// How many hashes a worker has begun to compute since the server started.
    #[cfg(test)]
    pub(crate) fn begun(&self) -> u64 {
        self.begun.load(Ordering::Acquire)
    }

    /// Takes every turn that is free and keeps it until what this returns is dropped, so that a test can
    /// hold a request at the point where it waits to hash a password.
    #[cfg(test)]
    pub(crate) fn hold_all(&self) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        std::iter::from_fn(|| self.gate.clone().try_acquire_owned().ok()).collect()
    }

    /// How many requests are waiting for a turn now.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    /// Waits for a turn, then runs `work` on a blocking worker. `None` when the worker failed.
    ///
    /// The turn is the worker's: it is given back when `work` has returned, and not when the caller stops
    /// waiting. A caller that is dropped while it waits for a turn takes none.
    async fn take<T: Send + 'static>(self: &Arc<Self>, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let turn = {
            let _waiting = Waiting::begin(self);
            self.gate.clone().acquire_owned().await.ok()?
        };
        let turns = self.clone();
        tokio::task::spawn_blocking(move || {
            // Declared in this order so that the count goes down before the turn is given back: the workers
            // counted as running are never more than the turns that are out.
            let _turn = turn;
            let _running = Running::begin(turns);
            work()
        })
        .await
        .ok()
    }
}

/// Whether `password` is the password `hash` was made from.
///
/// With no hash, which is a sign-in that names no account or an account with no password, the server's
/// decoy hash is checked instead and the answer is no: such a sign-in costs what a real one costs, so its
/// timing says nothing about whether the account exists (TM-25).
pub(crate) async fn check(state: &Shared, hash: Option<PasswordHash>, password: String) -> bool {
    let real = hash.is_some();
    let hash = hash.unwrap_or_else(|| state.decoy_hash.clone());
    state.password_turns.take(move || hash.verify(password.as_bytes())).await.unwrap_or(false) && real
}

/// Hashes a new password with the server's current parameters and a fresh salt.
///
/// # Errors
///
/// [`Refusal::BadRequest`] for a password the rules refuse (fewer than 12 bytes or more than 128), and
/// [`Refusal::Internal`] when no random bytes are to be had.
pub(crate) async fn hash(state: &Shared, password: String) -> Result<PasswordHash, Refusal> {
    let salt = random_bytes().map_err(|_| Refusal::Internal)?;
    let params = state.bounds.password_params;
    state
        .password_turns
        .take(move || PasswordHash::create(password.as_bytes(), salt, params))
        .await
        .ok_or(Refusal::Internal)?
        .map_err(|_| Refusal::BadRequest)
}
