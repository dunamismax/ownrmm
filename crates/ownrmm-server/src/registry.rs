//! In-memory registry of authenticated agent channels (`PR-51`, `PR-58`, `PR-110`, `PR-115`, `PR-122`,
//! `PR-134`, `PR-145`, `PR-149`, `PR-160`, `MT-97`).
//!
//! Each device holds at most one active connection (`active`). When a newer connection `C2` authenticates
//! for a device that already holds `C1`, `C1` is moved to `superseded` and signalled to enter its bounded
//! 5-second ping probe (`PR-51`, `PR-160`). Teardown removes a device's live mapping if and only if the
//! mapping still names that connection's `session_id`, so a late close of `C1` never disturbs `C2`.
//!
//! Device revocation (`PR-110`) and tenant archiving (`MT-97`) signal **both** the active connection and any
//! superseded connections in their 5-second probe window with `Revoked` (`4403`, `PR-160`), preempting any
//! lower-priority signal (`Displaced` or `QueueOverflow`) without ever blocking on a connection's outbound
//! frame queue.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use ownrmm_db::TenantScope;
use ownrmm_proto::channel::{ServerFrame, UpdateOffer};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::intent::SIGNED_MODE_FEATURE;
use ownrmm_proto::job::{JobOffer, START_GRANT_FEATURE};
use ownrmm_proto::sign::Envelope;
use ownrmm_proto::terminal::TERMINAL_FEATURE;
use ownrmm_proto::update::UPDATE_FEATURE;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

use crate::terminals::{Moment, NotOpened, Opening, Terminal, TerminalLink};

/// Out-of-band control signal for one live or displaced channel connection.
///
/// Priority order: [`Self::Revoked`] > [`Self::Displaced`] > [`Self::QueueOverflow`]. A higher-priority
/// signal always overwrites a lower-priority one and wakes the connection immediately.
#[derive(Debug, Clone)]
pub enum ControlSignal {
    /// Device was revoked or its tenant was archived: close immediately with `4403` (`PR-110`, `MT-97`).
    Revoked,
    /// Displaced by a newer authenticated connection: stop protocol frames, ping for up to 5 seconds,
    /// record `duplicate_identity` (`live_pong`) if answered and `rapid_replace` did not durably commit,
    /// then close `4409` (`PR-51`, `PR-160`).
    Displaced {
        /// The replacing connection's `session_id`.
        new_session_id: Id,
        /// Replacement count in the 10-minute window when this displacement happened.
        replacements_in_window: u32,
        /// Outcome of `C2`'s `rapid_replace` persistence when `rapid_replace` triggered (`Some`), or `None`
        /// when `rapid_replace` did not trigger. Resolves to `Some(true)` iff `C2` durably committed, or
        /// `Some(false)` if `C2` failed or exited early (`PR-51`, `PR-160`).
        rapid_replace_outcome: Option<watch::Receiver<Option<bool>>>,
    },
    /// The per-connection outbound queue was full when a server frame was offered: send `bye`
    /// (`rate_limited`) and close `4429` (`PR-115`).
    QueueOverflow,
}

impl ControlSignal {
    const fn priority(&self) -> u8 {
        match self {
            Self::QueueOverflow => 1,
            Self::Displaced { .. } => 2,
            Self::Revoked => 3,
        }
    }
}

/// Thread-safe, prioritized control channel for one connection. Never blocks a sender and cannot lose
/// wakeups across `tokio::select!` (`watch::Sender::send_if_modified`).
pub struct ChannelSignal {
    tx: watch::Sender<Option<ControlSignal>>,
}

impl fmt::Debug for ChannelSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let current = self.tx.borrow().clone();
        f.debug_struct("ChannelSignal").field("current", &current).finish()
    }
}

impl ChannelSignal {
    /// Creates an empty signal handle.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (tx, _rx) = watch::channel(None);
        Arc::new(Self { tx })
    }

    /// Sets `signal` if its priority strictly exceeds any signal already stored, and wakes every waiter.
    pub fn trigger(&self, signal: ControlSignal) {
        let _ = self.tx.send_if_modified(|current| {
            if current.as_ref().is_none_or(|existing| signal.priority() > existing.priority()) {
                *current = Some(signal);
                true
            } else {
                false
            }
        });
    }

    /// Returns the current signal, if any.
    #[must_use]
    pub fn current(&self) -> Option<ControlSignal> {
        self.tx.borrow().clone()
    }

    /// Whether [`ControlSignal::Revoked`] is set.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        matches!(*self.tx.borrow(), Some(ControlSignal::Revoked))
    }

    /// Waits until any signal is set (returning immediately if one is already set).
    pub async fn wait_any(&self) -> ControlSignal {
        let mut rx = self.tx.subscribe();
        loop {
            if let Some(signal) = rx.borrow_and_update().clone() {
                return signal;
            }
            if rx.changed().await.is_err() {
                return ControlSignal::Revoked;
            }
        }
    }

    /// Waits specifically until [`ControlSignal::Revoked`] is set (returning immediately if already set).
    pub async fn wait_revoked(&self) {
        let mut rx = self.tx.subscribe();
        loop {
            if matches!(*rx.borrow_and_update(), Some(ControlSignal::Revoked)) {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Snapshot of a device's currently registered live connection (`PR-149`, `P1.3`, `P1.4e`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveConnectionInfo {
    /// This connection's session identifier (`PR-50`).
    pub session_id: Id,
    /// The device's tenant identifier.
    pub tenant_id: Id,
    /// Negotiated protocol version (e.g. `1`, `PR-42`, `PR-149`).
    pub protocol_version: u32,
    /// Whether `hello` has been received (`PR-58`).
    pub hello_received: bool,
    /// Intersection of server and agent features (`PR-122`, `PR-149`).
    pub negotiated_features: BTreeSet<String>,
    /// Server wall-clock timestamp (ms) when the connection last sent a frame or connected.
    pub last_seen_ms: u64,
}

/// Outcome of registering a newly authenticated connection in [`ChannelRegistry`].
#[derive(Debug)]
pub struct RegisteredChannel {
    /// Strictly monotonic registration generation assigned under the registry lock, so out-of-order
    /// handshake completions can never overwrite a newer connection's presence (`MT-40`).
    pub generation: u64,
    /// Coalescing wakeup handle fired when this device's compiled policy hash changes (`MT-115`).
    pub policy_wake: Arc<Notify>,
    /// Fired when the tenant has a new list of operators' keys (`MT-165`, item 5).
    pub trust_wake: Arc<Notify>,
    /// The terminals of this connection (`RT-56`).
    pub terminals: Arc<TerminalLink>,
    /// If a previous live connection was displaced, its `session_id` and replacement count in window.
    pub displaced: Option<DisplacedInfo>,
}

/// Reports whether the replacing connection's `rapid_replace` alert durably committed (`PR-51`, `PR-160`).
///
/// Dropping without calling [`Self::finish`] signals `Some(false)` so the displaced connection's `live_pong`
/// fallback still persists the alert if `C2` exits early.
pub struct RapidReplaceReporter {
    tx: Option<watch::Sender<Option<bool>>>,
}

impl fmt::Debug for RapidReplaceReporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RapidReplaceReporter").field("pending", &self.tx.is_some()).finish()
    }
}

impl RapidReplaceReporter {
    /// Records the durable commit outcome of `C2`'s `rapid_replace` persistence attempt.
    pub(crate) fn finish(mut self, persisted: bool) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(persisted));
        }
    }
}

impl Drop for RapidReplaceReporter {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(false));
        }
    }
}

/// Details returned when a newly authenticated connection displaced an existing live connection.
#[derive(Debug)]
pub struct DisplacedInfo {
    /// The displaced connection's `session_id`.
    pub previous_session_id: Id,
    /// How many replacements occurred for this device inside the 10-minute monotonic window.
    pub replacements_in_window: u32,
    /// `true` when this replacement reached or exceeded the `rapid_replace` threshold (`PR-51`, `PR-160`).
    pub rapid_replace_triggered: bool,
    /// Reporter wired to the displaced connection's `ControlSignal::Displaced` when `rapid_replace_triggered`.
    pub rapid_replace_outcome: Option<RapidReplaceReporter>,
}

/// One outbound server frame queued for transmission over a live channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedFrame {
    /// Optional request sequence number this frame replies to (`Some` for reply frames, `None` for
    /// unsolicited server frames, `PR-56`).
    pub re: Option<u64>,
    /// The server frame payload.
    pub frame: ServerFrame,
    /// The rollout and the version that an `update.offer` is for: its answer names neither (`PR-226`).
    pub offer: Option<(Id, Version)>,
}

/// Failure returned by [`ChannelRegistry::send_frame`] or [`ChannelRegistry::send_reply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelSendError {
    /// Device has no active authenticated connection.
    NotConnected,
    /// Connection has not sent `hello` yet (`PR-58`).
    AwaitingHello,
    /// Frame requires an optional feature not negotiated on this connection (`PR-122`, `PR-149`).
    FeatureNotNegotiated,
    /// Frame's `is_reply()` requirement disagreed with the caller's `re` parameter (`PR-56`).
    InvalidFrame,
    /// Connection's bounded outbound queue was full; connection was signalled to close `4429` (`PR-115`).
    QueueFull,
}

/// Result of polling a connection's `busy` and `journal_full` backoff timers (`PR-76`, `PR-145`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackoffStatus {
    /// No backoff timer is active.
    None,
    /// At least one backoff timer is still active; dispatch remains paused until this instant.
    Pending(Instant),
    /// A previously active backoff timer just expired at or before `now` and has been cleared.
    ExpiredNow,
}

/// Outcome of reserving a per-device `policy.set` delivery slot (`PR-95`, `PR-175` item 3, `MT-115`).
#[derive(Debug)]
pub enum PolicySendReservation {
    /// Device has an exclusive in-flight reservation; call [`PolicySendGuard::commit`] after writing the frame.
    Reserved(PolicySendGuard),
    /// A `policy.set` frame is already in flight or was sent recently; wait `remaining_ms` before retrying.
    RateLimited {
        /// Milliseconds remaining until `policy_set_min_interval` elapses (or an in-flight write settles).
        remaining_ms: u64,
    },
}

/// RAII guard for one in-flight `policy.set` write (`PR-95`, `PR-175` item 3).
///
/// Dropping without calling [`Self::commit`] releases the in-flight reservation without advancing `last_sent`.
pub struct PolicySendGuard {
    registry: Arc<ChannelRegistry>,
    device_id: Id,
    token: u64,
    min_interval_ms: u64,
    settled: bool,
}

impl fmt::Debug for PolicySendGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySendGuard")
            .field("token", &self.token)
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}

impl PolicySendGuard {
    /// Completes the in-flight `policy.set` reservation, recording a monotonic `last_sent` timestamp.
    pub fn commit(mut self, completed_mono_ms: u64) {
        self.settled = true;
        self.registry.inner.lock().unwrap_or_else(PoisonError::into_inner).policy_sends.commit(
            &self.device_id,
            self.token,
            completed_mono_ms,
            self.min_interval_ms,
        );
    }
}

impl Drop for PolicySendGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.registry
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .policy_sends
                .release(&self.device_id, self.token);
        }
    }
}

struct LiveEntry {
    session_id: Id,
    scope: TenantScope,
    tenant_id: Id,
    protocol_version: u32,
    hello_received: bool,
    /// When the first `hello` came.
    hello_ms: Option<u64>,
    negotiated_features: BTreeSet<String>,
    last_seen_ms: u64,
    outbound: mpsc::Sender<QueuedFrame>,
    signal: Arc<ChannelSignal>,
    job_wake: Arc<Notify>,
    policy_wake: Arc<Notify>,
    trust_wake: Arc<Notify>,
    terminals: Arc<TerminalLink>,
    /// The machine said that it has no pseudo-terminal (`RT-47`).
    lacks_terminals: bool,
    busy_until: Option<Instant>,
    journal_full_until: Option<Instant>,
    replay_sent: bool,
}

struct SupersededEntry {
    session_id: Id,
    tenant_id: Id,
    signal: Arc<ChannelSignal>,
}

/// Bounded per-device sliding-window counter of connection replacements (`PR-51`, `PR-160`).
struct ReplacementTracker {
    window_ms: u64,
    limit: u32,
    capacity: usize,
    entries: HashMap<Id, VecDeque<u64>>,
}

impl ReplacementTracker {
    fn new(window_ms: u64, limit: u32, capacity: usize) -> Self {
        Self { window_ms, limit: limit.max(1), capacity: capacity.max(1), entries: HashMap::new() }
    }

    fn prune_queue(queue: &mut VecDeque<u64>, window_ms: u64, now_ms: u64) {
        while let Some(&oldest) = queue.front() {
            if now_ms.saturating_sub(oldest) >= window_ms {
                let _ = queue.pop_front();
            } else {
                break;
            }
        }
    }

    fn record(&mut self, device_id: &Id, now_ms: u64) -> (u32, bool) {
        let max_per_device = usize::try_from(self.limit).unwrap_or(3).max(64);
        if let Some(queue) = self.entries.get_mut(device_id) {
            Self::prune_queue(queue, self.window_ms, now_ms);
            if queue.len() >= max_per_device {
                let _ = queue.pop_front();
            }
            queue.push_back(now_ms);
            let count = u32::try_from(queue.len()).unwrap_or(u32::MAX);
            return (count, count >= self.limit);
        }

        if self.entries.len() >= self.capacity {
            let window_ms = self.window_ms;
            self.entries.retain(|_, queue| {
                Self::prune_queue(queue, window_ms, now_ms);
                !queue.is_empty()
            });
        }
        if self.entries.len() >= self.capacity {
            // Still at capacity with all entries active: evict the device whose newest replacement is oldest.
            if let Some(evict_key) =
                self.entries.iter().min_by_key(|(_, queue)| queue.back().copied().unwrap_or(0)).map(|(k, _)| k.clone())
            {
                let _ = self.entries.remove(&evict_key);
            }
        }

        let mut queue = VecDeque::with_capacity(usize::try_from(self.limit).unwrap_or(4));
        queue.push_back(now_ms);
        self.entries.insert(device_id.clone(), queue);
        (1, 1 >= self.limit)
    }
}

/// Bounded per-device rate-limit tracker for `policy.set` (`PR-95`, `PR-175` item 3, `MT-115`).
///
/// Tracks `device_id -> last_sent_mono_ms` across reconnects and active in-flight writes so overlapping
/// connections cannot both pass the gate and late completions never move `last_sent` backward.
struct PolicySendTracker {
    capacity: usize,
    next_token: u64,
    last_sent: HashMap<Id, u64>,
    in_flight: HashMap<Id, (u64, u64)>,
}

impl PolicySendTracker {
    fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), next_token: 1, last_sent: HashMap::new(), in_flight: HashMap::new() }
    }

    fn reserve(&mut self, device_id: &Id, now_mono_ms: u64, min_interval_ms: u64) -> Result<u64, u64> {
        if let Some(&(_, started_ms)) = self.in_flight.get(device_id) {
            let elapsed = now_mono_ms.saturating_sub(started_ms);
            return Err(min_interval_ms.saturating_sub(elapsed).max(1));
        }
        if min_interval_ms > 0
            && let Some(&prev) = self.last_sent.get(device_id)
        {
            let elapsed = now_mono_ms.saturating_sub(prev);
            if elapsed < min_interval_ms {
                return Err(min_interval_ms.saturating_sub(elapsed));
            }
        }
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1).max(1);
        self.in_flight.insert(device_id.clone(), (token, now_mono_ms));
        Ok(token)
    }

    fn release(&mut self, device_id: &Id, token: u64) {
        if self.in_flight.get(device_id).is_some_and(|&(active, _)| active == token) {
            let _ = self.in_flight.remove(device_id);
        }
    }

    fn commit(&mut self, device_id: &Id, token: u64, now_mono_ms: u64, min_interval_ms: u64) {
        self.release(device_id, token);
        if min_interval_ms == 0 {
            return;
        }
        if let Some(slot) = self.last_sent.get_mut(device_id) {
            *slot = (*slot).max(now_mono_ms);
            return;
        }
        if self.last_sent.len() >= self.capacity {
            self.last_sent.retain(|_, &mut prev| now_mono_ms.saturating_sub(prev) < min_interval_ms);
        }
        if self.last_sent.len() >= self.capacity
            && let Some(evict_key) = self.last_sent.iter().min_by_key(|&(_, &ts)| ts).map(|(k, _)| k.clone())
        {
            let _ = self.last_sent.remove(&evict_key);
        }
        self.last_sent.insert(device_id.clone(), now_mono_ms);
    }
}

struct RegistryInner {
    next_generation: u64,
    active: HashMap<Id, LiveEntry>,
    superseded: HashMap<Id, Vec<SupersededEntry>>,
    by_tenant: HashMap<Id, HashSet<Id>>,
    replacements: ReplacementTracker,
    policy_sends: PolicySendTracker,
}

/// Process-wide in-memory registry of live and displaced agent channels.
pub struct ChannelRegistry {
    outbound_capacity: usize,
    inner: Mutex<RegistryInner>,
}

impl fmt::Debug for ChannelRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ChannelRegistry")
            .field("active", &inner.active.len())
            .field("superseded_devices", &inner.superseded.len())
            .field("outbound_capacity", &self.outbound_capacity)
            .finish_non_exhaustive()
    }
}

impl ChannelRegistry {
    /// Creates an empty registry with the given per-connection outbound queue capacity and `PR-160`
    /// rapid-replacement bounds.
    #[must_use]
    pub fn new(
        outbound_capacity: usize,
        rapid_replace_window_ms: u64,
        rapid_replace_limit: u32,
        rapid_replace_entries: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            outbound_capacity: outbound_capacity.max(1),
            inner: Mutex::new(RegistryInner {
                next_generation: 0,
                active: HashMap::new(),
                superseded: HashMap::new(),
                by_tenant: HashMap::new(),
                replacements: ReplacementTracker::new(
                    rapid_replace_window_ms,
                    rapid_replace_limit,
                    rapid_replace_entries,
                ),
                policy_sends: PolicySendTracker::new(rapid_replace_entries),
            }),
        })
    }

    /// Creates an empty registry with an explicit bound on the `policy.set` rate-limit tracker (`PR-175`,
    /// `MT-115`).
    #[must_use]
    pub fn with_policy_tracker_capacity(
        outbound_capacity: usize,
        rapid_replace_window_ms: u64,
        rapid_replace_limit: u32,
        rapid_replace_entries: usize,
        policy_tracker_entries: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            outbound_capacity: outbound_capacity.max(1),
            inner: Mutex::new(RegistryInner {
                next_generation: 0,
                active: HashMap::new(),
                superseded: HashMap::new(),
                by_tenant: HashMap::new(),
                replacements: ReplacementTracker::new(
                    rapid_replace_window_ms,
                    rapid_replace_limit,
                    rapid_replace_entries,
                ),
                policy_sends: PolicySendTracker::new(policy_tracker_entries),
            }),
        })
    }

    /// Registers a newly verified connection before its `PR-134` second read and `welcome`.
    ///
    /// Returns the connection's bounded outbound receiver, its prioritized [`ChannelSignal`], its coalescing
    /// job-dispatch [`Notify`] handle (`PR-145`), and any displaced connection details (`PR-51`, `PR-160`).
    /// If an older connection `C1` was active for `device_id`, `C1` is moved into `superseded` and
    /// immediately signalled [`ControlSignal::Displaced`].
    #[must_use]
    pub fn register(
        &self,
        scope: TenantScope,
        device_id: Id,
        session_id: Id,
        protocol_version: u32,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) -> (mpsc::Receiver<QueuedFrame>, Arc<ChannelSignal>, Arc<Notify>, RegisteredChannel) {
        let (outbound_tx, outbound_rx) = mpsc::channel(self.outbound_capacity);
        let signal = ChannelSignal::new();
        let job_wake = Arc::new(Notify::new());
        let policy_wake = Arc::new(Notify::new());
        let trust_wake = Arc::new(Notify::new());
        let terminals = TerminalLink::new(now_mono_ms);
        let tenant_id = scope.tenant().clone();

        let entry = LiveEntry {
            session_id: session_id.clone(),
            scope,
            tenant_id: tenant_id.clone(),
            protocol_version,
            hello_received: false,
            hello_ms: None,
            negotiated_features: BTreeSet::new(),
            last_seen_ms: now_wall_ms,
            outbound: outbound_tx,
            signal: signal.clone(),
            job_wake: job_wake.clone(),
            policy_wake: policy_wake.clone(),
            trust_wake: trust_wake.clone(),
            terminals: terminals.clone(),
            lacks_terminals: false,
            busy_until: None,
            journal_full_until: None,
            replay_sent: false,
        };

        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.next_generation = inner.next_generation.saturating_add(1);
        let generation = inner.next_generation;
        let previous = inner.active.insert(device_id.clone(), entry);
        inner.by_tenant.entry(tenant_id).or_default().insert(device_id.clone());

        let displaced = previous.map(|old| {
            let (replacements_in_window, rapid_replace_triggered) = inner.replacements.record(&device_id, now_mono_ms);
            let old_session_id = old.session_id.clone();
            let old_signal = old.signal.clone();
            old.terminals.lose();
            inner.superseded.entry(device_id).or_default().push(SupersededEntry {
                session_id: old.session_id,
                tenant_id: old.tenant_id,
                signal: old.signal,
            });
            let (rapid_replace_tx, rapid_replace_rx) = if rapid_replace_triggered {
                let (tx, rx) = watch::channel(None);
                (Some(RapidReplaceReporter { tx: Some(tx) }), Some(rx))
            } else {
                (None, None)
            };
            old_signal.trigger(ControlSignal::Displaced {
                new_session_id: session_id,
                replacements_in_window,
                rapid_replace_outcome: rapid_replace_rx,
            });
            DisplacedInfo {
                previous_session_id: old_session_id,
                replacements_in_window,
                rapid_replace_triggered,
                rapid_replace_outcome: rapid_replace_tx,
            }
        });

        drop(inner);
        (outbound_rx, signal, job_wake, RegisteredChannel { generation, policy_wake, trust_wake, terminals, displaced })
    }

    /// Marks `hello` as received and stores the negotiated feature intersection on the active connection
    /// matching `(device_id, session_id)` (`PR-58`, `PR-122`, `PR-149`).
    pub fn mark_hello(&self, device_id: &Id, session_id: &Id, negotiated_features: BTreeSet<String>, now_wall_ms: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.active.get_mut(device_id)
            && entry.session_id == *session_id
        {
            entry.hello_received = true;
            let _ = entry.hello_ms.get_or_insert(now_wall_ms);
            entry.negotiated_features = negotiated_features;
            entry.last_seen_ms = now_wall_ms;
        }
    }

    /// Notes whether a device said that it has no pseudo-terminal (`RT-47`). One that says nothing is asked.
    pub fn note_lacks_terminals(&self, device_id: &Id, session_id: &Id, lacks: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.active.get_mut(device_id).filter(|entry| entry.session_id == *session_id) {
            entry.lacks_terminals = lacks;
        }
    }

    /// The connection of a device that a terminal would be bound to (`MT-159`, item 4; `RT-17`).
    ///
    /// # Errors
    ///
    /// [`NotOpened`], when there is none that can carry one.
    pub fn terminal_connection(&self, device_id: &Id) -> Result<Id, NotOpened> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = inner.active.get(device_id).filter(|entry| entry.hello_received).ok_or(NotOpened::Offline)?;
        if !entry.negotiated_features.contains(TERMINAL_FEATURE) {
            return Err(NotOpened::Outdated);
        }
        if entry.lacks_terminals {
            return Err(NotOpened::Unsupported);
        }
        Ok(entry.session_id.clone())
    }

    /// Puts a terminal into the connection `session_id` of a device, in one step with the look whether it still is the device's
    /// (`MT-159`, item 4; `RT-17`, `RT-46`).
    ///
    /// # Errors
    ///
    /// [`NotOpened`], and nothing is put in.
    pub fn open_terminal(
        &self,
        device_id: &Id,
        session_id: &Id,
        opening: Opening,
        now: Moment,
    ) -> Result<Terminal, NotOpened> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = inner.active.get(device_id).filter(|entry| entry.session_id == *session_id && entry.hello_received);
        let entry = entry.ok_or(NotOpened::Offline)?;
        if !entry.negotiated_features.contains(TERMINAL_FEATURE) {
            return Err(NotOpened::Outdated);
        }
        entry.terminals.put(opening, now)
    }

    /// Updates the in-memory `last_seen_ms` timestamp for the active connection matching `(device_id,
    /// session_id)` (`PR-63`, `MT-40`).
    pub fn touch_seen(&self, device_id: &Id, session_id: &Id, now_wall_ms: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.active.get_mut(device_id)
            && entry.session_id == *session_id
        {
            entry.last_seen_ms = now_wall_ms;
        }
    }

    /// Removes a connection on teardown.
    ///
    /// Removes the device's active mapping **if and only if** it still points to `session_id`, and removes
    /// any matching `superseded` entry (`PR-145`, `PR-160`). A displaced connection closing late therefore
    /// never clears a newer live connection.
    pub fn unregister(&self, tenant_id: &Id, device_id: &Id, session_id: &Id) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let removed_active = inner.active.get(device_id).is_some_and(|entry| entry.session_id == *session_id);
        if removed_active && let Some(entry) = inner.active.remove(device_id) {
            entry.terminals.lose();
        }
        if let Some(list) = inner.superseded.get_mut(device_id) {
            list.retain(|entry| entry.session_id != *session_id);
            if list.is_empty() {
                let _ = inner.superseded.remove(device_id);
            }
        }
        let still_present = inner.active.contains_key(device_id) || inner.superseded.contains_key(device_id);
        if !still_present && let Some(devices) = inner.by_tenant.get_mut(tenant_id) {
            let _ = devices.remove(device_id);
            if devices.is_empty() {
                let _ = inner.by_tenant.remove(tenant_id);
            }
        }
    }

    /// Signals `Revoked` (`4403`) on both the active connection and any superseded connection still in its
    /// 5-second ping window for `device_id` inside `tenant_id` (`PR-110`, `PR-134`, `PR-160`).
    ///
    /// Returns the number of connections signalled. Never blocks.
    pub fn revoke_device(&self, tenant_id: &Id, device_id: &Id) -> usize {
        let signals = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out = Vec::new();
            if let Some(entry) = inner.active.get(device_id)
                && entry.tenant_id == *tenant_id
            {
                entry.terminals.revoke();
                out.push(entry.signal.clone());
            }
            if let Some(list) = inner.superseded.get(device_id) {
                for entry in list {
                    if entry.tenant_id == *tenant_id {
                        out.push(entry.signal.clone());
                    }
                }
            }
            out
        };
        let count = signals.len();
        for signal in signals {
            signal.trigger(ControlSignal::Revoked);
        }
        count
    }

    /// Signals `Revoked` (`4403`) on every active and superseded connection belonging to `tenant_id`
    /// (`MT-97`, `PR-160`). Returns the number of connections signalled. Never blocks.
    pub fn revoke_tenant(&self, tenant_id: &Id) -> usize {
        let signals = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let mut out = Vec::new();
            if let Some(devices) = inner.by_tenant.get(tenant_id) {
                for device_id in devices {
                    if let Some(entry) = inner.active.get(device_id)
                        && entry.tenant_id == *tenant_id
                    {
                        entry.terminals.revoke();
                        out.push(entry.signal.clone());
                    }
                    if let Some(list) = inner.superseded.get(device_id) {
                        for entry in list {
                            if entry.tenant_id == *tenant_id {
                                out.push(entry.signal.clone());
                            }
                        }
                    }
                }
            }
            out
        };
        let count = signals.len();
        for signal in signals {
            signal.trigger(ControlSignal::Revoked);
        }
        count
    }

    /// Enqueues an unsolicited [`ServerFrame`] (`re: None`) onto a connected device's bounded outbound queue
    /// without blocking.
    ///
    /// Enforces `PR-56` (rejects reply frames with [`ChannelSendError::InvalidFrame`]), `PR-58` (no server
    /// work before `hello`), `PR-122` / `PR-149` (no unnegotiated feature frames and no full `job.offer`
    /// without `job.start-grant`), and `PR-115` (if the bounded queue of 64 frames is full, signals
    /// [`ControlSignal::QueueOverflow`] so the connection closes with `bye` + `4429`).
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSendError`] without blocking the caller or disturbing any other connection.
    pub fn send_frame(&self, device_id: &Id, frame: ServerFrame) -> Result<(), ChannelSendError> {
        self.enqueue(device_id, None, frame, None)
    }

    /// Enqueues a reply [`ServerFrame`] (`re: Some(re_seq)`) onto a connected device's bounded outbound queue
    /// without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelSendError`] without blocking the caller or disturbing any other connection.
    pub fn send_reply(&self, device_id: &Id, re_seq: u64, frame: ServerFrame) -> Result<(), ChannelSendError> {
        self.enqueue(device_id, Some(re_seq), frame, None)
    }

    /// Enqueues the `update.offer` of a rollout (`UP-37`, `UP-38`).
    ///
    /// Checks `session_id`, `hello` state, and `update.v1` negotiation atomically under the same lock that clones
    /// the session's outbound sender so an offer never leaks onto a replacement connection.
    ///
    /// # Errors
    ///
    /// As [`Self::send_frame`].
    pub fn send_offer(
        &self,
        device_id: &Id,
        session_id: &Id,
        rollout: &Id,
        version: Version,
        manifest: Envelope,
    ) -> Result<(), ChannelSendError> {
        let frame = ServerFrame::UpdateOffer(UpdateOffer { manifest });
        self.enqueue_for_session(device_id, Some(session_id), None, frame, Some((rollout.clone(), version)))
    }

    /// The session of a device's connection that speaks `update.v1`, and when its first `hello` came.
    #[must_use]
    pub fn hello_of(&self, device_id: &Id) -> Option<(Id, u64)> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = inner.active.get(device_id)?;
        let hello_ms = entry.hello_ms.filter(|_| entry.negotiated_features.contains(UPDATE_FEATURE))?;
        Some((entry.session_id.clone(), hello_ms))
    }

    /// The connected devices that speak `update.v1`, by tenant.
    #[must_use]
    pub fn who_takes_updates(&self) -> Vec<(TenantScope, Vec<Id>)> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut by_tenant: BTreeMap<Id, (TenantScope, Vec<Id>)> = BTreeMap::new();
        for (device_id, entry) in &inner.active {
            if entry.hello_ms.is_some() && entry.negotiated_features.contains(UPDATE_FEATURE) {
                by_tenant
                    .entry(entry.tenant_id.clone())
                    .or_insert_with(|| (entry.scope.clone(), Vec::new()))
                    .1
                    .push(device_id.clone());
            }
        }
        by_tenant.into_values().collect()
    }

    fn enqueue(
        &self,
        device_id: &Id,
        re: Option<u64>,
        frame: ServerFrame,
        offer: Option<(Id, Version)>,
    ) -> Result<(), ChannelSendError> {
        self.enqueue_for_session(device_id, None, re, frame, offer)
    }

    fn enqueue_for_session(
        &self,
        device_id: &Id,
        expected_session: Option<&Id>,
        re: Option<u64>,
        frame: ServerFrame,
        offer: Option<(Id, Version)>,
    ) -> Result<(), ChannelSendError> {
        if is_reply_frame(&frame) != re.is_some() {
            return Err(ChannelSendError::InvalidFrame);
        }
        let (outbound, signal) = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = inner.active.get(device_id) else {
                return Err(ChannelSendError::NotConnected);
            };
            // A newer connection has its own last outcome to tell first (`UP-37`, item 2).
            if expected_session.is_some_and(|expected| entry.session_id != *expected) {
                return Err(ChannelSendError::NotConnected);
            }
            if !entry.hello_received || (expected_session.is_some() && entry.hello_ms.is_none()) {
                return Err(ChannelSendError::AwaitingHello);
            }
            if let Some(feature) = frame.feature()
                && !entry.negotiated_features.contains(feature)
            {
                return Err(ChannelSendError::FeatureNotNegotiated);
            }
            // PR-145, PR-149: never send a full executable job offer unless `job.start-grant` is in force.
            if matches!(frame, ServerFrame::JobOffer(JobOffer::Full(_)))
                && !entry.negotiated_features.contains(START_GRANT_FEATURE)
            {
                return Err(ChannelSendError::FeatureNotNegotiated);
            }
            (entry.outbound.clone(), entry.signal.clone())
        };

        match outbound.try_send(QueuedFrame { re, frame, offer }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                signal.trigger(ControlSignal::QueueOverflow);
                Err(ChannelSendError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(ChannelSendError::NotConnected),
        }
    }

    /// Returns a snapshot of the active connection for `device_id`, if any.
    #[must_use]
    pub fn connection_info(&self, device_id: &Id) -> Option<LiveConnectionInfo> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.active.get(device_id).map(|entry| LiveConnectionInfo {
            session_id: entry.session_id.clone(),
            tenant_id: entry.tenant_id.clone(),
            protocol_version: entry.protocol_version,
            hello_received: entry.hello_received,
            negotiated_features: entry.negotiated_features.clone(),
            last_seen_ms: entry.last_seen_ms,
        })
    }

    /// Wakes `device_id`'s live channel in memory to check for eligible queued jobs (`PR-145`).
    ///
    /// Never blocks. Returns `false` if the device is not connected, has not sent `hello`, has not
    /// negotiated `job.start-grant`, or is currently backed off after `busy` or `journal_full`.
    pub fn wake_device(&self, device_id: &Id) -> bool {
        let now = Instant::now();
        let wake = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = inner.active.get(device_id) else {
                return false;
            };
            if !entry.hello_received || !entry.negotiated_features.contains(START_GRANT_FEATURE) {
                return false;
            }
            if entry.busy_until.is_some_and(|until| until > now)
                || entry.journal_full_until.is_some_and(|until| until > now)
            {
                return false;
            }
            entry.job_wake.clone()
        };
        wake.notify_one();
        true
    }

    /// Wakes `device_id`'s live connection to evaluate policy delivery if it has completed `hello`
    /// (`PR-95`, `MT-115`; gated on `hello_received` only, independent of optional features).
    pub fn wake_policy(&self, device_id: &Id) {
        let wake = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.active.get(device_id).filter(|entry| entry.hello_received).map(|entry| entry.policy_wake.clone())
        };
        if let Some(wake) = wake {
            wake.notify_one();
        }
    }

    /// Wakes every connected post-`hello` device of `tenant` to re-evaluate policy delivery (`MT-287` item 2).
    pub fn wake_policy_of_tenant(&self, tenant: &Id) {
        let wakes: Vec<_> = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let devices = inner.by_tenant.get(tenant).into_iter().flatten();
            devices
                .filter_map(|device| inner.active.get(device))
                .filter(|entry| entry.hello_received)
                .map(|entry| entry.policy_wake.clone())
                .collect()
        };
        for wake in wakes {
            wake.notify_one();
        }
    }

    /// Wakes the connections of `tenant`'s PCs that speak the feature, to be sent its new key list (`MT-165`, item 5).
    /// One that has not sent `hello` yet reads the list right after it.
    pub fn wake_trust_of_tenant(&self, tenant: &Id) {
        let wakes: Vec<_> = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let devices = inner.by_tenant.get(tenant).into_iter().flatten();
            devices
                .filter_map(|device| inner.active.get(device))
                .filter(|entry| entry.hello_received && entry.negotiated_features.contains(SIGNED_MODE_FEATURE))
                .map(|entry| entry.trust_wake.clone())
                .collect()
        };
        for wake in wakes {
            wake.notify_one();
        }
    }

    /// Atomically reserves a per-device `policy.set` delivery slot under `PR-95`'s 1-per-minute rate limit
    /// (`PR-175` item 3, `MT-115`).
    #[must_use]
    pub fn reserve_policy_send(
        self: &Arc<Self>,
        device_id: &Id,
        now_mono_ms: u64,
        min_interval_ms: u64,
    ) -> PolicySendReservation {
        let reserved = self.inner.lock().unwrap_or_else(PoisonError::into_inner).policy_sends.reserve(
            device_id,
            now_mono_ms,
            min_interval_ms,
        );
        match reserved {
            Ok(token) => PolicySendReservation::Reserved(PolicySendGuard {
                registry: Arc::clone(self),
                device_id: device_id.clone(),
                token,
                min_interval_ms,
                settled: false,
            }),
            Err(remaining_ms) => PolicySendReservation::RateLimited { remaining_ms },
        }
    }

    /// Marks the currently active connection for `device_id` to replay unacknowledged `sent` offers and wakes
    /// it if it has already completed `hello` with `job.start-grant`.
    ///
    /// Used when a displaced connection committed `claim_queued_jobs` just before observing displacement so
    /// the replacement connection never strands a newly `sent` job even if its own `replay_after_hello` ran
    /// before that commit.
    pub fn request_sent_replay(&self, device_id: &Id) {
        let wake = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = inner.active.get_mut(device_id) else {
                return;
            };
            entry.replay_sent = true;
            if entry.hello_received && entry.negotiated_features.contains(START_GRANT_FEATURE) {
                Some(entry.job_wake.clone())
            } else {
                None
            }
        };
        if let Some(wake) = wake {
            wake.notify_one();
        }
    }

    /// Atomically takes and clears a pending `replay_sent` flag on the active connection matching
    /// `(device_id, session_id)`.
    #[must_use]
    pub fn take_sent_replay(&self, device_id: &Id, session_id: &Id) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = inner.active.get_mut(device_id) else {
            return false;
        };
        if entry.session_id != *session_id {
            return false;
        }
        std::mem::take(&mut entry.replay_sent)
    }

    /// Records a `busy` backoff deadline on the active connection matching `(device_id, session_id)` (`PR-76`).
    pub fn set_busy_until(&self, device_id: &Id, session_id: &Id, until: Instant) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.active.get_mut(device_id)
            && entry.session_id == *session_id
        {
            entry.busy_until = Some(until);
        }
    }

    /// Records a `journal_full` backoff deadline on the active connection matching `(device_id, session_id)`
    /// (`PR-145`).
    pub fn set_journal_full_until(&self, device_id: &Id, session_id: &Id, until: Instant) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.active.get_mut(device_id)
            && entry.session_id == *session_id
        {
            entry.journal_full_until = Some(until);
        }
    }

    /// Clears `busy` backoff on the active connection matching `(device_id, session_id)` (`PR-76`).
    pub fn clear_busy_for_session(&self, device_id: &Id, session_id: &Id) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = inner.active.get_mut(device_id)
            && entry.session_id == *session_id
        {
            entry.busy_until = None;
        }
    }

    /// Whether the active connection matching `(device_id, session_id)` is currently backed off after `busy`
    /// or `journal_full` at `now`.
    #[must_use]
    pub fn is_job_dispatch_backed_off(&self, device_id: &Id, session_id: &Id, now: Instant) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.active.get(device_id).is_some_and(|entry| {
            entry.session_id == *session_id
                && (entry.busy_until.is_some_and(|until| until > now)
                    || entry.journal_full_until.is_some_and(|until| until > now))
        })
    }

    /// Polls and clears any expired `busy` or `journal_full` backoff deadline on the active connection
    /// matching `(device_id, session_id)` relative to `now` (`PR-76`, `PR-145`).
    #[must_use]
    pub fn poll_job_backoff(&self, device_id: &Id, session_id: &Id, now: Instant) -> BackoffStatus {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = inner.active.get_mut(device_id) else {
            return BackoffStatus::None;
        };
        if entry.session_id != *session_id {
            return BackoffStatus::None;
        }
        let mut cleared_any = false;
        if entry.busy_until.is_some_and(|u| u <= now) {
            entry.busy_until = None;
            cleared_any = true;
        }
        if entry.journal_full_until.is_some_and(|u| u <= now) {
            entry.journal_full_until = None;
            cleared_any = true;
        }
        // Only ready to dispatch again once BOTH `busy_until` and `journal_full_until` have elapsed.
        let pending = match (entry.busy_until, entry.journal_full_until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        match pending {
            Some(deadline) => BackoffStatus::Pending(deadline),
            None if cleared_any => BackoffStatus::ExpiredNow,
            None => BackoffStatus::None,
        }
    }

    /// Groups all currently connected, dispatch-eligible devices (`hello` received, `job.start-grant`
    /// negotiated, not backed off at `now`) by tenant for the single-statement-per-tenant reconcile (`PR-145`).
    #[must_use]
    pub fn connected_tenants_for_reconcile(&self, now: Instant) -> Vec<(TenantScope, Vec<Id>)> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut by_tenant: HashMap<Id, (TenantScope, Vec<Id>)> = HashMap::new();
        for (device_id, entry) in &inner.active {
            if !entry.hello_received
                || !entry.negotiated_features.contains(START_GRANT_FEATURE)
                || entry.busy_until.is_some_and(|until| until > now)
                || entry.journal_full_until.is_some_and(|until| until > now)
            {
                continue;
            }
            by_tenant
                .entry(entry.tenant_id.clone())
                .or_insert_with(|| (entry.scope.clone(), Vec::new()))
                .1
                .push(device_id.clone());
        }
        by_tenant.into_values().collect()
    }

    /// Number of currently registered active device connections.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active.len()
    }

    /// Number of currently tracked superseded connections in their 5-second probe window.
    #[must_use]
    pub fn superseded_count(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).superseded.values().map(Vec::len).sum()
    }
}

/// Exhaustively classifies whether a [`ServerFrame`] is a reply (`PR-56`, `PR-61`, `PR-116`, `PR-153`, `PR-164`).
const fn is_reply_frame(frame: &ServerFrame) -> bool {
    match frame {
        ServerFrame::HeartbeatAck(_)
        | ServerFrame::Error(_)
        | ServerFrame::JobStartGrant(_)
        | ServerFrame::JobStartRefusal(_)
        | ServerFrame::InventoryAck(_)
        | ServerFrame::PolicyReportAck(_)
        | ServerFrame::EventLogReportAck(_)
        | ServerFrame::AgentUninstallAck(_)
        | ServerFrame::RemoteAccessReportAck(_)
        | ServerFrame::PatchReportAck(_)
        | ServerFrame::BackupReportAck(_) => true,
        ServerFrame::JobOffer(_)
        | ServerFrame::JobOutputAck(_)
        | ServerFrame::JobResultAck(_)
        | ServerFrame::JobCancel(_)
        | ServerFrame::PolicySet(_)
        | ServerFrame::UpdateOffer(_)
        | ServerFrame::AgentUninstall(_)
        | ServerFrame::TrustKeys(_)
        | ServerFrame::TrustExceptions(_)
        | ServerFrame::TrustChange(_)
        | ServerFrame::TrustWithdraw(_)
        | ServerFrame::TerminalOpen(_)
        | ServerFrame::TerminalInput(_)
        | ServerFrame::TerminalResize(_)
        | ServerFrame::TerminalLease(_)
        | ServerFrame::TerminalClose(_)
        | ServerFrame::Bye(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use ownrmm_db::cross_tenant::Claimed;
    use ownrmm_proto::channel::{HeartbeatAck, ServerFrame};
    use ownrmm_proto::encoding::FixedBytes;
    use ownrmm_proto::job::{JobRef, StartGrant, StartNonce};

    use super::*;

    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16])
    }

    fn scope(tenant: &Id, device: &Id) -> TenantScope {
        TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: device.clone() }).expect("scope")
    }

    #[test]
    fn pr_51_pr_160_late_unregister_of_displaced_connection_preserves_new_live_mapping() {
        let reg = ChannelRegistry::new(64, 600_000, 3, 16);
        let (tenant, device) = (id(1), id(2));
        let (s1, s2) = (id(10), id(11));

        let (_rx1, sig1, _w1, r1) = reg.register(scope(&tenant, &device), device.clone(), s1.clone(), 1, 1000, 100);
        assert!(r1.displaced.is_none());
        assert_eq!((reg.active_count(), reg.superseded_count()), (1, 0));

        let (_rx2, sig2, _w2, r2) = reg.register(scope(&tenant, &device), device.clone(), s2.clone(), 1, 2000, 200);
        let disp = r2.displaced.expect("displaced");
        assert_eq!(disp.previous_session_id, s1);
        assert_eq!((disp.replacements_in_window, disp.rapid_replace_triggered), (1, false));
        assert_eq!((reg.active_count(), reg.superseded_count()), (1, 1));
        assert!(matches!(sig1.current(), Some(ControlSignal::Displaced { .. })));
        assert!(sig2.current().is_none());

        // Late close of C1 removes only superseded C1 and keeps C2 active.
        reg.unregister(&tenant, &device, &s1);
        assert_eq!((reg.active_count(), reg.superseded_count()), (1, 0));
        assert_eq!(reg.connection_info(&device).expect("C2 live").session_id, s2);
    }

    #[test]
    fn pr_110_pr_160_revoke_signals_both_active_and_superseded_and_preempts_displaced() {
        let reg = ChannelRegistry::new(64, 600_000, 3, 16);
        let (tenant, device) = (id(1), id(2));
        let (s1, s2) = (id(10), id(11));

        let (_rx1, sig1, _w1, _) = reg.register(scope(&tenant, &device), device.clone(), s1.clone(), 1, 1000, 100);
        let (_rx2, sig2, _w2, _) = reg.register(scope(&tenant, &device), device.clone(), s2.clone(), 1, 2000, 200);
        assert!(matches!(sig1.current(), Some(ControlSignal::Displaced { .. })));

        // Wrong tenant cannot revoke.
        assert_eq!(reg.revoke_device(&id(99), &device), 0);
        assert!(!sig1.is_revoked() && !sig2.is_revoked());

        // Right tenant revokes BOTH active C2 and superseded C1.
        assert_eq!(reg.revoke_device(&tenant, &device), 2);
        assert!(sig1.is_revoked());
        assert!(sig2.is_revoked());
    }

    #[test]
    fn pr_51_pr_160_rapid_replace_triggers_at_third_in_window_and_tracker_is_bounded() {
        let reg = ChannelRegistry::new(64, 600_000, 3, 2);
        let tenant = id(1);
        let device = id(2);
        let _ = reg.register(scope(&tenant, &device), device.clone(), id(10), 1, 1000, 0);
        let (_, _, _, r1) = reg.register(scope(&tenant, &device), device.clone(), id(11), 1, 1000, 1_000);
        assert_eq!(
            r1.displaced.as_ref().map(|d| (d.replacements_in_window, d.rapid_replace_triggered)),
            Some((1, false))
        );
        let (_, _, _, r2) = reg.register(scope(&tenant, &device), device.clone(), id(12), 1, 1000, 2_000);
        assert_eq!(
            r2.displaced.as_ref().map(|d| (d.replacements_in_window, d.rapid_replace_triggered)),
            Some((2, false))
        );
        let (_, _, _, r3) = reg.register(scope(&tenant, &device), device.clone(), id(13), 1, 1000, 599_999);
        assert_eq!(
            r3.displaced.as_ref().map(|d| (d.replacements_in_window, d.rapid_replace_triggered)),
            Some((3, true))
        );

        // After 10 minutes pass since all three replacements, the window resets cleanly.
        let (_, _, _, r4) = reg.register(scope(&tenant, &device), device.clone(), id(14), 1, 1000, 1_200_000);
        assert_eq!(
            r4.displaced.as_ref().map(|d| (d.replacements_in_window, d.rapid_replace_triggered)),
            Some((1, false))
        );

        // Capacity bound (2 devices) never grows past 2.
        for dev in [id(3), id(4), id(5)] {
            let _ = reg.register(scope(&tenant, &dev), dev.clone(), id(20), 1, 1000, 1_200_001);
            let _ = reg.register(scope(&tenant, &dev), dev, id(21), 1, 1000, 1_200_002);
        }
        assert!(reg.inner.lock().unwrap_or_else(PoisonError::into_inner).replacements.entries.len() <= 2);
    }

    #[test]
    fn pr_58_pr_115_pr_122_pr_149_send_frame_checks_hello_features_and_queue_overflow() {
        let reg = ChannelRegistry::new(2, 600_000, 3, 16);
        let (tenant, device, session) = (id(1), id(2), id(10));
        let (_rx, sig, _w, _) = reg.register(scope(&tenant, &device), device.clone(), session.clone(), 1, 1000, 100);

        // PR-56: reply frames must use `send_reply`, not `send_frame`.
        assert_eq!(
            reg.send_frame(&device, ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: 1 })),
            Err(ChannelSendError::InvalidFrame)
        );
        assert_eq!(
            reg.send_reply(&device, 1, ServerFrame::JobCancel(JobRef { job_id: id(8) })),
            Err(ChannelSendError::InvalidFrame)
        );

        // PR-58: before hello, send_frame refuses.
        assert_eq!(
            reg.send_frame(&device, ServerFrame::JobCancel(JobRef { job_id: id(8) })),
            Err(ChannelSendError::AwaitingHello)
        );

        // After hello without `job.start-grant`, feature frames are refused (PR-122, PR-149).
        reg.mark_hello(&device, &session, BTreeSet::new(), 1100);
        assert_eq!(
            reg.send_reply(
                &device,
                2,
                ServerFrame::JobStartGrant(StartGrant { job_id: id(9), nonce: StartNonce(FixedBytes([1; 32])) })
            ),
            Err(ChannelSendError::FeatureNotNegotiated)
        );

        // Fill outbound queue (capacity 2); third send returns QueueFull and triggers QueueOverflow (PR-115).
        assert_eq!(reg.send_frame(&device, ServerFrame::JobCancel(JobRef { job_id: id(1) })), Ok(()));
        assert_eq!(reg.send_reply(&device, 1, ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: 2 })), Ok(()));
        assert_eq!(
            reg.send_frame(&device, ServerFrame::JobCancel(JobRef { job_id: id(3) })),
            Err(ChannelSendError::QueueFull)
        );
        assert!(matches!(sig.current(), Some(ControlSignal::QueueOverflow)));
    }

    #[test]
    fn pr_160_replacement_tracker_bounds_per_device_queue_length() {
        let reg = ChannelRegistry::new(64, 600_000, 3, 16);
        let (tenant, device) = (id(1), id(2));
        let _ = reg.register(scope(&tenant, &device), device.clone(), id(10), 1, 1000, 0);
        for i in 1u64..=200 {
            let sid = Id::from_bytes(u128::from(i).to_be_bytes());
            let (_, _, _, r) = reg.register(scope(&tenant, &device), device.clone(), sid, 1, 1000, i);
            if i >= 3 {
                assert!(r.displaced.expect("disp").rapid_replace_triggered);
            }
        }
        let len = reg
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replacements
            .entries
            .get(&device)
            .expect("entry")
            .len();
        assert!(len <= 64, "per-device queue must stay bounded, got {len}");
    }

    /// `UP-37.2`, `UP-38`: `send_offer` must check `session_id` and enqueue onto that exact session atomically under
    /// one lock, never leaking an offer onto a replacement connection's outbound channel.
    #[test]
    fn up_37_2_up_38_send_offer_checks_session_and_enqueues_atomically() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use ownrmm_proto::encoding::{Bytes, FixedBytes, Version};
        use ownrmm_proto::sign::Envelope;

        let reg = ChannelRegistry::new(64, 600_000, 3, 16);
        let (tenant, device, rollout) = (id(1), id(2), id(3));
        let (s1, s2) = (id(10), id(11));
        let features = BTreeSet::from([UPDATE_FEATURE.to_owned()]);
        let manifest = Envelope {
            purpose: "ownrmm.release.v1".to_owned(),
            key_id: "test-key".to_owned(),
            payload: Bytes(b"{}".to_vec()),
            signature: FixedBytes([0u8; 64]),
        };

        // 1. Direct stale-session refusal.
        let (mut rx1, _, _, _) = reg.register(scope(&tenant, &device), device.clone(), s1.clone(), 1, 1000, 100);
        reg.mark_hello(&device, &s1, features.clone(), 1000);
        let (mut rx2, _, _, _) = reg.register(scope(&tenant, &device), device.clone(), s2.clone(), 1, 2000, 200);
        reg.mark_hello(&device, &s2, features.clone(), 2000);
        assert_eq!(
            reg.send_offer(&device, &s1, &rollout, Version::new(1, 5, 0), manifest.clone()),
            Err(ChannelSendError::NotConnected)
        );
        assert!(rx2.try_recv().is_err(), "stale session offer must never enqueue on replacement rx2");
        assert!(rx1.try_recv().is_err());

        // 2. Concurrent handoff stress: thread A swaps s1 -> s2 repeatedly while thread B calls send_offer for s1.
        //    Any offer meant for s1 must NEVER appear in s2's outbound receiver.
        let stop = Arc::new(AtomicBool::new(false));
        let reg_b = Arc::clone(&reg);
        let stop_b = Arc::clone(&stop);
        let dev_b = device.clone();
        let s1_b = s1.clone();
        let roll_b = rollout.clone();
        let man_b = manifest.clone();
        let sender = std::thread::spawn(move || {
            while !stop_b.load(Ordering::Relaxed) {
                let _ = reg_b.send_offer(&dev_b, &s1_b, &roll_b, Version::new(1, 5, 0), man_b.clone());
            }
        });
        for i in 0u64..4_000 {
            let (mut _rx_a, _, _, _) =
                reg.register(scope(&tenant, &device), device.clone(), s1.clone(), 1, 3000 + i, 300 + i);
            reg.mark_hello(&device, &s1, features.clone(), 3000 + i);
            let (mut rx_b, _, _, _) =
                reg.register(scope(&tenant, &device), device.clone(), s2.clone(), 1, 4000 + i, 400 + i);
            reg.mark_hello(&device, &s2, features.clone(), 4000 + i);
            std::thread::yield_now();
            assert!(
                rx_b.try_recv().is_err(),
                "send_offer for s1 leaked an UpdateOffer onto replacement session s2 on iteration {i}"
            );
        }
        stop.store(true, Ordering::Relaxed);
        sender.join().expect("sender thread");
    }

    /// `PR-95`, `PR-175.3`, `MT-115`: overlapping `policy.set` deliveries across reconnects must not both pass
    /// the rate-limit gate, uncommitted drops must release cleanly, and late completions must never move the
    /// recorded send timestamp backward.
    #[test]
    fn pr_95_pr_175_3_mt_115_policy_send_gate_blocks_overlap_and_monotonic_regression() {
        let reg = ChannelRegistry::new(64, 600_000, 3, 16);
        let device = id(42);

        // 1. Overlapping reservation while first write is in flight returns RateLimited.
        let PolicySendReservation::Reserved(g1) = reg.reserve_policy_send(&device, 1_000, 60_000) else {
            panic!("first reservation must succeed");
        };
        assert!(
            matches!(
                reg.reserve_policy_send(&device, 1_010, 60_000),
                PolicySendReservation::RateLimited { remaining_ms: 59_990 }
            ),
            "overlapping send must be rate-limited while g1 is in flight"
        );

        // 2. Dropping an uncommitted guard releases the in-flight lock without advancing last_sent.
        drop(g1);
        let PolicySendReservation::Reserved(g2) = reg.reserve_policy_send(&device, 1_020, 60_000) else {
            panic!("uncommitted drop must release reservation cleanly");
        };
        g2.commit(1_050);

        // 3. Monotonic commit: committing an earlier timestamp after 1_050 must never regress last_sent.
        reg.inner.lock().unwrap_or_else(PoisonError::into_inner).policy_sends.commit(&device, 0, 1_000, 60_000);
        assert!(
            matches!(
                reg.reserve_policy_send(&device, 61_000, 60_000),
                PolicySendReservation::RateLimited { remaining_ms: 50 }
            ),
            "late completion must never move last_sent backward from 1_050 to 1_000"
        );

        // 4. After 60_000 ms elapsed from 1_050, reservation succeeds again.
        let PolicySendReservation::Reserved(g3) = reg.reserve_policy_send(&device, 61_050, 60_000) else {
            panic!("reservation must succeed once min_interval_ms elapses");
        };
        g3.commit(61_060);
    }

    /// `PR-51`, `PR-160` (`F539`): `RapidReplaceReporter` signals `Some(false)` on early drop and `Some(true)`
    /// only when `finish(true)` commits, while non-rapid displacements carry `None`.
    #[test]
    fn pr_51_pr_160_rapid_replace_reporter_signals_false_on_early_drop_and_true_on_finish() {
        let reg = ChannelRegistry::new(64, 600_000, 3, 16);
        let (tenant, device) = (id(7), id(8));

        let (_, sig0, _, _) = reg.register(scope(&tenant, &device), device.clone(), id(10), 1, 1000, 0);
        let (_, sig1, _, r1) = reg.register(scope(&tenant, &device), device.clone(), id(11), 1, 1000, 10);
        assert!(r1.displaced.as_ref().expect("d1").rapid_replace_outcome.is_none());
        assert!(matches!(sig0.current(), Some(ControlSignal::Displaced { rapid_replace_outcome: None, .. })));

        let (_, sig2, _, r2) = reg.register(scope(&tenant, &device), device.clone(), id(12), 1, 1000, 20);
        assert!(r2.displaced.as_ref().expect("d2").rapid_replace_outcome.is_none());
        assert!(matches!(sig1.current(), Some(ControlSignal::Displaced { rapid_replace_outcome: None, .. })));

        // 3rd replacement: dropping `r3` without calling `finish` resolves receiver to `Some(false)`.
        let (_, sig3, _, r3) = reg.register(scope(&tenant, &device), device.clone(), id(13), 1, 1000, 30);
        let Some(ControlSignal::Displaced { rapid_replace_outcome: Some(rx3), .. }) = sig2.current() else {
            panic!("expected rapid_replace_outcome receiver on 3rd replacement");
        };
        assert_eq!(*rx3.borrow(), None);
        drop(r3);
        assert_eq!(*rx3.borrow(), Some(false));

        // 4th replacement: calling `finish(true)` resolves receiver to `Some(true)`.
        let (_, _, _, r4) = reg.register(scope(&tenant, &device), device.clone(), id(14), 1, 1000, 40);
        let Some(ControlSignal::Displaced { rapid_replace_outcome: Some(rx4), .. }) = sig3.current() else {
            panic!("expected rapid_replace_outcome receiver on 4th replacement");
        };
        r4.displaced.expect("d4").rapid_replace_outcome.expect("reporter").finish(true);
        assert_eq!(*rx4.borrow(), Some(true));
    }
}
