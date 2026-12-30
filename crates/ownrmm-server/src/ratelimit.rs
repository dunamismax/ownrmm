//! Rate limits keyed by a client's salted hash (PR-114, TM-13).
//!
//! A [`Limiter`] holds one rule: at most `limit` events in a window of `window_ms`. A key's window opens at
//! its first event and closes `window_ms` later; while it is open the key may have `limit` events, and the
//! next one is refused with the time until the window closes. The next event after it closes opens a new
//! window. A key can therefore have at most `limit` events in any window that starts at one of its own, and
//! at most twice that in a span of the same length that straddles two windows. `docs/security.md` says so
//! where it lists the limits.
//!
//! **Bounded.** A limiter remembers at most `capacity` keys. When it is full it first forgets every key whose
//! window has closed. If it is still full, every key it does not know shares one more window with the same
//! rule: strangers are then limited together, not let through and not shut out for good, and the keys it
//! already knows are not disturbed. A flood of new addresses can therefore neither grow the table nor switch
//! the limit off.
//!
//! Time is passed in, in milliseconds on a clock that does not go backwards
//! ([`crate::entropy::Clock::monotonic_ms`]), so every test is exact.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Semaphore;

use crate::client::ClientKey;

/// At most `limit` events in `window_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// How many events a window admits.
    pub limit: u32,
    /// How long a window lasts.
    pub window_ms: u64,
}

const MINUTE_MS: u64 = 60_000;

impl Rule {
    /// Requests to the operator API from one client address: 600 a minute (`docs/security.md`).
    pub const OPERATOR_REQUESTS: Self = Self { limit: 600, window_ms: MINUTE_MS };
    /// Requests to the agent listener from one client address (IPv6 `/64`): 1,200 a minute
    /// (`docs/security.md`, `TM-13`, `PR-114`, `Q-285`), above the combined legitimate per-route ceilings and
    /// single-NAT 800-agent reconnect storms while bounding non-`POST` `/v1/agent/enroll`, `404`, `405`, and
    /// `413` floods.
    pub const AGENT_REQUESTS: Self = Self { limit: 1_200, window_ms: MINUTE_MS };
    /// Enrollment requests from one client address: 30 in 5 minutes (`docs/spec/protocol.md`, section 16).
    pub const ENROLL_REQUESTS: Self = Self { limit: 30, window_ms: 5 * MINUTE_MS };
    /// Refused enrollments from one client address: 10 in 10 minutes (counting window; see
    /// [`LockoutRule::ENROLL_REFUSALS`] for PR-159's 10-full-minute lockout from the tenth refusal).
    pub const ENROLL_REFUSALS: Self = Self { limit: 10, window_ms: 10 * MINUTE_MS };
    /// Channel upgrades from one client address: 600 a minute.
    pub const CHANNEL_UPGRADES: Self = Self { limit: 600, window_ms: MINUTE_MS };
    /// Release downloads from one client address: 120 in 10 minutes, more than twice the 50 PCs that may update at once
    /// (`PR-211`, `UP-29`).
    pub const RELEASE_DOWNLOADS: Self = Self { limit: 120, window_ms: 10 * MINUTE_MS };
    /// Failed handshakes from one client address: 30 a minute, after which that address's handshakes are
    /// slowed, not refused.
    pub const HANDSHAKE_FAILURES: Self = Self { limit: 30, window_ms: MINUTE_MS };
    /// Sign-in attempts from one client address, whatever accounts they name: 10 in 5 minutes (TM-25).
    pub const SIGN_IN_CLIENT: Self = Self { limit: 10, window_ms: 5 * MINUTE_MS };
    /// Sign-in ceremonies begun from one client address: 30 in 5 minutes (OA-74).
    pub const SIGN_IN_CEREMONIES: Self = Self { limit: 30, window_ms: 5 * MINUTE_MS };
    /// Sign-in attempts that name one account, whatever addresses they come from: 10 in 15 minutes (TM-25).
    pub const SIGN_IN_ACCOUNT: Self = Self { limit: 10, window_ms: 15 * MINUTE_MS };
    /// Step-up attempts by one operator, across their sessions: 10 in 5 minutes.
    pub const STEP_UP_ATTEMPTS: Self = Self { limit: 10, window_ms: 5 * MINUTE_MS };
    /// Requests that carry a setup token, from one client address (OA-74).
    pub const SETUP_REQUESTS: Self = Self { limit: 10, window_ms: 5 * MINUTE_MS };
    /// Requests of the signing tool, from one client address (`MT-164`, item 3).
    pub const SIGNING_TOOL: Self = Self { limit: 20, window_ms: 5 * MINUTE_MS };
}

/// What a limiter said about one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Inside the limit.
    Allowed,
    /// Over the limit. `retry_after_s` is how long until the window closes, in whole seconds, at least 1:
    /// what `retry-after` carries.
    Limited {
        /// Seconds until the key's window closes.
        retry_after_s: u64,
    },
}

#[derive(Debug, Clone, Copy)]
struct Window {
    opened_ms: u64,
    count: u32,
}

impl Window {
    fn expires_at_ms(&self, rule: Rule) -> u64 {
        if self.count == 0 { 0 } else { self.opened_ms.saturating_add(rule.window_ms) }
    }

    fn is_closed(&self, rule: Rule, now_ms: u64) -> bool {
        self.count == 0 || now_ms.saturating_sub(self.opened_ms) >= rule.window_ms
    }

    fn retry_after_s(&self, rule: Rule, now_ms: u64) -> u64 {
        let left_ms = rule.window_ms.saturating_sub(now_ms.saturating_sub(self.opened_ms));
        left_ms.div_ceil(1000).max(1)
    }

    /// Counts one event if the window has room, and says whether it had.
    fn admit(&mut self, rule: Rule, now_ms: u64) -> Decision {
        if self.is_closed(rule, now_ms) {
            *self = Self { opened_ms: now_ms, count: 0 };
        }
        if self.count >= rule.limit {
            return Decision::Limited { retry_after_s: self.retry_after_s(rule, now_ms) };
        }
        self.count += 1;
        Decision::Allowed
    }

    /// Whether the window is full now, without counting anything.
    fn peek(&self, rule: Rule, now_ms: u64) -> Decision {
        if !self.is_closed(rule, now_ms) && self.count >= rule.limit {
            Decision::Limited { retry_after_s: self.retry_after_s(rule, now_ms) }
        } else {
            Decision::Allowed
        }
    }
}

struct State {
    windows: HashMap<ClientKey, Window>,
    /// Conservative lower bound on the earliest expiry among `windows`, keeping full-table stranger checks
    /// and `peek` O(1) while all entries are active (`TM-13`, `PR-211`).
    next_expiry_ms: u64,
    /// The one window every key shares that the table had no room for.
    strangers: Window,
    #[cfg(test)]
    prune_count: u64,
}

impl State {
    fn prune_expired(&mut self, rule: Rule, now_ms: u64) {
        #[cfg(test)]
        {
            self.prune_count += 1;
        }
        self.windows.retain(|_, window| !window.is_closed(rule, now_ms));
        self.next_expiry_ms = self.windows.values().map(|window| window.expires_at_ms(rule)).min().unwrap_or(u64::MAX);
    }
}

/// One rule, applied to each key by itself.
pub struct Limiter {
    rule: Rule,
    capacity: usize,
    state: Mutex<State>,
}

impl fmt::Debug for Limiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Limiter").field("rule", &self.rule).field("capacity", &self.capacity).finish_non_exhaustive()
    }
}

impl Limiter {
    /// A limiter for `rule` that remembers at most `capacity` keys (at least 1).
    #[must_use]
    pub fn new(rule: Rule, capacity: usize) -> Self {
        Self {
            rule,
            capacity: capacity.max(1),
            state: Mutex::new(State {
                windows: HashMap::new(),
                next_expiry_ms: u64::MAX,
                strangers: Window { opened_ms: 0, count: 0 },
                #[cfg(test)]
                prune_count: 0,
            }),
        }
    }

    /// The rule this limiter applies.
    #[must_use]
    pub fn rule(&self) -> Rule {
        self.rule
    }

    /// Counts one event for `key` and says whether it is inside the limit. A refused event is not counted,
    /// so a client that keeps asking does not push its own window further away.
    pub fn check(&self, key: ClientKey, now_ms: u64) -> Decision {
        let rule = self.rule;
        // A panic while the lock was held cannot leave a window half-written: every update is one assignment.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(window) = state.windows.get_mut(&key) {
            let decision = window.admit(rule, now_ms);
            let expires = window.expires_at_ms(rule);
            state.next_expiry_ms = state.next_expiry_ms.min(expires);
            return decision;
        }
        if state.windows.len() >= self.capacity && now_ms >= state.next_expiry_ms {
            state.prune_expired(rule, now_ms);
        }
        if state.windows.len() >= self.capacity {
            return state.strangers.admit(rule, now_ms);
        }
        let mut window = Window { opened_ms: now_ms, count: 0 };
        let decision = window.admit(rule, now_ms);
        state.next_expiry_ms = state.next_expiry_ms.min(window.expires_at_ms(rule));
        state.windows.insert(key, window);
        decision
    }

    /// Whether `key` is over the limit now, counting nothing: for a limit on *failures*, which are counted
    /// with [`Limiter::check`] when one happens and asked about here before the next attempt is served.
    ///
    /// When the table is at capacity and `strangers` is limited, expired entries are pruned once
    /// `now_ms >= next_expiry_ms` so honest new clients are never trapped behind expired entries (`PR-211`).
    #[must_use]
    pub fn peek(&self, key: ClientKey, now_ms: u64) -> Decision {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(window) = state.windows.get(&key) {
            return window.peek(self.rule, now_ms);
        }
        if state.windows.len() < self.capacity {
            return Decision::Allowed;
        }
        let strangers = state.strangers.peek(self.rule, now_ms);
        if matches!(strangers, Decision::Allowed) {
            return Decision::Allowed;
        }
        if now_ms >= state.next_expiry_ms {
            state.prune_expired(self.rule, now_ms);
            if state.windows.len() < self.capacity {
                return Decision::Allowed;
            }
        }
        strangers
    }

    /// How many keys the limiter remembers now.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).windows.len()
    }

    #[cfg(test)]
    pub(crate) fn prune_count(&self) -> u64 {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).prune_count
    }
}

/// A failure-counting rule with a full lockout duration from the triggering failure (PR-159).
///
/// Failures for one key are counted in a fixed window of `window_ms` opened by the first failure. When the
/// `limit`-th failure occurs inside that window, the key is locked out for `lockout_ms` full milliseconds
/// from the moment of that `limit`-th failure, rather than only until the counting window closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutRule {
    /// How many failures inside `window_ms` trigger the lockout (at least 1).
    pub limit: u32,
    /// How long the counting window lasts from the first failure in it.
    pub window_ms: u64,
    /// How long the lockout lasts from the `limit`-th failure.
    pub lockout_ms: u64,
}

impl LockoutRule {
    /// Refused enrollments from one client address: 10 in 10 minutes, then `429` for 10 full minutes
    /// (600,000 ms) from the tenth refusal (`docs/spec/protocol.md`, section 16 and PR-159).
    pub const ENROLL_REFUSALS: Self = Self { limit: 10, window_ms: 10 * MINUTE_MS, lockout_ms: 10 * MINUTE_MS };
    /// Failed handshakes from one client address: 30 in 1 minute, after which handshakes from that address
    /// are slowed to two at a time for 1 full minute (`docs/spec/protocol.md`, section 16).
    pub const HANDSHAKE_FAILURES: Self = Self { limit: 30, window_ms: MINUTE_MS, lockout_ms: MINUTE_MS };
}

#[derive(Debug, Clone, Copy, Default)]
struct LockoutEntry {
    opened_ms: u64,
    count: u32,
    locked_until_ms: Option<u64>,
}

impl LockoutEntry {
    fn expires_at_ms(&self, rule: LockoutRule) -> u64 {
        match self.locked_until_ms {
            Some(until) => until,
            None if self.count == 0 => 0,
            None => self.opened_ms.saturating_add(rule.window_ms),
        }
    }

    fn is_expired(&self, rule: LockoutRule, now_ms: u64) -> bool {
        match self.locked_until_ms {
            Some(until) => now_ms >= until,
            None => self.count == 0 || now_ms.saturating_sub(self.opened_ms) >= rule.window_ms,
        }
    }

    fn peek(&self, now_ms: u64) -> Decision {
        if let Some(until) = self.locked_until_ms
            && now_ms < until
        {
            let retry_after_s = until.saturating_sub(now_ms).div_ceil(1000).max(1);
            return Decision::Limited { retry_after_s };
        }
        Decision::Allowed
    }

    fn record(&mut self, rule: LockoutRule, now_ms: u64) {
        let limit = rule.limit.max(1);
        if let Some(until) = self.locked_until_ms {
            if now_ms < until {
                // PR-159: concurrent refusals already in flight when the tenth hits do not extend `locked_until`.
                return;
            }
            // The previous lockout has ended; start a fresh counting window with this refusal.
            *self = Self {
                opened_ms: now_ms,
                count: 1,
                locked_until_ms: (limit <= 1).then(|| now_ms.saturating_add(rule.lockout_ms)),
            };
            return;
        }
        if self.count == 0 || now_ms.saturating_sub(self.opened_ms) >= rule.window_ms {
            self.opened_ms = now_ms;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count >= limit {
            self.locked_until_ms = Some(now_ms.saturating_add(rule.lockout_ms));
        }
    }
}

struct LockoutState {
    entries: HashMap<ClientKey, LockoutEntry>,
    /// Conservative lower bound on the earliest expiry among `entries`, keeping `peek` O(1) while all entries
    /// are active and unblocking honest strangers as soon as any entry expires.
    next_expiry_ms: u64,
    /// Bounded strangers fallback shared by unknown keys once `entries` is full of active windows/lockouts.
    strangers: LockoutEntry,
    #[cfg(test)]
    prune_count: u64,
}

impl LockoutState {
    fn prune_expired(&mut self, rule: LockoutRule, now_ms: u64) {
        #[cfg(test)]
        {
            self.prune_count += 1;
        }
        self.entries.retain(|_, entry| !entry.is_expired(rule, now_ms));
        self.next_expiry_ms = self.entries.values().map(|entry| entry.expires_at_ms(rule)).min().unwrap_or(u64::MAX);
    }
}

/// Bounded failure-lockout tracker keyed by client hash (PR-159).
pub struct LockoutLimiter {
    rule: LockoutRule,
    capacity: usize,
    state: Mutex<LockoutState>,
}

impl fmt::Debug for LockoutLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockoutLimiter")
            .field("rule", &self.rule)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl LockoutLimiter {
    /// A lockout tracker for `rule` remembering at most `capacity` keys (at least 1).
    #[must_use]
    pub fn new(rule: LockoutRule, capacity: usize) -> Self {
        Self {
            rule,
            capacity: capacity.max(1),
            state: Mutex::new(LockoutState {
                entries: HashMap::new(),
                next_expiry_ms: u64::MAX,
                strangers: LockoutEntry::default(),
                #[cfg(test)]
                prune_count: 0,
            }),
        }
    }

    /// The lockout rule this tracker applies.
    #[must_use]
    pub fn rule(&self) -> LockoutRule {
        self.rule
    }

    /// Whether `key` is currently locked out, counting nothing (PR-159).
    ///
    /// When the table is at capacity and `strangers` is locked out, expired entries are evicted once
    /// `now_ms >= next_expiry_ms` so honest new clients are never trapped behind expired entries.
    #[must_use]
    pub fn peek(&self, key: ClientKey, now_ms: u64) -> Decision {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = state.entries.get(&key) {
            return entry.peek(now_ms);
        }
        if state.entries.len() < self.capacity {
            return Decision::Allowed;
        }
        let strangers = state.strangers.peek(now_ms);
        if matches!(strangers, Decision::Allowed) {
            return Decision::Allowed;
        }
        if now_ms >= state.next_expiry_ms {
            state.prune_expired(self.rule, now_ms);
            if state.entries.len() < self.capacity {
                return Decision::Allowed;
            }
        }
        strangers
    }

    /// Records one counted failure for `key` at monotonic time `now_ms`.
    pub fn record(&self, key: ClientKey, now_ms: u64) {
        let rule = self.rule;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = state.entries.get_mut(&key) {
            entry.record(rule, now_ms);
            let expires = entry.expires_at_ms(rule);
            state.next_expiry_ms = state.next_expiry_ms.min(expires);
            return;
        }
        if state.entries.len() >= self.capacity && now_ms >= state.next_expiry_ms {
            state.prune_expired(rule, now_ms);
        }
        if state.entries.len() >= self.capacity {
            state.strangers.record(rule, now_ms);
            return;
        }
        let mut entry = LockoutEntry::default();
        entry.record(rule, now_ms);
        state.next_expiry_ms = state.next_expiry_ms.min(entry.expires_at_ms(rule));
        state.entries.insert(key, entry);
    }

    /// How many keys the tracker remembers now.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).entries.len()
    }

    #[cfg(test)]
    pub(crate) fn prune_count(&self) -> u64 {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).prune_count
    }
}

/// Per-address slowdown for failed handshakes (`docs/spec/protocol.md`, section 16).
///
/// Once an address records 30 failed handshakes in a minute, handshakes from that address are taken at most
/// `slow_concurrency` (2) at a time for 1 full minute rather than refused with `429`, so one broken machine
/// cannot lock out every honest machine behind the same NAT.
pub struct HandshakeThrottle {
    failures: LockoutLimiter,
    slow_concurrency: usize,
    capacity: usize,
    gates: Mutex<HashMap<ClientKey, Arc<Semaphore>>>,
    strangers_gate: Arc<Semaphore>,
}

impl fmt::Debug for HandshakeThrottle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeThrottle")
            .field("rule", &self.failures.rule())
            .field("slow_concurrency", &self.slow_concurrency)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl HandshakeThrottle {
    /// Creates a throttle enforcing `rule`, slowing triggered addresses to `slow_concurrency` (at least 1).
    #[must_use]
    pub fn new(rule: LockoutRule, slow_concurrency: usize, capacity: usize) -> Self {
        let slow_concurrency = slow_concurrency.max(1);
        Self {
            failures: LockoutLimiter::new(rule, capacity),
            slow_concurrency,
            capacity: capacity.max(1),
            gates: Mutex::new(HashMap::new()),
            strangers_gate: Arc::new(Semaphore::new(slow_concurrency)),
        }
    }

    /// Records one failed handshake for `key` at monotonic time `now_ms`.
    pub fn record_failure(&self, key: ClientKey, now_ms: u64) {
        self.failures.record(key, now_ms);
    }

    /// Returns a concurrency gate if `key` is currently slowed at `now_ms`, or `None` if it is within its
    /// failure budget.
    #[must_use]
    pub fn slow_gate(&self, key: ClientKey, now_ms: u64) -> Option<Arc<Semaphore>> {
        if matches!(self.failures.peek(key, now_ms), Decision::Allowed) {
            return None;
        }
        let mut gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(gate) = gates.get(&key) {
            return Some(gate.clone());
        }
        if gates.len() >= self.capacity {
            let max_permits = self.slow_concurrency;
            gates.retain(|_, sem| Arc::strong_count(sem) > 1 || sem.available_permits() < max_permits);
        }
        if gates.len() >= self.capacity {
            return Some(self.strangers_gate.clone());
        }
        let sem = Arc::new(Semaphore::new(self.slow_concurrency));
        gates.insert(key, sem.clone());
        Some(sem)
    }

    /// Removes idle gate entries for `key` once no handshake holds or awaits them.
    pub fn release_if_idle(&self, key: ClientKey) {
        let mut gates = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sem) = gates.get(&key)
            && Arc::strong_count(sem) == 1
            && sem.available_permits() == self.slow_concurrency
        {
            let _ = gates.remove(&key);
        }
    }

    #[cfg(test)]
    pub(crate) fn active_gates(&self) -> usize {
        self.gates.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// Exact integer token bucket for per-connection frame rate limits (`docs/spec/protocol.md`, section 16).
///
/// Tracks millitokens (`1 frame = 1,000 millitokens`), refilling `elapsed_ms * sustained_per_sec` up to
/// `burst * 1,000`, so `20/s` sustained refills 1 frame every 50 ms with zero rounding drift.
#[derive(Debug, Clone, Copy)]
pub struct FrameRateLimiter {
    sustained_per_sec: u64,
    capacity_milli: u64,
    /// What one frame costs.
    frame_milli: u64,
    tokens_milli: u64,
    last_ms: u64,
}

impl FrameRateLimiter {
    /// Creates a full bucket with `sustained_per_sec` refill rate and `burst` capacity at `now_ms`.
    #[must_use]
    pub fn new(sustained_per_sec: u32, burst: u32, now_ms: u64) -> Self {
        let capacity_milli = u64::from(burst.max(1)).saturating_mul(1_000);
        Self {
            sustained_per_sec: u64::from(sustained_per_sec.max(1)),
            capacity_milli,
            frame_milli: 1_000,
            tokens_milli: capacity_milli,
            last_ms: now_ms,
        }
    }

    /// A bucket of `per_minute` that fills again within a minute.
    #[must_use]
    pub fn per_minute(per_minute: u32, now_ms: u64) -> Self {
        // In thousandths of a frame for each millisecond, a minute's worth is a fraction, so the frame is made larger instead.
        let mut bucket = Self::new(per_minute, per_minute, now_ms);
        bucket.frame_milli = 60_000;
        bucket.capacity_milli = u64::from(per_minute.max(1)).saturating_mul(60_000);
        bucket.tokens_milli = bucket.capacity_milli;
        bucket
    }

    /// Consumes one frame token at monotonic time `now_ms`. Returns `true` if allowed, `false` if exceeded.
    pub fn admit(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        if elapsed > 0 {
            let refill = elapsed.saturating_mul(self.sustained_per_sec);
            self.tokens_milli = self.tokens_milli.saturating_add(refill).min(self.capacity_milli);
            self.last_ms = now_ms;
        }
        if self.tokens_milli >= self.frame_milli {
            self.tokens_milli -= self.frame_milli;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u32) -> ClientKey {
        let mut bytes = [0_u8; 16];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        ClientKey::from_bytes(bytes)
    }

    fn limited(retry_after_s: u64) -> Decision {
        Decision::Limited { retry_after_s }
    }

    #[test]
    fn tm_13_a_window_admits_its_limit_and_refuses_the_next_until_it_closes() {
        let limiter = Limiter::new(Rule { limit: 3, window_ms: 10_000 }, 16);
        let start = 5_000;
        for _ in 0..3 {
            assert_eq!(limiter.check(key(1), start), Decision::Allowed);
        }
        assert_eq!(limiter.check(key(1), start), limited(10));
        assert_eq!(limiter.check(key(1), start + 1), limited(10));
        assert_eq!(limiter.check(key(1), start + 9_000), limited(1));
        assert_eq!(limiter.check(key(1), start + 9_999), limited(1));
        // Another key is not touched by the first one's window.
        assert_eq!(limiter.check(key(2), start + 9_999), Decision::Allowed);
        // The window closes exactly `window_ms` after it opened, and the next event opens a new one.
        assert_eq!(limiter.check(key(1), start + 10_000), Decision::Allowed);
        assert_eq!(limiter.check(key(1), start + 10_000), Decision::Allowed);
        assert_eq!(limiter.check(key(1), start + 10_000), Decision::Allowed);
        assert_eq!(limiter.check(key(1), start + 10_001), limited(10));
    }

    #[test]
    fn tm_13_a_refused_event_does_not_move_the_window() {
        let limiter = Limiter::new(Rule { limit: 1, window_ms: 4_000 }, 16);
        assert_eq!(limiter.check(key(1), 0), Decision::Allowed);
        for now in [1, 1_000, 2_000, 3_999] {
            assert!(matches!(limiter.check(key(1), now), Decision::Limited { .. }));
        }
        // Asking all through the window did not extend it.
        assert_eq!(limiter.check(key(1), 4_000), Decision::Allowed);
    }

    #[test]
    fn tm_13_each_address_limit_of_section_16_holds_at_its_number() {
        for rule in [
            Rule::OPERATOR_REQUESTS,
            Rule::AGENT_REQUESTS,
            Rule::ENROLL_REQUESTS,
            Rule::ENROLL_REFUSALS,
            Rule::CHANNEL_UPGRADES,
            Rule::HANDSHAKE_FAILURES,
        ] {
            let limiter = Limiter::new(rule, 16);
            for n in 0..rule.limit {
                assert_eq!(limiter.check(key(1), u64::from(n)), Decision::Allowed, "{rule:?} at {n}");
            }
            let at = u64::from(rule.limit);
            assert_eq!(limiter.check(key(1), at), limited((rule.window_ms - at).div_ceil(1000)), "{rule:?}");
            assert_eq!(limiter.check(key(1), rule.window_ms - 1), limited(1), "{rule:?}");
            assert_eq!(limiter.check(key(1), rule.window_ms), Decision::Allowed, "{rule:?}");
        }
        assert_eq!(Rule::ENROLL_REQUESTS, Rule { limit: 30, window_ms: 300_000 });
        assert_eq!(Rule::ENROLL_REFUSALS, Rule { limit: 10, window_ms: 600_000 });
        assert_eq!(Rule::CHANNEL_UPGRADES, Rule { limit: 600, window_ms: 60_000 });
        assert_eq!(Rule::HANDSHAKE_FAILURES, Rule { limit: 30, window_ms: 60_000 });
    }

    #[test]
    fn peek_counts_nothing_and_reports_a_full_window() {
        let limiter = Limiter::new(Rule { limit: 2, window_ms: 60_000 }, 16);
        for _ in 0..100 {
            assert_eq!(limiter.peek(key(1), 0), Decision::Allowed);
        }
        assert_eq!(limiter.remembered(), 0);
        assert_eq!(limiter.check(key(1), 0), Decision::Allowed);
        assert_eq!(limiter.peek(key(1), 0), Decision::Allowed);
        assert_eq!(limiter.check(key(1), 0), Decision::Allowed);
        assert_eq!(limiter.peek(key(1), 30_000), limited(30));
        assert_eq!(limiter.peek(key(1), 60_000), Decision::Allowed);
    }

    #[test]
    fn tm_13_a_full_table_forgets_closed_windows_first() {
        let limiter = Limiter::new(Rule { limit: 1, window_ms: 1_000 }, 4);
        for n in 0..4 {
            assert_eq!(limiter.check(key(n), 0), Decision::Allowed);
        }
        assert_eq!(limiter.remembered(), 4);
        // Every window has closed by now, so a fifth key makes room for itself.
        assert_eq!(limiter.check(key(4), 1_000), Decision::Allowed);
        assert_eq!(limiter.remembered(), 1);
    }

    #[test]
    fn tm_13_a_flood_of_new_keys_neither_grows_the_table_nor_switches_the_limit_off() {
        let rule = Rule { limit: 2, window_ms: 60_000 };
        let limiter = Limiter::new(rule, 4);
        for n in 0..4 {
            assert_eq!(limiter.check(key(n), 0), Decision::Allowed);
        }
        // The table is full of open windows. Strangers now share one window with the same rule.
        assert_eq!(limiter.check(key(100), 1), Decision::Allowed);
        assert_eq!(limiter.check(key(101), 2), Decision::Allowed);
        for n in 102..10_000 {
            assert!(matches!(limiter.check(key(n), 3), Decision::Limited { .. }), "stranger {n} was let through");
        }
        assert!(matches!(limiter.peek(key(20_000), 3), Decision::Limited { .. }));
        assert_eq!(limiter.remembered(), 4);
        // A key the table already knows keeps its own window, untouched by the flood.
        assert_eq!(limiter.check(key(0), 4), Decision::Allowed);
        assert_eq!(limiter.check(key(0), 5), limited(60));
        // When the windows close, the table empties and a stranger has a window of its own again.
        assert_eq!(limiter.check(key(102), 60_003), Decision::Allowed);
        assert_eq!(limiter.remembered(), 1);
    }

    #[test]
    fn a_clock_that_stands_still_or_a_time_before_the_window_never_panics_or_opens_early() {
        let limiter = Limiter::new(Rule { limit: 1, window_ms: 1_000 }, 4);
        assert_eq!(limiter.check(key(1), 500), Decision::Allowed);
        // A time before the window opened is treated as the moment it opened.
        assert_eq!(limiter.check(key(1), 0), limited(1));
        assert_eq!(limiter.check(key(1), u64::MAX), Decision::Allowed);
        assert_eq!(limiter.check(key(1), u64::MAX), limited(1));
        // A limiter asked for no room at all still has room for one key.
        assert_eq!(Limiter::new(Rule { limit: 1, window_ms: 1 }, 0).check(key(1), 0), Decision::Allowed);
    }

    #[test]
    fn pr_159_tenth_refusal_near_window_edge_locks_out_for_ten_full_minutes() {
        let limiter = LockoutLimiter::new(LockoutRule::ENROLL_REFUSALS, 16);
        assert_eq!(limiter.rule(), LockoutRule { limit: 10, window_ms: 600_000, lockout_ms: 600_000 });
        let start = 10_000;
        // First refusal opens the 10-minute counting window [10_000, 610_000).
        limiter.record(key(1), start);
        for n in 1..9 {
            limiter.record(key(1), start + 590_000 + n);
            assert_eq!(limiter.peek(key(1), start + 590_000 + n), Decision::Allowed);
        }
        // Tenth refusal arrives 500 ms before the counting window would have closed.
        let tenth_at = start + 599_500;
        limiter.record(key(1), tenth_at);
        let locked_until = tenth_at + 600_000;

        // Locked for ten FULL minutes from `tenth_at`, well past the old counting window edge (start + 600_000).
        assert_eq!(limiter.peek(key(1), tenth_at), limited(600));
        assert_eq!(limiter.peek(key(1), start + 600_000), limited(600));
        assert_eq!(limiter.peek(key(1), start + 600_500), limited(599));
        // Concurrent in-flight refusals arriving during lockout must NOT extend `locked_until`.
        limiter.record(key(1), tenth_at + 5_000);
        limiter.record(key(1), tenth_at + 100_000);
        assert_eq!(limiter.peek(key(1), locked_until - 1), limited(1));
        assert_eq!(limiter.peek(key(1), locked_until), Decision::Allowed);
        // Another key is unaffected.
        assert_eq!(limiter.peek(key(2), tenth_at), Decision::Allowed);

        // After the lockout ends, a fresh counting window opens and needs 10 new refusals.
        for n in 0..9 {
            limiter.record(key(1), locked_until + n);
            assert_eq!(limiter.peek(key(1), locked_until + n), Decision::Allowed);
        }
        limiter.record(key(1), locked_until + 9);
        assert_eq!(limiter.peek(key(1), locked_until + 9), limited(600));
    }

    #[test]
    fn pr_159_lockout_table_is_bounded_preserves_active_lockouts_and_shares_strangers() {
        let rule = LockoutRule { limit: 2, window_ms: 10_000, lockout_ms: 60_000 };
        let limiter = LockoutLimiter::new(rule, 2);
        // Key 1 hits lockout at t = 9_000 -> locked until 69_000 (past its counting window end 10_000!).
        limiter.record(key(1), 0);
        limiter.record(key(1), 9_000);
        // Key 2 opens a counting window at t = 1_000 -> expires at 11_000.
        limiter.record(key(2), 1_000);
        assert_eq!(limiter.remembered(), 2);

        // At t = 10_500 both keys are still active (key 1 locked, key 2 in window), so strangers share one entry.
        limiter.record(key(100), 10_500);
        assert_eq!(limiter.peek(key(101), 10_500), Decision::Allowed);
        limiter.record(key(101), 10_500);
        assert_eq!(limiter.peek(key(102), 10_500), limited(60));
        assert_eq!(limiter.remembered(), 2);

        // At t = 12_000 key 2's counting window expired, while key 1's lockout is STILL active until 69_000!
        // `peek` alone MUST prune key 2 (before any `record`) so honest new client key 3 is NOT trapped in
        // `strangers`' active lockout, while key 1 remains locked.
        assert_eq!(limiter.peek(key(3), 12_000), Decision::Allowed);
        assert_eq!(limiter.remembered(), 1);
        assert_eq!(limiter.peek(key(1), 12_000), limited(57));
        limiter.record(key(3), 12_000);
        assert_eq!(limiter.remembered(), 2);
        assert_eq!(limiter.peek(key(1), 12_000), limited(57));
        assert_eq!(limiter.peek(key(3), 12_000), Decision::Allowed);
    }

    #[test]
    fn pr_159_lockout_edge_cases_never_panic_or_overflow() {
        // limit == 0 clamps to 1 and locks out on the first failure, then re-locks after expiry.
        let one = LockoutLimiter::new(LockoutRule { limit: 0, window_ms: 1_000, lockout_ms: 5_000 }, 0);
        one.record(key(1), 0);
        assert_eq!(one.peek(key(1), 0), limited(5));
        assert_eq!(one.peek(key(1), 4_999), limited(1));
        assert_eq!(one.peek(key(1), 5_000), Decision::Allowed);
        one.record(key(1), 5_000);
        assert_eq!(one.peek(key(1), 5_000), limited(5));

        // Backwards clock and u64::MAX saturation never panic or unlock early.
        let lim = LockoutLimiter::new(LockoutRule { limit: 2, window_ms: 1_000, lockout_ms: 10_000 }, 4);
        lim.record(key(1), 500);
        lim.record(key(1), 0);
        assert_eq!(lim.peek(key(1), 0), limited(10));
        lim.record(key(2), u64::MAX);
        lim.record(key(2), u64::MAX);
        assert_eq!(lim.peek(key(2), u64::MAX), Decision::Allowed); // saturating_add(u64::MAX) == u64::MAX, not <

        // lockout_ms == 0 never locks out.
        let zero = LockoutLimiter::new(LockoutRule { limit: 1, window_ms: 1_000, lockout_ms: 0 }, 4);
        zero.record(key(1), 100);
        assert_eq!(zero.peek(key(1), 100), Decision::Allowed);
    }

    #[test]
    fn pr_114_handshake_throttle_slows_without_refusing_and_stays_bounded() {
        let throttle = HandshakeThrottle::new(LockoutRule { limit: 2, window_ms: 60_000, lockout_ms: 60_000 }, 2, 2);
        assert!(throttle.slow_gate(key(1), 0).is_none());
        throttle.record_failure(key(1), 0);
        assert!(throttle.slow_gate(key(1), 100).is_none());
        throttle.record_failure(key(1), 1_000);

        let gate = throttle.slow_gate(key(1), 1_000).expect("slowed after limit");
        let p1 = gate.clone().try_acquire_owned().expect("first permit");
        let p2 = gate.clone().try_acquire_owned().expect("second permit");
        assert!(gate.clone().try_acquire_owned().is_err(), "third waits behind the two");
        drop((p1, p2, gate));
        throttle.release_if_idle(key(1));

        // After 60 full seconds from the triggering failure, the address is no longer slowed.
        assert!(throttle.slow_gate(key(1), 61_000).is_none());
        // Another address is unaffected.
        assert!(throttle.slow_gate(key(2), 1_000).is_none());
    }

    #[test]
    fn a_frame_rate_for_a_minute_is_exact() {
        let mut limiter = FrameRateLimiter::per_minute(30, 5_000);
        assert_eq!((0..40).filter(|_| limiter.admit(5_000)).count(), 30);
        assert!(!limiter.admit(6_999));
        assert!(limiter.admit(7_000), "one every two seconds");
        assert!(!limiter.admit(7_000));
        assert_eq!((0..40).filter(|_| limiter.admit(900_000)).count(), 30, "and never more than the minute's");
    }

    #[test]
    fn frame_rate_limiter_enforces_exact_burst_and_sustained_rate() {
        let mut rl = FrameRateLimiter::new(20, 64, 1_000);
        // Full 64-frame burst succeeds at t = 1_000.
        for _ in 0..64 {
            assert!(rl.admit(1_000));
        }
        assert!(!rl.admit(1_000), "65th frame in burst is rate limited");
        // 49 ms later: 980 millitokens < 1_000 -> still limited.
        assert!(!rl.admit(1_049));
        // 50 ms later: 1_000 millitokens -> exactly 1 frame allowed.
        assert!(rl.admit(1_050));
        assert!(!rl.admit(1_050));
        // 1 full second later: exactly 20 frames allowed.
        for _ in 0..20 {
            assert!(rl.admit(2_050));
        }
        assert!(!rl.admit(2_050));
    }

    #[test]
    fn tm_13_full_table_strangers_do_not_scan_before_next_expiry() {
        let limiter = Limiter::new(Rule { limit: 2, window_ms: 10_000 }, 8);
        for i in 0..8 {
            assert_eq!(limiter.check(key(i), 0), Decision::Allowed);
        }
        for j in 0..500 {
            let _ = limiter.check(key(10_000 + j), 1_000);
        }
        assert_eq!(limiter.prune_count(), 0, "Limiter::check must not scan before next_expiry_ms");
        assert_eq!(limiter.check(key(20_000), 10_000), Decision::Allowed);
        assert_eq!(limiter.prune_count(), 1, "Limiter::check prunes once entries expire");

        let lockouts = LockoutLimiter::new(LockoutRule { limit: 2, window_ms: 10_000, lockout_ms: 60_000 }, 8);
        for i in 0..8 {
            lockouts.record(key(i), 0);
        }
        for j in 0..500 {
            lockouts.record(key(10_000 + j), 1_000);
        }
        assert_eq!(lockouts.prune_count(), 0, "LockoutLimiter::record must not scan before next_expiry_ms");
        lockouts.record(key(20_000), 10_000);
        assert_eq!(lockouts.prune_count(), 1, "LockoutLimiter::record prunes once entries expire");
    }

    #[test]
    fn tm_13_pr_211_limiter_peek_prunes_expired_entries_instead_of_trapping_new_clients() {
        let limiter = Limiter::new(Rule { limit: 2, window_ms: 10_000 }, 2);
        assert_eq!(limiter.check(key(1), 0), Decision::Allowed);
        assert_eq!(limiter.check(key(2), 0), Decision::Allowed);
        assert_eq!(limiter.check(key(100), 9_000), Decision::Allowed);
        assert_eq!(limiter.check(key(101), 9_000), Decision::Allowed);
        assert!(matches!(limiter.check(key(102), 9_000), Decision::Limited { .. }));
        assert_eq!(limiter.peek(key(3), 10_000), Decision::Allowed);
        assert_eq!(limiter.remembered(), 0);
    }
}
