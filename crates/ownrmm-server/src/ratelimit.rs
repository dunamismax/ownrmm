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
use std::sync::{Mutex, PoisonError};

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
    /// Enrollment requests from one client address: 30 in 5 minutes (`docs/spec/protocol.md`, section 16).
    pub const ENROLL_REQUESTS: Self = Self { limit: 30, window_ms: 5 * MINUTE_MS };
    /// Refused enrollments from one client address: 10 in 10 minutes, then `429` until the window closes.
    pub const ENROLL_REFUSALS: Self = Self { limit: 10, window_ms: 10 * MINUTE_MS };
    /// Channel upgrades from one client address: 600 a minute.
    pub const CHANNEL_UPGRADES: Self = Self { limit: 600, window_ms: MINUTE_MS };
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
    fn is_closed(&self, rule: Rule, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.opened_ms) >= rule.window_ms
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
    /// The one window every key shares that the table had no room for.
    strangers: Window,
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
            state: Mutex::new(State { windows: HashMap::new(), strangers: Window { opened_ms: 0, count: 0 } }),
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
            return window.admit(rule, now_ms);
        }
        if state.windows.len() >= self.capacity {
            state.windows.retain(|_, window| !window.is_closed(rule, now_ms));
        }
        if state.windows.len() >= self.capacity {
            return state.strangers.admit(rule, now_ms);
        }
        let mut window = Window { opened_ms: now_ms, count: 0 };
        let decision = window.admit(rule, now_ms);
        state.windows.insert(key, window);
        decision
    }

    /// Whether `key` is over the limit now, counting nothing: for a limit on *failures*, which are counted
    /// with [`Limiter::check`] when one happens and asked about here before the next attempt is served.
    #[must_use]
    pub fn peek(&self, key: ClientKey, now_ms: u64) -> Decision {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.windows.get(&key) {
            Some(window) => window.peek(self.rule, now_ms),
            None if state.windows.len() >= self.capacity => state.strangers.peek(self.rule, now_ms),
            None => Decision::Allowed,
        }
    }

    /// How many keys the limiter remembers now.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).windows.len()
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
}
