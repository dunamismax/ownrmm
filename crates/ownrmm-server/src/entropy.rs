//! The server's clock and its random source.
//!
//! `ownrmm-proto`, `ownrmm-policy` and `ownrmm-db` read no clock and make no random value: the server passes
//! both in, and this module is where it gets them. Everything else in the server takes a time or random bytes
//! as an argument, so its tests are deterministic.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ownrmm_proto::encoding::Id;

/// The operating system's random source failed. The server does not carry on with a weaker one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyError;

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the operating system's random source failed")
    }
}

impl std::error::Error for EntropyError {}

/// `N` bytes from the operating system's random source, and from nothing seeded from it.
///
/// # Errors
///
/// [`EntropyError`] when the operating system gives none.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], EntropyError> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).map_err(|_| EntropyError)?;
    Ok(bytes)
}

/// A new identifier: a version 4 UUID from the operating system's random source (MT-12, PR-16).
///
/// # Errors
///
/// [`EntropyError`] when the operating system gives no random bytes.
pub fn new_id() -> Result<Id, EntropyError> {
    let mut bytes: [u8; 16] = random_bytes()?;
    // RFC 9562, section 5.4: the version and the variant.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Id::from_bytes(bytes))
}

/// The wall clock as everything that stores or compares a time reads it: a session's expiry, the age of a
/// step-up, a TOTP code's time step, an audit entry's time.
///
/// In the running server it is the system's clock and nothing else. A test moves it forward, so that an
/// expiry or a five-minute window is reached without waiting for it.
#[derive(Debug, Clone, Default)]
pub struct Wall {
    ahead_ms: Arc<AtomicU64>,
    /// Zero in the running server. A test that judges a limit to the millisecond stops the clock, and this
    /// is then the time it shows.
    stopped_ms: Arc<AtomicU64>,
}

impl Wall {
    /// Milliseconds since the Unix epoch (PR-15).
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        match self.stopped_ms.load(Ordering::Relaxed) {
            0 => Clock::unix_ms().saturating_add(self.ahead_ms.load(Ordering::Relaxed)),
            stopped => stopped,
        }
    }

    /// Moves this clock forward, for a test.
    #[cfg(test)]
    pub(crate) fn advance_ms(&self, by_ms: u64) {
        if self.stopped_ms.load(Ordering::Relaxed) == 0 {
            self.ahead_ms.fetch_add(by_ms, Ordering::Relaxed);
        } else {
            self.stopped_ms.fetch_add(by_ms, Ordering::Relaxed);
        }
    }

    /// Stops this clock at the time it shows, for a test that must reach a limit to the millisecond: from
    /// here on it moves only when the test moves it. Returns that time.
    #[cfg(test)]
    pub(crate) fn stop(&self) -> u64 {
        let now = self.now_ms();
        self.stopped_ms.store(now, Ordering::Relaxed);
        now
    }

    /// Stops this clock at a specific timestamp, for a test that replays dated fixtures (OA-83).
    #[cfg(test)]
    pub(crate) fn set_ms(&self, now_ms: u64) {
        self.stopped_ms.store(now_ms, Ordering::Relaxed);
    }
}

/// Time as the server reads it.
///
/// Two clocks, for two jobs. A rate limit's window and a request's duration are measured on the monotonic
/// clock, which a change to the system's time cannot move. A time that is stored or logged is the wall clock,
/// in milliseconds since the Unix epoch (PR-15).
#[derive(Debug, Clone)]
pub struct Clock {
    started: Instant,
    #[cfg(test)]
    ahead_ms: Arc<AtomicU64>,
    /// Zero when running; `stopped + 1` when stopped by a test so `0` ms is representable.
    #[cfg(test)]
    stopped_plus_one: Arc<AtomicU64>,
}

impl Clock {
    /// A clock whose monotonic time starts at zero now.
    #[must_use]
    pub fn start() -> Self {
        Self {
            started: Instant::now(),
            #[cfg(test)]
            ahead_ms: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            stopped_plus_one: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Milliseconds since this clock was started. It never goes backwards.
    #[must_use]
    pub fn monotonic_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        #[cfg(test)]
        {
            match self.stopped_plus_one.load(Ordering::Relaxed) {
                0 => elapsed.saturating_add(self.ahead_ms.load(Ordering::Relaxed)),
                stopped => stopped - 1,
            }
        }
        #[cfg(not(test))]
        {
            elapsed
        }
    }

    /// Moves this monotonic clock forward, for a test of rate-limit and lockout windows.
    #[cfg(test)]
    pub(crate) fn advance_ms(&self, by_ms: u64) {
        if self.stopped_plus_one.load(Ordering::Relaxed) == 0 {
            self.ahead_ms.fetch_add(by_ms, Ordering::Relaxed);
        } else {
            self.stopped_plus_one.fetch_add(by_ms, Ordering::Relaxed);
        }
    }

    /// Stops this monotonic clock at the time it shows, for a test that judges a window to the millisecond.
    #[cfg(test)]
    pub(crate) fn stop(&self) -> u64 {
        let now = self.monotonic_ms();
        self.stopped_plus_one.store(now.saturating_add(1), Ordering::Relaxed);
        now
    }

    /// Milliseconds since the Unix epoch, by the system's clock; zero if that clock is set before 1970.
    #[must_use]
    pub fn unix_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_differ_between_calls() {
        let first: [u8; 32] = random_bytes().expect("random bytes");
        let second: [u8; 32] = random_bytes().expect("random bytes");
        assert_ne!(first, second);
        assert_ne!(first, [0_u8; 32]);
    }

    #[test]
    fn a_new_id_is_a_version_4_uuid_and_differs_each_time() {
        let first = new_id().expect("an identifier");
        let second = new_id().expect("an identifier");
        assert_ne!(first, second);
        let text = first.as_str();
        assert_eq!(text.as_bytes()[14], b'4', "{text}");
        assert!(matches!(text.as_bytes()[19], b'8' | b'9' | b'a' | b'b'), "{text}");
        assert_eq!(Id::parse(text).expect("an identifier"), first);
    }

    #[test]
    fn the_wall_clock_is_the_systems_until_a_test_moves_it() {
        let wall = Wall::default();
        let before = wall.now_ms();
        assert!(before.abs_diff(Clock::unix_ms()) < 5_000);
        wall.advance_ms(600_000);
        assert!(wall.now_ms() >= before + 600_000);
        // A copy of the clock is the same clock.
        assert!(wall.clone().now_ms() >= before + 600_000);
        // Stopped, it shows one time until the test moves it, and then exactly that much later.
        let stopped = wall.stop();
        assert!(stopped >= before + 600_000);
        std::thread::sleep(std::time::Duration::from_millis(3));
        assert_eq!(wall.now_ms(), stopped);
        wall.advance_ms(299_999);
        assert_eq!(wall.clone().now_ms(), stopped + 299_999);
    }

    #[test]
    fn the_monotonic_clock_starts_near_zero_and_does_not_go_back() {
        let clock = Clock::start();
        let first = clock.monotonic_ms();
        let second = clock.monotonic_ms();
        assert!(first < 5_000, "{first}");
        assert!(second >= first);
        // 2026-01-01T00:00:00Z, in milliseconds: the wall clock is a real one.
        assert!(Clock::unix_ms() > 1_767_225_600_000);
        // Stopped and advanced, every clone reads the exact same monotonic time.
        let stopped = clock.stop();
        std::thread::sleep(std::time::Duration::from_millis(3));
        assert_eq!(clock.monotonic_ms(), stopped);
        clock.advance_ms(600_000);
        assert_eq!(clock.clone().monotonic_ms(), stopped + 600_000);
    }
}
