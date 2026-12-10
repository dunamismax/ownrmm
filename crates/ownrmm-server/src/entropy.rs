//! The server's clock and its random source.
//!
//! `ownrmm-proto`, `ownrmm-policy` and `ownrmm-db` read no clock and make no random value: the server passes
//! both in, and this module is where it gets them. Everything else in the server takes a time or random bytes
//! as an argument, so its tests are deterministic.

use std::fmt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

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

/// Time as the server reads it.
///
/// Two clocks, for two jobs. A rate limit's window and a request's duration are measured on the monotonic
/// clock, which a change to the system's time cannot move. A time that is stored or logged is the wall clock,
/// in milliseconds since the Unix epoch (PR-15).
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    started: Instant,
}

impl Clock {
    /// A clock whose monotonic time starts at zero now.
    #[must_use]
    pub fn start() -> Self {
        Self { started: Instant::now() }
    }

    /// Milliseconds since this clock was started. It never goes backwards.
    #[must_use]
    pub fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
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
    fn the_monotonic_clock_starts_near_zero_and_does_not_go_back() {
        let clock = Clock::start();
        let first = clock.monotonic_ms();
        let second = clock.monotonic_ms();
        assert!(first < 5_000, "{first}");
        assert!(second >= first);
        // 2026-01-01T00:00:00Z, in milliseconds: the wall clock is a real one.
        assert!(Clock::unix_ms() > 1_767_225_600_000);
    }
}
