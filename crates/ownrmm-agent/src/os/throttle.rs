//! Durable service restart throttling state machine (`P1.6c`, `TM-41`).
//!
//! Complements Windows SCM failure-recovery delays (`SERVICE_CONFIG_FAILURE_ACTIONS`: 5 s -> 30 s -> 120 s)
//! by tracking rapid crash/restart loops across process lifetimes in an integrity-tagged atomic file
//! (`restart.state`). Intentional SCM stops mark the shutdown clean so administrative restarts never trigger
//! crash throttling; sustained healthy uptime resets the counter automatically.

use std::collections::BTreeMap;

use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::{Storage, StorageError};
use ownrmm_agent_core::store::{open_record, seal_record, write_atomic};
use ownrmm_proto::json::{self, Value};

/// Logical storage path for the persisted restart-throttling state inside the protected state directory.
pub const RESTART_STATE_PATH: &str = "restart.state";

/// Domain kind tag for `restart.state` integrity envelopes.
const KIND_RESTART_STATE: &str = "restart_state";

/// Maximum encoded size of `restart.state` (`8 KiB`).
const MAX_RESTART_STATE_BYTES: usize = 8 * 1024;

/// Maximum number of recent startup timestamps retained in `restart.state`.
const MAX_STORED_TIMESTAMPS: usize = 32;

/// Tuning parameters for [`RestartThrottle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrottleConfig {
    /// Sliding window (ms) in which unclean restarts accumulate (default: 5 minutes).
    pub window_ms: u64,
    /// Healthy uptime (ms) after which rapid-restart history clears (default: 60 seconds).
    pub healthy_reset_ms: u64,
    /// Number of rapid unclean restarts allowed before startup throttling begins (default: 3).
    pub free_restarts: usize,
    /// Initial throttle delay (ms) once `free_restarts` is exceeded (default: 5 seconds).
    pub base_delay_ms: u64,
    /// Maximum throttle delay ceiling (ms) (default: 5 minutes).
    pub max_delay_ms: u64,
}

impl ThrottleConfig {
    /// Default Windows service restart throttling policy.
    pub const DEFAULT: Self = Self {
        window_ms: 5 * 60 * 1_000,
        healthy_reset_ms: 60 * 1_000,
        free_restarts: 3,
        base_delay_ms: 5_000,
        max_delay_ms: 5 * 60 * 1_000,
    };
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Decision returned by [`RestartThrottle::on_startup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupThrottleDecision {
    /// Delay (ms) the service should wait (interruptibly on SCM STOP) before starting the main loop.
    pub delay_ms: u64,
    /// Number of unclean/rapid restarts currently inside the sliding window (including this start).
    pub rapid_restart_count: usize,
    /// Whether the previous run exited cleanly (`on_clean_shutdown` or `on_healthy` recorded).
    pub previous_exit_clean: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PersistedState {
    clean_shutdown: bool,
    unclean_starts_ms: Vec<u64>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self { clean_shutdown: true, unclean_starts_ms: Vec::new() }
    }
}

/// Durable restart-throttling controller (`P1.6c`).
#[derive(Debug, Clone)]
pub struct RestartThrottle {
    config: ThrottleConfig,
    state: PersistedState,
    started_at_mono_ms: Option<u64>,
    healthy_marked: bool,
}

impl RestartThrottle {
    /// Creates a new controller with `config`.
    #[must_use]
    pub fn new(config: ThrottleConfig) -> Self {
        Self { config, state: PersistedState::default(), started_at_mono_ms: None, healthy_marked: false }
    }

    /// Loads existing `restart.state` (if present and intact), records this startup, persists the updated
    /// state atomically, and returns the throttling delay to apply before starting work.
    ///
    /// A corrupt or tampered `restart.state` is treated conservatively as 1 prior unclean start so a broken
    /// state file cannot silence throttling or prevent the service from starting.
    pub fn on_startup(
        &mut self,
        now_wall_ms: u64,
        now_mono_ms: u64,
        storage: &dyn Storage,
        rng: &dyn RandomSource,
    ) -> StartupThrottleDecision {
        self.started_at_mono_ms = Some(now_mono_ms);
        self.healthy_marked = false;

        let loaded = load_state(storage);
        let previous_exit_clean = loaded.clean_shutdown;

        let cutoff = now_wall_ms.saturating_sub(self.config.window_ms);
        let mut starts: Vec<u64> = loaded
            .unclean_starts_ms
            .into_iter()
            // Drop expired timestamps and any future timestamps (wall clock stepped backward).
            .filter(|&ts| ts >= cutoff && ts <= now_wall_ms)
            .collect();

        let delay_ms = if previous_exit_clean {
            // An intentional SCM stop/start or first boot clears rapid crash buildup.
            starts.clear();
            0
        } else {
            starts.push(now_wall_ms);
            if starts.len() > MAX_STORED_TIMESTAMPS {
                let drop_n = starts.len() - MAX_STORED_TIMESTAMPS;
                starts.drain(..drop_n);
            }
            compute_delay_ms(starts.len(), self.config)
        };

        let rapid_restart_count = starts.len();
        self.state = PersistedState { clean_shutdown: false, unclean_starts_ms: starts };
        let _ = save_state(&self.state, storage, rng);

        StartupThrottleDecision { delay_ms, rapid_restart_count, previous_exit_clean }
    }

    /// Checks whether the service has remained healthy for [`ThrottleConfig::healthy_reset_ms`] and, if so,
    /// clears accumulated crash timestamps atomically.
    pub fn maybe_mark_healthy(&mut self, now_mono_ms: u64, storage: &dyn Storage, rng: &dyn RandomSource) -> bool {
        if self.healthy_marked {
            return false;
        }
        let Some(start) = self.started_at_mono_ms else {
            return false;
        };
        if now_mono_ms.saturating_sub(start) < self.config.healthy_reset_ms {
            return false;
        }
        self.healthy_marked = true;
        if !self.state.unclean_starts_ms.is_empty() {
            self.state.unclean_starts_ms.clear();
            let _ = save_state(&self.state, storage, rng);
        }
        true
    }

    /// Records a clean service shutdown (SCM `STOP` / `SHUTDOWN`) so the next start is unthrottled.
    pub fn on_clean_shutdown(&mut self, storage: &dyn Storage, rng: &dyn RandomSource) {
        self.state.clean_shutdown = true;
        self.state.unclean_starts_ms.clear();
        let _ = save_state(&self.state, storage, rng);
    }
}

fn compute_delay_ms(unclean_count: usize, config: ThrottleConfig) -> u64 {
    if unclean_count <= config.free_restarts || config.base_delay_ms == 0 || config.max_delay_ms == 0 {
        return 0;
    }
    let excess = unclean_count - config.free_restarts - 1;
    let shift = u32::try_from(excess).unwrap_or(31).min(31);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    config.base_delay_ms.saturating_mul(factor).min(config.max_delay_ms)
}

fn load_state(storage: &dyn Storage) -> PersistedState {
    let raw = match storage.read_file(RESTART_STATE_PATH, MAX_RESTART_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(StorageError::NotFound) => return PersistedState::default(),
        Err(_) => return PersistedState { clean_shutdown: false, unclean_starts_ms: Vec::new() },
    };
    let Ok(payload) = open_record(KIND_RESTART_STATE, &raw, MAX_RESTART_STATE_BYTES, MAX_RESTART_STATE_BYTES) else {
        return PersistedState { clean_shutdown: false, unclean_starts_ms: Vec::new() };
    };
    let Ok(Value::Object(map)) = json::parse(&payload, MAX_RESTART_STATE_BYTES) else {
        return PersistedState { clean_shutdown: false, unclean_starts_ms: Vec::new() };
    };
    let clean_shutdown = matches!(map.get("clean"), Some(Value::Bool(true)));
    let mut starts = Vec::new();
    if let Some(Value::Array(items)) = map.get("starts_ms") {
        for item in items.iter().take(MAX_STORED_TIMESTAMPS) {
            if let Value::Int(ts) = item
                && *ts >= 0
            {
                starts.push(ts.unsigned_abs());
            }
        }
    }
    PersistedState { clean_shutdown, unclean_starts_ms: starts }
}

fn save_state(state: &PersistedState, storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), ()> {
    let mut map = BTreeMap::new();
    map.insert("clean".to_owned(), Value::Bool(state.clean_shutdown));
    let starts_vals = state.unclean_starts_ms.iter().filter_map(|&ts| i64::try_from(ts).ok().map(Value::Int)).collect();
    map.insert("starts_ms".to_owned(), Value::Array(starts_vals));
    let payload = json::to_canonical(&Value::Object(map));
    let sealed = seal_record(KIND_RESTART_STATE, &payload, MAX_RESTART_STATE_BYTES).map_err(|_| ())?;
    write_atomic(storage, RESTART_STATE_PATH, &sealed, rng).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};

    #[test]
    fn p1_6c_restart_throttling_escalates_on_crash_loops_and_resets_on_healthy_or_clean_stop() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(7);
        let cfg = ThrottleConfig {
            window_ms: 300_000,
            healthy_reset_ms: 60_000,
            free_restarts: 3,
            base_delay_ms: 5_000,
            max_delay_ms: 40_000,
        };

        // First boot: clean start, 0 delay.
        let mut t1 = RestartThrottle::new(cfg);
        let d1 = t1.on_startup(1_000_000, 0, &storage, &rng);
        assert_eq!(d1, StartupThrottleDecision { delay_ms: 0, rapid_restart_count: 0, previous_exit_clean: true });

        // Simulate 6 consecutive crashes (never calling on_clean_shutdown or reaching healthy_reset_ms).
        let expected_delays = [0, 0, 0, 5_000, 10_000, 20_000, 40_000, 40_000];
        for (idx, &want_delay) in expected_delays.iter().enumerate() {
            let mut t = RestartThrottle::new(cfg);
            let wall = 1_000_000 + ((idx as u64 + 1) * 1_000);
            let d = t.on_startup(wall, 0, &storage, &rng);
            assert_eq!(d.delay_ms, want_delay, "crash #{idx} delay mismatch");
            assert!(!d.previous_exit_clean);
            assert_eq!(d.rapid_restart_count, idx + 1);
        }

        // Staying healthy for >= healthy_reset_ms clears the accumulated crash count.
        let mut t_healthy = RestartThrottle::new(cfg);
        let d_before = t_healthy.on_startup(1_010_000, 100, &storage, &rng);
        assert_eq!(d_before.delay_ms, 40_000);
        assert!(!t_healthy.maybe_mark_healthy(60_099, &storage, &rng));
        assert!(t_healthy.maybe_mark_healthy(60_100, &storage, &rng));

        // A crash after healthy reset starts back at 1 (0 delay).
        let mut t_after_healthy = RestartThrottle::new(cfg);
        let d_after_healthy = t_after_healthy.on_startup(1_075_000, 0, &storage, &rng);
        assert_eq!(d_after_healthy.rapid_restart_count, 1);
        assert_eq!(d_after_healthy.delay_ms, 0);

        // A clean SCM stop guarantees the next start has 0 delay and clean flag.
        t_after_healthy.on_clean_shutdown(&storage, &rng);
        let mut t_clean = RestartThrottle::new(cfg);
        let d_clean = t_clean.on_startup(1_076_000, 0, &storage, &rng);
        assert_eq!(d_clean, StartupThrottleDecision { delay_ms: 0, rapid_restart_count: 0, previous_exit_clean: true });
    }

    #[test]
    fn p1_6c_restart_throttling_window_expiry_and_corrupt_state_are_safe() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(9);
        let cfg = ThrottleConfig::DEFAULT;

        // Corrupt state file is treated safely as an unclean previous exit rather than panicking.
        write_atomic(&storage, RESTART_STATE_PATH, b"corrupt-bytes", &rng).unwrap();
        let mut t = RestartThrottle::new(cfg);
        let d = t.on_startup(2_000_000, 0, &storage, &rng);
        assert!(!d.previous_exit_clean);
        assert_eq!(d.rapid_restart_count, 1);
        assert_eq!(d.delay_ms, 0);

        // Crashes older than window_ms expire out of the sliding window.
        for i in 1..=4 {
            let mut tc = RestartThrottle::new(cfg);
            let _ = tc.on_startup(2_000_000 + i * 1_000, 0, &storage, &rng);
        }
        let mut t_later = RestartThrottle::new(cfg);
        let d_later = t_later.on_startup(2_000_000 + cfg.window_ms + 10_000, 0, &storage, &rng);
        assert_eq!(d_later.rapid_restart_count, 1);
        assert_eq!(d_later.delay_ms, 0);
    }
}
