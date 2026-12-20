//! Pure metric sample conversion, retention constants and deterministic hourly rollup helpers
//! (`Q-12`, `Q-41`, `PR-60`, `PR-66`, `MT-84`, `MT-124`, `MT-125`).
//!
//! No I/O and no clock live here: every conversion and aggregate is deterministic so the server,
//! database tests and replay suites share one canonical definition.

use crate::channel::Heartbeat;
use crate::error::DecodeError;

/// Minimum retained history for 60-second metric samples (`Q-12`: 14 days).
pub const METRIC_SAMPLE_RETENTION_DAYS: u32 = 14;

/// Minimum retained history for hourly metric rollups (`Q-12`: 13 months).
pub const METRIC_ROLLUP_RETENTION_MONTHS: u32 = 13;

/// UTC days ahead of today pre-created for `app.metric_samples` (`MT-84`).
pub const METRIC_SAMPLE_FUTURE_DAYS: u32 = 3;

/// UTC days before today pre-created for `app.metric_samples` (`MT-84`).
pub const METRIC_SAMPLE_PAST_CREATE_DAYS: u32 = 1;

/// UTC months ahead of the current month pre-created for `app.metric_rollups` (`MT-84`).
pub const METRIC_ROLLUP_FUTURE_MONTHS: u32 = 1;

/// UTC months before the current month pre-created for `app.metric_rollups` (`MT-84`).
pub const METRIC_ROLLUP_PAST_CREATE_MONTHS: u32 = 1;

/// Maximum lookback in UTC days for `app.x_roll_partitions()` when dropping expired `metric_samples`
/// partitions (`MT-125.3`, strictly exceeding `this_month - 14 months` = `424..=456` days).
pub const METRIC_SAMPLE_DROP_LOOKBACK_DAYS: u32 = 730;

/// Maximum lookback in UTC months for `app.x_roll_partitions()` when dropping expired `metric_rollups`
/// partitions (`MT-84`).
pub const METRIC_ROLLUP_DROP_LOOKBACK_MONTHS: u32 = 60;

/// Maximum `samples` count stored in one `app.metric_rollups` row (`metric_rollups_ranges`).
pub const METRIC_ROLLUP_SAMPLES_MAX: u32 = 3_600;

/// Maximum samples accepted in one `app.x_insert_metric_samples` call (`MT-124.4`).
pub const METRIC_SAMPLE_BATCH_MAX: usize = 5_000;

/// Maximum completed UTC hours rolled up per `app.x_rollup_metrics` call (`MT-125.1`).
pub const METRIC_ROLLUP_HOURS_MAX: u32 = 24;

/// Maximum signed 64-bit byte count stored in PostgreSQL `bigint` metric columns.
pub const MAX_METRIC_BYTES: u64 = i64::MAX as u64;

/// Milliseconds in one UTC hour.
pub const MS_PER_HOUR: u64 = 3_600_000;

/// Milliseconds in one UTC day.
pub const MS_PER_DAY: u64 = 86_400_000;

/// Bounded metric figures extracted from one `heartbeat` frame (`PR-60`, `MT-124.3`).
///
/// Every validated instance satisfies PostgreSQL's `metric_samples_ranges` `CHECK` constraint:
/// `0 <= cpu_per_mille <= 1000`, `0 <= memory_used_bytes <= memory_total_bytes <= i64::MAX`,
/// and `0 <= disk_used_bytes <= disk_total_bytes <= i64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricSampleValues {
    /// Processor use in per-mille (`0..=1000`).
    pub cpu_per_mille: u16,
    /// Physical memory in use, in bytes.
    pub memory_used_bytes: u64,
    /// Total physical memory, in bytes.
    pub memory_total_bytes: u64,
    /// Aggregate used disk space across reported mounts, in bytes.
    pub disk_used_bytes: u64,
    /// Aggregate total disk space across reported mounts, in bytes.
    pub disk_total_bytes: u64,
}

impl MetricSampleValues {
    /// Converts an untrusted [`Heartbeat`] (`PR-60`, `PR-66`) into bounded [`MetricSampleValues`]
    /// without panicking or overflowing signed 64-bit integers (`MT-124.3`).
    ///
    /// - Rejects `cpu_permille > 1000`.
    /// - Saturates KiB-to-byte conversions at [`MAX_METRIC_BYTES`] (`i64::MAX`).
    /// - Clamps `memory_used_bytes <= memory_total_bytes` and each disk's `free_kib <= total_kib`.
    /// - Maps an empty `disks` list to `(0, 0)`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `cpu_permille > 1000`.
    pub fn from_heartbeat(heartbeat: &Heartbeat) -> Result<Self, DecodeError> {
        if heartbeat.cpu_permille > 1000 {
            return Err(DecodeError::Invalid);
        }
        let memory_total_bytes = kib_to_clamped_bytes(heartbeat.mem_total_kib);
        let memory_used_bytes = kib_to_clamped_bytes(heartbeat.mem_used_kib).min(memory_total_bytes);

        let mut disk_total_bytes: u64 = 0;
        let mut disk_used_bytes: u64 = 0;
        for disk in &heartbeat.disks {
            let total = kib_to_clamped_bytes(disk.total_kib);
            let free = kib_to_clamped_bytes(disk.free_kib).min(total);
            let used = total.saturating_sub(free);
            disk_total_bytes = disk_total_bytes.saturating_add(total).min(MAX_METRIC_BYTES);
            disk_used_bytes = disk_used_bytes.saturating_add(used).min(MAX_METRIC_BYTES);
        }
        disk_used_bytes = disk_used_bytes.min(disk_total_bytes);

        Ok(Self {
            cpu_per_mille: heartbeat.cpu_permille,
            memory_used_bytes,
            memory_total_bytes,
            disk_used_bytes,
            disk_total_bytes,
        })
    }

    /// Checks all `metric_samples_ranges` invariants.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field is out of range.
    pub fn validate(self) -> Result<(), DecodeError> {
        if self.cpu_per_mille > 1000
            || self.memory_total_bytes > MAX_METRIC_BYTES
            || self.memory_used_bytes > self.memory_total_bytes
            || self.disk_total_bytes > MAX_METRIC_BYTES
            || self.disk_used_bytes > self.disk_total_bytes
        {
            return Err(DecodeError::Invalid);
        }
        Ok(())
    }
}

/// Deterministic hourly rollup values matching `app.x_rollup_metrics` (`MT-125.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricRollupValues {
    /// Sample count capped to `1..=3600`.
    pub samples: u32,
    /// Arithmetic mean of `cpu_per_mille`, rounded half-away-from-zero.
    pub cpu_per_mille_avg: u16,
    /// Maximum `cpu_per_mille`.
    pub cpu_per_mille_max: u16,
    /// Arithmetic mean of `memory_used_bytes`, rounded half-away-from-zero.
    pub memory_used_bytes_avg: u64,
    /// Maximum `memory_used_bytes`.
    pub memory_used_bytes_max: u64,
    /// Maximum `memory_total_bytes`.
    pub memory_total_bytes: u64,
    /// Maximum `disk_used_bytes`.
    pub disk_used_bytes_max: u64,
    /// Maximum `disk_total_bytes`.
    pub disk_total_bytes: u64,
}

/// Computes the exact hourly rollup over a non-empty slice of validated samples using integer
/// arithmetic with half-away-from-zero rounding, matching PostgreSQL's `round(avg(...))` in
/// `app.x_rollup_metrics` (`MT-125.2`).
///
/// Returns `None` if `samples` is empty.
#[must_use]
pub fn compute_hourly_rollup(samples: &[MetricSampleValues]) -> Option<MetricRollupValues> {
    if samples.is_empty() {
        return None;
    }
    let count = u128::try_from(samples.len()).ok()?;
    let mut cpu_sum: u128 = 0;
    let mut cpu_max: u16 = 0;
    let mut mem_used_sum: u128 = 0;
    let mut mem_used_max: u64 = 0;
    let mut mem_total_max: u64 = 0;
    let mut disk_used_max: u64 = 0;
    let mut disk_total_max: u64 = 0;

    for sample in samples {
        cpu_sum += u128::from(sample.cpu_per_mille);
        cpu_max = cpu_max.max(sample.cpu_per_mille);
        mem_used_sum += u128::from(sample.memory_used_bytes);
        mem_used_max = mem_used_max.max(sample.memory_used_bytes);
        mem_total_max = mem_total_max.max(sample.memory_total_bytes);
        disk_used_max = disk_used_max.max(sample.disk_used_bytes);
        disk_total_max = disk_total_max.max(sample.disk_total_bytes);
    }

    let capped_samples =
        u32::try_from(samples.len().min(METRIC_ROLLUP_SAMPLES_MAX as usize)).unwrap_or(METRIC_ROLLUP_SAMPLES_MAX);
    let cpu_avg = u16::try_from(div_round_half_up(cpu_sum, count)).unwrap_or(1000).min(1000);
    let mem_used_avg =
        u64::try_from(div_round_half_up(mem_used_sum, count)).unwrap_or(MAX_METRIC_BYTES).min(MAX_METRIC_BYTES);

    Some(MetricRollupValues {
        samples: capped_samples,
        cpu_per_mille_avg: cpu_avg,
        cpu_per_mille_max: cpu_max,
        memory_used_bytes_avg: mem_used_avg,
        memory_used_bytes_max: mem_used_max,
        memory_total_bytes: mem_total_max,
        disk_used_bytes_max: disk_used_max,
        disk_total_bytes: disk_total_max,
    })
}

/// Floors a Unix timestamp in milliseconds to its UTC hour start.
#[must_use]
pub const fn utc_hour_floor_ms(time_ms: u64) -> u64 {
    (time_ms / MS_PER_HOUR) * MS_PER_HOUR
}

/// Floors a Unix timestamp in milliseconds to its UTC day start.
#[must_use]
pub const fn utc_day_floor_ms(time_ms: u64) -> u64 {
    (time_ms / MS_PER_DAY) * MS_PER_DAY
}

fn kib_to_clamped_bytes(kib: u64) -> u64 {
    kib.saturating_mul(1024).min(MAX_METRIC_BYTES)
}

/// Exact non-negative integer division rounded half-away-from-zero, matching PostgreSQL's
/// `round(numeric)` for non-negative `avg(...)`.
fn div_round_half_up(sum: u128, count: u128) -> u128 {
    let q = sum / count;
    let r = sum % count;
    if r.saturating_mul(2) >= count { q + 1 } else { q }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::Disk;

    fn sample_heartbeat() -> Heartbeat {
        Heartbeat {
            time_ms: 1_800_000_000_000,
            uptime_s: 3600,
            cpu_permille: 425,
            mem_total_kib: 16 * 1024 * 1024,
            mem_used_kib: 6 * 1024 * 1024,
            disks: vec![
                Disk { mount: "C:\\".to_owned(), total_kib: 500 * 1024 * 1024, free_kib: 200 * 1024 * 1024 },
                Disk { mount: "D:\\".to_owned(), total_kib: 1000 * 1024 * 1024, free_kib: 750 * 1024 * 1024 },
            ],
            policy_sha256: None,
            pending_reboot: false,
            jobs_running: 0,
        }
    }

    #[test]
    fn mt_124_pr_60_heartbeat_conversion_handles_normal_missing_disks_and_adversarial_bounds() {
        let normal = MetricSampleValues::from_heartbeat(&sample_heartbeat()).expect("valid heartbeat");
        assert_eq!(normal.cpu_per_mille, 425);
        assert_eq!(normal.memory_total_bytes, 16 * 1024 * 1024 * 1024);
        assert_eq!(normal.memory_used_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(normal.disk_total_bytes, 1500 * 1024 * 1024 * 1024);
        assert_eq!(normal.disk_used_bytes, 550 * 1024 * 1024 * 1024);
        normal.validate().expect("normal values valid");

        // Missing disks map cleanly to (0, 0).
        let mut no_disks = sample_heartbeat();
        no_disks.disks.clear();
        let converted = MetricSampleValues::from_heartbeat(&no_disks).expect("missing disks ok");
        assert_eq!((converted.disk_used_bytes, converted.disk_total_bytes), (0, 0));
        converted.validate().expect("no-disk values valid");

        // Adversarial endpoint input: used > total, free > total, u64::MAX KiB saturation.
        let hostile = Heartbeat {
            time_ms: 0,
            uptime_s: 0,
            cpu_permille: 1000,
            mem_total_kib: 100,
            mem_used_kib: u64::MAX,
            disks: vec![
                Disk { mount: "A".to_owned(), total_kib: 100, free_kib: 500 },
                Disk { mount: "B".to_owned(), total_kib: u64::MAX, free_kib: 0 },
                Disk { mount: "C".to_owned(), total_kib: u64::MAX, free_kib: 1 },
            ],
            policy_sha256: None,
            pending_reboot: false,
            jobs_running: 0,
        };
        let clamped = MetricSampleValues::from_heartbeat(&hostile).expect("clamped cleanly");
        assert_eq!(clamped.memory_total_bytes, 100 * 1024);
        assert_eq!(clamped.memory_used_bytes, 100 * 1024);
        assert_eq!(clamped.disk_total_bytes, MAX_METRIC_BYTES);
        assert!(clamped.disk_used_bytes <= clamped.disk_total_bytes);
        clamped.validate().expect("hostile clamped values valid");

        // Out-of-range CPU is rejected.
        let mut bad_cpu = sample_heartbeat();
        bad_cpu.cpu_permille = 1001;
        assert_eq!(MetricSampleValues::from_heartbeat(&bad_cpu), Err(DecodeError::Invalid));
    }

    #[test]
    fn mt_125_hourly_rollup_rounding_and_cap_match_postgres_numeric_round() {
        assert_eq!(compute_hourly_rollup(&[]), None);

        // Exact half (0.5) rounds up (away from zero), matching PostgreSQL round(numeric).
        let pair = [
            MetricSampleValues {
                cpu_per_mille: 1,
                memory_used_bytes: 10,
                memory_total_bytes: 100,
                disk_used_bytes: 20,
                disk_total_bytes: 200,
            },
            MetricSampleValues {
                cpu_per_mille: 2,
                memory_used_bytes: 11,
                memory_total_bytes: 200,
                disk_used_bytes: 50,
                disk_total_bytes: 250,
            },
        ];
        let rollup = compute_hourly_rollup(&pair).expect("rollup");
        assert_eq!(rollup.samples, 2);
        assert_eq!(rollup.cpu_per_mille_avg, 2); // 1.5 -> 2
        assert_eq!(rollup.cpu_per_mille_max, 2);
        assert_eq!(rollup.memory_used_bytes_avg, 11); // 10.5 -> 11
        assert_eq!(rollup.memory_used_bytes_max, 11);
        assert_eq!(rollup.memory_total_bytes, 200);
        assert_eq!(rollup.disk_used_bytes_max, 50);
        assert_eq!(rollup.disk_total_bytes, 250);

        // Cap samples at 3,600 while preserving accurate average over all rows.
        let many = vec![pair[0]; 3_700];
        let capped = compute_hourly_rollup(&many).expect("capped rollup");
        assert_eq!(capped.samples, METRIC_ROLLUP_SAMPLES_MAX);
        assert_eq!(capped.cpu_per_mille_avg, 1);

        // UTC floor helpers.
        assert_eq!(utc_hour_floor_ms(1_800_000_000_000 + 123_456), 1_800_000_000_000);
        assert_eq!(utc_day_floor_ms(MS_PER_DAY * 20_000 + MS_PER_HOUR * 13 + 999), MS_PER_DAY * 20_000);
    }
}
