//! Pure, cross-platform Windows heartbeat metric parsing, clamping, and counter-discontinuity logic
//! (`P2.6b`, `PR-59`, `PR-60`, `D-9`, `D-20`).
//!
//! No Win32 calls, no I/O, and no system clock live here so every counter discontinuity, missing-disk,
//! multi-mount deduplication, and overflow case runs in unit tests on macOS, Linux, and Windows alike.

#![cfg_attr(not(windows), allow(dead_code))]

use ownrmm_proto::channel::Disk;
use ownrmm_proto::json::MAX_INT;

/// Maximum integer representable cleanly in OwnRMM JSON frames (`2^53 - 1`, `PR-12`).
const MAX_JSON_U64: u64 = MAX_INT as u64;

/// Maximum disk mount entries carried in one `heartbeat` frame (`PR-60`).
pub const MAX_HEARTBEAT_DISKS: usize = 16;

/// Maximum UTF-8 byte length of one `Disk::mount` string (`PR-60`).
pub const MAX_DISK_MOUNT_BYTES: usize = 128;

/// Raw cumulative CPU times from Win32 `GetSystemTimes` in 100-nanosecond ticks.
///
/// Per Microsoft's `GetSystemTimes` documentation, `kernel` includes `idle` time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawCpuTimes {
    /// Time spent idle across all logical processors (100 ns ticks).
    pub idle: u64,
    /// Time spent in kernel mode across all logical processors, including idle (100 ns ticks).
    pub kernel: u64,
    /// Time spent in user mode across all logical processors (100 ns ticks).
    pub user: u64,
}

impl RawCpuTimes {
    /// Builds [`RawCpuTimes`] from three Win32 `FILETIME` `(dwLowDateTime, dwHighDateTime)` pairs.
    #[must_use]
    pub const fn from_filetime_parts(
        idle_lo: u32,
        idle_hi: u32,
        kernel_lo: u32,
        kernel_hi: u32,
        user_lo: u32,
        user_hi: u32,
    ) -> Self {
        Self {
            idle: ((idle_hi as u64) << 32) | (idle_lo as u64),
            kernel: ((kernel_hi as u64) << 32) | (kernel_lo as u64),
            user: ((user_hi as u64) << 32) | (user_lo as u64),
        }
    }
}

/// Stateful processor-utilization delta sampler (`PR-60`: `cpu_permille` in `0..=1000`).
///
/// Tracks the previous `(mono_ms, RawCpuTimes)` snapshot and computes integer per-mille CPU utilization
/// between heartbeats while handling counter discontinuities safely:
/// - First sample (no prior baseline): stores the baseline and returns `0`.
/// - Monotonic clock regression (`mono_ms < prev_mono_ms`): resets baseline to the new sample and returns `0`.
/// - Counter rollback/reset (`idle`, `kernel`, or `user` decreased): resets baseline and returns `0`.
/// - Zero total delta (frozen counter or back-to-back call within the same OS tick): preserves the existing
///   baseline and returns `0` without dividing by zero.
/// - Cross-core read skew where `idle_delta > kernel_delta` or `idle_delta > total_delta`: saturates busy
///   time at `0` so the result always lies in `0..=1000`.
#[derive(Debug, Default, Clone)]
pub struct CpuUsageSampler {
    prev: Option<(u64, RawCpuTimes)>,
}

impl CpuUsageSampler {
    /// Creates a sampler with no baseline yet.
    #[must_use]
    pub const fn new() -> Self {
        Self { prev: None }
    }

    /// Seeds the initial baseline (e.g. at driver startup or after power resume) without emitting a sample.
    pub fn seed(&mut self, mono_ms: u64, sample: RawCpuTimes) {
        self.prev = Some((mono_ms, sample));
    }

    /// Clears the stored baseline (called on power resume or Win32 `GetSystemTimes` failure).
    pub fn reset(&mut self) {
        self.prev = None;
    }

    /// Returns whether a prior baseline snapshot is currently held.
    #[cfg(test)]
    #[must_use]
    pub const fn has_baseline(&self) -> bool {
        self.prev.is_some()
    }

    /// Records a new `(mono_ms, RawCpuTimes)` snapshot and returns processor utilization in per-mille
    /// (`0..=1000`), rounded half-away-from-zero.
    pub fn record(&mut self, mono_ms: u64, current: RawCpuTimes) -> u16 {
        let Some((prev_mono_ms, prev)) = self.prev else {
            self.prev = Some((mono_ms, current));
            return 0;
        };

        // Monotonic regression or counter rollback/reset indicates a discontinuity (e.g. VM snapshot restore,
        // live migration, or core reconfiguration): re-baseline cleanly and report 0 rather than wraparound.
        if mono_ms < prev_mono_ms {
            self.prev = Some((mono_ms, current));
            return 0;
        }
        let (Some(idle_d), Some(kernel_d), Some(user_d)) = (
            current.idle.checked_sub(prev.idle),
            current.kernel.checked_sub(prev.kernel),
            current.user.checked_sub(prev.user),
        ) else {
            self.prev = Some((mono_ms, current));
            return 0;
        };

        // Per Microsoft's `GetSystemTimes`, `kernel` includes `idle`, so total = kernel + user.
        let total_d = u128::from(kernel_d) + u128::from(user_d);
        if total_d == 0 {
            // Frozen counter or same-tick read: keep the existing baseline so the next interval is accurate.
            return 0;
        }

        self.prev = Some((mono_ms, current));
        let busy_d = total_d.saturating_sub(u128::from(idle_d));
        let permille = (busy_d * 1_000 + total_d / 2) / total_d;
        u16::try_from(permille.min(1_000)).unwrap_or(1_000)
    }
}

/// Raw physical memory figures from Win32 `GlobalMemoryStatusEx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawMemoryStatus {
    /// `MEMORYSTATUSEX.ullTotalPhys` in bytes.
    pub total_phys_bytes: u64,
    /// `MEMORYSTATUSEX.ullAvailPhys` in bytes.
    pub avail_phys_bytes: u64,
}

/// Converts [`RawMemoryStatus`] into bounded `(mem_total_kib, mem_used_kib)` (`PR-60`).
///
/// Handles API failure (`None` -> `(0, 0)`), discontinuous `avail > total` (`used = 0`), and `MAX_INT`
/// clamping so `mem_used_kib <= mem_total_kib <= MAX_INT` always holds.
#[must_use]
pub fn parse_memory_kib(status: Option<RawMemoryStatus>) -> (u64, u64) {
    let Some(s) = status else {
        return (0, 0);
    };
    let total_kib = (s.total_phys_bytes / 1024).min(MAX_JSON_U64);
    let avail_kib = (s.avail_phys_bytes / 1024).min(total_kib);
    (total_kib, total_kib.saturating_sub(avail_kib))
}

/// Returns `true` if `mount` is a canonical Windows drive-letter root such as `C:\`.
fn is_drive_letter_root(mount: &str) -> bool {
    let bytes = mount.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

/// Normalizes one candidate Windows mount path for `heartbeat.disks` (`PR-60`).
///
/// Trims whitespace, rejects empty paths, control characters, or paths exceeding 128 UTF-8 bytes, and
/// canonicalizes leading drive letters to uppercase (`c:\` -> `C:\`).
#[must_use]
pub fn normalize_heartbeat_mount(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DISK_MOUNT_BYTES || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(trimmed.len());
        out.push(bytes[0].to_ascii_uppercase() as char);
        out.push_str(&trimmed[1..]);
        Some(out)
    } else {
        Some(trimmed.to_owned())
    }
}

/// Selects at most one canonical mount path for a single physical/logical volume so volumes mounted at
/// multiple paths (e.g. `C:\` and `C:\mnt\sys\`) are never double-counted in aggregate disk metrics.
///
/// Prefers drive-letter roots (`C:\` before `D:\`), falling back to the shortest then lexicographically
/// first normalized path.
#[must_use]
pub fn select_canonical_volume_mount(mounts: &[String]) -> Option<String> {
    let mut normalized: Vec<String> = mounts.iter().filter_map(|m| normalize_heartbeat_mount(m)).collect();
    if normalized.is_empty() {
        return None;
    }
    normalized.sort_by(|a, b| {
        let a_drive = !is_drive_letter_root(a);
        let b_drive = !is_drive_letter_root(b);
        a_drive
            .cmp(&b_drive)
            .then_with(|| a.len().cmp(&b.len()))
            .then_with(|| a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()))
            .then_with(|| a.cmp(b))
    });
    normalized.into_iter().next()
}

/// Builds a single bounded [`Disk`] entry from raw Win32 `GetDiskFreeSpaceExW` byte counts, returning `None`
/// for invalid mounts or zero-capacity pseudo-volumes.
#[must_use]
pub fn build_heartbeat_disk(mount: &str, total_bytes: u64, total_free_bytes: u64) -> Option<Disk> {
    let mount = normalize_heartbeat_mount(mount)?;
    let total_kib = (total_bytes / 1024).min(MAX_JSON_U64);
    if total_kib == 0 {
        return None;
    }
    let free_kib = (total_free_bytes / 1024).min(total_kib);
    Some(Disk { mount, total_kib, free_kib })
}

/// Sanitizes, sorts, deduplicates, and caps a list of disk measurements for `PR-60` (`<= 16` mounts).
///
/// - Drops empty, over-long (`> 128` bytes), control-character, or zero-capacity (`total_kib == 0`) entries.
/// - Clamps `total_kib <= MAX_INT` and `free_kib <= total_kib`.
/// - Orders drive-letter roots (`C:\`, `D:\`, ...) before subfolder mounts in deterministic ASCII order.
/// - Deduplicates identical mounts (case-insensitively on ASCII) and caps at [`MAX_HEARTBEAT_DISKS`] (16).
#[must_use]
pub fn finalize_heartbeat_disks(raw: Vec<Disk>) -> Vec<Disk> {
    let mut cleaned: Vec<Disk> = raw
        .into_iter()
        .filter_map(|d| {
            let mount = normalize_heartbeat_mount(&d.mount)?;
            let total_kib = d.total_kib.min(MAX_JSON_U64);
            if total_kib == 0 {
                return None;
            }
            let free_kib = d.free_kib.min(total_kib);
            Some(Disk { mount, total_kib, free_kib })
        })
        .collect();

    cleaned.sort_by(|a, b| {
        let a_drive = !is_drive_letter_root(&a.mount);
        let b_drive = !is_drive_letter_root(&b.mount);
        a_drive
            .cmp(&b_drive)
            .then_with(|| a.mount.to_ascii_uppercase().cmp(&b.mount.to_ascii_uppercase()))
            .then_with(|| a.mount.cmp(&b.mount))
    });

    let mut out = Vec::with_capacity(cleaned.len().min(MAX_HEARTBEAT_DISKS));
    let mut last_key: Option<String> = None;
    for disk in cleaned {
        let key = disk.mount.to_ascii_uppercase();
        if last_key.as_deref() == Some(key.as_str()) {
            continue;
        }
        last_key = Some(key);
        out.push(disk);
        if out.len() >= MAX_HEARTBEAT_DISKS {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_60_cpu_usage_sampler_measures_normal_intervals_and_rounding() {
        let mut sampler = CpuUsageSampler::new();
        assert!(!sampler.has_baseline());

        // First sample establishes baseline and returns 0.
        assert_eq!(sampler.record(1_000, RawCpuTimes { idle: 1_000, kernel: 1_000, user: 0 }), 0);
        assert!(sampler.has_baseline());

        // 100% idle (kernel_d = 1000, idle_d = 1000, user_d = 0) -> 0 permille.
        assert_eq!(sampler.record(61_000, RawCpuTimes { idle: 2_000, kernel: 2_000, user: 0 }), 0);

        // 50% busy (kernel_d = 500, idle_d = 500, user_d = 500 -> total = 1000, busy = 500) -> 500 permille.
        assert_eq!(sampler.record(121_000, RawCpuTimes { idle: 2_500, kernel: 2_500, user: 500 }), 500);

        // 100% busy (kernel_d = 400, idle_d = 0, user_d = 600 -> total = 1000, busy = 1000) -> 1000 permille.
        assert_eq!(sampler.record(181_000, RawCpuTimes { idle: 2_500, kernel: 2_900, user: 1_100 }), 1_000);

        // Half-away-from-zero rounding: 3 / 2000 = 1.5 permille -> 2.
        assert_eq!(sampler.record(241_000, RawCpuTimes { idle: 4_497, kernel: 4_900, user: 1_100 }), 2);

        // FILETIME 64-bit reconstruction check.
        let ft = RawCpuTimes::from_filetime_parts(0x0000_0001, 0x0000_0002, 3, 4, 5, 6);
        assert_eq!(ft.idle, (2u64 << 32) | 1);
        assert_eq!(ft.kernel, (4u64 << 32) | 3);
        assert_eq!(ft.user, (6u64 << 32) | 5);
    }

    #[test]
    fn pr_60_cpu_usage_sampler_handles_discontinuous_counters_skew_freeze_and_overflow() {
        let mut sampler = CpuUsageSampler::new();
        sampler.seed(10_000, RawCpuTimes { idle: 5_000, kernel: 8_000, user: 2_000 });

        // 1. Frozen counter (zero delta) returns 0 and preserves prior baseline so next real delta succeeds.
        assert_eq!(sampler.record(10_005, RawCpuTimes { idle: 5_000, kernel: 8_000, user: 2_000 }), 0);
        assert_eq!(sampler.record(70_000, RawCpuTimes { idle: 5_500, kernel: 8_800, user: 2_200 }), 500);

        // 2. Idle rollback (discontinuity) -> resets baseline, returns 0, then resumes accurately.
        assert_eq!(sampler.record(130_000, RawCpuTimes { idle: 100, kernel: 9_000, user: 2_500 }), 0);
        assert_eq!(sampler.record(190_000, RawCpuTimes { idle: 600, kernel: 9_800, user: 2_700 }), 500);

        // 3. Kernel rollback -> resets baseline, returns 0.
        assert_eq!(sampler.record(250_000, RawCpuTimes { idle: 700, kernel: 500, user: 2_800 }), 0);

        // 4. User rollback -> resets baseline, returns 0.
        assert_eq!(sampler.record(310_000, RawCpuTimes { idle: 800, kernel: 1_000, user: 10 }), 0);

        // 5. Monotonic clock regression -> resets baseline, returns 0.
        assert_eq!(sampler.record(300_000, RawCpuTimes { idle: 900, kernel: 1_500, user: 510 }), 0);
        assert_eq!(sampler.record(360_000, RawCpuTimes { idle: 1_150, kernel: 2_000, user: 1_010 }), 750);

        // 6. Cross-core skew where idle_delta slightly exceeds total_delta -> saturates to 0, no underflow.
        assert_eq!(sampler.record(420_000, RawCpuTimes { idle: 2_200, kernel: 3_000, user: 1_010 }), 0);

        // 7. Reset (e.g. after power resume or GetSystemTimes failure) requires a fresh baseline.
        sampler.reset();
        assert!(!sampler.has_baseline());
        assert_eq!(sampler.record(480_000, RawCpuTimes { idle: 10, kernel: 20, user: 30 }), 0);

        // 8. Extreme u64::MAX jump uses u128 arithmetic with zero overflow.
        sampler.seed(0, RawCpuTimes { idle: 0, kernel: 0, user: 0 });
        let extreme = sampler.record(60_000, RawCpuTimes { idle: u64::MAX / 2, kernel: u64::MAX, user: u64::MAX });
        assert_eq!(extreme, 750);
    }

    #[test]
    fn pr_60_memory_and_disk_helpers_handle_missing_disks_multi_mounts_and_discontinuities() {
        // Memory API failure -> (0, 0).
        assert_eq!(parse_memory_kib(None), (0, 0));
        // Normal 16 GiB with 6 GiB available -> 10 GiB used.
        assert_eq!(
            parse_memory_kib(Some(RawMemoryStatus {
                total_phys_bytes: 16 * 1024 * 1024 * 1024,
                avail_phys_bytes: 6 * 1024 * 1024 * 1024,
            })),
            (16 * 1024 * 1024, 10 * 1024 * 1024)
        );
        // Discontinuous avail > total -> used clamped to 0.
        assert_eq!(parse_memory_kib(Some(RawMemoryStatus { total_phys_bytes: 4096, avail_phys_bytes: 8192 })), (4, 0));

        // Missing disks -> empty vec.
        assert!(finalize_heartbeat_disks(Vec::new()).is_empty());

        // Single volume mounted at both a folder and a drive letter -> prefers drive letter so volume is
        // counted once (no double counting).
        let canonical = select_canonical_volume_mount(&[
            "C:\\mnt\\data\\".to_owned(),
            "d:\\".to_owned(),
            "".to_owned(),
            "x".repeat(200),
        ]);
        assert_eq!(canonical.as_deref(), Some("D:\\"));

        // Subfolder-only volume still picks shortest normalized path.
        let folder_only =
            select_canonical_volume_mount(&["C:\\mounts\\longer_name\\".to_owned(), "C:\\mounts\\a\\".to_owned()]);
        assert_eq!(folder_only.as_deref(), Some("C:\\mounts\\a\\"));

        // build_heartbeat_disk clamps free > total and rejects zero-capacity / over-long mounts.
        assert!(build_heartbeat_disk("C:\\", 0, 0).is_none());
        assert!(build_heartbeat_disk(&"A".repeat(129), 4096, 1024).is_none());
        let clamped = build_heartbeat_disk("c:\\", 10 * 1024, 50 * 1024).expect("clamped disk");
        assert_eq!(clamped, Disk { mount: "C:\\".to_owned(), total_kib: 10, free_kib: 10 });

        // Finalize sorts drive letters first, deduplicates case-insensitively, drops 0-capacity/invalid,
        // and caps at 16 mounts (`PR-60`).
        let mut raw = vec![
            Disk { mount: "C:\\mnt\\extra\\".to_owned(), total_kib: 500, free_kib: 100 },
            Disk { mount: "d:\\".to_owned(), total_kib: 200, free_kib: 300 },
            Disk { mount: "D:\\".to_owned(), total_kib: 999, free_kib: 999 },
            Disk { mount: "E:\\".to_owned(), total_kib: 0, free_kib: 0 },
            Disk { mount: "bad\nmount".to_owned(), total_kib: 100, free_kib: 50 },
        ];
        for i in 0..20u8 {
            let letter = (b'F' + i) as char;
            raw.push(Disk { mount: format!("{letter}:\\"), total_kib: 1000, free_kib: 400 });
        }
        let finalized = finalize_heartbeat_disks(raw);
        assert_eq!(finalized.len(), MAX_HEARTBEAT_DISKS);
        assert_eq!(finalized[0].mount, "D:\\");
        assert_eq!(finalized[0].free_kib, finalized[0].total_kib);
        assert_eq!(finalized[1].mount, "F:\\");
    }
}
