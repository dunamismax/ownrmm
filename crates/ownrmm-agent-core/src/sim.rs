//! Simulated operating-system driver, fault-injecting storage, deterministic clocks, and scriptable
//! in-memory transport (`P1.5c`, `TM-1`, `TM-15`, `TM-19`, `TM-40`, `TM-41`, `TM-52`).
//!
//! Allows the entire [`crate::agent::AgentLoop`] and durable cache to run on any operating system without
//! privilege, without real wall-clock sleeps, and with deterministic fault injection at every write boundary.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_proto::channel::{Capability, Disk, OsInfo, Timezone, Welcome};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::sign::SigningKey;

use crate::agent::{ChannelEvent, ChannelSession, ChannelTransport, OpenedChannel};
use crate::clock::{MonotonicClock, RandomError, RandomSource, ServerTimeEstimator, WallClock};
use crate::os::{
    AgentDriver, EnforcementReport, EventLog, HostTelemetry, KeyCustody, KeySlot, LogEvent, ProcessError, ProcessExit,
    ProcessHandle, ProcessRunner, ProcessSpec, Storage, StorageError, TempWriteHandle, validate_relative_dir,
    validate_relative_path,
};
use crate::retry::MeteredState;
use crate::store::VerifiedPolicy;
use crate::transport::{EnrollResult, TransportError};

// ---------------------------------------------------------------------------------------------------------
// Deterministic Clocks and Random Source
// ---------------------------------------------------------------------------------------------------------

/// Deterministic monotonic and wall clock for unprivileged loop and timing tests (`PR-53`, `PR-146`).
#[derive(Debug)]
pub struct SimulatedClock {
    mono_ms: AtomicU64,
    wall_ms: AtomicU64,
    counts_sleep: AtomicBool,
}

impl SimulatedClock {
    /// Creates a clock starting at `mono_ms` and `wall_ms`.
    #[must_use]
    pub const fn new(mono_ms: u64, wall_ms: u64, counts_sleep: bool) -> Self {
        Self {
            mono_ms: AtomicU64::new(mono_ms),
            wall_ms: AtomicU64::new(wall_ms),
            counts_sleep: AtomicBool::new(counts_sleep),
        }
    }

    /// Advances the monotonic clock by `delta_ms` without sleeping.
    pub fn advance_mono_ms(&self, delta_ms: u64) -> u64 {
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst).saturating_add(delta_ms)
    }

    /// Advances both monotonic and wall clocks by `delta_ms`.
    pub fn advance_both_ms(&self, delta_ms: u64) {
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
        self.wall_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Sets the machine's wall clock to an arbitrary timestamp (for proving wall-clock jumps never alter
    /// `PR-53` decisions).
    pub fn set_wall_ms(&self, unix_ms: u64) {
        self.wall_ms.store(unix_ms, Ordering::SeqCst);
    }

    /// Changes whether this simulated monotonic clock counts sleep.
    pub fn set_counts_sleep(&self, counts_sleep: bool) {
        self.counts_sleep.store(counts_sleep, Ordering::SeqCst);
    }
}

impl MonotonicClock for SimulatedClock {
    fn now_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }

    fn counts_sleep(&self) -> bool {
        self.counts_sleep.load(Ordering::SeqCst)
    }
}

impl WallClock for SimulatedClock {
    fn unix_ms(&self) -> u64 {
        self.wall_ms.load(Ordering::SeqCst)
    }
}

/// Deterministic seeded PRNG implementing [`RandomSource`] (never used in production builds).
#[derive(Debug)]
pub struct SimulatedRandom {
    state: AtomicU64,
    fail: AtomicBool,
}

impl SimulatedRandom {
    /// Creates a deterministic generator from `seed` (zero seed is mapped to a fixed non-zero constant).
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        let initial = if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed };
        Self { state: AtomicU64::new(initial), fail: AtomicBool::new(false) }
    }

    /// Forces subsequent calls to fail with [`RandomError`].
    pub fn set_fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    fn next_u64(&self) -> u64 {
        loop {
            let cur = self.state.load(Ordering::SeqCst);
            let mut x = cur;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            if self.state.compare_exchange(cur, x, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return x.wrapping_mul(0x2545_f491_4f6c_dd1d);
            }
        }
    }
}

impl RandomSource for SimulatedRandom {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(RandomError);
        }
        for chunk in dest.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&word[..n]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Fault-Injecting In-Memory Storage (`TM-40`, `P1.5c`)
// ---------------------------------------------------------------------------------------------------------

/// Which boundary of an atomic cache write a [`FaultRule`] intercepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteFault {
    /// Fail during `create_temp` (e.g., full disk before creating the temporary file).
    CreateTemp(StorageError),
    /// Allow at most `allow_bytes` to be written into the temp file, then return a short write (`Ok(0)` when
    /// `error` is `None`) or `Err(err)` (e.g., `StorageError::NoSpace` mid-write).
    WriteTemp {
        /// Bytes accepted into the temp file before the fault fires.
        allow_bytes: usize,
        /// Optional error to return after `allow_bytes`; `None` returns `Ok(0)` (short write).
        error: Option<StorageError>,
    },
    /// Fail during `TempWriteHandle::sync_data` (power cut or full disk before atomic replace).
    SyncFile(StorageError),
    /// Fail during `Storage::replace_file` (power cut during atomic replace).
    ///
    /// When `leave_temp_orphan` is `true`, the subsequent best-effort `remove_file` on that temp path is
    /// also suppressed once to simulate an abrupt power cut leaving the temp file behind on disk.
    ReplaceFile {
        /// Error returned by `replace_file` (typically [`StorageError::InterruptedReplace`]).
        error: StorageError,
        /// Whether to leave the temporary file orphaned on disk to model an abrupt power cut.
        leave_temp_orphan: bool,
    },
    /// Fail during `Storage::sync_dir` after `replace_file`.
    ///
    /// When `rollback_replace` is `true`, simulates a power cut where the unsynced directory entry reverts to
    /// the previous committed file; when `false`, the new complete synced file survives on disk.
    SyncDir {
        /// Error returned by `sync_dir`.
        error: StorageError,
        /// Whether the unsynced directory entry rolls back to the previous file on power cut.
        rollback_replace: bool,
    },
}

/// Fault-injection rule matching writes whose logical path starts with `path_prefix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultRule {
    /// Logical path prefix to match (`""` matches all writes).
    pub path_prefix: String,
    /// Fault to trigger.
    pub fault: WriteFault,
    /// If `true`, the rule fires once and is removed; if `false`, it stays armed until cleared.
    pub once: bool,
}

impl FaultRule {
    /// Creates a one-shot fault rule for paths matching `path_prefix`.
    #[must_use]
    pub fn once(path_prefix: impl Into<String>, fault: WriteFault) -> Self {
        Self { path_prefix: path_prefix.into(), fault, once: true }
    }

    /// Creates a persistent fault rule for paths matching `path_prefix`.
    #[must_use]
    pub fn persistent(path_prefix: impl Into<String>, fault: WriteFault) -> Self {
        Self { path_prefix: path_prefix.into(), fault, once: false }
    }
}

#[derive(Debug, Default)]
struct SimFsState {
    files: BTreeMap<String, Vec<u8>>,
    faults: VecDeque<FaultRule>,
    quota_bytes: Option<usize>,
    /// Temporary paths whose removal is suppressed once (simulating an abrupt power cut leaving an orphan).
    orphan_protected: Vec<String>,
    /// Snapshot of previous file contents before a `replace_file`, used if `SyncDir` simulates rollback.
    last_replaced: Option<(String, Option<Vec<u8>>)>,
}

impl SimFsState {
    fn total_stored_bytes(&self) -> usize {
        self.files.values().fold(0usize, |acc, v| acc.saturating_add(v.len()))
    }

    fn take_matching_fault<F>(&mut self, path: &str, pred: F) -> Option<WriteFault>
    where
        F: Fn(&WriteFault) -> bool,
    {
        let idx = self.faults.iter().position(|r| path.starts_with(&r.path_prefix) && pred(&r.fault))?;
        let fault = self.faults[idx].fault;
        if self.faults[idx].once {
            let _ = self.faults.remove(idx);
        }
        Some(fault)
    }
}

/// In-memory [`Storage`] with atomic replace semantics, optional disk quota, corruption helpers, and
/// boundary-exact fault injection (`TM-40`, `P1.5c`).
#[derive(Debug, Default, Clone)]
pub struct SimulatedStorage {
    state: Arc<Mutex<SimFsState>>,
}

impl SimulatedStorage {
    /// Creates an empty simulated storage with no quota and no armed faults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Arms a fault-injection rule.
    pub fn inject_fault(&self, rule: FaultRule) {
        if let Ok(mut st) = self.state.lock() {
            st.faults.push_back(rule);
        }
    }

    /// Clears all armed fault-injection rules.
    pub fn clear_faults(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.faults.clear();
        }
    }

    /// Sets an optional total disk-byte quota (returning [`StorageError::NoSpace`] when exceeded).
    pub fn set_quota_bytes(&self, quota: Option<usize>) {
        if let Ok(mut st) = self.state.lock() {
            st.quota_bytes = quota;
        }
    }

    /// Reads the raw bytes of a committed or temporary file directly (for test assertions).
    #[must_use]
    pub fn raw_file(&self, path: &str) -> Option<Vec<u8>> {
        self.state.lock().ok().and_then(|st| st.files.get(path).cloned())
    }

    /// Overwrites a file with arbitrary raw bytes (for testing invalid integrity tags, swaps, or corruption).
    pub fn overwrite_raw(&self, path: impl Into<String>, bytes: Vec<u8>) {
        if let Ok(mut st) = self.state.lock() {
            st.files.insert(path.into(), bytes);
        }
    }

    /// Flips one bit at `offset` in `path` (returns `false` if absent or out of range).
    #[must_use]
    pub fn corrupt_byte(&self, path: &str, offset: usize) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        let Some(data) = st.files.get_mut(path) else {
            return false;
        };
        let Some(byte) = data.get_mut(offset) else {
            return false;
        };
        *byte ^= 0x01;
        true
    }

    /// Truncates `path` to `new_len` bytes (returns `false` if absent).
    #[must_use]
    pub fn truncate_file(&self, path: &str, new_len: usize) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        let Some(data) = st.files.get_mut(path) else {
            return false;
        };
        data.truncate(new_len);
        true
    }

    /// Lists all logical file paths currently present in simulated storage (including orphan `.tmp.` files).
    #[must_use]
    pub fn all_paths(&self) -> Vec<String> {
        self.state.lock().ok().map(|st| st.files.keys().cloned().collect()).unwrap_or_default()
    }
}

#[derive(Debug)]
struct SimTempHandle {
    state: Arc<Mutex<SimFsState>>,
    temp_path: String,
    write_fault: Option<(usize, Option<StorageError>)>,
    written_so_far: usize,
}

impl TempWriteHandle for SimTempHandle {
    fn write_chunk(&mut self, data: &[u8]) -> Result<usize, StorageError> {
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;

        if let Some((allow_bytes, fault_err)) = self.write_fault {
            if self.written_so_far >= allow_bytes {
                return match fault_err {
                    Some(err) => Err(err),
                    None => Ok(0),
                };
            }
            let can_write = (allow_bytes - self.written_so_far).min(data.len());
            if let Some(quota) = st.quota_bytes
                && st.total_stored_bytes().saturating_add(can_write) > quota
            {
                return Err(StorageError::NoSpace);
            }
            let buf = st.files.entry(self.temp_path.clone()).or_default();
            buf.extend_from_slice(&data[..can_write]);
            self.written_so_far = self.written_so_far.saturating_add(can_write);
            return Ok(can_write);
        }

        if let Some(quota) = st.quota_bytes
            && st.total_stored_bytes().saturating_add(data.len()) > quota
        {
            return Err(StorageError::NoSpace);
        }
        let buf = st.files.entry(self.temp_path.clone()).or_default();
        buf.extend_from_slice(data);
        self.written_so_far = self.written_so_far.saturating_add(data.len());
        Ok(data.len())
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        if let Some(WriteFault::SyncFile(err)) =
            st.take_matching_fault(&self.temp_path, |f| matches!(f, WriteFault::SyncFile(_)))
        {
            return Err(err);
        }
        Ok(())
    }
}

impl Storage for SimulatedStorage {
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError> {
        let _ = validate_relative_dir(dir)?;
        Ok(())
    }

    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        let _ = validate_relative_path(path)?;
        let st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        let data = st.files.get(path).ok_or(StorageError::NotFound)?;
        if data.len() > max_bytes {
            return Err(StorageError::TooLarge);
        }
        Ok(data.clone())
    }

    fn create_temp(&self, temp_path: &str) -> Result<Box<dyn TempWriteHandle>, StorageError> {
        let _ = validate_relative_path(temp_path)?;
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        if let Some(WriteFault::CreateTemp(err)) =
            st.take_matching_fault(temp_path, |f| matches!(f, WriteFault::CreateTemp(_)))
        {
            return Err(err);
        }
        let write_fault = match st.take_matching_fault(temp_path, |f| matches!(f, WriteFault::WriteTemp { .. })) {
            Some(WriteFault::WriteTemp { allow_bytes, error }) => Some((allow_bytes, error)),
            _ => None,
        };
        st.files.insert(temp_path.to_owned(), Vec::new());
        Ok(Box::new(SimTempHandle {
            state: Arc::clone(&self.state),
            temp_path: temp_path.to_owned(),
            write_fault,
            written_so_far: 0,
        }))
    }

    fn replace_file(&self, temp_path: &str, target_path: &str) -> Result<(), StorageError> {
        let _ = validate_relative_path(temp_path)?;
        let _ = validate_relative_path(target_path)?;
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        if let Some(WriteFault::ReplaceFile { error, leave_temp_orphan }) =
            st.take_matching_fault(target_path, |f| matches!(f, WriteFault::ReplaceFile { .. }))
        {
            if leave_temp_orphan {
                st.orphan_protected.push(temp_path.to_owned());
            }
            return Err(error);
        }
        let data = st.files.remove(temp_path).ok_or(StorageError::NotFound)?;
        let prev = st.files.insert(target_path.to_owned(), data);
        st.last_replaced = Some((target_path.to_owned(), prev));
        Ok(())
    }

    fn sync_dir(&self, dir: &str) -> Result<(), StorageError> {
        let _ = validate_relative_dir(dir)?;
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        let target = st.last_replaced.as_ref().map(|(p, _)| p.clone()).unwrap_or_else(|| dir.to_owned());
        if let Some(WriteFault::SyncDir { error, rollback_replace }) =
            st.take_matching_fault(&target, |f| matches!(f, WriteFault::SyncDir { .. }))
        {
            if rollback_replace && let Some((path, prev)) = st.last_replaced.take() {
                match prev {
                    Some(old_bytes) => {
                        st.files.insert(path, old_bytes);
                    }
                    None => {
                        st.files.remove(&path);
                    }
                }
            }
            return Err(error);
        }
        st.last_replaced = None;
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<(), StorageError> {
        let _ = validate_relative_path(path)?;
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        if let Some(pos) = st.orphan_protected.iter().position(|p| p == path) {
            // Simulate abrupt power cut: cleanup did not run before crash; next open() will sweep it.
            st.orphan_protected.swap_remove(pos);
            return Err(StorageError::Io(std::io::ErrorKind::Interrupted));
        }
        st.files.remove(path).map(|_| ()).ok_or(StorageError::NotFound)
    }

    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError> {
        let _ = validate_relative_dir(dir)?;
        let st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
        let mut names = Vec::new();
        for key in st.files.keys() {
            if let Some(rest) = key.strip_prefix(&prefix) {
                let direct = rest.split('/').next().unwrap_or_default();
                if !direct.is_empty() && !names.iter().any(|n| n == direct) {
                    names.push(direct.to_owned());
                }
            }
        }
        names.sort();
        Ok(names)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Simulated Key Custody, Process Runner, and Event Log
// ---------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct KeySlots {
    active: Option<[u8; 32]>,
    pending: Option<[u8; 32]>,
}

/// In-memory [`KeyCustody`] for tests and unprivileged simulated runs (`TM-1`, `PR-133`).
#[derive(Default, Clone)]
pub struct SimulatedKeyCustody {
    slots: Arc<Mutex<KeySlots>>,
}

impl fmt::Debug for SimulatedKeyCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (has_active, has_pending) =
            self.slots.lock().map_or((false, false), |s| (s.active.is_some(), s.pending.is_some()));
        f.debug_struct("SimulatedKeyCustody")
            .field("active", if has_active { &"present" } else { &"absent" })
            .field("pending", if has_pending { &"present" } else { &"absent" })
            .finish()
    }
}

impl SimulatedKeyCustody {
    /// Creates an empty simulated key store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether `slot` currently holds a key seed.
    #[must_use]
    pub fn has_key(&self, slot: KeySlot) -> bool {
        self.load_seed(slot).ok().flatten().is_some()
    }
}

impl KeyCustody for SimulatedKeyCustody {
    fn load_seed(&self, slot: KeySlot) -> Result<Option<[u8; 32]>, StorageError> {
        let st = self.slots.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        Ok(match slot {
            KeySlot::Active => st.active,
            KeySlot::Pending => st.pending,
        })
    }

    fn store_seed(&self, slot: KeySlot, seed: &[u8; 32]) -> Result<(), StorageError> {
        let mut st = self.slots.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        match slot {
            KeySlot::Active => st.active = Some(*seed),
            KeySlot::Pending => st.pending = Some(*seed),
        }
        Ok(())
    }

    fn erase_seed(&self, slot: KeySlot) -> Result<(), StorageError> {
        let mut st = self.slots.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        match slot {
            KeySlot::Active => st.active = None,
            KeySlot::Pending => st.pending = None,
        }
        Ok(())
    }
}

/// Simulated [`ProcessRunner`] that counts launches and tracks kills without ever spawning an OS process.
#[derive(Debug, Default)]
pub struct SimulatedProcessRunner {
    next_id: u64,
    active: BTreeMap<ProcessHandle, (Id, Option<ProcessExit>)>,
    /// Total process launches performed.
    pub spawn_count: u64,
    /// Total `kill_all` calls performed (e.g., on `4403` revocation or shutdown).
    pub kill_all_count: u64,
    /// Total individual `kill_tree` calls performed.
    pub kill_tree_count: u64,
}

impl SimulatedProcessRunner {
    /// Creates an empty simulated process runner.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks an active simulated process handle as exited with `exit`.
    pub fn complete(&mut self, handle: ProcessHandle, exit: ProcessExit) {
        if let Some((_, status)) = self.active.get_mut(&handle) {
            *status = Some(exit);
        }
    }

    /// Number of currently running simulated processes.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }
}

impl ProcessRunner for SimulatedProcessRunner {
    fn spawn(&mut self, spec: ProcessSpec) -> Result<ProcessHandle, ProcessError> {
        self.next_id = self.next_id.saturating_add(1);
        self.spawn_count = self.spawn_count.saturating_add(1);
        let handle = ProcessHandle(self.next_id);
        self.active.insert(handle, (spec.job_id, None));
        Ok(handle)
    }

    fn try_wait(&mut self, handle: ProcessHandle) -> Result<Option<ProcessExit>, ProcessError> {
        let Some((_, exit)) = self.active.get(&handle) else {
            return Err(ProcessError::UnknownHandle);
        };
        let status = exit.clone();
        if status.is_some() {
            self.active.remove(&handle);
        }
        Ok(status)
    }

    fn kill_tree(&mut self, handle: ProcessHandle) -> Result<(), ProcessError> {
        if self.active.remove(&handle).is_none() {
            return Err(ProcessError::UnknownHandle);
        }
        self.kill_tree_count = self.kill_tree_count.saturating_add(1);
        Ok(())
    }

    fn kill_all(&mut self) {
        self.active.clear();
        self.kill_all_count = self.kill_all_count.saturating_add(1);
    }
}

/// Thread-safe in-memory [`EventLog`] recording every [`LogEvent`] for assertions.
#[derive(Debug, Default, Clone)]
pub struct RecordingLog {
    events: Arc<Mutex<Vec<LogEvent>>>,
}

impl RecordingLog {
    /// Creates an empty log recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot of all recorded events.
    #[must_use]
    pub fn events(&self) -> Vec<LogEvent> {
        self.events.lock().map_or_else(|_| Vec::new(), |e| e.clone())
    }

    /// Clears recorded events.
    pub fn clear(&self) {
        if let Ok(mut e) = self.events.lock() {
            e.clear();
        }
    }

    /// Returns `true` if `needle` appears in the formatted `Debug` representation of any recorded event.
    #[must_use]
    pub fn contains_text(&self, needle: &str) -> bool {
        self.events().iter().any(|ev| format!("{ev:?}").contains(needle))
    }
}

impl EventLog for RecordingLog {
    fn record(&self, event: LogEvent) {
        if let Ok(mut e) = self.events.lock() {
            e.push(event);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Simulated Driver (`AgentDriver`)
// ---------------------------------------------------------------------------------------------------------

/// Unprivileged simulated [`AgentDriver`] for running [`crate::agent::AgentLoop`] on any operating system.
pub struct SimulatedDriver {
    /// Fault-injecting in-memory storage.
    pub storage: SimulatedStorage,
    /// In-memory key custody.
    pub keys: SimulatedKeyCustody,
    /// Deterministic monotonic and wall clocks.
    pub clock: Arc<SimulatedClock>,
    /// Deterministic seeded random source.
    pub rng: Arc<SimulatedRandom>,
    /// Recorded diagnostic log events.
    pub log: RecordingLog,
    /// Simulated process runner.
    pub processes: SimulatedProcessRunner,
    /// Simulated machine hostname.
    pub hostname: String,
    /// Simulated OS info.
    pub os_info: OsInfo,
    /// Simulated build target triple.
    pub agent_target: String,
    /// Simulated timezone.
    pub timezone: Timezone,
    /// Simulated boot time (ms).
    pub boot_time_ms: u64,
    /// Simulated capabilities.
    pub capabilities: BTreeMap<String, Capability>,
    /// Supported policy schema major versions.
    pub policy_schemas: BTreeMap<String, u16>,
    /// Live telemetry snapshot.
    pub telemetry: HostTelemetry,
    /// Active network metered state (`Q-47`).
    pub metered_state: MeteredState,
    /// Supported script interpreters.
    pub supported_interpreters: Vec<Interpreter>,
    /// Reserved environment variable names (`PR-150`).
    pub reserved_env_names: Vec<&'static str>,
    /// Pending enrollment token, erased on `erase_enrollment_token` (`PR-133`).
    pub enrollment_token: Option<EnrollmentToken>,
    /// Every policy enforcement pass executed by the agent loop.
    pub enforced_policies: Vec<EnforcementReport>,
    /// Pending machine resume flag (`PR-53`, `PR-146`).
    pub resume_pending: Arc<AtomicBool>,
    /// Shutdown flag.
    pub shutdown_requested: Arc<AtomicBool>,
    /// Total simulated milliseconds waited via `wait_ms`.
    pub total_waited_ms: u64,
}

impl fmt::Debug for SimulatedDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimulatedDriver")
            .field("hostname", &self.hostname)
            .field("os_info", &self.os_info)
            .field("agent_target", &self.agent_target)
            .field("metered_state", &self.metered_state)
            .field("has_enrollment_token", &self.enrollment_token.is_some())
            .field("enforced_count", &self.enforced_policies.len())
            .field("total_waited_ms", &self.total_waited_ms)
            .finish()
    }
}

impl SimulatedDriver {
    /// Creates a realistic Windows 11 x86_64 simulated workstation driver with deterministic clocks and seed.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut capabilities = BTreeMap::new();
        capabilities.insert("conpty".to_owned(), Capability { available: true, value: None, detail: None });
        capabilities.insert(
            "ps_version".to_owned(),
            Capability { available: true, value: Some("5.1.26100.2161".to_owned()), detail: None },
        );
        capabilities.insert("defender_modern".to_owned(), Capability { available: true, value: None, detail: None });
        capabilities.insert("security_center2".to_owned(), Capability { available: true, value: None, detail: None });
        capabilities.insert("wua_com".to_owned(), Capability { available: true, value: None, detail: None });
        capabilities.insert("bitlocker".to_owned(), Capability { available: true, value: None, detail: None });
        capabilities
            .insert("tpm".to_owned(), Capability { available: true, value: Some("2.0".to_owned()), detail: None });

        let mut policy_schemas = BTreeMap::new();
        policy_schemas.insert("defender".to_owned(), 1);

        Self {
            storage: SimulatedStorage::new(),
            keys: SimulatedKeyCustody::new(),
            clock: Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true)),
            rng: Arc::new(SimulatedRandom::new(seed)),
            log: RecordingLog::new(),
            processes: SimulatedProcessRunner::new(),
            hostname: "SIM-WORKSTATION-01".to_owned(),
            os_info: OsInfo {
                family: OsFamily::Windows,
                name: "Windows 11 Pro".to_owned(),
                version: "24H2".to_owned(),
                build: "26100.2314".to_owned(),
                edition: "Professional".to_owned(),
                arch: Arch::X86_64,
            },
            agent_target: "x86_64-pc-windows-msvc".to_owned(),
            timezone: Timezone { iana: Some("America/New_York".to_owned()), utc_offset_s: -18_000 },
            boot_time_ms: 1_759_999_000_000,
            capabilities,
            policy_schemas,
            telemetry: HostTelemetry {
                uptime_s: 3_600,
                cpu_permille: 45,
                mem_total_kib: 16_777_216,
                mem_used_kib: 4_194_304,
                disks: vec![Disk { mount: "C:".to_owned(), total_kib: 500_000_000, free_kib: 300_000_000 }],
                pending_reboot: false,
            },
            metered_state: MeteredState::Unmetered,
            supported_interpreters: vec![Interpreter::Powershell, Interpreter::Cmd],
            reserved_env_names: vec!["PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "TEMP", "TMP"],
            enrollment_token: None,
            enforced_policies: Vec::new(),
            resume_pending: Arc::new(AtomicBool::new(false)),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            total_waited_ms: 0,
        }
    }

    /// Requests a clean shutdown of the agent loop.
    pub fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
    }

    /// Returns the SHA-256 of the most recently enforced policy, if any.
    #[must_use]
    pub fn last_enforced_policy_sha256(&self) -> Option<Sha256Hex> {
        self.enforced_policies.last().map(|r| r.policy_sha256)
    }
}

impl AgentDriver for SimulatedDriver {
    fn storage(&self) -> &dyn Storage {
        &self.storage
    }

    fn keys(&self) -> &dyn KeyCustody {
        &self.keys
    }

    fn mono_clock(&self) -> &dyn MonotonicClock {
        self.clock.as_ref()
    }

    fn wall_clock(&self) -> &dyn WallClock {
        self.clock.as_ref()
    }

    fn rng(&self) -> &dyn RandomSource {
        self.rng.as_ref()
    }

    fn log(&self) -> &dyn EventLog {
        &self.log
    }

    fn processes(&mut self) -> &mut dyn ProcessRunner {
        &mut self.processes
    }

    fn hostname(&self) -> String {
        self.hostname.clone()
    }

    fn os_info(&self) -> OsInfo {
        self.os_info.clone()
    }

    fn agent_target(&self) -> String {
        self.agent_target.clone()
    }

    fn timezone(&self) -> Timezone {
        self.timezone.clone()
    }

    fn boot_time_ms(&self) -> u64 {
        self.boot_time_ms
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.capabilities.clone()
    }

    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        self.policy_schemas.clone()
    }

    fn telemetry(&self) -> HostTelemetry {
        self.telemetry.clone()
    }

    fn metered_state(&self) -> MeteredState {
        self.metered_state
    }

    fn supports_interpreter(&self, interpreter: Interpreter) -> bool {
        self.supported_interpreters.contains(&interpreter)
    }

    fn reserved_env_names(&self) -> &[&str] {
        &self.reserved_env_names
    }

    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
        let report = EnforcementReport {
            policy_sha256: policy.sha256,
            enforced_at_mono_ms: self.clock.now_ms(),
            applied_count: u32::try_from(policy.schemas.len()).unwrap_or(u32::MAX),
            not_applicable_count: 0,
            drift_repaired_count: 0,
        };
        self.enforced_policies.push(report.clone());
        report
    }

    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        self.enrollment_token.clone()
    }

    fn erase_enrollment_token(&mut self) {
        self.enrollment_token = None;
    }

    fn take_resume_event(&mut self) -> bool {
        self.resume_pending.swap(false, Ordering::SeqCst)
    }

    fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        self.clock.advance_mono_ms(duration_ms);
        self.total_waited_ms = self.total_waited_ms.saturating_add(duration_ms);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Scriptable In-Memory ChannelTransport (for deterministic loop tests)
// ---------------------------------------------------------------------------------------------------------

/// Recorded enrollment attempt observed by [`SimulatedTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedEnrollAttempt {
    /// SHA-256 of the enrollment token sent.
    pub token_sha256: Sha256Hex,
    /// Public key that signed the enrollment proof.
    pub public_key: [u8; 32],
    /// Enrollment facts sent.
    pub facts: EnrollFacts,
}

/// Scripted action for one [`SimulatedSession`] receive call.
#[derive(Debug, Clone)]
pub enum ScriptedRecv {
    /// Deliver a WebSocket text frame immediately.
    Text(Vec<u8>),
    /// Deliver a WebSocket Close frame.
    Closed {
        /// Optional close code.
        code: Option<u16>,
        /// Close reason.
        reason: String,
    },
    /// Advance `SimulatedClock` by `advance_ms` and return [`ChannelEvent::Timeout`].
    Tick {
        /// Milliseconds to advance the simulated monotonic clock.
        advance_ms: u64,
    },
    /// Trigger an OS resume-from-sleep event mid-session, advancing `SimulatedClock` by `advance_ms`.
    Resume {
        /// Milliseconds to advance the monotonic clock (0 if clock does not count sleep).
        advance_ms: u64,
        /// Shared driver `resume_pending` flag to assert.
        flag: Arc<AtomicBool>,
    },
    /// Return a transport error (e.g., network reset).
    Error(TransportError),
}

/// Shared transcript recorded by a [`SimulatedSession`].
#[derive(Debug, Default, Clone)]
pub struct SessionTranscript {
    /// Raw text frames sent by the agent in order.
    pub sent_frames: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Close frames sent by the agent `(code, reason)`.
    pub sent_closes: Arc<Mutex<Vec<(u16, String)>>>,
}

impl SessionTranscript {
    /// Snapshot of all raw text frames sent by the agent.
    #[must_use]
    pub fn sent_frames(&self) -> Vec<Vec<u8>> {
        self.sent_frames.lock().map_or_else(|_| Vec::new(), |v| v.clone())
    }

    /// Snapshot of all close frames sent by the agent.
    #[must_use]
    pub fn sent_closes(&self) -> Vec<(u16, String)> {
        self.sent_closes.lock().map_or_else(|_| Vec::new(), |v| v.clone())
    }
}

/// Scripted in-memory [`ChannelSession`].
#[derive(Debug)]
pub struct SimulatedSession {
    incoming: VecDeque<ScriptedRecv>,
    clock: Arc<SimulatedClock>,
    transcript: SessionTranscript,
}

impl SimulatedSession {
    /// Creates a session that delivers `incoming` events in order and advances `clock` on `Tick`.
    #[must_use]
    pub fn new(incoming: Vec<ScriptedRecv>, clock: Arc<SimulatedClock>, transcript: SessionTranscript) -> Self {
        Self { incoming: VecDeque::from(incoming), clock, transcript }
    }
}

impl ChannelSession for SimulatedSession {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        if let Ok(mut sent) = self.transcript.sent_frames.lock() {
            sent.push(text.to_vec());
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        match self.incoming.pop_front() {
            Some(ScriptedRecv::Text(bytes)) => Ok(ChannelEvent::Text(bytes)),
            Some(ScriptedRecv::Closed { code, reason }) => Ok(ChannelEvent::Closed { code, reason }),
            Some(ScriptedRecv::Tick { advance_ms }) => {
                self.clock.advance_mono_ms(advance_ms);
                Ok(ChannelEvent::Timeout)
            }
            Some(ScriptedRecv::Resume { advance_ms, flag }) => {
                if advance_ms > 0 {
                    self.clock.advance_mono_ms(advance_ms);
                }
                flag.store(true, Ordering::SeqCst);
                Ok(ChannelEvent::Timeout)
            }
            Some(ScriptedRecv::Error(err)) => Err(err),
            None => {
                let step = u64::try_from(timeout.as_millis()).unwrap_or(1).max(1);
                self.clock.advance_mono_ms(step);
                Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() })
            }
        }
    }

    fn send_close(&mut self, code: u16, reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        if let Ok(mut closes) = self.transcript.sent_closes.lock() {
            closes.push((code, reason.to_owned()));
        }
        Ok(())
    }
}

/// Scripted outcome for one [`ChannelTransport::open_channel`] call.
#[derive(Debug)]
pub enum ScriptedChannelOutcome {
    /// Succeed handshake with `welcome` and run a [`SimulatedSession`] with `events`.
    Open {
        /// Server `welcome` frame.
        welcome: Box<Welcome>,
        /// Incoming events to replay on this session.
        events: Vec<ScriptedRecv>,
        /// Shared transcript for inspecting frames sent during this session.
        transcript: SessionTranscript,
    },
    /// Fail handshake / connection with `TransportError`.
    Fail(TransportError),
}

/// Deterministic scriptable [`ChannelTransport`] for testing the entire [`crate::agent::AgentLoop`].
#[derive(Debug)]
pub struct SimulatedTransport {
    clock: Arc<SimulatedClock>,
    enroll_outcomes: VecDeque<Result<EnrollResult, TransportError>>,
    channel_outcomes: VecDeque<ScriptedChannelOutcome>,
    /// All enrollment attempts observed.
    pub enroll_attempts: Vec<RecordedEnrollAttempt>,
    /// All `(device_id, public_key)` pairs that attempted `open_channel`.
    pub channel_attempts: Vec<(Id, [u8; 32])>,
}

impl SimulatedTransport {
    /// Creates an empty simulated transport bound to `clock`.
    #[must_use]
    pub fn new(clock: Arc<SimulatedClock>) -> Self {
        Self {
            clock,
            enroll_outcomes: VecDeque::new(),
            channel_outcomes: VecDeque::new(),
            enroll_attempts: Vec::new(),
            channel_attempts: Vec::new(),
        }
    }

    /// Queues an enrollment response or transport error.
    pub fn push_enroll(&mut self, outcome: Result<EnrollResult, TransportError>) {
        self.enroll_outcomes.push_back(outcome);
    }

    /// Queues an authenticated session and returns its [`SessionTranscript`] handle.
    pub fn push_session(&mut self, welcome: Welcome, events: Vec<ScriptedRecv>) -> SessionTranscript {
        let transcript = SessionTranscript::default();
        self.channel_outcomes.push_back(ScriptedChannelOutcome::Open {
            welcome: Box::new(welcome),
            events,
            transcript: transcript.clone(),
        });
        transcript
    }

    /// Queues a failed `open_channel` attempt.
    pub fn push_channel_error(&mut self, err: TransportError) {
        self.channel_outcomes.push_back(ScriptedChannelOutcome::Fail(err));
    }
}

impl ChannelTransport for SimulatedTransport {
    fn enroll(
        &mut self,
        signing_key: &SigningKey,
        token: &EnrollmentToken,
        facts: EnrollFacts,
    ) -> Result<EnrollResult, TransportError> {
        self.enroll_attempts.push(RecordedEnrollAttempt {
            token_sha256: token.sha256(),
            public_key: signing_key.public_key().to_bytes(),
            facts,
        });
        self.enroll_outcomes.pop_front().unwrap_or(Err(TransportError::DnsFailed))
    }

    fn open_channel(
        &mut self,
        signing_key: &SigningKey,
        device_id: &Id,
        _agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, TransportError> {
        self.channel_attempts.push((device_id.clone(), signing_key.public_key().to_bytes()));
        match self.channel_outcomes.pop_front() {
            Some(ScriptedChannelOutcome::Open { welcome, events, transcript }) => {
                time_estimator
                    .on_welcome(welcome.server_time_ms, mono_clock.now_ms(), mono_clock.counts_sleep())
                    .map_err(TransportError::InvalidServerTime)?;
                let effective_limits = welcome.limits.effective();
                Ok(OpenedChannel {
                    session: Box::new(SimulatedSession::new(events, Arc::clone(&self.clock), transcript)),
                    welcome: *welcome,
                    effective_limits,
                })
            }
            Some(ScriptedChannelOutcome::Fail(err)) => Err(err),
            None => Err(TransportError::DnsFailed),
        }
    }
}
