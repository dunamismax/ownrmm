//! Simulated operating-system driver, fault-injecting storage, deterministic clocks, and scriptable
//! in-memory transport (`P1.5c`, `TM-1`, `TM-15`, `TM-19`, `TM-40`, `TM-41`, `TM-52`).
//!
//! Allows the entire [`crate::agent::AgentLoop`] and durable cache to run on any operating system without
//! privilege, without real wall-clock sleeps, and with deterministic fault injection at every write boundary.

use crate::os::{InventoryClock, InventoryReading};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_proto::channel::{Capability, Disk, OsInfo, Timezone, Welcome};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken};
use ownrmm_proto::event_log::{EventLogRuleObservation, EventLogWatchSpec};
use ownrmm_proto::intent::TrustAnchor;
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, ActivationStatus, AdapterKind, AdapterStatus, BiosInfo,
    BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume, CpuInfo, DirectoryJoin,
    DiskMediaType, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind, HardwareInventory, InventorySection,
    InventorySectionData, JoinKind, LastSignedInRecord, LicenseChannel, LocalAdmin, MemoryInfo, NetworkAdapter,
    NetworkInventory, ObservationStatus, Observed, OsActivation, OsDetail, OsInventory, PendingReboot, PhysicalDisk,
    PrincipalType, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory, SecureBoot2023Readiness,
    SecureBootServicingStatus, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, SmartStatus,
    SoftwareArch, SoftwareInventory, SoftwarePackage, SoftwareScope, SoftwareSource, TpmInfo, TriState,
    UnloadedProfilesSummary, VolumeInfo, Windows11Checks, Windows11Readiness,
};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::manifest::ReleaseManifest;
use ownrmm_proto::patch::UpdateIdentity;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, ExclusionKind, ProtectionMode, SampleSubmission, Toggle,
};
use ownrmm_proto::policy_report::{AntivirusRegistrationState, RegisteredAntivirus};
use ownrmm_proto::remote_access::{ObservedProcesses, ObservedRustDeskState};
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::uninstall::{UninstallActorKind, UninstallActorReport};
use ownrmm_proto::update::{Phase, SelfCheckAnswer, UpdateFailure};

use crate::agent::{ChannelEvent, ChannelSession, ChannelTransport, OpenedChannel};
use crate::clock::{MonotonicClock, RandomError, RandomSource, ServerTimeEstimator, WallClock};
use crate::defender::{
    DefenderObservationSnapshot, GpoRegistrySnapshot, RawDefenderPreferences, RawDefenderStatus,
    is_tamper_protected_setting,
};
use crate::event_log::{RawEventLogRecord, aggregate_event_log_matches};
use crate::notice::NoticeBackend;
use crate::os::{
    AgentDriver, DefenderAsrRuleWrite, DefenderBackend, DefenderExclusionWrite, DefenderScalarWrite,
    DefenderWriteError, EnforcementReport, EventLog, HostTelemetry, KeyCustody, KeySlot, LogEvent, ProcessError,
    ProcessExit, ProcessHandle, ProcessRunner, ProcessSpec, Storage, StorageError, TempWriteHandle,
    validate_relative_dir, validate_relative_path,
};
use crate::patch::{
    GroupPolicyValue, HeldValue, HoldFault, HoldOrder, HoldStore, PatchBackend, PatchEvent, RawBoot, RawEnvironment,
    RawFault, RawHold, RawItem, RawMachine, RawOperation, RawPolicyValue, RawReady, RawScan, RawSearch, RawWork,
    ScanRequest, WorkOrder, WorkRequest, Wrote, carry_out,
};
use crate::policy_engine::PolicyMachine;
use crate::retry::MeteredState;
use crate::store::{SpooledOutputChunk, StoreError, VerifiedPolicy, write_atomic};
use crate::transport::{ChannelStep, EnrollResult, TransportError, channel_attempt};
use crate::trust::{LocalTrustOutcome, LocalTrustRequest, TrustText};
use crate::uninstall::{LocalUninstallAction, LocalUninstallRequest};
use crate::update::{CandidateFile, FetchOrder, NewRecordOutcome, NewRecordRequest, Stage, UpdateBackend};
use crate::ws::WsError;

// ---------------------------------------------------------------------------------------------------------
// Deterministic Clocks and Random Source
// ---------------------------------------------------------------------------------------------------------

/// Deterministic monotonic and wall clock for unprivileged loop and timing tests (`PR-53`, `PR-146`).
#[derive(Debug)]
pub struct SimulatedClock {
    mono_ms: AtomicU64,
    wall_ms: AtomicU64,
    counts_sleep: AtomicBool,
    /// How much of it the machine has slept.
    slept_ms: AtomicU64,
}

impl SimulatedClock {
    /// Creates a clock starting at `mono_ms` and `wall_ms`.
    #[must_use]
    pub const fn new(mono_ms: u64, wall_ms: u64, counts_sleep: bool) -> Self {
        Self {
            mono_ms: AtomicU64::new(mono_ms),
            wall_ms: AtomicU64::new(wall_ms),
            counts_sleep: AtomicBool::new(counts_sleep),
            slept_ms: AtomicU64::new(0),
        }
    }

    /// The machine sleeps. The monotonic clock and the one on the wall go on, and the time awake does not.
    pub fn sleep_ms(&self, delta_ms: u64) {
        self.slept_ms.fetch_add(delta_ms, Ordering::SeqCst);
        self.advance_both_ms(delta_ms);
    }

    /// Time since the start without sleep.
    #[must_use]
    pub fn awake_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst).saturating_sub(self.slept_ms.load(Ordering::SeqCst))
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

/// Immutable point-in-time snapshot of [`SimulatedStorage`] for testing disk rewinds and crashes (`TM-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSnapshot {
    files: BTreeMap<String, Vec<u8>>,
}

struct CommitHook {
    path_prefix: String,
    callback: Box<dyn FnOnce() + Send>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReadFaultRule {
    path_prefix: String,
    error: StorageError,
    once: bool,
}

#[derive(Default)]
struct SimFsState {
    files: BTreeMap<String, Vec<u8>>,
    faults: VecDeque<FaultRule>,
    read_faults: VecDeque<ReadFaultRule>,
    commit_hooks: VecDeque<CommitHook>,
    quota_bytes: Option<usize>,
    /// Temporary paths whose removal is suppressed once (simulating an abrupt power cut leaving an orphan).
    orphan_protected: Vec<String>,
    /// Snapshot of previous file contents before a `replace_file`, used if `SyncDir` simulates rollback.
    last_replaced: Option<(String, Option<Vec<u8>>)>,
}

impl fmt::Debug for SimFsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimFsState")
            .field("file_count", &self.files.len())
            .field("fault_count", &self.faults.len())
            .field("commit_hooks", &self.commit_hooks.len())
            .field("quota_bytes", &self.quota_bytes)
            .finish()
    }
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

    fn take_matching_read_fault(&mut self, path: &str) -> Option<StorageError> {
        let idx = self.read_faults.iter().position(|r| path.starts_with(&r.path_prefix))?;
        let error = self.read_faults[idx].error;
        if self.read_faults[idx].once {
            let _ = self.read_faults.remove(idx);
        }
        Some(error)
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

    /// Arms a one-shot read fault matching logical paths starting with `path_prefix`.
    pub fn inject_read_fault_once(&self, path_prefix: impl Into<String>, error: StorageError) {
        if let Ok(mut st) = self.state.lock() {
            st.read_faults.push_back(ReadFaultRule { path_prefix: path_prefix.into(), error, once: true });
        }
    }

    /// Arms a persistent read fault matching logical paths starting with `path_prefix`.
    pub fn inject_read_fault_persistent(&self, path_prefix: impl Into<String>, error: StorageError) {
        if let Ok(mut st) = self.state.lock() {
            st.read_faults.push_back(ReadFaultRule { path_prefix: path_prefix.into(), error, once: false });
        }
    }

    /// Clears all armed fault-injection rules.
    pub fn clear_faults(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.faults.clear();
            st.read_faults.clear();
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

    /// Takes an exact point-in-time snapshot of all files in simulated storage (`TM-15` rewind/crash tests).
    #[must_use]
    pub fn snapshot(&self) -> StorageSnapshot {
        let files = self.state.lock().map_or_else(|_| BTreeMap::new(), |st| st.files.clone());
        StorageSnapshot { files }
    }

    /// Rewinds simulated storage to an earlier [`StorageSnapshot`] (`TM-15`, `PR-137`, `PR-147`).
    pub fn restore(&self, snapshot: &StorageSnapshot) {
        if let Ok(mut st) = self.state.lock() {
            st.files = snapshot.files.clone();
            st.last_replaced = None;
            st.orphan_protected.clear();
        }
    }

    /// Registers a one-shot callback invoked synchronously right after an atomic write (`replace_file` +
    /// `sync_dir`) commits for a path starting with `path_prefix`.
    ///
    /// Used in `TM-15` tests to disconnect a session, advance the clock, or capture a crash snapshot
    /// immediately after a durable journal write and before the second check / process spawn.
    pub fn on_commit_once<F>(&self, path_prefix: impl Into<String>, callback: F)
    where
        F: FnOnce() + Send + 'static,
    {
        if let Ok(mut st) = self.state.lock() {
            st.commit_hooks.push_back(CommitHook { path_prefix: path_prefix.into(), callback: Box::new(callback) });
        }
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
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        if let Some(err) = st.take_matching_read_fault(path) {
            return Err(err);
        }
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
        let hook_to_run = {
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
            st.commit_hooks
                .iter()
                .position(|h| target.starts_with(&h.path_prefix))
                .and_then(|idx| st.commit_hooks.remove(idx))
                .map(|h| h.callback)
        };
        if let Some(cb) = hook_to_run {
            cb();
        }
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

    fn remove_dir(&self, dir: &str) -> Result<(), StorageError> {
        // `validate_relative_path` rejects empty `""` so root can never be deleted.
        let _ = validate_relative_path(dir)?;
        let mut st = self.state.lock().map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        let prefix = format!("{dir}/");
        let keys: Vec<String> = st.files.keys().filter(|k| k.starts_with(&prefix) || *k == dir).cloned().collect();
        if keys.is_empty() {
            return Err(StorageError::NotFound);
        }
        for key in keys {
            st.files.remove(&key);
        }
        Ok(())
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

/// Filesystem-backed [`KeyCustody`] for unprivileged local developer and simulated runs (`TM-1`, `PR-133`).
///
/// Stores integrity-tagged key seeds inside a `keys/` subdirectory of the given [`Storage`] root. This is
/// exclusively for unprivileged simulated/development runs: production Windows endpoints use DPAPI under
/// `SYSTEM` in `ownrmm-agent/src/os/windows` (`P1.6c`). `Debug` never prints key bytes.
pub struct SimulatedFsKeyCustody {
    storage: Arc<dyn Storage>,
    rng: Arc<dyn RandomSource>,
}

impl fmt::Debug for SimulatedFsKeyCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_active = self.load_seed(KeySlot::Active).ok().flatten().is_some();
        let has_pending = self.load_seed(KeySlot::Pending).ok().flatten().is_some();
        f.debug_struct("SimulatedFsKeyCustody")
            .field("active", if has_active { &"present" } else { &"absent" })
            .field("pending", if has_pending { &"present" } else { &"absent" })
            .finish()
    }
}

impl SimulatedFsKeyCustody {
    const KIND_DEV_KEY: &'static str = "dev_device_key";
    const MAX_RECORD_BYTES: usize = 512;

    /// Creates a filesystem-backed simulated key custody over `storage` and `rng`.
    #[must_use]
    pub fn new(storage: Arc<dyn Storage>, rng: Arc<dyn RandomSource>) -> Self {
        Self { storage, rng }
    }

    const fn slot_path(slot: KeySlot) -> &'static str {
        match slot {
            KeySlot::Active => "keys/active.key",
            KeySlot::Pending => "keys/pending.key",
        }
    }
}

impl KeyCustody for SimulatedFsKeyCustody {
    fn load_seed(&self, slot: KeySlot) -> Result<Option<[u8; 32]>, StorageError> {
        let raw = match self.storage.read_file(Self::slot_path(slot), Self::MAX_RECORD_BYTES) {
            Ok(bytes) => bytes,
            Err(StorageError::NotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        let payload = crate::store::open_record(Self::KIND_DEV_KEY, &raw, Self::MAX_RECORD_BYTES, 32)
            .map_err(|_| StorageError::Io(std::io::ErrorKind::InvalidData))?;
        let seed: [u8; 32] = payload.try_into().map_err(|_| StorageError::Io(std::io::ErrorKind::InvalidData))?;
        Ok(Some(seed))
    }

    fn store_seed(&self, slot: KeySlot, seed: &[u8; 32]) -> Result<(), StorageError> {
        let record = crate::store::seal_record(Self::KIND_DEV_KEY, seed, Self::MAX_RECORD_BYTES)
            .map_err(|_| StorageError::Io(std::io::ErrorKind::InvalidData))?;
        crate::store::write_atomic(self.storage.as_ref(), Self::slot_path(slot), &record, self.rng.as_ref()).map_err(
            |err| match err {
                crate::store::StoreError::Storage(se) => se,
                _ => StorageError::Io(std::io::ErrorKind::Other),
            },
        )
    }

    fn erase_seed(&self, slot: KeySlot) -> Result<(), StorageError> {
        match self.storage.remove_file(Self::slot_path(slot)) {
            Ok(()) | Err(StorageError::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// Scripted outcome for the next [`SimulatedProcessRunner::spawn`] call.
#[derive(Debug, Clone)]
pub enum SimulatedProcessPlan {
    /// Fail process creation immediately with `ProcessError`.
    Fail(ProcessError),
    /// Start a simulated process that optionally emits `output` and either stays running (`exit_after_ms: None`)
    /// or finishes automatically with `exit` after `exit_after_ms` on the simulated monotonic clock.
    Run {
        /// Initial output chunks emitted immediately on the first drain.
        output: Vec<SpooledOutputChunk>,
        /// Optional monotonic delay (ms) after spawn before the process exits automatically.
        exit_after_ms: Option<u64>,
        /// Exit status once `exit_after_ms` elapses.
        exit: ProcessExit,
    },
}

#[derive(Debug)]
struct ActiveSimProcess {
    job_id: Id,
    pending_output: VecDeque<SpooledOutputChunk>,
    manual_exit: Option<ProcessExit>,
    scheduled_exit: Option<(u64, ProcessExit)>,
}

type SpawnHook = Box<dyn FnOnce(&ProcessSpec) + Send + Sync>;

/// Simulated [`ProcessRunner`] that counts launches, captures specs, streams scripted output, and tracks
/// kills without ever spawning an OS process.
#[derive(Default)]
pub struct SimulatedProcessRunner {
    clock: Option<Arc<SimulatedClock>>,
    next_id: u64,
    active: BTreeMap<ProcessHandle, ActiveSimProcess>,
    plans: VecDeque<SimulatedProcessPlan>,
    spawn_hooks: VecDeque<SpawnHook>,
    /// Every [`ProcessSpec`] launched so far, in order.
    pub spawned_specs: Vec<ProcessSpec>,
    /// Launch count per `job_id`.
    pub launch_counts: BTreeMap<Id, u64>,
    /// Total process launches performed.
    pub spawn_count: u64,
    /// Total `kill_all` calls performed (e.g., on `4403` revocation or shutdown).
    pub kill_all_count: u64,
    /// Total individual `kill_tree` calls performed.
    pub kill_tree_count: u64,
}

impl fmt::Debug for SimulatedProcessRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimulatedProcessRunner")
            .field("active_count", &self.active.len())
            .field("spawn_count", &self.spawn_count)
            .field("kill_all_count", &self.kill_all_count)
            .field("kill_tree_count", &self.kill_tree_count)
            .finish()
    }
}

impl SimulatedProcessRunner {
    /// Creates an empty simulated process runner.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a simulated process runner wired to `clock` for automatic delayed exits.
    #[must_use]
    pub fn with_clock(clock: Arc<SimulatedClock>) -> Self {
        Self { clock: Some(clock), ..Self::default() }
    }

    /// Forgets the plans that were pushed.
    pub fn clear_plans(&mut self) {
        self.plans.clear();
    }

    /// Queues a scripted behavior for the next `spawn` call.
    pub fn push_plan(&mut self, plan: SimulatedProcessPlan) {
        self.plans.push_back(plan);
    }

    /// Registers a one-shot hook called immediately after a successful `spawn`.
    pub fn on_spawn_once<F>(&mut self, hook: F)
    where
        F: FnOnce(&ProcessSpec) + Send + Sync + 'static,
    {
        self.spawn_hooks.push_back(Box::new(hook));
    }

    /// Appends an output chunk to an active simulated process handle.
    pub fn push_output(&mut self, handle: ProcessHandle, chunk: SpooledOutputChunk) {
        if let Some(proc) = self.active.get_mut(&handle) {
            proc.pending_output.push_back(chunk);
        }
    }

    /// Marks an active simulated process handle as exited with `exit`.
    pub fn complete(&mut self, handle: ProcessHandle, exit: ProcessExit) {
        if let Some(proc) = self.active.get_mut(&handle) {
            proc.manual_exit = Some(exit);
        }
    }

    /// Marks all active processes for `job_id` as exited with `exit`.
    pub fn complete_job(&mut self, job_id: &Id, exit: ProcessExit) {
        for proc in self.active.values_mut() {
            if &proc.job_id == job_id {
                proc.manual_exit = Some(exit.clone());
            }
        }
    }

    /// Number of currently running simulated processes.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Total times `job_id` has been launched.
    #[must_use]
    pub fn launch_count_for(&self, job_id: &Id) -> u64 {
        self.launch_counts.get(job_id).copied().unwrap_or(0)
    }
}

impl ProcessRunner for SimulatedProcessRunner {
    fn spawn(&mut self, spec: ProcessSpec) -> Result<ProcessHandle, ProcessError> {
        let plan = self.plans.pop_front();
        if let Some(SimulatedProcessPlan::Fail(err)) = plan {
            return Err(err);
        }

        self.next_id = self.next_id.saturating_add(1);
        self.spawn_count = self.spawn_count.saturating_add(1);
        *self.launch_counts.entry(spec.job_id.clone()).or_insert(0) += 1;
        let handle = ProcessHandle(self.next_id);

        let (pending_output, scheduled_exit) = match plan {
            Some(SimulatedProcessPlan::Run { output, exit_after_ms, exit }) => {
                let due = exit_after_ms.map(|delay| {
                    let now = self.clock.as_ref().map_or(0, |c| c.now_ms());
                    (now.saturating_add(delay), exit)
                });
                (VecDeque::from(output), due)
            }
            Some(SimulatedProcessPlan::Fail(_)) | None => (VecDeque::new(), None),
        };

        self.active.insert(
            handle,
            ActiveSimProcess { job_id: spec.job_id.clone(), pending_output, manual_exit: None, scheduled_exit },
        );
        self.spawned_specs.push(spec.clone());
        if let Some(hook) = self.spawn_hooks.pop_front() {
            hook(&spec);
        }
        Ok(handle)
    }

    fn drain_output(&mut self, handle: ProcessHandle) -> Result<Vec<SpooledOutputChunk>, ProcessError> {
        let Some(proc) = self.active.get_mut(&handle) else {
            return Err(ProcessError::UnknownHandle);
        };
        Ok(proc.pending_output.drain(..).collect())
    }

    fn try_wait(&mut self, handle: ProcessHandle) -> Result<Option<ProcessExit>, ProcessError> {
        let Some(proc) = self.active.get(&handle) else {
            return Err(ProcessError::UnknownHandle);
        };
        // Never reap while unread output chunks remain queued.
        if !proc.pending_output.is_empty() {
            return Ok(None);
        }
        let status = if let Some(exit) = &proc.manual_exit {
            Some(exit.clone())
        } else if let Some((due_mono, exit)) = &proc.scheduled_exit {
            let now = self.clock.as_ref().map_or(0, |c| c.now_ms());
            (now >= *due_mono).then(|| exit.clone())
        } else {
            None
        };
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

/// Where [`SimulatedDriver`] keeps what a real agent has in its configuration about signed-script mode.
pub const SIMULATED_TRUST_TEXT: &str = "trust.text";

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
    /// Something holds the token's file open: it is there and cannot be read.
    pub enrollment_token_unreadable: bool,
    /// An installer's input that was left behind, gone after `finish_installation` (`PK-14`).
    pub leftover_input: bool,
    /// What an administrator asks for next (`SI-57`).
    pub trust_requests: VecDeque<LocalTrustRequest>,
    /// The answers, in the order they were given.
    pub trust_answers: Vec<LocalTrustOutcome>,
    /// What the PC says about itself to whoever asks there (`SI-74`): the trust line in force, or nothing.
    pub said: Arc<Mutex<Option<String>>>,
    /// That can neither be written nor taken back.
    pub cannot_say: bool,
    /// The machine's name cannot be read (`SI-64`).
    pub name_unreadable: bool,
    /// Every policy enforcement pass executed by the agent loop.
    pub enforced_policies: Vec<EnforcementReport>,
    /// Pending machine resume flag (`PR-53`, `PR-146`).
    pub resume_pending: Arc<AtomicBool>,
    /// Pending Windows Security Center antivirus provider-change notification (`DF-47`, `DF-50`).
    pub wsc_change_pending: Arc<AtomicBool>,
    /// Shutdown flag.
    pub shutdown_requested: Arc<AtomicBool>,
    /// Total simulated milliseconds waited via `wait_ms`.
    pub total_waited_ms: u64,
    /// Simulated seven-section endpoint inventory (`P1.6f`, `IN-1`), shared via `Arc<Mutex<...>>` so tests
    /// running the agent loop on a background thread can mutate sections while online or offline.
    pub inventory: Arc<Mutex<BTreeMap<InventorySection, InventorySectionData>>>,
    /// Pending result of the most recent [`AgentDriver::start_inventory_collection`] call.
    pending_inventory_collection: Option<Vec<InventoryReading>>,
    #[cfg(test)]
    pub(crate) inventory_read_ms: BTreeMap<InventorySection, u64>,
    #[cfg(test)]
    pub(crate) hold_inventory: Arc<AtomicBool>,
    #[cfg(test)]
    pub(crate) fail_inventory_start: bool,
    #[cfg(test)]
    pub(crate) finish_later: Option<InventorySection>,
    #[cfg(test)]
    delayed_probe: Option<(InventorySection, InventoryClock)>,
    /// Total number of inventory collection passes started.
    pub inventory_collections: Arc<AtomicU64>,
    /// Simulated read-only Defender observation snapshot (`P2.2b`).
    pub defender_snapshot: Arc<Mutex<DefenderObservationSnapshot>>,
    /// Optional read-write simulated Defender backend for offline/online policy enforcement tests (`P2.4b`).
    pub defender_backend: Option<SimulatedDefenderBackend>,
    /// Simulated raw Windows Event Log records keyed by channel name (`AL-12`, `PR-178`).
    pub event_log_records: Arc<Mutex<BTreeMap<String, Vec<RawEventLogRecord>>>>,
    /// Optional per-`rule_key` status override (e.g., `Unavailable`, `AccessDenied`, `Partial`, `NotApplicable`).
    pub event_log_status_overrides: Arc<Mutex<BTreeMap<String, ObservationStatus>>>,
    /// Total number of `poll_event_log_matches` invocations recorded.
    pub event_log_polls: Arc<AtomicU64>,
    /// Simulated running-process basename observation (`PR-188`).
    pub running_processes: Arc<Mutex<ObservedProcesses>>,
    /// Simulated local RustDesk configuration observation (`PR-190`, reused by `P4.1a`).
    pub rustdesk_state: Arc<Mutex<ObservedRustDeskState>>,
    /// Total number of `observe_running_processes` invocations recorded.
    pub running_process_polls: Arc<AtomicU64>,
    /// Total number of `observe_rustdesk_state` invocations recorded.
    pub rustdesk_polls: Arc<AtomicU64>,
    /// Endpoint actor identity reported in `agent.uninstall_report` (`PR-184`).
    pub uninstall_actor: UninstallActorReport,
    /// Optional staged local uninstall report request consumed on shutdown (`PR-184`, `P2.6f`).
    pub local_uninstall_request: Arc<Mutex<Option<LocalUninstallRequest>>>,
    /// Remote uninstall `request_id`s passed to [`AgentDriver::begin_remote_uninstall`] in order (`PR-183`).
    pub remote_uninstall_requests: Arc<Mutex<Vec<Id>>>,
    /// Outcome returned by [`AgentDriver::begin_remote_uninstall`] (`PR-183`).
    pub remote_uninstall_action: LocalUninstallAction,
    /// Simulated update interface, shared so that a test can change the machine while the loop runs. `None` where
    /// a system has none (`WU-1`).
    pub patch: Option<Box<dyn PatchBackend + Send>>,
    /// What the agent's own update finds. `None` where the agent cannot replace itself (`PR-209`).
    pub updates: Option<SimulatedUpdates>,
    /// What this process is beside an open update (`UP-26`), shared so that a test can end the update.
    pub update_phase: Arc<Mutex<Phase>>,
    /// The recovery service has just said that something changed.
    pub update_wake: bool,
    /// What an administrator asks for next (`UP-3`).
    pub new_record_requests: VecDeque<NewRecordRequest>,
    /// The answers, in the order they were given.
    pub new_record_answers: Vec<NewRecordOutcome>,
    /// The service is stopped at the end of the wait with this number.
    pub stops_after_waits: Option<u32>,
    /// Makes what a policy cycle asks on a thread of its own (`RT-51`). `None`: it asks this driver, on the loop.
    pub machine: Option<MakesMachine>,
    /// Makes what knows where Duplicati's databases are (`BK-2`). `None`: nobody looks.
    pub backups: Option<MakesBackupMachine>,
    /// Makes what reads the event log on a thread of its own (`RT-51`). `None`: this driver is asked, on the loop.
    pub event_log_reader: Option<MakesEventLogReader>,
    /// What shows a notice to whoever is signed in (`WU-84`).
    pub notices: Option<Box<dyn NoticeBackend + Send>>,
    /// The time zone: from each instant on, how many minutes the local clock is ahead of UTC. Empty: nobody can tell.
    pub zone: SimulatedZone,
    /// The terminals of this PC (`RT-29`).
    pub terminals: Option<Box<dyn crate::terminal::TerminalBackend + Send>>,
    /// The calls to restart the machine, each with whether somebody was said to be signed in.
    pub restarts: Vec<bool>,
    /// What such a call answers. `None` accepts it.
    pub restart_error: Option<u32>,
    /// The machine lives on its battery.
    pub on_battery: bool,
    /// What [`AgentDriver::lab_patch_permission`] answers.
    #[cfg(any(test, feature = "lab-install"))]
    pub patch_permission: Option<crate::patch::PatchPermission>,
}

/// A time zone, by its changes in ascending order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimulatedZone(pub Vec<(u64, i32)>);

impl ownrmm_policy::windows::LocalClock for SimulatedZone {
    fn offset_minutes(&self, utc_ms: u64) -> Option<i32> {
        self.0.iter().rev().find(|(from_ms, _)| *from_ms <= utc_ms).map(|(_, minutes)| *minutes)
    }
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

        let clock = Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true));
        let hostname = "SIM-WORKSTATION-01".to_owned();
        let timezone = Timezone { iana: Some("America/New_York".to_owned()), utc_offset_s: -18_000 };
        let boot_time_ms = 1_759_999_000_000;
        let default_inventory = default_simulated_inventory(&hostname, &timezone, boot_time_ms, &capabilities);
        Self {
            storage: SimulatedStorage::new(),
            keys: SimulatedKeyCustody::new(),
            processes: SimulatedProcessRunner::with_clock(Arc::clone(&clock)),
            clock,
            rng: Arc::new(SimulatedRandom::new(seed)),
            log: RecordingLog::new(),
            hostname,
            os_info: OsInfo {
                family: OsFamily::Windows,
                name: "Windows 11 Pro".to_owned(),
                version: "24H2".to_owned(),
                build: "26100.2314".to_owned(),
                edition: "Professional".to_owned(),
                arch: Arch::X86_64,
            },
            agent_target: "x86_64-pc-windows-msvc".to_owned(),
            timezone,
            boot_time_ms,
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
            enrollment_token_unreadable: false,
            leftover_input: false,
            trust_requests: VecDeque::new(),
            trust_answers: Vec::new(),
            said: Arc::new(Mutex::new(None)),
            cannot_say: false,
            name_unreadable: false,
            enforced_policies: Vec::new(),
            resume_pending: Arc::new(AtomicBool::new(false)),
            wsc_change_pending: Arc::new(AtomicBool::new(false)),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            total_waited_ms: 0,
            inventory: Arc::new(Mutex::new(default_inventory)),
            pending_inventory_collection: None,
            #[cfg(test)]
            inventory_read_ms: BTreeMap::new(),
            #[cfg(test)]
            hold_inventory: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            fail_inventory_start: false,
            #[cfg(test)]
            finish_later: None,
            #[cfg(test)]
            delayed_probe: None,
            inventory_collections: Arc::new(AtomicU64::new(0)),
            defender_snapshot: Arc::new(Mutex::new(default_simulated_defender_snapshot())),
            defender_backend: None,
            event_log_records: Arc::new(Mutex::new(BTreeMap::new())),
            event_log_status_overrides: Arc::new(Mutex::new(BTreeMap::new())),
            event_log_polls: Arc::new(AtomicU64::new(0)),
            running_processes: Arc::new(Mutex::new(ObservedProcesses {
                status: ObservationStatus::Ok,
                executables: Vec::new(),
            })),
            rustdesk_state: Arc::new(Mutex::new(ObservedRustDeskState::not_installed())),
            running_process_polls: Arc::new(AtomicU64::new(0)),
            rustdesk_polls: Arc::new(AtomicU64::new(0)),
            uninstall_actor: UninstallActorReport {
                kind: UninstallActorKind::System,
                name: Some(r"NT AUTHORITY\SYSTEM".to_owned()),
                sid: Some("S-1-5-18".to_owned()),
            },
            local_uninstall_request: Arc::new(Mutex::new(None)),
            remote_uninstall_requests: Arc::new(Mutex::new(Vec::new())),
            remote_uninstall_action: LocalUninstallAction::Initiated,
            patch: None,
            backups: None,
            updates: None,
            update_phase: Arc::new(Mutex::new(Phase::NoUpdate)),
            update_wake: false,
            new_record_requests: VecDeque::new(),
            new_record_answers: Vec::new(),
            stops_after_waits: None,
            machine: None,
            event_log_reader: None,
            notices: None,
            zone: SimulatedZone(vec![(0, 0)]),
            terminals: None,
            restarts: Vec::new(),
            restart_error: None,
            on_battery: false,
            #[cfg(any(test, feature = "lab-install"))]
            patch_permission: None,
        }
    }

    /// Stages a local uninstall report request to be delivered when shutdown is requested (`PR-184`).
    pub fn stage_local_uninstall_request(&self, req: LocalUninstallRequest) {
        if let Ok(mut slot) = self.local_uninstall_request.lock() {
            *slot = Some(req);
        }
    }

    /// Snapshot of remote uninstall `request_id`s for which `begin_remote_uninstall` was called (`PR-183`).
    #[must_use]
    pub fn remote_uninstall_requests(&self) -> Vec<Id> {
        self.remote_uninstall_requests.lock().map_or_else(|_| Vec::new(), |v| v.clone())
    }

    /// Attaches a simulated read-write [`SimulatedDefenderBackend`] for `P2.4b` offline enforcement tests.
    #[must_use]
    pub fn with_defender_backend(mut self, backend: SimulatedDefenderBackend) -> Self {
        self.defender_backend = Some(backend);
        self
    }

    /// Triggers one simulated Windows Security Center antivirus provider-change event (`DF-47`).
    pub fn trigger_wsc_change(&self) {
        self.wsc_change_pending.store(true, Ordering::SeqCst);
    }

    /// Replaces the simulated Defender observation snapshot (`P2.2b`).
    pub fn set_defender_snapshot(&self, snapshot: DefenderObservationSnapshot) {
        if let Ok(mut guard) = self.defender_snapshot.lock() {
            *guard = snapshot;
        }
    }

    /// Read using the same clocks that anchored the enclosing driver's session (IN-10).
    pub fn start_inventory_with_clocks(
        &mut self,
        sections: &[InventorySection],
        clock: InventoryClock,
        mono: &dyn MonotonicClock,
        wall: &dyn WallClock,
    ) -> bool {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_inventory_start) {
            return false;
        }
        if self.pending_inventory_collection.is_some() {
            return false;
        }
        self.inventory_collections.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        if let Some(section) = self.finish_later.take().filter(|s| sections.contains(s)) {
            self.delayed_probe = Some((section, clock.clone()));
        }
        let collected = self
            .inventory
            .lock()
            .map(|inv| {
                sections
                    .iter()
                    .filter_map(|s| {
                        #[cfg(test)]
                        if self.delayed_probe.as_ref().is_some_and(|(section, _)| section == s) {
                            return None;
                        }
                        #[cfg(test)]
                        if let Some(ms) = self.inventory_read_ms.get(s) {
                            self.clock.advance_both_ms(*ms);
                        }
                        let data = inv.get(s)?.clone();
                        Some(InventoryReading { data, time: clock.finish(mono, wall) })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        self.pending_inventory_collection = Some(collected);
        true
    }

    /// Replaces one simulated inventory section payload (`P1.6f`).
    pub fn set_inventory_section(&self, data: InventorySectionData) {
        if let Ok(mut inv) = self.inventory.lock() {
            inv.insert(data.section(), data);
        }
    }

    /// Returns a clone of one simulated inventory section payload, if present.
    #[must_use]
    pub fn inventory_section(&self, section: InventorySection) -> Option<InventorySectionData> {
        self.inventory.lock().ok().and_then(|inv| inv.get(&section).cloned())
    }

    /// Number of inventory collection cycles started so far.
    #[must_use]
    pub fn inventory_collection_count(&self) -> u64 {
        self.inventory_collections.load(Ordering::SeqCst)
    }

    /// Replaces the simulated event-log records for `channel` (`AL-12`, `PR-178`).
    pub fn set_event_log_records(&self, channel: impl Into<String>, records: Vec<RawEventLogRecord>) {
        if let Ok(mut map) = self.event_log_records.lock() {
            map.insert(channel.into(), records);
        }
    }

    /// Forces a specific [`ObservationStatus`] (e.g., `Unavailable` or `AccessDenied`) for `rule_key`.
    pub fn set_event_log_status_override(&self, rule_key: impl Into<String>, status: Option<ObservationStatus>) {
        if let Ok(mut map) = self.event_log_status_overrides.lock() {
            match status {
                Some(st) => {
                    map.insert(rule_key.into(), st);
                }
                None => {
                    map.remove(&rule_key.into());
                }
            }
        }
    }

    /// Total number of `poll_event_log_matches` calls observed on this driver.
    #[must_use]
    pub fn event_log_poll_count(&self) -> u64 {
        self.event_log_polls.load(Ordering::SeqCst)
    }

    /// Replaces the simulated running-process basename observation (`PR-188`).
    pub fn set_running_processes(&self, processes: ObservedProcesses) {
        if let Ok(mut slot) = self.running_processes.lock() {
            *slot = processes;
        }
    }

    /// Replaces the simulated local RustDesk configuration observation (`PR-190`).
    pub fn set_rustdesk_state(&self, state: ObservedRustDeskState) {
        if let Ok(mut slot) = self.rustdesk_state.lock() {
            *slot = state;
        }
    }

    /// Total number of `observe_running_processes` calls observed on this driver.
    #[must_use]
    pub fn running_process_poll_count(&self) -> u64 {
        self.running_process_polls.load(Ordering::SeqCst)
    }

    /// Total number of `observe_rustdesk_state` calls observed on this driver.
    #[must_use]
    pub fn rustdesk_poll_count(&self) -> u64 {
        self.rustdesk_polls.load(Ordering::SeqCst)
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

/// What a [`SimulatedPatchBackend`] answers and what it was asked.
#[derive(Debug, Clone, Default)]
pub struct SimulatedPatchMachine {
    /// What surrounds a search now.
    pub environment: RawEnvironment,
    /// What the next searches answer.
    pub search: Option<Result<RawSearch, Option<u32>>>,
    /// Whether searches hang until a test ends them with [`SimulatedPatchBackend::end_scan`].
    pub hangs: bool,
    /// The operations that were started.
    pub started: Vec<u64>,
    /// The operations that were asked to stop.
    pub aborted: Vec<u64>,
    /// How many looks were started.
    pub looks: u64,
    /// What a check of one revision answers (`WU-34`). A revision that is not here is not answered.
    pub checks: BTreeMap<UpdateIdentity, RawSearch>,
    /// What is installed.
    pub installed: Option<RawSearch>,
    /// What the last scan was asked for.
    pub asked: ScanRequest,
    /// Whether it can prepare work at all. A shipped backend cannot.
    pub works: bool,
    /// What it reads before work. The environment is the present one, and `found` is filled from `search` if it is
    /// empty.
    pub machine: RawMachine,
    /// How work ends. `None` is a success of every update.
    pub outcome: Option<Result<RawOperation, RawFault>>,
    /// Whether work hangs until a test ends it with [`SimulatedPatchBackend::end_work`].
    pub work_hangs: bool,
    /// The work it was asked to prepare.
    pub requests: Vec<WorkRequest>,
    /// The work it was told to do. Nothing changes the machine but this.
    pub orders: Vec<WorkOrder>,
    /// The operations that were prepared and given up.
    pub stood_down: Vec<u64>,
    /// The thread is gone. It says so once.
    pub died: bool,
    /// Looks hang.
    pub looks_hang: bool,
    /// The name that a boot without one gets.
    pub next_boot: Option<Id>,
    /// Preparing fails with this error.
    pub prepare_fails: Option<u32>,
    /// The registry and the task scheduler, as far as the hold needs them. Without it nothing is known of a hold.
    pub hold: Option<SimulatedHoldStore>,
    /// What was ordered about the hold.
    pub hold_orders: Vec<HoldOrder>,
    events: VecDeque<PatchEvent>,
}

impl SimulatedPatchMachine {
    /// What surrounds a search now, with what the hold makes of it.
    fn surroundings(&self) -> RawEnvironment {
        let mut environment = self.environment.clone();
        if let Some(store) = &self.hold {
            environment.hold = RawHold::read(store);
            if let Some(policy) = &mut environment.policy {
                policy.extend(
                    store.values.iter().map(|(which, value)| (which.name().to_ascii_lowercase(), value.clone())),
                );
            }
        }
        environment
    }
}

/// The registry and the task scheduler of a simulated PC (`WU-171` to `WU-163`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimulatedHoldStore {
    /// The text of the record.
    pub record: Option<String>,
    /// The two policy values.
    pub values: BTreeMap<HeldValue, RawPolicyValue>,
    /// The safety net: when it goes off, and what it gives back.
    pub net: Option<(u64, Wrote)>,
    /// What Group Policy says of the values. `None` if that cannot be read.
    pub group_policy: Option<BTreeMap<HeldValue, GroupPolicyValue>>,
    /// How many changes are made before the agent dies. Each one after that fails and changes nothing.
    pub steps_left: Option<u32>,
    /// The changes that were made, by name.
    pub steps: Vec<&'static str>,
    /// The task scheduler refuses everything.
    pub has_no_net: bool,
}

impl SimulatedHoldStore {
    fn step(&mut self, name: &'static str) -> Result<(), HoldFault> {
        if let Some(left) = &mut self.steps_left {
            *left = left.checked_sub(1).ok_or(HoldFault)?;
        }
        self.steps.push(name);
        Ok(())
    }

    /// Windows runs the net if its time has come, without anything of the agent's.
    pub fn windows_at(&mut self, wall_ms: u64) {
        if self.net.as_ref().is_some_and(|(at, _)| *at <= wall_ms) {
            self.go_off();
        }
    }

    fn go_off(&mut self) {
        let Some((_, wrote)) = self.net.take() else { return };
        self.values.retain(|which, value| !(wrote.contains(which) && *value == RawPolicyValue::Number(which.data())));
    }

    /// Whether Windows is kept from updating by itself.
    #[must_use]
    pub fn holds_windows(&self) -> bool {
        self.values.get(&HeldValue::AuOptions) == Some(&RawPolicyValue::Number(2))
    }
}

impl HoldStore for SimulatedHoldStore {
    fn record(&self) -> Result<Option<String>, HoldFault> {
        Ok(self.record.clone())
    }

    fn set_record(&mut self, text: &str) -> Result<(), HoldFault> {
        self.step("record")?;
        self.record = Some(text.to_owned());
        Ok(())
    }

    fn delete_record(&mut self) -> Result<(), HoldFault> {
        self.step("no record")?;
        self.record = None;
        Ok(())
    }

    fn value(&self, which: HeldValue) -> Result<Option<RawPolicyValue>, HoldFault> {
        Ok(self.values.get(&which).cloned())
    }

    fn set_value(&mut self, which: HeldValue) -> Result<(), HoldFault> {
        self.step(which.name())?;
        self.values.insert(which, RawPolicyValue::Number(which.data()));
        Ok(())
    }

    fn delete_value(&mut self, which: HeldValue) -> Result<(), HoldFault> {
        self.step("no value")?;
        self.values.remove(&which);
        Ok(())
    }

    fn net(&self) -> Result<Option<u64>, HoldFault> {
        if self.has_no_net { Err(HoldFault) } else { Ok(self.net.as_ref().map(|(at, _)| *at / 1_000 * 1_000)) }
    }

    fn set_net(&mut self, at_ms: u64, wrote: &Wrote) -> Result<(), HoldFault> {
        if self.has_no_net {
            return Err(HoldFault);
        }
        self.step("net")?;
        self.net = Some((at_ms, wrote.clone()));
        Ok(())
    }

    fn run_net(&mut self) -> Result<(), HoldFault> {
        self.step("run net")?;
        self.go_off();
        Ok(())
    }

    fn delete_net(&mut self) -> Result<(), HoldFault> {
        if self.has_no_net {
            return Err(HoldFault);
        }
        self.step("no net")?;
        self.net = None;
        Ok(())
    }

    fn group_policy(&self, which: HeldValue) -> Result<Option<GroupPolicyValue>, HoldFault> {
        self.group_policy.as_ref().map(|says| says.get(&which).copied()).ok_or(HoldFault)
    }
}

/// An update interface without Windows (`WU-26`).
#[derive(Debug, Clone, Default)]
pub struct SimulatedPatchBackend(pub Arc<Mutex<SimulatedPatchMachine>>);

impl SimulatedPatchBackend {
    fn with<T: Default>(&self, act: impl FnOnce(&mut SimulatedPatchMachine) -> T) -> T {
        self.0.lock().map(|mut machine| act(&mut machine)).unwrap_or_default()
    }

    /// Ends operation `number` with what the machine answers now, however late.
    pub fn end_scan(&self, number: u64) {
        self.with(|machine| {
            let environment = machine.surroundings();
            let search = machine.search.clone().unwrap_or(Err(None));
            let answer = |id: &UpdateIdentity| Some((id.clone(), machine.checks.get(id)?.clone()));
            // Nothing else is asked after a search that failed.
            let asked = if search.is_ok() { machine.asked.checks.as_slice() } else { &[] };
            let checks = asked.iter().filter_map(answer).collect::<Vec<_>>();
            let wanted = search.as_ref().is_ok_and(|search| machine.asked.wants_installed(search, &checks));
            let installed = if wanted { machine.installed.clone() } else { None };
            let raw = RawScan { number, before: environment.clone(), after: environment, search, checks, installed };
            machine.events.push_back(PatchEvent::Scan(Box::new(raw)));
        });
    }
}

impl SimulatedPatchBackend {
    /// Ends the work of the last order with what the machine answers now, however late.
    pub fn end_work(&self) {
        self.with(|machine| {
            let Some(order) = machine.orders.last() else { return };
            let good = RawItem { code: Some(2), hresult: Some(0), restart_required: Some(false) };
            let items = vec![good; order.updates.len()];
            let worked = RawOperation { code: Some(2), restart_required: Some(false), items };
            let result = machine.outcome.clone().unwrap_or(Ok(worked));
            let environment = machine.surroundings();
            let licences_accepted = order.updates.clone();
            let raw = RawWork { number: order.number, result, licences_accepted, environment };
            machine.events.push_back(PatchEvent::Worked(Box::new(raw)));
        });
    }

    /// Hands over an event of a test's own.
    pub fn push(&self, event: PatchEvent) {
        self.with(|machine| machine.events.push_back(event));
    }
}

impl PatchBackend for SimulatedPatchBackend {
    fn start_scan(&mut self, request: ScanRequest) -> bool {
        let number = request.number;
        let hangs = self.with(|machine| {
            machine.asked = request;
            machine.started.push(number);
            machine.hangs
        });
        if !hangs {
            self.end_scan(number);
        }
        true
    }

    fn request_abort(&mut self, number: u64) {
        self.with(|machine| machine.aborted.push(number));
    }

    fn name_boot(&mut self) -> bool {
        let _ = self.name_boot_apart();
        self.start_look(false)
    }

    fn name_boot_apart(&mut self) -> RawBoot {
        self.with(|machine| {
            if machine.environment.boot == RawBoot::Absent
                && let Some(id) = machine.next_boot.take()
            {
                machine.environment.boot = RawBoot::Is(id);
            }
            machine.environment.boot.clone()
        })
    }

    fn start_look(&mut self, busy: bool) -> bool {
        self.with(|machine| {
            machine.looks += 1;
            if machine.looks_hang {
                return;
            }
            let busy = if busy { machine.machine.busy } else { None };
            let environment = RawEnvironment { busy, ..machine.surroundings() };
            machine.events.push_back(PatchEvent::Look(Box::new(environment)));
        });
        true
    }

    fn start_work(&mut self, request: WorkRequest) -> bool {
        self.with(|machine| {
            if !machine.works {
                return false;
            }
            let mut ready = RawMachine { environment: machine.surroundings(), ..machine.machine.clone() };
            if ready.found.is_empty() {
                let offered = machine.search.clone().and_then(Result::ok).unwrap_or_default();
                for wanted in &request.updates {
                    let mut found = offered.clone();
                    found.updates.retain(|update| {
                        update.update_id.as_deref().map(str::to_ascii_lowercase).as_deref()
                            == Some(wanted.update_id().as_str())
                            && update.revision == i32::try_from(wanted.revision()).ok()
                    });
                    found.returned = u32::try_from(found.updates.len()).unwrap_or(u32::MAX);
                    ready.found.push(found);
                }
            }
            let ready = machine.prepare_fails.map_or(Ok(ready), |error| Err(Some(error)));
            let ready = RawReady { number: request.number, machine: ready };
            machine.events.push_back(PatchEvent::Ready(Box::new(ready)));
            machine.requests.push(request);
            true
        })
    }

    fn go_on(&mut self, order: WorkOrder) -> bool {
        let hangs = self.with(|machine| {
            machine.orders.push(order);
            machine.work_hangs
        });
        if !hangs {
            self.end_work();
        }
        true
    }

    fn stand_down(&mut self, number: u64) {
        self.with(|machine| machine.stood_down.push(number));
    }

    fn start_hold(&mut self, order: HoldOrder) -> bool {
        self.with(|machine| {
            let Some(store) = &mut machine.hold else { return false };
            let raw = carry_out(store, order);
            machine.hold_orders.push(order);
            machine.events.push_back(PatchEvent::Hold(Box::new(raw)));
            true
        })
    }

    fn thread_died(&mut self) -> bool {
        self.with(|machine| std::mem::take(&mut machine.died))
    }

    fn poll(&mut self) -> Option<PatchEvent> {
        self.with(|machine| machine.events.pop_front())
    }
}

impl AgentDriver for SimulatedDriver {
    fn awake_ms(&self) -> u64 {
        self.clock.awake_ms()
    }

    fn storage(&self) -> &dyn Storage {
        &self.storage
    }

    fn keys(&self) -> &dyn KeyCustody {
        &self.keys
    }

    fn mono_clock(&self) -> &dyn MonotonicClock {
        self.clock.as_ref()
    }

    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        Some(Box::new(ClonedSimulatedClock(Arc::clone(&self.clock))))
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

    fn own_name(&self) -> Option<String> {
        (!self.name_unreadable).then(|| self.hostname.clone())
    }

    fn trust_text(&self) -> TrustText {
        match self.storage.read_file(SIMULATED_TRUST_TEXT, 1024) {
            Ok(text) if text == b"unsigned" => TrustText::Unsigned,
            Ok(text) => TrustText::Line(String::from_utf8(text).unwrap_or_default()),
            Err(StorageError::NotFound) => TrustText::Absent,
            Err(_) => TrustText::Line(String::new()),
        }
    }

    fn set_trust_text(&self, text: &TrustText) -> Result<(), StorageError> {
        let bytes = match text {
            TrustText::Absent => {
                return match self.storage.remove_file(SIMULATED_TRUST_TEXT) {
                    Err(StorageError::NotFound) => Ok(()),
                    result => result,
                };
            }
            TrustText::Unsigned => b"unsigned".as_slice(),
            TrustText::Line(line) => line.as_bytes(),
        };
        write_atomic(&self.storage, SIMULATED_TRUST_TEXT, bytes, self.rng.as_ref()).map_err(|error| match error {
            StoreError::Storage(error) => error,
            _ => StorageError::Io(std::io::ErrorKind::Other),
        })
    }

    fn take_local_trust_request(&mut self) -> Option<LocalTrustRequest> {
        self.trust_requests.pop_front()
    }

    fn answer_local_trust_request(&mut self, _request_id: &Id, outcome: LocalTrustOutcome) {
        self.trust_answers.push(outcome);
    }

    fn say_enforced(&self, in_force: Option<&TrustAnchor>) -> Result<(), StorageError> {
        if self.cannot_say {
            return Err(StorageError::PermissionDenied);
        }
        if let Ok(mut said) = self.said.lock() {
            *said = in_force.map(ToString::to_string);
        }
        Ok(())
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
        if self.enrollment_token_unreadable { None } else { self.enrollment_token.clone() }
    }

    fn erase_enrollment_token(&mut self) {
        self.enrollment_token = None;
    }

    fn finish_installation(&mut self, _in_force: Option<&TrustAnchor>) {
        self.leftover_input = false;
    }

    fn take_resume_event(&mut self) -> bool {
        self.resume_pending.swap(false, Ordering::SeqCst)
    }

    fn take_wsc_change_event(&mut self) -> bool {
        self.wsc_change_pending.swap(false, Ordering::SeqCst)
    }

    fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        self.clock.advance_mono_ms(duration_ms);
        self.total_waited_ms = self.total_waited_ms.saturating_add(duration_ms);
        if let Some(left) = &mut self.stops_after_waits {
            *left = left.saturating_sub(1);
            if *left == 0 {
                self.shutdown_requested.store(true, Ordering::SeqCst);
            }
        }
    }

    fn start_inventory_collection(&mut self, sections: &[InventorySection], clock: InventoryClock) -> bool {
        let source = self.clock.clone();
        self.start_inventory_with_clocks(sections, clock, source.as_ref(), source.as_ref())
    }

    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
        #[cfg(test)]
        if self.hold_inventory.load(Ordering::SeqCst) {
            return None;
        }
        #[cfg(test)]
        if let Some((section, clock)) = self.delayed_probe.take()
            && let Some(data) = self.inventory_section(section)
        {
            self.pending_inventory_collection
                .as_mut()?
                .push(InventoryReading { data, time: clock.finish(self.clock.as_ref(), self.clock.as_ref()) });
        }
        self.pending_inventory_collection.take()
    }

    fn observe_defender(&self) -> DefenderObservationSnapshot {
        if let Some(backend) = &self.defender_backend {
            return backend.observe_defender();
        }
        self.defender_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| DefenderObservationSnapshot::unavailable("simulated defender lock poisoned"))
    }

    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        self.defender_backend.as_mut().map(|b| b as &mut dyn DefenderBackend)
    }

    fn detached_event_log(&self) -> Option<crate::event_log::ReadsEventLog> {
        self.event_log_reader.as_ref().map(|make| make())
    }

    fn poll_event_log_matches(
        &self,
        rules: &[EventLogWatchSpec],
        local_wall_now_ms: u64,
        scan_cap: u32,
    ) -> Vec<EventLogRuleObservation> {
        self.event_log_polls.fetch_add(1, Ordering::SeqCst);
        let overrides = self.event_log_status_overrides.lock().map(|g| g.clone()).unwrap_or_default();
        let records_by_channel = self.event_log_records.lock().map(|g| g.clone()).unwrap_or_default();
        if overrides.is_empty() && records_by_channel.is_empty() {
            return Vec::new();
        }
        rules
            .iter()
            .map(|rule| {
                if let Some(&forced_status) = overrides.get(&rule.rule_key)
                    && forced_status != ObservationStatus::Ok
                {
                    return EventLogRuleObservation {
                        rule_key: rule.rule_key.clone(),
                        channel: rule.channel.clone(),
                        status: forced_status,
                        window_ms: rule.match_window_ms,
                        match_count: 0,
                        truncated: false,
                        matched_event_ids: Vec::new(),
                        latest_event_ms: None,
                        latest_record_id: None,
                        sample_providers: Vec::new(),
                    };
                }
                let records = records_by_channel
                    .iter()
                    .find(|(ch, _)| ch.eq_ignore_ascii_case(&rule.channel))
                    .map_or(&[][..], |(_, recs)| recs.as_slice());
                aggregate_event_log_matches(rule, records, local_wall_now_ms, scan_cap, false)
            })
            .collect()
    }

    fn uninstall_actor(&self) -> UninstallActorReport {
        self.uninstall_actor.clone()
    }

    fn can_update(&self) -> bool {
        self.updates.is_some()
    }

    fn update_backend(&mut self) -> Option<&mut dyn UpdateBackend> {
        self.updates.as_mut().map(|updates| updates as &mut dyn UpdateBackend)
    }

    fn update_phase(&self) -> Phase {
        self.update_phase.lock().map_or(Phase::Probation, |phase| *phase)
    }

    fn take_update_wake(&mut self) -> bool {
        std::mem::take(&mut self.update_wake)
    }

    fn take_new_record_request(&mut self) -> Option<NewRecordRequest> {
        self.new_record_requests.pop_front()
    }

    fn answer_new_record_request(&mut self, _request_id: &Id, outcome: NewRecordOutcome) {
        self.new_record_answers.push(outcome);
    }

    fn local_clock(&self) -> Box<dyn ownrmm_policy::windows::LocalClock> {
        Box::new(self.zone.clone())
    }

    fn patch_backend(&mut self) -> Option<&mut dyn PatchBackend> {
        self.patch.as_mut().map(|backend| &mut **backend as &mut dyn PatchBackend)
    }

    fn detached_machine(&self) -> Option<Box<dyn PolicyMachine + Send>> {
        self.machine.as_ref().map(|make| make())
    }

    fn terminal_backend(&mut self) -> Option<&mut dyn crate::terminal::TerminalBackend> {
        self.terminals.as_mut().map(|backend| &mut **backend as &mut dyn crate::terminal::TerminalBackend)
    }

    fn backup_machine(&self) -> Option<Box<dyn crate::backup::BackupMachine>> {
        self.backups.as_ref().map(|make| make())
    }

    fn notice_backend(&mut self) -> Option<&mut dyn NoticeBackend> {
        self.notices.as_mut().map(|backend| &mut **backend as &mut dyn NoticeBackend)
    }

    fn restart_machine(&mut self, has_people: bool) -> Result<(), u32> {
        self.restarts.push(has_people);
        self.restart_error.map_or(Ok(()), Err)
    }

    fn is_on_battery(&self) -> bool {
        self.on_battery
    }

    #[cfg(any(test, feature = "lab-install"))]
    fn lab_patch_permission(&mut self) -> Option<crate::patch::PatchPermission> {
        self.patch_permission.clone()
    }

    fn observe_running_processes(&self) -> ObservedProcesses {
        self.running_process_polls.fetch_add(1, Ordering::SeqCst);
        self.running_processes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| ObservedProcesses { status: ObservationStatus::Unavailable, executables: Vec::new() })
    }

    fn observe_rustdesk_state(&self) -> ObservedRustDeskState {
        self.rustdesk_polls.fetch_add(1, Ordering::SeqCst);
        self.rustdesk_state.lock().map(|g| g.clone()).unwrap_or_else(|_| ObservedRustDeskState::unavailable())
    }

    fn take_local_uninstall_request(&mut self) -> Option<LocalUninstallRequest> {
        self.local_uninstall_request.lock().ok().and_then(|mut slot| slot.take())
    }

    fn begin_remote_uninstall(
        &mut self,
        request_id: &Id,
        _leave: crate::trust::UninstallLeave,
    ) -> LocalUninstallAction {
        if let Ok(mut list) = self.remote_uninstall_requests.lock() {
            list.push(request_id.clone());
        }
        self.remote_uninstall_action.clone()
    }
}

#[derive(Debug)]
struct ClonedSimulatedClock(Arc<SimulatedClock>);

impl MonotonicClock for ClonedSimulatedClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }

    fn counts_sleep(&self) -> bool {
        self.0.counts_sleep()
    }
}

/// Builds a healthy, active, built-in-compliant simulated Windows 11 Defender snapshot (`P2.2b`).
#[must_use]
pub fn default_simulated_defender_snapshot() -> DefenderObservationSnapshot {
    let mut asr_ids = Vec::new();
    let mut asr_actions = Vec::new();
    for rule in ASR_RULES {
        let code = match rule.builtin_mode {
            AsrRuleMode::Off | AsrRuleMode::Unmanaged => continue,
            AsrRuleMode::Audit => 2,
            AsrRuleMode::Warn => 6,
            AsrRuleMode::Block => 1,
        };
        asr_ids.push(rule.guid.to_owned());
        asr_actions.push(code);
    }
    DefenderObservationSnapshot {
        defender_modern_available: true,
        defender_modern_detail: None,
        security_center_available: Some(true),
        security_center_partial_read_error: false,
        registered_antivirus: vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }],
        available_wmi_parameters: None,
        status: Ok(RawDefenderStatus {
            am_service_enabled: Some(true),
            antivirus_enabled: Some(true),
            am_running_mode: Some("Normal".to_owned()),
            realtime_protection_enabled: Some(true),
            is_tamper_protected: Some(true),
            tamper_protection_source: Some("Signatures".to_owned()),
            signature_last_updated_raw: Some("20251009080000.000000+000".to_owned()),
            signature_age_days: Some(0),
            signature_version: Some("1.425.100.0".to_owned()),
            product_version: Some("4.18.26110.10".to_owned()),
            engine_version: Some("1.1.26110.10".to_owned()),
            service_version: Some("4.18.26110.10".to_owned()),
            controlled_configuration_state: None,
        }),
        preferences: Ok(RawDefenderPreferences {
            disable_realtime_monitoring: Some(false),
            disable_behavior_monitoring: Some(false),
            disable_ioav_protection: Some(false),
            disable_script_scanning: Some(false),
            enable_network_protection: Some(2),
            allow_network_protection_on_win_server: Some(false),
            pua_protection: Some(2),
            maps_reporting: Some(2),
            disable_block_at_first_seen: Some(false),
            submit_samples_consent: Some(1),
            cloud_block_level: Some(2),
            cloud_extended_timeout_s: Some(50),
            asr_rule_ids: Some(asr_ids),
            asr_rule_actions: Some(asr_actions),
            asr_exclusions: Some(Vec::new()),
            exclusion_paths: Some(Vec::new()),
            exclusion_extensions: Some(Vec::new()),
            exclusion_processes: Some(Vec::new()),
            exclusion_ip_addresses: Some(Vec::new()),
            asr_rule_exclusion_ids: Some(Vec::new()),
            asr_rule_exclusions: Some(Vec::new()),
        }),
        registry: GpoRegistrySnapshot {
            managed_defender_product_type: Some(0),
            disable_antispyware_gpo: Some(None),
            ..GpoRegistrySnapshot::default()
        },
    }
}

/// Scripted action for one [`SimulatedDefenderBackend::write_defender_scalar`] call (`P2.2c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedWriteAction {
    /// Apply the write to the in-memory `RawDefenderPreferences` and return `Ok(())`.
    Apply,
    /// Return `Ok(())` (apparent `S_OK` success) WITHOUT mutating `RawDefenderPreferences` (`DF-38`, §11 item 2).
    SilentIgnore,
    /// Fail the WMI call with the given [`DefenderWriteError`] (`DF-10`, `DF-51`).
    Fail(DefenderWriteError),
    /// Fail the WMI call AND immediately mark Defender `Not running` / stopped (`DF-51` mid-cycle stop).
    FailAndStopDefender(DefenderWriteError),
}

/// Makes a [`crate::backup::BackupMachine`] for one look.
pub type MakesBackupMachine = Arc<dyn Fn() -> Box<dyn crate::backup::BackupMachine> + Send + Sync>;

/// Makes the part of a PC that a policy cycle takes to its thread (`RT-51`).
pub type MakesMachine = Arc<dyn Fn() -> Box<dyn PolicyMachine + Send> + Send + Sync>;
/// Makes what reads the event log on a thread of its own (`RT-51`).
pub type MakesEventLogReader = Arc<dyn Fn() -> crate::event_log::ReadsEventLog + Send + Sync>;

/// Deterministic in-memory [`DefenderBackend`] for cross-platform Family 1 enforcement tests (`P2.2c`).
///
/// Simulates real Windows Defender WMI `MSFT_MpPreference.Set` behavior including Tamper Protection apparent
/// `S_OK` without persistence (`DF-38`), Win11 Smart App Control `PUAProtection` clamping, MDM / unknown silent
/// refusals, and mid-cycle Defender service stops (`DF-51`).
#[derive(Debug, Clone)]
pub struct SimulatedDefenderBackend {
    /// Current machine Defender observation snapshot (mutated in place when writes apply).
    pub snapshot: DefenderObservationSnapshot,
    /// When `true` and `snapshot.status` has `is_tamper_protected == Some(true)`, writes to TP-protected
    /// settings return `Ok(())` (`S_OK`) without mutating preferences (matching `P2.2a` item 2).
    pub tamper_blocks_tp_settings: bool,
    /// Setting keys whose writes return `Ok(())` without mutating preferences (e.g. MDM or unknown owner).
    pub silent_ignore_settings: BTreeSet<String>,
    /// Optional Win11 `SmartAppControl = Eval` simulation: clamps `PUAProtection = 0` (`off`) back to `2` (`audit`).
    pub clamp_pua_off_to_audit: bool,
    /// FIFO queue of scripted scalar write outcomes; when empty, falls back to the rules above.
    pub write_actions: VecDeque<SimulatedWriteAction>,
    /// FIFO queue of scripted ASR batch write outcomes; when empty, falls back to `silent_ignore_settings`.
    pub asr_write_actions: VecDeque<SimulatedWriteAction>,
    /// FIFO queue of scripted Family 3 exclusion write outcomes; when empty, falls back to `silent_ignore_settings`.
    pub exclusion_write_actions: VecDeque<SimulatedWriteAction>,
    /// FIFO queue of scripted `read_defender_preferences` outcomes; when empty, returns live `snapshot.preferences`.
    pub pref_read_overrides: Arc<Mutex<VecDeque<Result<RawDefenderPreferences, String>>>>,
    /// Every Family 1 scalar write call received in order.
    pub recorded_writes: Vec<DefenderScalarWrite>,
    /// Every Family 2 ASR `Add` batch received in order (each inner `Vec` preserves exact parallel-list order).
    pub recorded_asr_writes: Vec<Vec<DefenderAsrRuleWrite>>,
    /// Every Family 3 exclusion `Add` / `Remove` call received in order.
    pub recorded_exclusion_writes: Vec<DefenderExclusionWrite>,
    /// Count of `read_defender_status` calls.
    pub status_read_count: Arc<AtomicU64>,
    /// Count of `read_defender_preferences` calls.
    pub preference_read_count: Arc<AtomicU64>,
}

impl SimulatedDefenderBackend {
    /// Creates a new simulated backend initialized with `snapshot`.
    #[must_use]
    pub fn new(snapshot: DefenderObservationSnapshot) -> Self {
        Self {
            snapshot,
            tamper_blocks_tp_settings: false,
            silent_ignore_settings: BTreeSet::new(),
            clamp_pua_off_to_audit: false,
            write_actions: VecDeque::new(),
            asr_write_actions: VecDeque::new(),
            exclusion_write_actions: VecDeque::new(),
            pref_read_overrides: Arc::new(Mutex::new(VecDeque::new())),
            recorded_writes: Vec::new(),
            recorded_asr_writes: Vec::new(),
            recorded_exclusion_writes: Vec::new(),
            status_read_count: Arc::new(AtomicU64::new(0)),
            preference_read_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Pushes one scripted outcome for the next [`DefenderBackend::read_defender_preferences`] call.
    pub fn push_pref_read_override(&self, outcome: Result<RawDefenderPreferences, String>) {
        if let Ok(mut q) = self.pref_read_overrides.lock() {
            q.push_back(outcome);
        }
    }

    /// Creates a healthy, active, built-in-compliant simulated Windows 11 Defender backend.
    #[must_use]
    pub fn default_win11() -> Self {
        Self::new(default_simulated_defender_snapshot())
    }

    /// Returns a mutable reference to the underlying `RawDefenderPreferences` if `Ok`.
    pub fn prefs_mut(&mut self) -> Option<&mut RawDefenderPreferences> {
        self.snapshot.preferences.as_mut().ok()
    }

    /// Returns a mutable reference to the underlying `RawDefenderStatus` if `Ok`.
    pub fn status_mut(&mut self) -> Option<&mut RawDefenderStatus> {
        self.snapshot.status.as_mut().ok()
    }

    fn apply_scalar_to_prefs(&mut self, write: &DefenderScalarWrite) {
        let Ok(prefs) = self.snapshot.preferences.as_mut() else {
            return;
        };
        match *write {
            DefenderScalarWrite::RealtimeProtection(t) => {
                prefs.disable_realtime_monitoring = Some(t == Toggle::Off);
            }
            DefenderScalarWrite::BehaviorMonitoring(t) => {
                prefs.disable_behavior_monitoring = Some(t == Toggle::Off);
            }
            DefenderScalarWrite::IoavProtection(t) => {
                prefs.disable_ioav_protection = Some(t == Toggle::Off);
            }
            DefenderScalarWrite::ScriptScanning(t) => {
                prefs.disable_script_scanning = Some(t == Toggle::Off);
            }
            DefenderScalarWrite::NetworkProtection { mode, allow_on_win_server } => {
                if let Some(m) = mode {
                    prefs.enable_network_protection = Some(match m {
                        ProtectionMode::Off => 0,
                        ProtectionMode::Block => 1,
                        ProtectionMode::Audit => 2,
                    });
                }
                if let Some(allow) = allow_on_win_server {
                    prefs.allow_network_protection_on_win_server = Some(allow);
                }
            }
            DefenderScalarWrite::PuaProtection(m) => {
                let raw = match m {
                    ProtectionMode::Off if self.clamp_pua_off_to_audit => 2,
                    ProtectionMode::Off => 0,
                    ProtectionMode::Block => 1,
                    ProtectionMode::Audit => 2,
                };
                prefs.pua_protection = Some(raw);
            }
            DefenderScalarWrite::CloudProtection(t) => {
                prefs.maps_reporting = Some(match t {
                    Toggle::Off => 0,
                    Toggle::On => 2,
                });
            }
            DefenderScalarWrite::BlockAtFirstSight(t) => {
                prefs.disable_block_at_first_seen = Some(t == Toggle::Off);
            }
            DefenderScalarWrite::SampleSubmission(s) => {
                prefs.submit_samples_consent = Some(match s {
                    SampleSubmission::Prompt => 0,
                    SampleSubmission::Safe => 1,
                    SampleSubmission::Never => 2,
                    SampleSubmission::All => 3,
                });
            }
            DefenderScalarWrite::CloudBlockLevel(c) => {
                prefs.cloud_block_level = Some(match c {
                    CloudBlockLevel::Default => 0,
                    CloudBlockLevel::High => 2,
                    CloudBlockLevel::HighPlus => 4,
                    CloudBlockLevel::ZeroTolerance => 6,
                });
            }
            DefenderScalarWrite::CloudExtendedTimeoutS(secs) => {
                prefs.cloud_extended_timeout_s = Some(secs);
            }
        }
    }

    fn apply_asr_rules_to_prefs(&mut self, rules: &[DefenderAsrRuleWrite]) {
        let Ok(prefs) = self.snapshot.preferences.as_mut() else {
            return;
        };
        let ids = prefs.asr_rule_ids.get_or_insert_with(Vec::new);
        let actions = prefs.asr_rule_actions.get_or_insert_with(Vec::new);
        for rule in rules {
            if self.silent_ignore_settings.contains(&rule.setting_key()) {
                continue;
            }
            let target_guid = rule.rule_id.as_str();
            let code = u64::from(rule.mode.as_wmi_code());
            if let Some(idx) = ids.iter().position(|existing| existing.eq_ignore_ascii_case(target_guid)) {
                ids[idx] = target_guid.to_owned();
                if idx < actions.len() {
                    actions[idx] = code;
                }
            } else {
                ids.push(target_guid.to_owned());
                actions.push(code);
            }
        }
    }

    fn apply_exclusion_to_prefs(&mut self, write: &DefenderExclusionWrite) {
        let Ok(prefs) = self.snapshot.preferences.as_mut() else {
            return;
        };
        if self.silent_ignore_settings.contains(&write.setting_key()) {
            return;
        }
        match write {
            DefenderExclusionWrite::AddGlobal { kind, entries } => {
                let target = match kind {
                    ExclusionKind::Path => prefs.exclusion_paths.get_or_insert_with(Vec::new),
                    ExclusionKind::Extension => prefs.exclusion_extensions.get_or_insert_with(Vec::new),
                    ExclusionKind::Process => prefs.exclusion_processes.get_or_insert_with(Vec::new),
                    ExclusionKind::IpAddress => prefs.exclusion_ip_addresses.get_or_insert_with(Vec::new),
                    ExclusionKind::AsrPath => prefs.asr_exclusions.get_or_insert_with(Vec::new),
                };
                // `P2.2a` Item 7: Defender stores entries verbatim and deduplicates `Add` only on
                // case-insensitive exact string match.
                for item in entries {
                    if !target.iter().any(|existing| existing.eq_ignore_ascii_case(item)) {
                        target.push(item.clone());
                    }
                }
            }
            DefenderExclusionWrite::RemoveGlobal { kind, entries } => {
                let target = match kind {
                    ExclusionKind::Path => prefs.exclusion_paths.get_or_insert_with(Vec::new),
                    ExclusionKind::Extension => prefs.exclusion_extensions.get_or_insert_with(Vec::new),
                    ExclusionKind::Process => prefs.exclusion_processes.get_or_insert_with(Vec::new),
                    ExclusionKind::IpAddress => prefs.exclusion_ip_addresses.get_or_insert_with(Vec::new),
                    ExclusionKind::AsrPath => prefs.asr_exclusions.get_or_insert_with(Vec::new),
                };
                // `P2.2a` Item 7: `ExclusionExtension` `Remove` ignores a leading `.` (removing `.dupext`
                // deletes both `.DupExt` and `dupext`), while all other kinds require case-insensitive exact match.
                if *kind == ExclusionKind::Extension {
                    fn strip_dot(s: &str) -> &str {
                        s.strip_prefix('.').unwrap_or(s)
                    }
                    target.retain(|existing| {
                        !entries.iter().any(|rem| strip_dot(existing).eq_ignore_ascii_case(strip_dot(rem)))
                    });
                } else {
                    target.retain(|existing| !entries.iter().any(|rem| existing.eq_ignore_ascii_case(rem)));
                }
            }
            DefenderExclusionWrite::AddAsrRule { rule_id, entry } => {
                let ids = prefs.asr_rule_exclusion_ids.get_or_insert_with(Vec::new);
                let excls = prefs.asr_rule_exclusions.get_or_insert_with(Vec::new);
                let guid = rule_id.as_str();
                if let Some(idx) = ids.iter().position(|existing| existing.eq_ignore_ascii_case(guid)) {
                    if let Some(slot) = excls.get_mut(idx) {
                        let mut parts: Vec<String> =
                            slot.split('|').filter(|s| !s.is_empty()).map(str::to_owned).collect();
                        if !parts.iter().any(|p| p.eq_ignore_ascii_case(entry)) {
                            parts.push(entry.clone());
                        }
                        *slot = parts.join("|");
                    }
                } else {
                    ids.push(guid.to_owned());
                    excls.push(entry.clone());
                }
            }
            DefenderExclusionWrite::RemoveAsrRule { rule_id, entry } => {
                let ids = prefs.asr_rule_exclusion_ids.get_or_insert_with(Vec::new);
                let excls = prefs.asr_rule_exclusions.get_or_insert_with(Vec::new);
                let guid = rule_id.as_str();
                if let Some(idx) = ids.iter().position(|existing| existing.eq_ignore_ascii_case(guid))
                    && idx < excls.len()
                {
                    let mut parts: Vec<String> =
                        excls[idx].split('|').filter(|s| !s.is_empty()).map(str::to_owned).collect();
                    parts.retain(|p| !p.eq_ignore_ascii_case(entry));
                    if parts.is_empty() {
                        ids.remove(idx);
                        excls.remove(idx);
                    } else {
                        excls[idx] = parts.join("|");
                    }
                }
            }
        }
    }
}

impl DefenderBackend for SimulatedDefenderBackend {
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        self.snapshot.clone()
    }

    fn read_defender_status(&self) -> Result<RawDefenderStatus, String> {
        self.status_read_count.fetch_add(1, Ordering::SeqCst);
        self.snapshot.status.clone()
    }

    fn read_defender_preferences(&self) -> Result<RawDefenderPreferences, String> {
        self.preference_read_count.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut q) = self.pref_read_overrides.lock()
            && let Some(override_res) = q.pop_front()
        {
            return override_res;
        }
        self.snapshot.preferences.clone()
    }

    fn write_defender_scalar(&mut self, write: &DefenderScalarWrite) -> Result<(), DefenderWriteError> {
        self.recorded_writes.push(*write);
        if let Some(action) = self.write_actions.pop_front() {
            return match action {
                SimulatedWriteAction::Apply => {
                    self.apply_scalar_to_prefs(write);
                    Ok(())
                }
                SimulatedWriteAction::SilentIgnore => Ok(()),
                SimulatedWriteAction::Fail(err) => Err(err),
                SimulatedWriteAction::FailAndStopDefender(err) => {
                    if let Ok(ref mut st) = self.snapshot.status {
                        st.am_service_enabled = Some(false);
                        st.antivirus_enabled = Some(false);
                        st.am_running_mode = Some("Not running".to_owned());
                        st.realtime_protection_enabled = Some(false);
                    }
                    self.snapshot.preferences = Err("MSFT_MpPreference: WMI error 0x800106ba".to_owned());
                    Err(err)
                }
            };
        }

        let key = write.setting_key();
        let tp_active = self.snapshot.status.as_ref().ok().and_then(|s| s.is_tamper_protected) == Some(true);
        if self.tamper_blocks_tp_settings && tp_active && is_tamper_protected_setting(key) {
            // `DF-38`, §11 item 2: Tamper Protection returns `S_OK` while ignoring the write.
            return Ok(());
        }
        if self.silent_ignore_settings.contains(key) {
            return Ok(());
        }

        self.apply_scalar_to_prefs(write);
        Ok(())
    }

    fn write_defender_asr_rules(&mut self, rules: &[DefenderAsrRuleWrite]) -> Result<(), DefenderWriteError> {
        self.recorded_asr_writes.push(rules.to_vec());
        if let Some(action) = self.asr_write_actions.pop_front() {
            return match action {
                SimulatedWriteAction::Apply => {
                    self.apply_asr_rules_to_prefs(rules);
                    Ok(())
                }
                SimulatedWriteAction::SilentIgnore => Ok(()),
                SimulatedWriteAction::Fail(err) => Err(err),
                SimulatedWriteAction::FailAndStopDefender(err) => {
                    if let Ok(ref mut st) = self.snapshot.status {
                        st.am_service_enabled = Some(false);
                        st.antivirus_enabled = Some(false);
                        st.am_running_mode = Some("Not running".to_owned());
                        st.realtime_protection_enabled = Some(false);
                    }
                    self.snapshot.preferences = Err("MSFT_MpPreference: WMI error 0x800106ba".to_owned());
                    Err(err)
                }
            };
        }

        self.apply_asr_rules_to_prefs(rules);
        Ok(())
    }

    fn write_defender_exclusion(&mut self, write: &DefenderExclusionWrite) -> Result<(), DefenderWriteError> {
        self.recorded_exclusion_writes.push(write.clone());
        if let Some(action) = self.exclusion_write_actions.pop_front() {
            return match action {
                SimulatedWriteAction::Apply => {
                    self.apply_exclusion_to_prefs(write);
                    Ok(())
                }
                SimulatedWriteAction::SilentIgnore => Ok(()),
                SimulatedWriteAction::Fail(err) => Err(err),
                SimulatedWriteAction::FailAndStopDefender(err) => {
                    if let Ok(ref mut st) = self.snapshot.status {
                        st.am_service_enabled = Some(false);
                        st.antivirus_enabled = Some(false);
                        st.am_running_mode = Some("Not running".to_owned());
                        st.realtime_protection_enabled = Some(false);
                    }
                    self.snapshot.preferences = Err("MSFT_MpPreference: WMI error 0x800106ba".to_owned());
                    Err(err)
                }
            };
        }

        self.apply_exclusion_to_prefs(write);
        Ok(())
    }
}

/// Builds a valid, canonical seven-section simulated workstation inventory (`P1.6f`, `IN-1`).
#[must_use]
pub fn default_simulated_inventory(
    hostname: &str,
    timezone: &Timezone,
    boot_time_ms: u64,
    capabilities: &BTreeMap<String, Capability>,
) -> BTreeMap<InventorySection, InventorySectionData> {
    let mut map = BTreeMap::new();

    map.insert(
        InventorySection::Hardware,
        InventorySectionData::Hardware(Box::new(HardwareInventory {
            manufacturer: Observed::ok("OwnRMM Sim".to_owned()),
            model: Observed::ok("SimBook Pro 14".to_owned()),
            serial_number: Observed::ok("SIM-SN-0001".to_owned()),
            bios: Observed::ok(BiosInfo {
                vendor: "SimFirmware".to_owned(),
                version: "1.4.0".to_owned(),
                release_date_ms: Some(1_735_689_600_000),
            }),
            cpu: Observed::ok(CpuInfo {
                name: "Simulated x86_64 Processor".to_owned(),
                manufacturer: "GenuineIntel".to_owned(),
                arch: Arch::X86_64,
                physical_cores: 4,
                logical_cores: 8,
                max_clock_mhz: Some(3_200),
                family: Some(6),
                model_id: Some(154),
                stepping: Some(3),
            }),
            memory: Observed::ok(MemoryInfo { total_kib: 16_777_216, slots_total: Some(2), slots_used: Some(2) }),
            disks: Observed::ok(vec![PhysicalDisk {
                disk_index: 0,
                device_id: r"\\.\PHYSICALDRIVE0".to_owned(),
                model: "Sim NVMe 512GB".to_owned(),
                serial_number: Some("NVME-0001".to_owned()),
                interface_type: "NVMe".to_owned(),
                media_type: DiskMediaType::Nvme,
                size_kib: 500_000_000,
                smart_status: SmartStatus::Healthy,
                smart_detail: None,
                wear_percent: Some(2),
            }]),
            volumes: Observed::ok(vec![VolumeInfo {
                mount: "C:\\".to_owned(),
                filesystem: Some("NTFS".to_owned()),
                total_kib: 499_000_000,
                bitlocker: Observed::ok(BitLockerVolume {
                    conversion_status: BitLockerConversionStatus::FullyEncrypted,
                    protection_status: BitLockerProtectionStatus::On,
                    encryption_method: Some("XtsAes128".to_owned()),
                    encryption_percentage: Some(100),
                    lock_status: BitLockerLockStatus::Unlocked,
                }),
            }]),
            tpm: Observed::ok(TpmInfo {
                present: true,
                enabled: TriState::Yes,
                activated: TriState::Yes,
                owned: TriState::Yes,
                spec_version: Some("2.0".to_owned()),
                manufacturer_id: Some("SIM".to_owned()),
                firmware_version: Some("1.0".to_owned()),
            }),
            firmware: Observed::ok(FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Yes,
                secure_boot_enabled: TriState::Yes,
            }),
        })),
    );

    map.insert(
        InventorySection::Os,
        InventorySectionData::Os(Box::new(OsInventory {
            hostname: hostname.to_owned(),
            os: OsDetail {
                family: OsFamily::Windows,
                name: "Windows 11 Pro".to_owned(),
                version: "24H2".to_owned(),
                display_version: Some("24H2".to_owned()),
                build: "26100.2314".to_owned(),
                ubr: Some(2314),
                edition: "Professional".to_owned(),
                arch: Arch::X86_64,
            },
            activation: Observed::ok(OsActivation {
                status: ActivationStatus::Licensed,
                license_channel: LicenseChannel::Oem,
                description: Some("Windows(R) Operating System, OEM_DM channel".to_owned()),
            }),
            join: Observed::ok(DirectoryJoin {
                kind: JoinKind::Workgroup,
                domain_name: None,
                entra_tenant_id: None,
                workgroup_name: Some("WORKGROUP".to_owned()),
            }),
            boot_time_ms: Observed::ok(boot_time_ms),
            pending_reboot: Observed::ok(PendingReboot { required: false, reasons: Vec::new() }),
            timezone: timezone.clone(),
            capabilities: capabilities.clone(),
        })),
    );

    map.insert(
        InventorySection::Network,
        InventorySectionData::Network(Box::new(NetworkInventory {
            adapters: Observed::ok(vec![NetworkAdapter {
                name: "Ethernet".to_owned(),
                description: Some("Simulated Gigabit Adapter".to_owned()),
                mac_address: Some("02:00:00:00:00:01".to_owned()),
                kind: AdapterKind::Ethernet,
                status: AdapterStatus::Up,
                dhcp_enabled: Some(true),
                ipv4_addresses: vec!["192.0.2.10/24".to_owned()],
                ipv6_addresses: Vec::new(),
                gateways: vec!["192.0.2.1".to_owned()],
                dns_servers: vec!["192.0.2.53".to_owned()],
                metered: Some(false),
            }]),
        })),
    );

    map.insert(
        InventorySection::Software,
        InventorySectionData::Software(Box::new(SoftwareInventory {
            packages: Observed::ok(vec![SoftwarePackage {
                name: "OwnRMM Test Utility".to_owned(),
                version: "1.0.0".to_owned(),
                publisher: Some("OwnRMM".to_owned()),
                install_date_ms: Some(1_735_689_600_000),
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::RegistryUninstall,
                account_name: None,
                account_sid: None,
            }]),
            unloaded_profiles: UnloadedProfilesSummary {
                status: ObservationStatus::Ok,
                scanned_count: 0,
                failed_count: 0,
                detail: None,
            },
        })),
    );

    map.insert(
        InventorySection::Services,
        InventorySectionData::Services(Box::new(ServicesInventory {
            services: Observed::ok(vec![ServiceInfo {
                name: "OwnRMMAgent".to_owned(),
                display_name: "OwnRMM Agent".to_owned(),
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: Some("LocalSystem".to_owned()),
                executable_path: Some(r"C:\Program Files\OwnRMM\ownrmm-agent.exe".to_owned()),
            }]),
        })),
    );

    map.insert(
        InventorySection::Accounts,
        InventorySectionData::Accounts(Box::new(AccountsInventory {
            local_administrators: Observed::ok(vec![LocalAdmin {
                name: "Administrator".to_owned(),
                sid: Some("S-1-5-21-0-0-0-500".to_owned()),
                principal_type: PrincipalType::LocalUser,
                enabled: Some(true),
                source: AccountSource::LocalSam,
            }]),
            signed_in_users: Observed::ok(Vec::new()),
            last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
        })),
    );

    let na_check = ReadinessCheck { status: ReadinessCheckStatus::NotApplicable, observed: None, detail: None };
    map.insert(
        InventorySection::Readiness,
        InventorySectionData::Readiness(Box::new(ReadinessInventory {
            windows_11: Windows11Readiness {
                applicable: false,
                eligible: TriState::NotApplicable,
                checks: Windows11Checks {
                    tpm_2_0: na_check.clone(),
                    uefi_secure_boot: na_check.clone(),
                    cpu_supported: na_check.clone(),
                    memory_4gib: na_check.clone(),
                    storage_64gb: na_check,
                },
                detail: Some("already_windows_11".to_owned()),
            },
            esu: EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: Some("already_windows_11".to_owned()),
            },
            secure_boot_2023: SecureBoot2023Readiness {
                firmware_capable: TriState::Yes,
                certificates_present: TriState::Yes,
                servicing_status: SecureBootServicingStatus::Updated,
                error_code: None,
                detail: None,
            },
        })),
    );

    map
}

// ---------------------------------------------------------------------------------------------------------
// The agent's own update
// ---------------------------------------------------------------------------------------------------------

/// What the agent's own update finds on a simulated PC. The file is shared with the thread that fetches.
#[derive(Debug, Clone, Default)]
pub struct SimulatedUpdates {
    /// The candidate's file, as it lies on the disk.
    pub candidate: Arc<Mutex<Option<Vec<u8>>>>,
    /// Something changes the file between the last write and the reading.
    pub damages_file: bool,
    /// So often something in the folder is still open when it is to be deleted.
    pub held_for: usize,
    /// The disk takes no more than this many bytes.
    pub disk_bytes: Option<usize>,
    /// There is no room for an update at all.
    pub no_room: bool,
    /// Windows Installer is at work.
    pub installer_at_work: Arc<AtomicBool>,
    /// What the candidate prints. `None`: it does not end.
    pub prints: Option<Vec<u8>>,
    /// What this program cannot read either.
    pub unreadable_here: Vec<String>,
    /// How often a candidate was started for its self-check.
    pub self_checks: usize,
    /// Why the system does not start a candidate.
    pub not_started: Option<std::io::ErrorKind>,
    /// How often one was stopped.
    pub stopped: usize,
    /// What became of the two copies. `None`: they are still made.
    pub copies: Option<Result<(), UpdateFailure>>,
    /// The transaction that the update folder names.
    pub known_transaction: Option<Id>,
    /// The health marks of this candidate.
    pub health: Vec<(Stage, u64)>,
    /// How often one was written, or could not be.
    pub health_tries: usize,
    /// None can be written.
    pub no_room_for_health: bool,
    /// How often an open update was looked after.
    pub tended: usize,
    /// What the hand-over answers.
    pub hand_over: Option<UpdateFailure>,
    /// The driver's [`SimulatedDriver::update_phase`]: after a hand-over an update is open.
    pub opens: Option<Arc<Mutex<Phase>>>,
    /// The releases that were handed over.
    pub handed_over: Vec<ReleaseManifest>,
}

impl SimulatedUpdates {
    /// A PC on which every candidate passes its self-check with this answer.
    #[must_use]
    pub fn answering(answer: &SelfCheckAnswer) -> Self {
        Self { prints: answer.to_bytes().ok(), copies: Some(Ok(())), ..Self::default() }
    }

    /// What lies in the candidate's place now.
    #[must_use]
    pub fn on_disk(&self) -> Option<Vec<u8>> {
        self.candidate.lock().map_or(None, |file| file.clone())
    }
}

/// The candidate's file on a simulated disk.
#[derive(Debug)]
struct SimulatedCandidate {
    file: Arc<Mutex<Option<Vec<u8>>>>,
    damages_file: bool,
    disk_bytes: Option<usize>,
}

impl std::io::Write for SimulatedCandidate {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut file = self.file.lock().map_err(|_| std::io::ErrorKind::Other)?;
        let file = file.get_or_insert_default();
        if self.disk_bytes.is_some_and(|limit| file.len().saturating_add(bytes.len()) > limit) {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        file.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl CandidateFile for SimulatedCandidate {
    fn close_and_reopen(self: Box<Self>) -> std::io::Result<Box<dyn std::io::Read + Send>> {
        let mut file = self.file.lock().map_err(|_| std::io::ErrorKind::Other)?;
        let file = file.get_or_insert_default();
        if self.damages_file
            && let Some(byte) = file.last_mut()
        {
            *byte ^= 1;
        }
        Ok(Box::new(std::io::Cursor::new(file.clone())))
    }
}

impl UpdateBackend for SimulatedUpdates {
    fn has_room(&self, _candidate_bytes: u64) -> bool {
        !self.no_room
    }

    fn create_candidate(&mut self) -> std::io::Result<Box<dyn CandidateFile>> {
        *self.candidate.lock().map_err(|_| std::io::ErrorKind::Other)? = Some(Vec::new());
        Ok(Box::new(SimulatedCandidate {
            file: Arc::clone(&self.candidate),
            damages_file: self.damages_file,
            disk_bytes: self.disk_bytes,
        }))
    }

    fn discard(&mut self) -> bool {
        if self.held_for > 0 {
            self.held_for -= 1;
            return false;
        }
        self.candidate.lock().map(|mut file| *file = None).is_ok()
    }

    fn installer_at_work(&self) -> bool {
        self.installer_at_work.load(Ordering::SeqCst)
    }

    fn start_self_check(&mut self) -> std::io::Result<()> {
        self.self_checks += 1;
        self.not_started.map_or(Ok(()), |kind| Err(kind.into()))
    }

    fn poll_self_check(&mut self) -> Option<std::io::Result<Vec<u8>>> {
        self.prints.clone().map(Ok)
    }

    fn stop_self_check(&mut self) {
        self.stopped += 1;
    }

    fn start_copies(&mut self) {}

    fn poll_copies(&mut self) -> Option<Result<(), UpdateFailure>> {
        self.copies
    }

    fn known_transaction(&self) -> Option<Id> {
        self.known_transaction.clone()
    }

    fn write_health(&mut self, stage: Stage, at_ms: u64) -> bool {
        self.health_tries += 1;
        if !self.no_room_for_health {
            self.health.push((stage, at_ms));
        }
        !self.no_room_for_health
    }

    fn tend(&mut self) {
        self.tended += 1;
    }

    fn unreadable_here(&mut self) -> Vec<String> {
        self.unreadable_here.clone()
    }

    fn hand_over(&mut self, manifest: &ReleaseManifest) -> Result<(), UpdateFailure> {
        self.handed_over.push(manifest.clone());
        if let Some(why) = self.hand_over {
            return Err(why);
        }
        if let Some(mut phase) = self.opens.as_ref().and_then(|phase| phase.lock().ok()) {
            *phase = Phase::Beside;
        }
        Ok(())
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
    /// Ping control frames sent by the agent (`PR-64`).
    pub sent_pings: Arc<Mutex<Vec<Vec<u8>>>>,
    /// If `true`, `send_ping` fails with `UnexpectedEof` (simulating a dead socket after sleep/resume).
    pub fail_ping: Arc<AtomicBool>,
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

    /// Snapshot of all Ping payloads sent by the agent (`PR-64`).
    #[must_use]
    pub fn sent_pings(&self) -> Vec<Vec<u8>> {
        self.sent_pings.lock().map_or_else(|_| Vec::new(), |v| v.clone())
    }
}

/// Scripted in-memory [`ChannelSession`].
#[derive(Debug)]
pub struct SimulatedSession {
    incoming: VecDeque<ScriptedRecv>,
    clock: Arc<SimulatedClock>,
    transcript: SessionTranscript,
    open: Arc<AtomicBool>,
}

impl SimulatedSession {
    /// Creates a session that delivers `incoming` events in order and advances `clock` on `Tick`.
    #[must_use]
    pub fn new(incoming: Vec<ScriptedRecv>, clock: Arc<SimulatedClock>, transcript: SessionTranscript) -> Self {
        Self { incoming: VecDeque::from(incoming), clock, transcript, open: Arc::new(AtomicBool::new(true)) }
    }

    /// Creates a session sharing an explicit `open` flag so a storage hook can disconnect it mid-write
    /// (`PR-153` item 4).
    #[must_use]
    pub fn with_open_flag(
        incoming: Vec<ScriptedRecv>,
        clock: Arc<SimulatedClock>,
        transcript: SessionTranscript,
        open: Arc<AtomicBool>,
    ) -> Self {
        Self { incoming: VecDeque::from(incoming), clock, transcript, open }
    }
}

impl ChannelSession for SimulatedSession {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        if !self.open.load(Ordering::SeqCst) {
            return Err(TransportError::WebSocket(WsError::UnexpectedEof));
        }
        if let Ok(mut sent) = self.transcript.sent_frames.lock() {
            sent.push(text.to_vec());
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if !self.open.load(Ordering::SeqCst) {
            return Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
        }
        match self.incoming.pop_front() {
            Some(ScriptedRecv::Text(bytes)) => Ok(ChannelEvent::Text(bytes)),
            Some(ScriptedRecv::Closed { code, reason }) => {
                self.open.store(false, Ordering::SeqCst);
                Ok(ChannelEvent::Closed { code, reason })
            }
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
            Some(ScriptedRecv::Error(err)) => {
                self.open.store(false, Ordering::SeqCst);
                Err(err)
            }
            None => {
                let step = u64::try_from(timeout.as_millis()).unwrap_or(1).max(1);
                self.clock.advance_mono_ms(step);
                self.open.store(false, Ordering::SeqCst);
                Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() })
            }
        }
    }

    fn send_close(&mut self, code: u16, reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.open.store(false, Ordering::SeqCst);
        if let Ok(mut closes) = self.transcript.sent_closes.lock() {
            closes.push((code, reason.to_owned()));
        }
        Ok(())
    }

    fn send_ping(&mut self, payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        if !self.open.load(Ordering::SeqCst) || self.transcript.fail_ping.load(Ordering::SeqCst) {
            self.open.store(false, Ordering::SeqCst);
            return Err(TransportError::WebSocket(WsError::UnexpectedEof));
        }
        if let Ok(mut pings) = self.transcript.sent_pings.lock() {
            pings.push(payload.to_vec());
        }
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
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
        /// Shared open flag allowing mid-session disconnect injection.
        open: Arc<AtomicBool>,
    },
    /// Succeed handshake with `welcome` and run a custom [`ChannelSession`] (e.g., interactive mock server).
    Custom {
        /// Server `welcome` frame.
        welcome: Box<Welcome>,
        /// Custom session implementation.
        session: Box<dyn ChannelSession>,
    },
    /// Fail the handshake after connecting.
    Fail(TransportError),
    /// Fail the final session setup after accepting a welcome.
    SetupFailed(Box<Welcome>, TransportError),
}

/// Deterministic scriptable [`ChannelTransport`] for testing the entire [`crate::agent::AgentLoop`].
#[derive(Debug)]
pub struct SimulatedTransport {
    clock: Arc<SimulatedClock>,
    enroll_outcomes: VecDeque<Result<EnrollResult, TransportError>>,
    channel_outcomes: VecDeque<Result<ScriptedChannelOutcome, TransportError>>,
    /// What the server serves to each download, in order, with `None` for one that is cut off. The last stays.
    pub releases: VecDeque<Option<Vec<u8>>>,
    /// The next downloads are answered with `503` or `429`, and this `retry-after`.
    pub busy: VecDeque<Option<u64>>,
    /// Nothing comes and nothing ends: each order is kept here.
    pub stalls: bool,
    /// The orders of downloads that do not end.
    pub stalled: Vec<FetchOrder>,
    /// The hashes that were asked for.
    pub fetched: Vec<Sha256Hex>,
    /// What the loop said last about a probation.
    pub on_probation: bool,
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
            releases: VecDeque::new(),
            busy: VecDeque::new(),
            stalls: false,
            stalled: Vec::new(),
            fetched: Vec::new(),
            on_probation: false,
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
        let (transcript, _) = self.push_session_with_open_flag(welcome, events);
        transcript
    }

    /// Queues an authenticated session and returns both its [`SessionTranscript`] and an `open` flag that
    /// tests can set to `false` mid-write to simulate an abrupt disconnect (`PR-153` item 4).
    pub fn push_session_with_open_flag(
        &mut self,
        welcome: Welcome,
        events: Vec<ScriptedRecv>,
    ) -> (SessionTranscript, Arc<AtomicBool>) {
        let transcript = SessionTranscript::default();
        let open = Arc::new(AtomicBool::new(true));
        self.channel_outcomes.push_back(Ok(ScriptedChannelOutcome::Open {
            welcome: Box::new(welcome),
            events,
            transcript: transcript.clone(),
            open: Arc::clone(&open),
        }));
        (transcript, open)
    }

    /// Queues an authenticated session backed by a custom [`ChannelSession`] (for interactive server tests).
    pub fn push_custom_session(&mut self, welcome: Welcome, session: Box<dyn ChannelSession>) {
        self.channel_outcomes.push_back(Ok(ScriptedChannelOutcome::Custom { welcome: Box::new(welcome), session }));
    }

    /// Queues a connection failure before TLS completes.
    pub fn push_channel_error(&mut self, err: TransportError) {
        self.channel_outcomes.push_back(Err(err));
    }

    /// Queues a handshake failure after TLS completes.
    pub fn push_handshake_error(&mut self, err: TransportError) {
        self.channel_outcomes.push_back(Ok(ScriptedChannelOutcome::Fail(err)));
    }

    /// Queues a session setup failure after the handshake.
    pub fn push_setup_error(&mut self, welcome: Welcome, err: TransportError) {
        self.channel_outcomes.push_back(Ok(ScriptedChannelOutcome::SetupFailed(Box::new(welcome), err)));
    }
}

impl ChannelTransport for SimulatedTransport {
    fn fetch_release(&mut self, order: FetchOrder) {
        if self.stalls {
            self.stalled.push(order);
            return;
        }
        if let Some(retry_after_s) = self.busy.pop_front() {
            order.carry_out(|sha256, _, _, _| {
                self.fetched.push(*sha256);
                Err(TransportError::RateLimited { retry_after_s })
            });
            return;
        }
        let served = if self.releases.len() > 1 { self.releases.pop_front() } else { self.releases.front().cloned() };
        order.carry_out(|sha256, _, file, _| {
            self.fetched.push(*sha256);
            let bytes = served.flatten().ok_or(TransportError::TcpFailed(std::io::ErrorKind::ConnectionReset))?;
            file.write_all(&bytes).map_err(|error| TransportError::SinkIo(error.kind()))?;
            Ok(bytes.len() as u64)
        });
    }

    fn set_on_probation(&mut self, on_probation: bool) {
        self.on_probation = on_probation;
    }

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
        agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, TransportError> {
        self.open_channel_with_progress(signing_key, device_id, agent_version, mono_clock, time_estimator)
            .map_err(|(_, error)| error)
    }

    fn open_channel_with_progress(
        &mut self,
        signing_key: &SigningKey,
        device_id: &Id,
        _agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, (ChannelStep, TransportError)> {
        self.channel_attempts.push((device_id.clone(), signing_key.public_key().to_bytes()));
        let tls = self.channel_outcomes.pop_front().unwrap_or(Err(TransportError::DnsFailed));
        let mut accept = |welcome: &Welcome| {
            time_estimator
                .on_welcome(welcome.server_time_ms, mono_clock.now_ms(), mono_clock.counts_sleep())
                .map_err(TransportError::InvalidServerTime)
        };
        channel_attempt(
            tls,
            |outcome| match outcome {
                ScriptedChannelOutcome::Fail(err) => Err(err),
                ScriptedChannelOutcome::SetupFailed(welcome, err) => {
                    accept(&welcome)?;
                    Ok((welcome, Err(err)))
                }
                ScriptedChannelOutcome::Custom { welcome, session } => {
                    accept(&welcome)?;
                    Ok((welcome, Ok(session)))
                }
                ScriptedChannelOutcome::Open { welcome, events, transcript, open } => {
                    accept(&welcome)?;
                    let session = SimulatedSession::with_open_flag(events, Arc::clone(&self.clock), transcript, open);
                    Ok((welcome, Ok(Box::new(session) as Box<dyn ChannelSession>)))
                }
            },
            |(welcome, session)| {
                let effective_limits = welcome.limits.effective();
                Ok(OpenedChannel { session: session?, welcome: *welcome, effective_limits })
            },
        )
    }
}
