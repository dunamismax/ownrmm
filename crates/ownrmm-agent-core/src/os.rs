//! Operating-system abstraction traits and portable filesystem storage (`D-9`, `TM-1`, `TM-16`, `TM-19`,
//! `TM-40`, `PR-8`, `PR-60`, `PR-65`, `PR-67`, `PR-109`, `PR-133`, `PR-144`).
//!
//! Every operating-system interaction in `ownrmm-agent-core` crosses these traits. Platform-specific
//! backends live exclusively in `ownrmm-agent/src/os/`, while [`crate::sim::SimulatedDriver`] implements
//! every trait in memory so the entire agent loop and fault-injection suite run on any host without
//! privilege.

pub use ownrmm_policy::windows::LocalClock;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ownrmm_proto::channel::{Capability, Disk, OsInfo, PolicyRefusal, Timezone, UpdateStatus};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::event_log::{EventLogRuleObservation, EventLogWatchSpec};
use ownrmm_proto::intent::TrustAnchor;
use ownrmm_proto::inventory::{InventorySection, InventorySectionData, ObservationStatus};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::policy_report::PolicyReportRejectReason;
use ownrmm_proto::remote_access::{ObservedProcesses, ObservedRustDeskState};
use ownrmm_proto::uninstall::{
    UninstallAckStatus, UninstallActorReport, UninstallMechanism, UninstallRejectReason, UninstallSource,
};

use ownrmm_proto::update::Phase;

use crate::clock::{MonotonicClock, RandomSource, ServerTimeEstimator, WallClock};
use crate::defender::{DefenderObservationSnapshot, RawDefenderPreferences, RawDefenderStatus};
use crate::notice::NoticeBackend;
use crate::patch::PatchBackend;
use crate::policy_engine::PolicyMachine;
use crate::retry::{ConnectionEnding, DeferralReason, MeteredState};
use crate::store::{SpooledOutputChunk, VerifiedPolicy};
use crate::tls::TlsFailureCause;
use crate::trust::{LocalTrustOutcome, LocalTrustRequest, TrustText};
use crate::uninstall::{LocalUninstallAction, LocalUninstallRequest, UninstallReportOutcome};
use crate::update::{NewRecordOutcome, NewRecordRequest, UpdateBackend};
use ownrmm_policy::ObservedAsrRuleMode;
use ownrmm_proto::policy::{AsrRuleMode, CloudBlockLevel, ExclusionKind, ProtectionMode, SampleSubmission, Toggle};

/// One collection's PR-53 anchor. Only the originating session can refresh it.
#[derive(Debug, Clone)]
pub struct InventoryClock(Arc<Mutex<ServerTimeEstimator>>);

impl InventoryClock {
    pub(crate) fn new(anchor: ServerTimeEstimator) -> Self {
        Self(Arc::new(Mutex::new(anchor)))
    }

    pub(crate) fn update(&self, anchor: ServerTimeEstimator) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = anchor;
        }
    }

    /// Capture both clocks at the end of the probe (IN-10), before the next probe or channel wait.
    pub fn finish(&self, mono: &dyn MonotonicClock, wall: &dyn WallClock) -> InventoryTime {
        let server_ms = self.0.lock().ok().and_then(|anchor| anchor.estimate_ms(mono.now_ms()));
        InventoryTime { server_ms, wall_ms: wall.unix_ms() }
    }
}

/// Completion time of a single inventory probe, including the joint hardware and OS probe.
#[derive(Clone, Copy, Debug)]
pub struct InventoryTime {
    pub(crate) server_ms: Option<u64>,
    pub(crate) wall_ms: u64,
}

/// An inventory section with its own source time. The agent decides which clock is usable.
pub struct InventoryReading {
    /// Result from the requested probe.
    pub data: InventorySectionData,
    /// Time when the probe finished.
    pub time: InventoryTime,
}

impl fmt::Debug for InventoryReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryReading")
            .field("section", &self.data.section())
            .field("time", &self.time)
            .finish_non_exhaustive()
    }
}

/// Typed error returned by [`Storage`] and [`KeyCustody`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    /// Target file or directory does not exist.
    NotFound,
    /// Storage device or quota is full (`ENOSPC` / `ERROR_DISK_FULL`).
    NoSpace,
    /// Write terminated before all bytes were written.
    ShortWrite {
        /// Total bytes expected to be written.
        expected: usize,
        /// Bytes actually accepted before failure or EOF.
        written: usize,
    },
    /// Atomic replace failed or was interrupted before completing.
    InterruptedReplace,
    /// File or directory durability sync failed.
    SyncFailed,
    /// Access denied by the operating system.
    PermissionDenied,
    /// Relative logical path violated safety rules (traversal, absolute path, invalid characters).
    InvalidPath,
    /// File size exceeded the caller's bounded read limit.
    TooLarge,
    /// Other underlying I/O error.
    Io(io::ErrorKind),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NotFound => f.write_str("storage entry not found"),
            Self::NoSpace => f.write_str("storage is full"),
            Self::ShortWrite { expected, written } => {
                write!(f, "short write: wrote {written} of {expected} bytes")
            }
            Self::InterruptedReplace => f.write_str("atomic file replace was interrupted"),
            Self::SyncFailed => f.write_str("durable sync failed"),
            Self::PermissionDenied => f.write_str("storage permission denied"),
            Self::InvalidPath => f.write_str("invalid relative storage path"),
            Self::TooLarge => f.write_str("storage entry exceeded maximum read size"),
            Self::Io(kind) => write!(f, "storage I/O error ({kind:?})"),
        }
    }
}

impl std::error::Error for StorageError {}

fn map_std_io_error(err: &io::Error) -> StorageError {
    match err.kind() {
        io::ErrorKind::NotFound => StorageError::NotFound,
        io::ErrorKind::PermissionDenied => StorageError::PermissionDenied,
        io::ErrorKind::StorageFull => StorageError::NoSpace,
        kind => StorageError::Io(kind),
    }
}

/// Validates a relative logical path inside the agent's protected state directory.
///
/// Refuses empty paths, absolute paths, traversal segments (`.` or `..`), backslashes, drive-letter colons,
/// NUL bytes, whitespace/control characters, or segments longer than 128 bytes.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] if `path` violates any safety check.
pub fn validate_relative_path(path: &str) -> Result<Vec<&str>, StorageError> {
    if path.is_empty() || path.len() > 512 {
        return Err(StorageError::InvalidPath);
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > 8 {
        return Err(StorageError::InvalidPath);
    }
    for &seg in &segments {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > 128 {
            return Err(StorageError::InvalidPath);
        }
        if !seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
            return Err(StorageError::InvalidPath);
        }
    }
    Ok(segments)
}

/// Validates a relative directory path (allowing `""` for the storage root).
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] if `dir` is non-empty and invalid.
pub fn validate_relative_dir(dir: &str) -> Result<Vec<&str>, StorageError> {
    if dir.is_empty() {
        return Ok(Vec::new());
    }
    validate_relative_path(dir)
}

/// Open handle to a temporary file being written before an atomic replace (`TM-40`).
///
/// Keeping chunked writes and explicit durability syncs as separate methods allows tests to inject short
/// writes, full-disk failures, and power cuts at every boundary of an atomic cache write.
pub trait TempWriteHandle: fmt::Debug + Send {
    /// Writes some or all of `data` to the temporary file and returns how many bytes were written.
    ///
    /// Returning `Ok(0)` for a non-empty `data` slice signals a short write.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on full disk, short write, or I/O failure.
    fn write_chunk(&mut self, data: &[u8]) -> Result<usize, StorageError>;

    /// Flushes data and metadata of the temporary file to durable media before [`Storage::replace_file`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if syncing fails.
    fn sync_data(&mut self) -> Result<(), StorageError>;
}

/// Protected local storage abstraction for the agent's cache, spool, and metadata (`TM-39`, `TM-40`).
///
/// All paths are relative logical paths within the agent's protected state directory.
pub trait Storage: fmt::Debug + Send + Sync {
    /// Ensures relative directory `dir` (`""` for root) exists.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid path, full disk, or I/O failure.
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError>;

    /// Reads the entire file at `path` if its length is at most `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`], [`StorageError::TooLarge`], or another [`StorageError`].
    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError>;

    /// Creates a new temporary file at `temp_path` for an atomic write sequence.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid path, full disk, or I/O failure.
    fn create_temp(&self, temp_path: &str) -> Result<Box<dyn TempWriteHandle>, StorageError>;

    /// Atomically replaces `target_path` with the already-synced file at `temp_path`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InterruptedReplace`] or another [`StorageError`] if the replace fails.
    fn replace_file(&self, temp_path: &str, target_path: &str) -> Result<(), StorageError>;

    /// Syncs directory `dir` (`""` for root) so a preceding replace or removal is durable.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::SyncFailed`] or another [`StorageError`] on failure.
    fn sync_dir(&self, dir: &str) -> Result<(), StorageError>;

    /// Removes the file at `path`. Returns `Ok(())` if the file was removed or [`StorageError::NotFound`]
    /// if it did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if removal fails.
    fn remove_file(&self, path: &str) -> Result<(), StorageError>;

    /// Removes the relative directory `dir` and any files inside it (`PR-144` job directory cleanup).
    ///
    /// Refuses the storage root (`""`) with [`StorageError::InvalidPath`]. Returns [`StorageError::NotFound`]
    /// if the directory does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid path, missing directory, or I/O failure.
    fn remove_dir(&self, dir: &str) -> Result<(), StorageError>;

    /// Lists direct file entry names (not nested paths) inside relative directory `dir` (`""` for root).
    ///
    /// Returns an empty list if the directory does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid path or I/O failure.
    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError>;
}

/// Portable [`std::fs`]-backed implementation of [`Storage`] rooted at a single directory.
///
/// Platform backends in `ownrmm-agent/src/os/` (`P1.6c`) verify ACLs/permissions and handle OS-specific
/// directory flushing; `FsStorage` provides a portable, zero-`cfg`, zero-privilege implementation for
/// local development and filesystem persistence tests.
#[derive(Debug, Clone)]
pub struct FsStorage {
    root: PathBuf,
}

impl FsStorage {
    /// Creates a storage rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Root directory of this storage.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve_path(&self, path: &str) -> Result<PathBuf, StorageError> {
        let segments = validate_relative_path(path)?;
        let mut full = self.root.clone();
        for seg in segments {
            full.push(seg);
        }
        Ok(full)
    }

    fn resolve_dir(&self, dir: &str) -> Result<PathBuf, StorageError> {
        let segments = validate_relative_dir(dir)?;
        let mut full = self.root.clone();
        for seg in segments {
            full.push(seg);
        }
        Ok(full)
    }
}

#[derive(Debug)]
struct FsTempHandle {
    file: File,
}

impl TempWriteHandle for FsTempHandle {
    fn write_chunk(&mut self, data: &[u8]) -> Result<usize, StorageError> {
        loop {
            match self.file.write(data) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(map_std_io_error(&err)),
            }
        }
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        self.file.sync_all().map_err(|e| match map_std_io_error(&e) {
            StorageError::NoSpace => StorageError::NoSpace,
            _ => StorageError::SyncFailed,
        })
    }
}

impl Storage for FsStorage {
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError> {
        let full = self.resolve_dir(dir)?;
        fs::create_dir_all(&full).map_err(|e| map_std_io_error(&e))
    }

    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        let full = self.resolve_path(path)?;
        let file = File::open(&full).map_err(|e| map_std_io_error(&e))?;
        let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX).saturating_add(1);
        let mut out = Vec::new();
        file.take(limit).read_to_end(&mut out).map_err(|e| map_std_io_error(&e))?;
        if out.len() > max_bytes {
            return Err(StorageError::TooLarge);
        }
        Ok(out)
    }

    fn create_temp(&self, temp_path: &str) -> Result<Box<dyn TempWriteHandle>, StorageError> {
        let full = self.resolve_path(temp_path)?;
        let file = OpenOptions::new().write(true).create_new(true).open(&full).map_err(|e| map_std_io_error(&e))?;
        Ok(Box::new(FsTempHandle { file }))
    }

    fn replace_file(&self, temp_path: &str, target_path: &str) -> Result<(), StorageError> {
        let src = self.resolve_path(temp_path)?;
        let dst = self.resolve_path(target_path)?;
        fs::rename(&src, &dst).map_err(|e| match map_std_io_error(&e) {
            StorageError::NoSpace => StorageError::NoSpace,
            StorageError::PermissionDenied => StorageError::PermissionDenied,
            _ => StorageError::InterruptedReplace,
        })
    }

    fn sync_dir(&self, dir: &str) -> Result<(), StorageError> {
        let full = self.resolve_dir(dir)?;
        match File::open(&full) {
            Ok(dir_file) => match dir_file.sync_all() {
                Ok(()) => Ok(()),
                // Some platforms disallow fsync on directory handles via std::fs; OS backends override this.
                Err(err) if matches!(err.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput) => {
                    Ok(())
                }
                Err(_) => Err(StorageError::SyncFailed),
            },
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(()),
            Err(err) => Err(map_std_io_error(&err)),
        }
    }

    fn remove_file(&self, path: &str) -> Result<(), StorageError> {
        let full = self.resolve_path(path)?;
        fs::remove_file(&full).map_err(|e| map_std_io_error(&e))
    }

    fn remove_dir(&self, dir: &str) -> Result<(), StorageError> {
        // `resolve_path` refuses empty `""` so the storage root can never be removed.
        let full = self.resolve_path(dir)?;
        fs::remove_dir_all(&full).map_err(|e| map_std_io_error(&e))
    }

    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError> {
        let full = self.resolve_dir(dir)?;
        let entries = match fs::read_dir(&full) {
            Ok(iter) => iter,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(map_std_io_error(&err)),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| map_std_io_error(&e))?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }
}

/// Which Ed25519 device key slot is being accessed (`PR-29`, `PR-41`, `PR-133`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySlot {
    /// Enrolled active device identity key.
    Active,
    /// In-flight pending enrollment key (`PR-133`), promoted to `Active` only after `device_id` is stored.
    Pending,
}

/// Protected custody for the device's Ed25519 private key seeds (`D-11`, `TM-1`, `PR-29`, `PR-133`).
///
/// On Windows (`P1.6c`) this wraps DPAPI under `SYSTEM`; in tests and developer runs it lives in
/// [`crate::sim::SimulatedKeyCustody`]. Implementations must never log or expose key material in `Debug`.
pub trait KeyCustody: fmt::Debug + Send + Sync {
    /// Loads the 32-byte Ed25519 seed from `slot`, or `Ok(None)` if no key is stored there.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if reading or unprotecting the key fails.
    fn load_seed(&self, slot: KeySlot) -> Result<Option<[u8; 32]>, StorageError>;

    /// Durably stores a 32-byte Ed25519 seed in `slot`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if protecting or persisting the key fails.
    fn store_seed(&self, slot: KeySlot, seed: &[u8; 32]) -> Result<(), StorageError>;

    /// Permanently erases the key seed in `slot` (no-op if absent).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if erasure fails.
    fn erase_seed(&self, slot: KeySlot) -> Result<(), StorageError>;
}

/// Protected custody for the agent's cached compiled policy (`DF-55`, `PR-94`, `PR-108`, `TM-19`, `TM-39`).
///
/// On Windows, implemented alongside [`KeyCustody`] using Win32 DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`, distinct
/// domain-separation entropy, never `LOCAL_MACHINE`) inside a `SYSTEM`-only protected DACL directory. On Unix
/// and in simulated tests, persists atomically with private permissions (`0600` on Unix).
pub trait PolicyCacheCustody: fmt::Debug + Send + Sync {
    /// Loads and unprotects the sealed policy cache record bytes, or `Ok(None)` if no cache exists.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if decryption, custody/ACL checks, size bounds, or I/O fail.
    fn load_policy_record(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, StorageError>;

    /// Atomically protects and persists the sealed policy cache record bytes.
    ///
    /// On any error, any previously stored valid policy record MUST remain intact (`PR-94`, `TM-19`, `TM-40`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if protection or atomic persistence fails.
    fn store_policy_record(&self, record: &[u8], rng: &dyn RandomSource) -> Result<(), StorageError>;

    /// Permanently removes the stored policy cache record (no-op if absent).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if erasure fails.
    fn erase_policy_record(&self) -> Result<(), StorageError>;
}

/// Live machine telemetry reported in `heartbeat` frames (`PR-60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTelemetry {
    /// Seconds since the machine booted.
    pub uptime_s: u64,
    /// Processor usage since the last heartbeat, `0..=1000` (per mille).
    pub cpu_permille: u16,
    /// Total physical memory in KiB.
    pub mem_total_kib: u64,
    /// Used physical memory in KiB.
    pub mem_used_kib: u64,
    /// Mounted disks (at most 16).
    pub disks: Vec<Disk>,
    /// Whether the operating system reports a pending reboot.
    pub pending_reboot: bool,
}

/// Result of running one local enforcement pass of a verified policy (`PR-94`, `PR-96`, `PR-108`, `TM-19`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforcementReport {
    /// Hash of the verified policy that was enforced.
    pub policy_sha256: Sha256Hex,
    /// Monotonic timestamp (ms) when the pass ran.
    pub enforced_at_mono_ms: u64,
    /// Settings applied or verified compliant.
    pub applied_count: u32,
    /// Settings marked not applicable on this machine (`D-9`, `PR-96`).
    pub not_applicable_count: u32,
    /// Drifted settings repaired during this pass (`D-17`).
    pub drift_repaired_count: u32,
}

/// Specification for launching a contained child process (`PR-72`, `PR-135`, `PR-138`, `PR-141`, `PR-144`).
///
/// `Debug` omits all script bodies, arguments, environment values, and stdin bytes (`PR-144`).
#[derive(Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    /// Job identifier that owns this child process.
    pub job_id: Id,
    /// Interpreter to invoke from its fixed absolute path (`PR-138`).
    pub interpreter: Interpreter,
    /// Relative path to the script file inside the agent's protected job directory (`PR-72`). It names the directory: the
    /// text that runs is [`Self::body`].
    pub script_rel_path: String,
    /// The script's text, as it was judged (`SI-65`). The file that the interpreter reads is written from it.
    pub body: String,
    /// Positional arguments (empty for `powershell`/`cmd` on Windows, `PR-135`).
    pub args: Vec<String>,
    /// Environment variables to overlay onto the backend's fixed base environment (`PR-138`, `PR-150`).
    pub env: BTreeMap<String, String>,
    /// Optional standard input bytes.
    pub stdin: Option<Vec<u8>>,
    /// Maximum execution time in seconds (`PR-70`, `PR-146`).
    pub timeout_s: u32,
    /// Maximum bytes of combined stdout/stderr kept (`PR-85`).
    pub output_cap_bytes: u64,
}

impl fmt::Debug for ProcessSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessSpec")
            .field("job_id", &self.job_id)
            .field("interpreter", &self.interpreter)
            .field("script_rel_path", &self.script_rel_path)
            .field("body_bytes", &self.body.len())
            .field("args_count", &self.args.len())
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field("timeout_s", &self.timeout_s)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .finish()
    }
}

/// Opaque handle to a running contained child process tree (`TM-16`, `PR-141`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessHandle(pub u64);

/// Terminal status of a contained child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessExit {
    /// Process exited normally with an operating-system exit code.
    Exited(i64),
    /// Process tree was terminated because it exceeded `timeout_s`.
    TimedOut,
    /// Process tree was terminated on explicit cancellation or revocation.
    Killed,
}

/// Failure starting or managing a contained child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessError {
    /// Interpreter is not present or its path is not safely owned (`PR-138`).
    InterpreterUnavailable,
    /// Parameter or script file could not be read (`PR-144`).
    MissingInputFile,
    /// Operating system failed to spawn the contained process.
    SpawnFailed,
    /// Process handle is unknown or already reaped.
    UnknownHandle,
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InterpreterUnavailable => "interpreter is unavailable or untrusted",
            Self::MissingInputFile => "job script or parameter file is missing",
            Self::SpawnFailed => "failed to start contained child process",
            Self::UnknownHandle => "unknown process handle",
        })
    }
}

impl std::error::Error for ProcessError {}

/// Trait for launching and containing child process trees (`TM-15`, `TM-16`, `PR-138`, `PR-141`).
///
/// Every process tree created through this trait must terminate automatically if the agent stops (`PR-141`).
pub trait ProcessRunner: fmt::Debug + Send + Sync {
    /// Starts a contained child process tree for `spec`.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError`] if the interpreter is unavailable or process creation fails.
    fn spawn(&mut self, spec: ProcessSpec) -> Result<ProcessHandle, ProcessError>;

    /// Non-blocking drain of any stdout/stderr chunks captured since the last poll (`PR-85`, `PR-86`).
    ///
    /// Callers drain output before [`Self::try_wait`] so output written right before exit is never lost.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::UnknownHandle`] if `handle` is unknown.
    fn drain_output(&mut self, handle: ProcessHandle) -> Result<Vec<SpooledOutputChunk>, ProcessError>;

    /// Non-blocking drain of excess output bytes read and discarded past `output_cap_bytes` (`PR-85`).
    ///
    /// Allows OS backends to bound live pipe-reader memory to `output_cap_bytes` while still reporting exact
    /// total bytes produced in `JobResult.output_bytes` (`PR-79`). Default returns `0`.
    fn drain_discarded_bytes(&mut self, _handle: ProcessHandle) -> u64 {
        0
    }

    /// Non-blocking check for whether `handle` has finished.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::UnknownHandle`] if `handle` is unknown.
    fn try_wait(&mut self, handle: ProcessHandle) -> Result<Option<ProcessExit>, ProcessError>;

    /// Terminates the entire process tree associated with `handle` (`TM-16`, `PR-82`, `PR-112`).
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::UnknownHandle`] if `handle` is unknown.
    fn kill_tree(&mut self, handle: ProcessHandle) -> Result<(), ProcessError>;

    /// Terminates every running child process tree (called on `4403` revocation or shutdown, `PR-112`, `PR-141`).
    fn kill_all(&mut self);
}

/// Fixed-vocabulary, secret-free diagnostic events recorded by the agent (`PR-8`, `PR-109`, `PR-133`, `R-7`).
///
/// No enrollment token, private key, script body, argument, environment value, or stdin ever appears here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    /// Store loaded at startup with diagnostics.
    StoreLoaded {
        /// Whether a verified cached policy was loaded.
        has_policy: bool,
        /// Number of unacknowledged results loaded from the spool.
        spooled_results: usize,
        /// Number of entries loaded from the durable job journal.
        journal_entries: usize,
        /// Number of stale temporary files cleaned up from interrupted writes.
        stale_temps_removed: usize,
        /// Whether the policy cache failed integrity or validation on open.
        policy_corrupt: bool,
        /// Whether the result spool failed integrity or validation on open.
        spool_corrupt: bool,
        /// Whether the job journal failed integrity or validation and was reset with a new `journal_id`.
        journal_corrupt: bool,
        /// Whether the inventory sync cache failed integrity or validation and was reset (`P1.6f`).
        inventory_corrupt: bool,
    },
    /// Startup journal recovery transitioned interrupted jobs and cleaned orphaned job files (`PR-78`, `PR-144`).
    JournalRecovered {
        /// Number of previously `running` jobs marked `interrupted`.
        interrupted_jobs: usize,
        /// Number of orphaned job files or directories cleaned up.
        cleaned_orphans: usize,
    },
    /// Storage write or durability operation failed; previous verified state was preserved.
    StoreFailure {
        /// Fixed logical area (`"policy"`, `"spool"`, `"identity"`, `"journal"`).
        area: &'static str,
        /// Typed storage error.
        error: StorageError,
    },
    /// Enrollment completed and `device_id` was stored atomically (`PR-40`, `PR-133`).
    Enrolled {
        /// Assigned device identifier.
        device_id: Id,
    },
    /// Enrollment was permanently refused for the current token (`403 enrollment_refused`, `PR-40`).
    EnrollmentRefused,
    /// TLS 1.3 connection failed with its classified cause (`PR-109`, `R-7`, `TM-8`).
    TlsFailure(TlsFailureCause),
    /// Channel authenticated and received `welcome` (`PR-50`).
    ChannelAuthenticated {
        /// Server session identifier.
        session_id: Id,
        /// Heartbeat interval in seconds.
        heartbeat_interval_s: u32,
    },
    /// Channel attempt or session ended and backoff was scheduled (`PR-104` to `PR-107`).
    ChannelEnded {
        /// How the attempt or session ended.
        ending: ConnectionEnding,
        /// Scheduled backoff delay in milliseconds.
        wait_ms: u64,
    },
    /// Server reported a backward clock jump exceeding `PR-146` tolerance; reconnecting to resync.
    ClockBackwardJump {
        /// Lag behind the agent's estimate in milliseconds.
        delta_ms: u64,
    },
    /// Machine resumed on a platform whose monotonic clock does not count sleep (`PR-53`, `PR-146`).
    UncertainResume,
    /// Server sent `4403` revoked (`PR-112`); keeping last verified policy and retrying hourly.
    DeviceRevoked,
    /// Previously revoked device was welcomed again (`PR-112`) and returned to normal service.
    RevocationCleared,
    /// Verified policy was stored atomically (`PR-94`).
    PolicyAccepted {
        /// Policy SHA-256.
        sha256: Sha256Hex,
        /// Policy version counter.
        version: u64,
    },
    /// Policy update was refused (`PR-93`, `TM-19`); previous verified policy kept intact.
    PolicyRefused {
        /// Rejected policy SHA-256.
        sha256: Sha256Hex,
        /// Protocol refusal reason.
        reason: PolicyRefusal,
    },
    /// Local policy enforcement cycle ran (`PR-94`, `PR-108`).
    PolicyEnforced {
        /// Enforced policy SHA-256.
        sha256: Sha256Hex,
        /// Whether the agent was connected when enforcing.
        online: bool,
    },
    /// Result spool is full; new work was rejected without discarding unacknowledged results.
    SpoolFull {
        /// Current spooled entry count.
        entries: usize,
        /// Current spooled byte total.
        bytes: usize,
    },
    /// Activity was deferred by policy (e.g., metered network, `Q-47`).
    ActivityDeferred(DeferralReason),
    /// Server sent an `error` frame (`PR-116`, `PR-117`); never answered with another `error`.
    ServerError {
        /// Fixed/bounded error code string.
        code: String,
        /// Sequence number referenced by `re`, if present.
        re: Option<u64>,
    },
    /// The PC is in signed-script mode and cannot read what it trusts (`SI-9`). It runs nothing.
    TrustUnreadable,
    /// What the PC trusts has changed, and is on the disk (`SI-57`).
    TrustChanged {
        /// `joined`, `new_record`, `left`, `root_replaced`, `key_list` or `withdrawal`.
        what: &'static str,
    },
    /// The PC refused what the server sent about its trust (`PR-201`). Names no value.
    TrustRefused {
        /// The frame.
        what: &'static str,
        /// The reason's name.
        reason: &'static str,
    },
    /// Signed-script mode refused something that nobody signed (`SI-61`, `SI-62`).
    UnsignedRefused {
        /// `script`, `waiting_scripts` or `uninstall`.
        what: &'static str,
    },
    /// Deliberate local administrator reset discarded device identity, keys, and prior state (`Q-55`, `PR-133`).
    IdentityReset,
    /// An inventory section was acknowledged by the server (`IN-9`, `P1.6f`; secret-free per `IN-13`).
    InventoryDelivered {
        /// Which inventory section was acknowledged.
        section: InventorySection,
        /// Acknowledged generation counter.
        generation: u64,
        /// `true` when the server answered `unchanged`; `false` when it answered `accepted`.
        unchanged: bool,
    },
    /// Cached policy failed integrity or verification on load and was discarded without applying (`DF-55`,
    /// `PR-108`, `TM-52`).
    PolicyCacheCorrupt,
    /// The thread of a policy cycle ended without an answer (`RT-51`). It is tried again in its time.
    PolicyCheckLost,
    /// A terminal was opened, refused or ended (`RT-40`: never what was typed or printed).
    Terminal {
        /// The terminal, as the server names it.
        terminal_id: Id,
        /// `opened`, `refused`, or why it ended.
        state: &'static str,
    },
    /// A `policy.report` frame was acknowledged by the server (`PR-174`).
    PolicyReportDelivered {
        /// Policy family name.
        family: String,
        /// Acknowledged report sequence number.
        sequence: u64,
        /// `true` when the server answered `duplicate`; `false` when `accepted`.
        duplicate: bool,
    },
    /// The server reported a queued `policy.report` as `stale` (`PR-174` item 5); sequence advanced.
    PolicyReportStale {
        /// Policy family name.
        family: String,
        /// Server's latest accepted sequence.
        accepted_sequence: u64,
    },
    /// The server rejected a `policy.report` (`PR-174` item 6).
    PolicyReportRejected {
        /// Policy family name.
        family: String,
        /// Rejected report sequence number.
        sequence: u64,
        /// Structured rejection reason.
        reason: PolicyReportRejectReason,
    },
    /// A scan for updates ended (`WU-20`). Names no update.
    PatchScanFinished {
        /// Why it started (`WU-18`).
        trigger: &'static str,
        /// How it ended.
        result: &'static str,
        /// What kind of source was asked (`WU-13`).
        source: &'static str,
        /// The error or the warning, as Windows gave it.
        hresult: Option<u32>,
    },
    /// A download or an install was started (`WU-38`). Names no update.
    PatchWorkStarted {
        /// `download` or `install`.
        operation: &'static str,
        /// How many updates.
        updates: u32,
    },
    /// A download or an install ended (`WU-33`). Names no update.
    PatchWorkFinished {
        /// `download` or `install`.
        operation: &'static str,
        /// The result code of all of it.
        code: Option<i32>,
        /// The first error, as Windows gave it.
        hresult: Option<u32>,
    },
    /// A scan neither ended nor stopped when it was cancelled (`WU-28`).
    PatchScanStuck,
    /// Windows was asked to restart the machine by policy (`WU-82`): `accepted`, or `refused` with its error.
    Restart {
        /// What came of it.
        result: &'static str,
        /// The error, as Windows gave it.
        error: Option<u32>,
    },
    /// How the notices before a restart stand (`WU-133`). Names nobody, and nothing that a user's process sent.
    Notice {
        /// The state's name.
        state: &'static str,
        /// How many people are signed in.
        people: usize,
        /// How many of them see the notice.
        shown: usize,
        /// How many agreed to a restart now.
        agreed: usize,
        /// The snoozes used so far.
        snoozes_used: u32,
        /// Why somebody has no notice (`WU-90`).
        fault: Option<&'static str>,
    },
    /// What was said to the server about an update of the agent (`PR-102`). The reason is from a fixed list.
    Update(UpdateStatus),
    /// The candidate of an update cannot read this file of the state folder (`UP-9`).
    CandidateCannotRead {
        /// One of the names in `update::FILES`.
        file: &'static str,
    },
    /// The update record is there and cannot be read. Every update is refused (`UP-3`).
    UpdateRecordUnreadable,
    /// The server confirmed a `patch.report` (`PR-193`).
    PatchReportDelivered {
        /// The report's sequence.
        sequence: u64,
        /// Whether the server had it already.
        duplicate: bool,
    },
    /// The server refused a `patch.report` (`PR-193`).
    PatchReportRejected {
        /// The reason's name.
        reason: &'static str,
    },
    /// An `agent.uninstall_report` frame was transmitted to the server (`PR-184`, secret-free).
    UninstallReportSent {
        /// Unique identifier for this uninstall attempt.
        report_id: Id,
        /// Whether removal was initiated locally or by a remote operator.
        source: UninstallSource,
        /// Uninstaller mechanism that initiated removal.
        mechanism: UninstallMechanism,
    },
    /// A durable `agent.uninstall_ack` receipt confirmed agent removal (`PR-185`).
    UninstallReceiptReceived {
        /// Confirmed report identifier.
        report_id: Id,
        /// Server receipt outcome (`accepted`, `duplicate`, or `already_removed`).
        status: UninstallAckStatus,
        /// Server confirmation timestamp in Unix milliseconds.
        confirmed_at_ms: u64,
    },
    /// The server explicitly rejected an `agent.uninstall_report` (`PR-185`).
    UninstallReportRejected {
        /// Rejected report identifier.
        report_id: Id,
        /// Structured rejection reason (`archived_tenant` or `unknown_request`).
        reason: UninstallRejectReason,
    },
    /// No matching `agent.uninstall_ack` arrived before disconnect or bounded timeout (`PR-185.7`).
    UninstallReceiptMissing {
        /// Attempted report identifier.
        report_id: Id,
        /// Whether removal was initiated locally or remotely.
        source: UninstallSource,
    },
    /// Connected server did not announce `uninstall.v1`; skipped sending `agent.uninstall_report` (`PR-182.4`, `PR-149`).
    UninstallSkippedUnsupported,
    /// Detached local agent removal was initiated after confirmed remote `agent.uninstall` (`PR-183`, `PR-185`).
    RemoteUninstallInitiated {
        /// Server remote uninstall request identifier.
        request_id: Id,
        /// Confirmed report identifier.
        report_id: Id,
    },
    /// Detached local agent removal could not be started after confirmed remote `agent.uninstall` (`PR-183`).
    RemoteUninstallFailed {
        /// Server remote uninstall request identifier.
        request_id: Id,
        /// Confirmed report identifier.
        report_id: Id,
    },
}

/// Sink for secret-free structured agent diagnostics.
pub trait EventLog: fmt::Debug + Send + Sync {
    /// Records one diagnostic event.
    fn record(&self, event: LogEvent);
}

/// The local clock of a system that has none to ask.
#[derive(Debug)]
struct NoLocalClock;

impl LocalClock for NoLocalClock {
    fn offset_minutes(&self, _utc_ms: u64) -> Option<i32> {
        None
    }
}

/// Complete operating-system interface required by [`crate::agent::AgentLoop`].
///
/// Every call into the host operating system — clocks, randomness, protected storage, key custody,
/// host facts, telemetry, policy enforcement, process containment, metered state, power/resume events,
/// sleep, and shutdown — goes through this trait.
pub trait AgentDriver: fmt::Debug {
    /// Protected local storage for the offline cache and result spool.
    fn storage(&self) -> &dyn Storage;

    /// Protected custody for the device's Ed25519 private key seeds.
    fn keys(&self) -> &dyn KeyCustody;

    /// Optional OS-protected custody for the cached compiled policy (`DF-55`, `PR-108`, `TM-19`).
    ///
    /// When `None`, [`crate::agent::AgentLoop`] falls back to atomic `Storage` writes at `policy.cache`.
    /// On Windows, `WindowsAgentDriver` returns its `SYSTEM`-only DPAPI custody (`keys\policy.cache.dpapi`).
    fn policy_cache(&self) -> Option<&dyn PolicyCacheCustody> {
        None
    }

    /// Monotonic clock for server-time estimation and timers (`PR-53`).
    fn mono_clock(&self) -> &dyn MonotonicClock;

    /// Returns a cloned handle to the monotonic clock so `DF-50`'s half-drift-interval cycle cutoff can read
    /// monotonic time while [`Self::defender_backend`] is mutably borrowed.
    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        None
    }

    /// Wall clock for TLS certificate validity and diagnostic timestamps only.
    fn wall_clock(&self) -> &dyn WallClock;

    /// Cryptographic random source for keys, nonces, masking, and jittered backoff.
    fn rng(&self) -> &dyn RandomSource;

    /// Secret-free diagnostic event log.
    fn log(&self) -> &dyn EventLog;

    /// Contained child-process runner (`TM-16`, `PR-141`).
    fn processes(&mut self) -> &mut dyn ProcessRunner;

    /// Current hostname reported in enrollment and `hello` (`PR-31`, `PR-65`).
    fn hostname(&self) -> String;

    /// The machine's name if it can be read, byte for byte as [`Self::hostname`] reports it (`SI-64`). A platform that
    /// reports a stand-in when it cannot read the name answers `None` here.
    fn own_name(&self) -> Option<String> {
        Some(self.hostname())
    }

    /// What the configuration says about signed-script mode (`SI-9`). A configuration that cannot be read counts as one
    /// with a trust line: a doubt never takes a PC out of the mode.
    fn trust_text(&self) -> TrustText {
        TrustText::Absent
    }

    /// Writes [`Self::trust_text`] into the configuration, atomically, and leaves the rest of it as it is.
    ///
    /// # Errors
    ///
    /// A [`StorageError`] when it could not be written, which is also the answer of a platform that has none.
    fn set_trust_text(&self, _text: &TrustText) -> Result<(), StorageError> {
        Err(StorageError::Io(io::ErrorKind::Unsupported))
    }

    /// A request about trust that an administrator left for the service (`SI-57`). It is gone once it was taken.
    fn take_local_trust_request(&mut self) -> Option<LocalTrustRequest> {
        None
    }

    /// Leaves the answer where whoever asked looks for it.
    fn answer_local_trust_request(&mut self, _request_id: &Id, _outcome: LocalTrustOutcome) {}

    /// Same as [`Self::answer_local_trust_request`], carrying setting names weaker than a new PC's floor start
    /// when joining or starting a new record (`docs/spec/protection-floor.md`, section 4). Names only, zero values.
    fn answer_local_trust_request_with_weaker(
        &mut self,
        request_id: &Id,
        outcome: LocalTrustOutcome,
        _weaker: &[String],
    ) {
        self.answer_local_trust_request(request_id, outcome);
    }

    /// Operating-system metadata reported in `hello` (`PR-65`).
    fn os_info(&self) -> OsInfo;

    /// Target triple the agent was built for (e.g., `x86_64-pc-windows-msvc`, `PR-65`, `PR-100`).
    fn agent_target(&self) -> String;

    /// Current timezone reported in `hello` (`PR-65`).
    fn timezone(&self) -> Timezone;

    /// Machine boot timestamp (ms since Unix epoch) computed once at agent startup (`PR-65`).
    fn boot_time_ms(&self) -> u64;

    /// Capabilities reported in `hello` (`D-9`, `PR-67`).
    fn capabilities(&self) -> BTreeMap<String, Capability>;

    /// Policy families and highest major schema versions enforced by this agent (`PR-65`, `MT-61`).
    fn policy_schemas(&self) -> BTreeMap<String, u16>;

    /// Live telemetry snapshot for `heartbeat` frames (`PR-60`).
    fn telemetry(&self) -> HostTelemetry;

    /// Whether the active network connection is metered (`Q-47`).
    fn metered_state(&self) -> MeteredState;

    /// Whether `interpreter` is present and trusted on this machine (`PR-74`, `PR-138`).
    fn supports_interpreter(&self, interpreter: Interpreter) -> bool;

    /// Environment variable names reserved by this operating-system backend (`PR-150`).
    fn reserved_env_names(&self) -> &[&str];

    /// Enforces a locally verified policy (`PR-94`, `PR-96`, `PR-108`, `TM-19`).
    ///
    /// Called only with a policy that has already passed hash, JSON, device, and schema verification.
    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport;

    /// Records a policy refusal caused by the protection floor (`PF-3`).
    ///
    /// Implementations write at most 32 setting names and the total count to the operating system event log,
    /// never any setting value.
    fn log_policy_refusal(&mut self, _settings: &[String], _count: u32) {}

    /// Returns a configured enrollment token, if one is currently waiting on disk/config (`PR-133`).
    fn pending_enrollment_token(&self) -> Option<EnrollmentToken>;

    /// Erases any stored enrollment token after `device_id` is durably saved or `403` is received (`PR-133`).
    fn erase_enrollment_token(&mut self);

    /// Finishes what an installation that was cut off left to the agent. Called when the server has accepted this device.
    ///
    /// It erases an installer's one-time input that is still there (`PK-14`), but not one with a trust text that is not
    /// `in_force`: an installation may still be about to read it. And with an anchor in force, no later rollback takes the
    /// PC out of the mode any more (`PK-24`, item 2).
    fn finish_installation(&mut self, _in_force: Option<&TrustAnchor>) {}

    /// An administrator is about to change what this PC trusts. A rollback of an earlier installation that comes later
    /// must leave that alone (`PK-24`, item 2). Called before the first write.
    ///
    /// # Errors
    ///
    /// A [`StorageError`]. Then nothing may be changed.
    fn settle_trust(&self) -> Result<(), StorageError> {
        Ok(())
    }

    /// Says to whoever asks on this PC that this process enforces what `ENFORCES` names, under this anchor, or takes the
    /// word back (`SI-74`). Nobody without administrator rights may be able to say it in the agent's place.
    ///
    /// # Errors
    ///
    /// A [`StorageError`]. When the word could not be taken back, the PC must not let go of the anchor.
    fn say_enforced(&self, _in_force: Option<&TrustAnchor>) -> Result<(), StorageError> {
        Ok(())
    }

    /// Erases the token that the server refused. An installer may have written another one while that was on its way
    /// (`PK-13`): that one stays. So does one that cannot be read at this moment. It is refused once more, and goes then.
    fn erase_refused_token(&mut self, refused: &EnrollmentToken) {
        if self.pending_enrollment_token().is_some_and(|waiting| waiting.expose() == refused.expose()) {
            self.erase_enrollment_token();
        }
    }

    /// Returns `true` once when the machine has resumed from sleep or hibernate (`PR-53`, `PR-146`).
    fn take_resume_event(&mut self) -> bool;

    /// Returns `true` once when Windows Security Center notified a registered antivirus provider change
    /// (`DF-47`, `DF-50`). Defaults to `false` on platforms without WSC notifications.
    fn take_wsc_change_event(&mut self) -> bool {
        false
    }

    /// Returns `true` when the service manager or test harness has requested a clean shutdown.
    fn is_shutdown_requested(&self) -> bool;

    /// Waits for up to `duration_ms` milliseconds (returning early if shutdown or a wake event occurs).
    ///
    /// Simulated drivers advance their virtual monotonic clock without real wall-clock sleep.
    fn wait_ms(&mut self, duration_ms: u64);

    /// Begins collecting the requested endpoint inventory sections without blocking the agent loop (`P1.6f`).
    ///
    /// Returns `true` if collection started (or completed synchronously, as in [`crate::sim::SimulatedDriver`]),
    /// or `false` if a previous collection is still running.
    fn start_inventory_collection(&mut self, sections: &[InventorySection], clock: InventoryClock) -> bool;

    /// Non-blocking poll for the result of a collection started by [`Self::start_inventory_collection`].
    ///
    /// Returns `Some(sections)` once collection finishes, or `None` while still in progress.
    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>>;

    /// Performs a read-only Microsoft Defender observation (`P2.2b`, `DF-1` to `DF-63`).
    ///
    /// Implementations must never modify Tamper Protection or any Defender setting in this method (`DF-4`, `DF-13`).
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        DefenderObservationSnapshot::unavailable("defender observation not supported on this platform")
    }

    /// Optional read-write Microsoft Defender backend used by offline/online policy enforcement cycles
    /// (`P2.4b`, `DF-50` to `DF-55`, `DF-64`).
    ///
    /// Returns `None` on non-Windows platforms or drivers that do not enforce Defender locally.
    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        None
    }

    /// Evaluates bounded event-log watch rules against the local OS event log (`AL-12`, `PR-178`).
    ///
    /// Returns one [`EventLogRuleObservation`] per rule in `rules` on platforms with Windows Event Log
    /// (never reading or returning raw event message bodies per `AL-2`). Defaults to an empty vector on
    /// non-Windows platforms so non-Windows agents do not emit empty `event_log.report` frames.
    fn poll_event_log_matches(
        &self,
        _rules: &[EventLogWatchSpec],
        _local_wall_now_ms: u64,
        _scan_cap: u32,
    ) -> Vec<EventLogRuleObservation> {
        Vec::new()
    }

    /// The same, to be taken to a thread of its own (`RT-51`). Without it the log is read on the loop.
    fn detached_event_log(&self) -> Option<crate::event_log::ReadsEventLog> {
        None
    }

    /// Collects bounded running-process executable basenames (`PR-188`, `TM-34`, `IN-12`).
    ///
    /// Implementations must collect executable basenames only — never command lines, arguments, or full
    /// paths. Defaults to `ObservationStatus::NotApplicable` with an empty list on platforms without a
    /// process observer.
    fn observe_running_processes(&self) -> ObservedProcesses {
        ObservedProcesses { status: ObservationStatus::NotApplicable, executables: Vec::new() }
    }

    /// Reads local RustDesk relay configuration without executing untrusted binaries (`PR-190`, `D-19`,
    /// reused by `P4.1a`).
    ///
    /// Defaults to [`ObservedRustDeskState::unavailable`] on platforms without a RustDesk config observer.
    fn observe_rustdesk_state(&self) -> ObservedRustDeskState {
        ObservedRustDeskState::unavailable()
    }

    /// What knows where Duplicati's databases are, to be taken to a thread of its own (`BK-16`). `None` on a system
    /// where nobody looks, and then nothing is reported.
    fn backup_machine(&self) -> Option<Box<dyn crate::backup::BackupMachine>> {
        None
    }

    /// The part of this driver that a policy cycle asks, to be taken to a thread of its own (`RT-51`). Without one the cycle
    /// runs on the loop, which then waits for it.
    fn detached_machine(&self) -> Option<Box<dyn PolicyMachine + Send>> {
        None
    }

    /// The terminals of this PC (`RT-29`). `None` where there are none, and then every opening is refused.
    fn terminal_backend(&mut self) -> Option<&mut dyn crate::terminal::TerminalBackend> {
        None
    }

    /// The operating system's update interface (`P3.1b`). `None` where there is none, and then nothing is
    /// scanned and nothing reported (`WU-1`).
    fn patch_backend(&mut self) -> Option<&mut dyn PatchBackend> {
        None
    }

    /// How far the machine's local clock is from UTC, by the time zone that is set now (`WU-68`). Whoever cannot tell has no
    /// maintenance window.
    fn local_clock(&self) -> Box<dyn LocalClock> {
        Box::new(NoLocalClock)
    }

    /// What shows a notice to whoever is signed in (`WU-84`). `None` where there is nothing that can.
    fn notice_backend(&mut self) -> Option<&mut dyn NoticeBackend> {
        None
    }

    /// Asks the operating system to restart the machine now (`WU-82`). `has_people` says that somebody is signed in, whose
    /// programs may be ended because they had their notice. Only [`crate::restart`] calls it, and a shipped agent cannot
    /// (`WU-136`).
    ///
    /// # Errors
    ///
    /// The error of the operating system, or 0 if it was not asked.
    fn restart_machine(&mut self, _has_people: bool) -> Result<(), u32> {
        Err(0)
    }

    /// Whether the machine lives on its battery (`WU-151`, `WU-155`). `false` if nobody can tell.
    fn is_on_battery(&self) -> bool {
        false
    }

    /// A clock that nobody can set and that stands still while the machine sleeps (`UP-7`, `W-9`). By default the monotonic
    /// clock, which is right for a system whose clock does that.
    fn awake_ms(&self) -> u64 {
        self.mono_clock().now_ms()
    }

    /// Whether this agent can replace itself. One that cannot announces no `update.v1`, and is offered nothing (`PR-209`).
    fn can_update(&self) -> bool {
        false
    }

    /// What the agent's own update needs of the operating system. It is there exactly when [`Self::can_update`] says so.
    fn update_backend(&mut self) -> Option<&mut dyn UpdateBackend> {
        None
    }

    /// What this process is beside an update that is not over (`UP-26`). Whoever cannot tell says `Probation`.
    fn update_phase(&self) -> Phase {
        Phase::NoUpdate
    }

    /// Whether the recovery service has just said that the open update has changed (`UP-19`).
    fn take_update_wake(&mut self) -> bool {
        false
    }

    /// A request for a new update record that an administrator left for the service (`UP-3`). It is gone once it was taken.
    fn take_new_record_request(&mut self) -> Option<NewRecordRequest> {
        None
    }

    /// Leaves the answer where whoever asked looks for it.
    fn answer_new_record_request(&mut self, _request_id: &Id, _outcome: NewRecordOutcome) {}

    /// Returns the endpoint actor identity for the currently running agent process (`PR-184`).
    ///
    /// Defaults to [`UninstallActorReport::unknown`].
    fn uninstall_actor(&self) -> UninstallActorReport {
        UninstallActorReport::unknown()
    }

    /// Polls for an administrator-staged local uninstall report request (`PR-184`, `P2.6f`).
    ///
    /// Consumed once so a running `LocalSystem` service can deliver `agent.uninstall_report` using its
    /// `SYSTEM`-only DPAPI device key before stopping, without opening a competing connection (`PR-51`).
    fn take_local_uninstall_request(&mut self) -> Option<LocalUninstallRequest> {
        None
    }

    /// Notifies the OS backend of the secret-free outcome of a staged local uninstall report delivered
    /// over the live channel during service shutdown (`P2.6f`, `PR-185`).
    fn on_local_uninstall_outcome(&mut self, _outcome: &UninstallReportOutcome) {}

    /// Initiates OS-level detached removal of the agent after a confirmed remote `agent.uninstall`
    /// (`PR-183`, `PR-185`, `SI-62`, `SI-117`).
    ///
    /// Called only after `agent.uninstall_ack` (`accepted`, `duplicate`, or `already_removed`) has been
    /// received and the channel closed `1000`, consuming a linear [`crate::trust::UninstallLeave`] minted by
    /// `TrustKeeper`. Invokes only the agent's built-in removal path (`P4.6`).
    fn begin_remote_uninstall(
        &mut self,
        _request_id: &Id,
        _leave: crate::trust::UninstallLeave,
    ) -> LocalUninstallAction {
        LocalUninstallAction::NotSupported
    }
}

/// One typed scalar preference write for Microsoft Defender Family 1 (`P2.2c`, `DF-4`, `DF-5`, §4).
///
/// By construction, Tamper Protection, `DisableAntiSpyware`, passive/active mode toggles, and
/// `AllowDatagramProcessingOnWinServer` cannot be represented or written (`DF-4`, `DF-13`, `DF-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenderScalarWrite {
    /// `DisableRealtimeMonitoring` (`Toggle::On` -> `false`, `Toggle::Off` -> `true`).
    RealtimeProtection(Toggle),
    /// `DisableBehaviorMonitoring` (`Toggle::On` -> `false`, `Toggle::Off` -> `true`).
    BehaviorMonitoring(Toggle),
    /// `DisableIOAVProtection` (`Toggle::On` -> `false`, `Toggle::Off` -> `true`).
    IoavProtection(Toggle),
    /// `DisableScriptScanning` (`Toggle::On` -> `false`, `Toggle::Off` -> `true`).
    ScriptScanning(Toggle),
    /// `EnableNetworkProtection` (`0`/`1`/`2`) and/or `AllowNetworkProtectionOnWinServer` (`bool`, `DF-19`).
    NetworkProtection {
        /// New `EnableNetworkProtection` mode, if it differs from the observed value.
        mode: Option<ProtectionMode>,
        /// `Some(true)` on Windows Server when `AllowNetworkProtectionOnWinServer` must be enabled (`DF-19`).
        allow_on_win_server: Option<bool>,
    },
    /// `PUAProtection` (`0`/`1`/`2`).
    PuaProtection(ProtectionMode),
    /// `MAPSReporting` (`Toggle::Off` -> `0`, `Toggle::On` -> `2` Advanced).
    CloudProtection(Toggle),
    /// `DisableBlockAtFirstSeen` (`Toggle::On` -> `false`, `Toggle::Off` -> `true`).
    BlockAtFirstSight(Toggle),
    /// `SubmitSamplesConsent` (`0`/`1`/`2`/`3`).
    SampleSubmission(SampleSubmission),
    /// `CloudBlockLevel` (`0`/`2`/`4`/`6`).
    CloudBlockLevel(CloudBlockLevel),
    /// `CloudExtendedTimeout` (`0..=50` seconds).
    CloudExtendedTimeoutS(u64),
}

impl DefenderScalarWrite {
    /// Canonical Defender policy setting key targeted by this write (`DF-6`, §4).
    #[must_use]
    pub const fn setting_key(&self) -> &'static str {
        match self {
            Self::RealtimeProtection(_) => "realtime_protection",
            Self::BehaviorMonitoring(_) => "behavior_monitoring",
            Self::IoavProtection(_) => "ioav_protection",
            Self::ScriptScanning(_) => "script_scanning",
            Self::NetworkProtection { .. } => "network_protection",
            Self::PuaProtection(_) => "pua_protection",
            Self::CloudProtection(_) => "cloud_protection",
            Self::BlockAtFirstSight(_) => "block_at_first_sight",
            Self::SampleSubmission(_) => "sample_submission",
            Self::CloudBlockLevel(_) => "cloud_block_level",
            Self::CloudExtendedTimeoutS(_) => "cloud_extended_timeout_s",
        }
    }
}

/// Writable Microsoft Defender Attack Surface Reduction (ASR) rule action modes (`P2.2c`, `DF-21`).
///
/// By construction, `AsrRuleMode::Unmanaged` (never written) and Defender code `5` (`NotConfigured`, never
/// written) cannot be represented at the write boundary (`DF-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WritableAsrRuleMode {
    /// Defender action code `0` (Disabled / Off).
    Off,
    /// Defender action code `1` (Enabled / Block).
    Block,
    /// Defender action code `2` (Audit mode).
    Audit,
    /// Defender action code `6` (Warn mode).
    Warn,
}

impl WritableAsrRuleMode {
    /// Converts a policy [`AsrRuleMode`] to a writable mode, returning `None` for [`AsrRuleMode::Unmanaged`].
    #[must_use]
    pub const fn from_asr_rule_mode(mode: AsrRuleMode) -> Option<Self> {
        match mode {
            AsrRuleMode::Off => Some(Self::Off),
            AsrRuleMode::Block => Some(Self::Block),
            AsrRuleMode::Audit => Some(Self::Audit),
            AsrRuleMode::Warn => Some(Self::Warn),
            AsrRuleMode::Unmanaged => None,
        }
    }

    /// Exact Defender WMI numeric action code (`0`, `1`, `2`, `6`; never `5`, `DF-21`).
    #[must_use]
    pub const fn as_wmi_code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Block => 1,
            Self::Audit => 2,
            Self::Warn => 6,
        }
    }

    /// Expected [`ObservedAsrRuleMode`] on post-write `DF-38` read-back.
    #[must_use]
    pub const fn as_observed(self) -> ObservedAsrRuleMode {
        match self {
            Self::Off => ObservedAsrRuleMode::Off,
            Self::Block => ObservedAsrRuleMode::Block,
            Self::Audit => ObservedAsrRuleMode::Audit,
            Self::Warn => ObservedAsrRuleMode::Warn,
        }
    }

    /// Equivalent [`AsrRuleMode`] value.
    #[must_use]
    pub const fn as_asr_mode(self) -> AsrRuleMode {
        match self {
            Self::Off => AsrRuleMode::Off,
            Self::Block => AsrRuleMode::Block,
            Self::Audit => AsrRuleMode::Audit,
            Self::Warn => AsrRuleMode::Warn,
        }
    }
}

/// One typed ASR rule GUID + mode pair to write via `MSFT_MpPreference.Add` (`P2.2c`, `DF-21`, `DF-25`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderAsrRuleWrite {
    /// Canonical lowercase ASR rule GUID (`DF-25`).
    pub rule_id: Id,
    /// Action mode to write (`0`, `1`, `2`, or `6`; never `5` or `unmanaged`, `DF-21`).
    pub mode: WritableAsrRuleMode,
}

impl DefenderAsrRuleWrite {
    /// Canonical Defender policy setting key (`asr_rules.<guid>`).
    #[must_use]
    pub fn setting_key(&self) -> String {
        format!("asr_rules.{}", self.rule_id)
    }
}

/// One typed Family 3 Microsoft Defender exclusion mutation via `MSFT_MpPreference.Add` or `Remove`
/// (`P2.2c`, `DF-9`, `DF-28`, `DF-29`, `DF-33`, `DF-34`, `DF-63`, `Q-28`, `Q-105`, §11 items 7–8).
///
/// By construction, this enum cannot represent any Group Policy registry write (`Q-28`), cannot broaden a
/// per-rule ASR exclusion to global `AttackSurfaceReductionOnlyExclusions` (`DF-29`), and always requires
/// both `rule_id` and `entry` for per-rule `Remove` so sibling paths on a rule are never wiped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenderExclusionWrite {
    /// `MSFT_MpPreference.Add` for one of the 5 global exclusion sets (`VT_ARRAY | VT_BSTR`).
    AddGlobal {
        /// Which global exclusion set (`ExclusionPath`, `ExclusionExtension`, `ExclusionProcess`,
        /// `ExclusionIpAddress`, or `AttackSurfaceReductionOnlyExclusions`).
        kind: ExclusionKind,
        /// Verbatim exclusion entries to add.
        entries: Vec<String>,
    },
    /// `MSFT_MpPreference.Remove` for one of the 5 global exclusion sets (`VT_ARRAY | VT_BSTR`).
    RemoveGlobal {
        /// Which global exclusion set.
        kind: ExclusionKind,
        /// Exact verbatim `readback_text` / machine entries to remove (`DF-32`, `DF-63`).
        entries: Vec<String>,
    },
    /// `MSFT_MpPreference.Add` for one per-rule ASR exclusion (`VT_ARRAY | VT_BSTR`, `Q-28`, `Q-105`).
    AddAsrRule {
        /// Canonical lowercase ASR rule GUID.
        rule_id: Id,
        /// Verbatim exclusion path to add to `rule_id`.
        entry: String,
    },
    /// `MSFT_MpPreference.Remove` for one per-rule ASR exclusion (scalar `VT_BSTR`, §11 item 8, `Q-105`).
    RemoveAsrRule {
        /// Canonical lowercase ASR rule GUID.
        rule_id: Id,
        /// Exact verbatim `readback_text` / machine path to remove from `rule_id`.
        entry: String,
    },
}

impl DefenderExclusionWrite {
    /// Canonical Defender policy setting key targeted by this write.
    #[must_use]
    pub fn setting_key(&self) -> String {
        match self {
            Self::AddGlobal { kind, .. } | Self::RemoveGlobal { kind, .. } => match kind {
                ExclusionKind::Path => "exclusion_paths".to_owned(),
                ExclusionKind::Extension => "exclusion_extensions".to_owned(),
                ExclusionKind::Process => "exclusion_processes".to_owned(),
                ExclusionKind::IpAddress => "exclusion_ip_addresses".to_owned(),
                ExclusionKind::AsrPath => "asr_exclusions".to_owned(),
            },
            Self::AddAsrRule { rule_id, .. } | Self::RemoveAsrRule { rule_id, .. } => {
                format!("asr_rule_exclusions.{rule_id}")
            }
        }
    }
}

/// Typed failure returned by [`DefenderBackend`] write operations (`DF-10`, `DF-51`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenderWriteError {
    /// WMI call exceeded its bounded wall-clock timeout (`DF-10`, `DF-51`).
    TimedOut,
    /// WMI namespace or method denied access (`WBEM_E_ACCESS_DENIED` / `E_ACCESSDENIED`).
    AccessDenied,
    /// WMI method or transport returned a non-zero error.
    Failed(String),
}

impl fmt::Display for DefenderWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("Defender WMI write timed out"),
            Self::AccessDenied => f.write_str("Defender WMI write access denied"),
            Self::Failed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for DefenderWriteError {}

/// Operating-system backend trait for Microsoft Defender observation and enforcement (`P2.2b`, `P2.2c`,
/// `DF-5`, `DF-10`, `DF-38`, `DF-39`, `DF-51`).
///
/// Implemented in memory by [`crate::sim::SimulatedDefenderBackend`] for cross-platform tests and in
/// `crates/ownrmm-agent/src/os/windows/defender.rs` using bounded-thread COM `IWbemServices::ExecMethod`
/// (`RPC_C_AUTHN_LEVEL_PKT_PRIVACY`) on Windows.
pub trait DefenderBackend: fmt::Debug {
    /// Collects a full read-only Defender observation snapshot (schema, status, preferences, WSC, registry).
    fn observe_defender(&self) -> DefenderObservationSnapshot;

    /// Re-reads `MSFT_MpComputerStatus` alone for post-write `IsTamperProtected` attribution (`DF-39` check 4)
    /// and consecutive-failure liveness checks (`DF-51`).
    ///
    /// # Errors
    ///
    /// Returns an error detail string if reading status failed or timed out (`DF-10`).
    fn read_defender_status(&self) -> Result<RawDefenderStatus, String>;

    /// Re-reads `MSFT_MpPreference` alone for mandatory post-write read-back verification (`DF-38`).
    ///
    /// # Errors
    ///
    /// Returns an error detail string if reading preferences failed or timed out (`DF-10`).
    fn read_defender_preferences(&self) -> Result<RawDefenderPreferences, String>;

    /// Writes one Family 1 scalar setting through `MSFT_MpPreference.Set` (`DF-5`, `DF-38`).
    ///
    /// Returning `Ok(())` indicates only that the WMI method returned `S_OK` / `0`; callers MUST read back
    /// through [`Self::read_defender_preferences`] to determine whether the value held (`DF-38`).
    ///
    /// # Errors
    ///
    /// Returns [`DefenderWriteError`] if the WMI call failed or timed out (`DF-10`, `DF-51`).
    fn write_defender_scalar(&mut self, write: &DefenderScalarWrite) -> Result<(), DefenderWriteError>;

    /// Writes one or more Family 2 Attack Surface Reduction (ASR) rules via `MSFT_MpPreference.Add` using
    /// exact 1-to-1 parallel `AttackSurfaceReductionRules_Ids` and `AttackSurfaceReductionRules_Actions`
    /// arrays (`DF-21`, `DF-25`, §11 item 10).
    ///
    /// Implementations MUST use `Add` (never `Set` and never `Remove` + `Add`), leaving all unrelated,
    /// unmanaged, and unknown/future machine ASR rules untouched (`DF-25`, `DF-26`). Returning `Ok(())`
    /// indicates only that the WMI method returned `S_OK` / `0`; callers MUST read back through
    /// [`Self::read_defender_preferences`] and verify each rule's exact GUID-to-action pair (`DF-38`).
    ///
    /// # Errors
    ///
    /// Returns [`DefenderWriteError`] if the WMI call failed or timed out (`DF-10`, `DF-51`).
    fn write_defender_asr_rules(&mut self, rules: &[DefenderAsrRuleWrite]) -> Result<(), DefenderWriteError>;

    /// Executes one Family 3 exclusion `Add` or `Remove` mutation through `MSFT_MpPreference.Add` /
    /// `MSFT_MpPreference.Remove` (`DF-9`, `DF-28`, `DF-29`, `DF-33`, `DF-34`, `DF-63`, `Q-28`, `Q-105`).
    ///
    /// Returning `Ok(())` indicates only that the WMI method returned `S_OK` / `0`; callers MUST read back
    /// through [`Self::read_defender_preferences`] to verify the change held (`DF-38`).
    ///
    /// # Errors
    ///
    /// Returns [`DefenderWriteError`] if the WMI call failed or timed out (`DF-10`, `DF-51`).
    fn write_defender_exclusion(&mut self, write: &DefenderExclusionWrite) -> Result<(), DefenderWriteError>;
}
