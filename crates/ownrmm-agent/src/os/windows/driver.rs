//! Windows [`AgentDriver`] implementation, sleep-counting monotonic clock (`GetTickCount64`), SCM shutdown
//! & power-resume signaling, and secret-free service diagnostics (`PR-53`, `PR-60`, `PR-65`, `PR-109`,
//! `PR-133`, `PR-146`, `TM-1`, `TM-39`, `P1.6c`).

#![expect(
    unsafe_code,
    reason = "Win32 clock, event signaling, and host telemetry live under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeMap;
use std::fmt;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{
    AgentDriver, EnforcementReport, EventLog, HostTelemetry, KeyCustody, LogEvent, ProcessError, ProcessExit,
    ProcessHandle, ProcessRunner, ProcessSpec, Storage,
};
use ownrmm_agent_core::retry::MeteredState;
use ownrmm_agent_core::store::VerifiedPolicy;
use ownrmm_proto::channel::{Capability, Disk, OsInfo, Timezone};
use ownrmm_proto::encoding::{Arch, OsFamily};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::job::Interpreter;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, FILE_APPEND_DATA, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ,
    FlushFileBuffers, GetDiskFreeSpaceExW, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, ReadFile, WriteFile,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};
use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

use super::acl::{
    AclPolicy, CustodyError, OwnedSecurityDescriptor, SDDL_STATE_DIR, handle_is_reparse_point, map_win32_error,
    verify_handle_custody,
};
use super::dpapi::WindowsDpapiKeyCustody;
use super::handle::{OwnedHandle, path_to_wide_null, secure_zero, to_wide_null};
use super::storage::WindowsStorage;

/// Maximum log file size before rotating `agent.log` -> `agent.log.1` (`4 MiB`).
const MAX_LOG_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum enrollment token file size accepted (`1 KiB`).
const MAX_ENROLL_TOKEN_FILE_BYTES: usize = 1024;

/// Reserved Windows environment variable names that script parameters may never override (`PR-150`).
pub const WINDOWS_RESERVED_ENV_NAMES: &[&str] = &[
    "COMSPEC",
    "PATH",
    "PATHEXT",
    "PSMODULEPATH",
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
    "USERDOMAIN",
    "COMPUTERNAME",
    "OWNRMM_ENROLL_TOKEN",
];

/// Windows monotonic clock backed by `GetTickCount64()`.
///
/// Microsoft documents `GetTickCount64` as counting milliseconds since system start including time spent in
/// sleep and hibernation (biased interrupt time), unaffected by wall-clock adjustments (`PR-53`, `PR-146`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMonotonicClock;

impl MonotonicClock for WindowsMonotonicClock {
    fn now_ms(&self) -> u64 {
        // SAFETY: `GetTickCount64` takes no arguments and is always safe to call.
        unsafe { GetTickCount64() }
    }

    fn counts_sleep(&self) -> bool {
        true
    }
}

/// Shared shutdown and power-resume signal between the Windows SCM control handler and [`WindowsAgentDriver`].
///
/// Backed by a Win32 manual-reset Event (`CreateEventW`) so [`WindowsAgentDriver::wait_ms`] wakes in
/// sub-millisecond time the instant SCM sends `SERVICE_CONTROL_STOP`, `SHUTDOWN`, or `PRESHUTDOWN`.
#[derive(Debug)]
pub struct ServiceSignal {
    shutdown_requested: AtomicBool,
    resume_pending: AtomicBool,
    stop_event: OwnedHandle,
}

impl ServiceSignal {
    /// Creates an unsignaled [`ServiceSignal`] with a non-inheritable Win32 manual-reset event.
    pub fn new() -> Result<Self, CustodyError> {
        // SAFETY: manual-reset (`1`), initially non-signaled (`0`), unnamed, default non-inheritable handle.
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        let stop_event = OwnedHandle::new(raw).ok_or_else(|| {
            // SAFETY: thread-local error code.
            map_win32_error(unsafe { GetLastError() })
        })?;
        Ok(Self { shutdown_requested: AtomicBool::new(false), resume_pending: AtomicBool::new(false), stop_event })
    }

    /// Requests immediate clean shutdown and wakes any thread blocked in [`Self::wait_ms`].
    pub fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        // SAFETY: `self.stop_event` is a valid event handle owned by `self`.
        unsafe {
            let _ = SetEvent(self.stop_event.raw());
        }
    }

    /// Returns `true` if shutdown has been requested.
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    /// Notes a Windows `PBT_APMRESUME*` power event from the SCM control handler (`PR-53`, `PR-146`).
    pub fn notify_resume(&self) {
        self.resume_pending.store(true, Ordering::SeqCst);
    }

    /// Consumes a pending resume event.
    #[must_use]
    pub fn take_resume_event(&self) -> bool {
        self.resume_pending.swap(false, Ordering::SeqCst)
    }

    /// Waits up to `duration_ms` milliseconds, returning immediately if shutdown is requested.
    pub fn wait_ms(&self, duration_ms: u64) {
        if self.is_shutdown_requested() || duration_ms == 0 {
            return;
        }
        let clamped = u32::try_from(duration_ms.min(60_000)).unwrap_or(60_000);
        // SAFETY: `self.stop_event` is a valid Win32 event handle.
        unsafe {
            let _ = WaitForSingleObject(self.stop_event.raw(), clamped);
        }
    }
}

/// Secret-free JSON-lines diagnostic event log written inside the protected `%ProgramData%\OwnRMM\logs`
/// directory (`PR-8`, `PR-109`, `TM-39`).
#[derive(Debug)]
pub struct ServiceFileEventLog {
    log_path: PathBuf,
    write_lock: Mutex<()>,
}

impl ServiceFileEventLog {
    /// Creates a file logger targeting `log_path` (inside an already-verified protected directory).
    #[must_use]
    pub fn new(log_path: PathBuf) -> Self {
        Self { log_path, write_lock: Mutex::new(()) }
    }

    fn append_line(&self, line: &str) {
        let Ok(_guard) = self.write_lock.lock() else {
            return;
        };
        if let Ok(meta) = std::fs::metadata(&self.log_path)
            && meta.len() >= MAX_LOG_FILE_BYTES
        {
            let backup = self.log_path.with_extension("log.1");
            let _ = std::fs::remove_file(&backup);
            let _ = std::fs::rename(&self.log_path, &backup);
        }
        let Ok(sd) = OwnedSecurityDescriptor::from_sddl(SDDL_STATE_DIR) else {
            return;
        };
        let sa = sd.security_attributes();
        let Ok(wide) = path_to_wide_null(&self.log_path) else {
            return;
        };
        // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` refuses symlinks; `sa` enforces protected DACL on creation.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_APPEND_DATA | READ_CONTROL,
                FILE_SHARE_READ,
                &sa,
                OPEN_ALWAYS,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedHandle::new(raw) else {
            return;
        };
        if handle_is_reparse_point(handle.raw()).unwrap_or(true) {
            return;
        }
        let bytes = line.as_bytes();
        let mut written: u32 = 0;
        // SAFETY: `handle` is open for `FILE_APPEND_DATA` and `bytes` is valid.
        let _ = unsafe {
            WriteFile(
                handle.raw(),
                bytes.as_ptr(),
                u32::try_from(bytes.len()).unwrap_or(0),
                &mut written,
                ptr::null_mut(),
            )
        };
    }
}

impl EventLog for ServiceFileEventLog {
    fn record(&self, event: LogEvent) {
        let ts = SystemWallClock.unix_ms();
        let line = match event {
            LogEvent::StoreLoaded {
                has_policy,
                spooled_results,
                journal_entries,
                stale_temps_removed,
                policy_corrupt,
                spool_corrupt,
                journal_corrupt,
            } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"store_loaded\",\"has_policy\":{has_policy},\"spooled_results\":{spooled_results},\"journal_entries\":{journal_entries},\"stale_temps_removed\":{stale_temps_removed},\"policy_corrupt\":{policy_corrupt},\"spool_corrupt\":{spool_corrupt},\"journal_corrupt\":{journal_corrupt}}}\n"
            ),
            LogEvent::Enrolled { device_id } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"enrolled\",\"device_id\":\"{device_id}\"}}\n")
            }
            LogEvent::EnrollmentRefused => format!("{{\"ts_ms\":{ts},\"event\":\"enrollment_refused\"}}\n"),
            LogEvent::TlsFailure(cause) => {
                format!("{{\"ts_ms\":{ts},\"event\":\"tls_failure\",\"cause\":\"{}\"}}\n", cause.code())
            }
            LogEvent::ChannelAuthenticated { session_id, heartbeat_interval_s } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"channel_authenticated\",\"session_id\":\"{session_id}\",\"heartbeat_interval_s\":{heartbeat_interval_s}}}\n"
            ),
            LogEvent::ChannelEnded { ending, wait_ms } => {
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"channel_ended\",\"ending\":\"{ending:?}\",\"wait_ms\":{wait_ms}}}\n"
                )
            }
            LogEvent::DeviceRevoked => format!("{{\"ts_ms\":{ts},\"event\":\"device_revoked\"}}\n"),
            LogEvent::RevocationCleared => format!("{{\"ts_ms\":{ts},\"event\":\"revocation_cleared\"}}\n"),
            LogEvent::IdentityReset => format!("{{\"ts_ms\":{ts},\"event\":\"identity_reset\"}}\n"),
            LogEvent::StoreFailure { area, error } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"store_failure\",\"area\":\"{area}\",\"error\":\"{error}\"}}\n")
            }
            LogEvent::ClockBackwardJump { delta_ms } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"clock_backward_jump\",\"delta_ms\":{delta_ms}}}\n")
            }
            LogEvent::UncertainResume => format!("{{\"ts_ms\":{ts},\"event\":\"uncertain_resume\"}}\n"),
            LogEvent::PolicyAccepted { sha256, version } => {
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"policy_accepted\",\"sha256\":\"{sha256}\",\"version\":{version}}}\n"
                )
            }
            LogEvent::PolicyRefused { sha256, reason } => {
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"policy_refused\",\"sha256\":\"{sha256}\",\"reason\":\"{reason:?}\"}}\n"
                )
            }
            LogEvent::PolicyEnforced { sha256, online } => {
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"policy_enforced\",\"sha256\":\"{sha256}\",\"online\":{online}}}\n"
                )
            }
            LogEvent::JournalRecovered { interrupted_jobs, cleaned_orphans } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"journal_recovered\",\"interrupted_jobs\":{interrupted_jobs},\"cleaned_orphans\":{cleaned_orphans}}}\n"
            ),
            LogEvent::SpoolFull { entries, bytes } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"spool_full\",\"entries\":{entries},\"bytes\":{bytes}}}\n")
            }
            LogEvent::ActivityDeferred(reason) => {
                format!("{{\"ts_ms\":{ts},\"event\":\"activity_deferred\",\"reason\":\"{reason:?}\"}}\n")
            }
            LogEvent::ServerError { code, re } => {
                if let Some(re_seq) = re {
                    format!("{{\"ts_ms\":{ts},\"event\":\"server_error\",\"code\":\"{code}\",\"re\":{re_seq}}}\n")
                } else {
                    format!("{{\"ts_ms\":{ts},\"event\":\"server_error\",\"code\":\"{code}\"}}\n")
                }
            }
        };
        self.append_line(&line);
    }
}

/// Fail-closed placeholder process runner until `P1.6g` lands the Session 0 Windows Job Object runner.
#[derive(Debug, Default)]
pub struct UnavailableProcessRunner;

impl ProcessRunner for UnavailableProcessRunner {
    fn spawn(&mut self, _spec: ProcessSpec) -> Result<ProcessHandle, ProcessError> {
        Err(ProcessError::InterpreterUnavailable)
    }

    fn drain_output(
        &mut self,
        _handle: ProcessHandle,
    ) -> Result<Vec<ownrmm_agent_core::store::SpooledOutputChunk>, ProcessError> {
        Err(ProcessError::UnknownHandle)
    }

    fn try_wait(&mut self, _handle: ProcessHandle) -> Result<Option<ProcessExit>, ProcessError> {
        Err(ProcessError::UnknownHandle)
    }

    fn kill_tree(&mut self, _handle: ProcessHandle) -> Result<(), ProcessError> {
        Err(ProcessError::UnknownHandle)
    }

    fn kill_all(&mut self) {}
}

/// Production Windows [`AgentDriver`] wiring `WindowsStorage`, `WindowsDpapiKeyCustody`,
/// `WindowsMonotonicClock`, `ServiceSignal`, and `ServiceFileEventLog`.
pub struct WindowsAgentDriver {
    storage: WindowsStorage,
    keys: WindowsDpapiKeyCustody,
    mono: WindowsMonotonicClock,
    wall: SystemWallClock,
    rng: OsRandom,
    log: ServiceFileEventLog,
    processes: Box<dyn ProcessRunner>,
    signal: Arc<ServiceSignal>,
    enroll_token_path: PathBuf,
    boot_time_ms: u64,
}

impl fmt::Debug for WindowsAgentDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsAgentDriver")
            .field("storage_root", &self.storage.root())
            .field("keys_dir", &self.keys.keys_dir())
            .field("boot_time_ms", &self.boot_time_ms)
            .finish()
    }
}

impl WindowsAgentDriver {
    /// Creates a [`WindowsAgentDriver`] from already custody-verified storage, key custody, log path, and
    /// service signal.
    #[must_use]
    pub fn new(
        storage: WindowsStorage,
        keys: WindowsDpapiKeyCustody,
        log_path: PathBuf,
        enroll_token_path: PathBuf,
        signal: Arc<ServiceSignal>,
    ) -> Self {
        let mono = WindowsMonotonicClock;
        let wall = SystemWallClock;
        let boot_time_ms = wall.unix_ms().saturating_sub(mono.now_ms());
        Self {
            storage,
            keys,
            mono,
            wall,
            rng: OsRandom,
            log: ServiceFileEventLog::new(log_path),
            processes: Box::new(UnavailableProcessRunner),
            signal,
            enroll_token_path,
            boot_time_ms,
        }
    }

    /// Replaces the process runner (used by tests and `P1.6g`).
    #[cfg(test)]
    pub fn with_process_runner(mut self, runner: Box<dyn ProcessRunner>) -> Self {
        self.processes = runner;
        self
    }
}

fn read_windows_hostname() -> String {
    let mut len: u32 = 256;
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` has length `len`; `GetComputerNameExW` writes UTF-16 hostname without trailing NUL into `len`.
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
    if ok != 0 && len > 0 {
        let trimmed = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        let clean = trimmed.trim();
        if !clean.is_empty() && clean.len() <= 255 {
            return clean.to_owned();
        }
    }
    "windows-host".to_owned()
}

fn read_windows_timezone() -> Timezone {
    let mut tzi: TIME_ZONE_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: `tzi` is a valid output buffer for `GetTimeZoneInformation`.
    let mode = unsafe { GetTimeZoneInformation(&mut tzi) };
    // Windows `Bias` is defined as `UTC = local + Bias` (minutes), so `utc_offset_s = -(Bias + active_bias) * 60`.
    let extra_bias: i64 = match mode {
        1 => i64::from(tzi.StandardBias),
        2 => i64::from(tzi.DaylightBias),
        _ => 0,
    };
    let total_min = i64::from(tzi.Bias).saturating_add(extra_bias);
    let offset_s = total_min.saturating_mul(-60).clamp(-86_400, 86_400);
    Timezone { iana: None, utc_offset_s: i32::try_from(offset_s).unwrap_or(0) }
}

fn read_windows_telemetry(mono: &WindowsMonotonicClock) -> HostTelemetry {
    let uptime_s = mono.now_ms() / 1_000;
    let mut mem_status: MEMORYSTATUSEX = unsafe { mem::zeroed() };
    mem_status.dwLength = u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(0);
    // SAFETY: `dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()`.
    let (mem_total_kib, mem_used_kib) = if unsafe { GlobalMemoryStatusEx(&mut mem_status) } != 0 {
        let total = mem_status.ullTotalPhys / 1024;
        let avail = mem_status.ullAvailPhys / 1024;
        (total, total.saturating_sub(avail))
    } else {
        (0, 0)
    };

    let mut disks = Vec::new();
    if let Ok(drive_wide) = to_wide_null("C:\\") {
        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `drive_wide` is NUL-terminated UTF-16 and all three output pointers are valid.
        if unsafe { GetDiskFreeSpaceExW(drive_wide.as_ptr(), &mut free_avail, &mut total_bytes, &mut total_free) } != 0
        {
            disks.push(Disk { mount: "C:\\".to_owned(), total_kib: total_bytes / 1024, free_kib: total_free / 1024 });
        }
    }

    HostTelemetry { uptime_s, cpu_permille: 0, mem_total_kib, mem_used_kib, disks, pending_reboot: false }
}

fn read_protected_enroll_token(path: &Path) -> Option<EnrollmentToken> {
    let wide = path_to_wide_null(path).ok()?;
    // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` prevents symlink traversal.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return None;
    }
    let handle = OwnedHandle::new(raw)?;
    if verify_handle_custody(handle.raw(), AclPolicy::ProtectedState).is_err() {
        return None;
    }
    let mut buf = [0u8; MAX_ENROLL_TOKEN_FILE_BYTES];
    let mut read_n: u32 = 0;
    // SAFETY: `handle` is open for `GENERIC_READ`.
    let ok = unsafe {
        ReadFile(handle.raw(), buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(0), &mut read_n, ptr::null_mut())
    };
    drop(handle);
    if ok == 0 || read_n == 0 {
        secure_zero(&mut buf);
        return None;
    }
    let parsed = std::str::from_utf8(&buf[..read_n as usize]).ok().and_then(|s| EnrollmentToken::parse(s.trim()).ok());
    secure_zero(&mut buf);
    parsed
}

fn erase_protected_enroll_token(path: &Path) {
    let Ok(wide) = path_to_wide_null(path) else {
        return;
    };
    // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` prevents following a symlink on erase.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        // SAFETY: thread-local error code.
        if unsafe { GetLastError() } == ERROR_FILE_NOT_FOUND {
            return;
        }
        return;
    }
    if let Some(handle) = OwnedHandle::new(raw) {
        if !handle_is_reparse_point(handle.raw()).unwrap_or(true) {
            let mut zeroes = [0u8; 256];
            let mut written: u32 = 0;
            // SAFETY: overwrite token bytes with zeroes before unlinking.
            let _ = unsafe { WriteFile(handle.raw(), zeroes.as_ptr(), 256, &mut written, ptr::null_mut()) };
            let _ = unsafe { FlushFileBuffers(handle.raw()) };
            secure_zero(&mut zeroes);
        }
        drop(handle);
        // SAFETY: `wide` is NUL-terminated.
        unsafe {
            let _ = DeleteFileW(wide.as_ptr());
        }
    }
}

#[cfg(target_arch = "aarch64")]
const WINDOWS_ARCH: Arch = Arch::Aarch64;
#[cfg(target_arch = "aarch64")]
const WINDOWS_TARGET: &str = "aarch64-pc-windows-msvc";

#[cfg(not(target_arch = "aarch64"))]
const WINDOWS_ARCH: Arch = Arch::X86_64;
#[cfg(not(target_arch = "aarch64"))]
const WINDOWS_TARGET: &str = "x86_64-pc-windows-msvc";

impl AgentDriver for WindowsAgentDriver {
    fn storage(&self) -> &dyn Storage {
        &self.storage
    }

    fn keys(&self) -> &dyn KeyCustody {
        &self.keys
    }

    fn mono_clock(&self) -> &dyn MonotonicClock {
        &self.mono
    }

    fn wall_clock(&self) -> &dyn WallClock {
        &self.wall
    }

    fn rng(&self) -> &dyn RandomSource {
        &self.rng
    }

    fn log(&self) -> &dyn EventLog {
        &self.log
    }

    fn processes(&mut self) -> &mut dyn ProcessRunner {
        self.processes.as_mut()
    }

    fn hostname(&self) -> String {
        read_windows_hostname()
    }

    fn os_info(&self) -> OsInfo {
        OsInfo {
            family: OsFamily::Windows,
            name: "Windows".to_owned(),
            version: "10.0".to_owned(),
            build: String::new(),
            edition: String::new(),
            arch: WINDOWS_ARCH,
        }
    }

    fn agent_target(&self) -> String {
        WINDOWS_TARGET.to_owned()
    }

    fn timezone(&self) -> Timezone {
        read_windows_timezone()
    }

    fn boot_time_ms(&self) -> u64 {
        self.boot_time_ms
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        let mut caps = BTreeMap::new();
        for name in ["conpty", "ps_version", "defender_modern", "security_center2", "wua_com", "bitlocker", "tpm"] {
            caps.insert(
                name.to_owned(),
                Capability { available: false, value: None, detail: Some("not probed before P1.6d".to_owned()) },
            );
        }
        caps
    }

    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        BTreeMap::new()
    }

    fn telemetry(&self) -> HostTelemetry {
        read_windows_telemetry(&self.mono)
    }

    fn metered_state(&self) -> MeteredState {
        MeteredState::Unmetered
    }

    fn supports_interpreter(&self, _interpreter: Interpreter) -> bool {
        // Script execution in Session 0 lands in P1.6g; fail safe (`AckReason::Unsupported`) until then.
        false
    }

    fn reserved_env_names(&self) -> &[&str] {
        WINDOWS_RESERVED_ENV_NAMES
    }

    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
        EnforcementReport {
            policy_sha256: policy.sha256,
            enforced_at_mono_ms: self.mono.now_ms(),
            applied_count: 0,
            not_applicable_count: 0,
            drift_repaired_count: 0,
        }
    }

    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        read_protected_enroll_token(&self.enroll_token_path)
    }

    fn erase_enrollment_token(&mut self) {
        erase_protected_enroll_token(&self.enroll_token_path);
    }

    fn take_resume_event(&mut self) -> bool {
        self.signal.take_resume_event()
    }

    fn is_shutdown_requested(&self) -> bool {
        self.signal.is_shutdown_requested()
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        self.signal.wait_ms(duration_ms);
    }
}
