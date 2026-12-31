//! Windows [`AgentDriver`] implementation, sleep-counting monotonic clock (`GetTickCount64`), SCM shutdown
//! & power-resume signaling, and secret-free service diagnostics (`PR-53`, `PR-60`, `PR-65`, `PR-109`,
//! `PR-133`, `PR-146`, `TM-1`, `TM-39`, `P1.6c`).

#![expect(
    unsafe_code,
    reason = "Win32 clock, event signaling, and host telemetry live under crates/ownrmm-agent/src/os/"
)]

use ownrmm_agent_core::os::{InventoryClock, InventoryReading};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, SystemWallClock, WallClock};
use ownrmm_agent_core::defender::DefenderObservationSnapshot;
use ownrmm_agent_core::notice::{NoticeBackend, NoticeThread};
use ownrmm_agent_core::os::{
    AgentDriver, DefenderBackend, EnforcementReport, EventLog, HostTelemetry, KeyCustody, LogEvent, PolicyCacheCustody,
    ProcessRunner, Storage, StorageError,
};
use ownrmm_agent_core::patch::PatchBackend;
use ownrmm_agent_core::policy_engine::PolicyMachine;
use ownrmm_agent_core::retry::MeteredState;
use ownrmm_agent_core::store::{StoreError, VerifiedPolicy, write_atomic};
use ownrmm_agent_core::terminal::{TerminalBackend, Terminals};
use ownrmm_agent_core::trust::{LocalTrustOutcome, LocalTrustRequest, TrustText};
use ownrmm_agent_core::uninstall::{LocalUninstallAction, LocalUninstallRequest, UninstallReportOutcome};
use ownrmm_agent_core::update::{NewRecordOutcome, NewRecordRequest, PHASE_LOOK_MS, UpdateBackend};
use ownrmm_proto::channel::{Capability, Disk, OsInfo, Timezone, UpdateState, UpdateStatus};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::event_log::{EventLogRuleObservation, EventLogWatchSpec};
use ownrmm_proto::intent::TrustAnchor;
use ownrmm_proto::inventory::{InventorySection, InventorySectionData};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::policy::{DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY};
use ownrmm_proto::remote_access::{ObservedProcesses, ObservedRustDeskState};
use ownrmm_proto::uninstall::UninstallActorReport;
use ownrmm_proto::update::Phase;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, FILETIME, FreeLibrary, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, FILE_APPEND_DATA, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ,
    FindFirstVolumeW, FindNextVolumeW, FlushFileBuffers, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, ReadFile, WriteFile,
};
use windows_sys::Win32::System::EventLog::EVENTLOG_WARNING_TYPE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{CreateEventW, GetSystemTimes, SetEvent, WaitForMultipleObjects};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows_sys::core::HRESULT;

use super::acl::{
    AclPolicy, CustodyError, OwnedSecurityDescriptor, SDDL_STATE_DIR, handle_is_reparse_point, map_win32_error,
    verify_handle_custody,
};
use super::dpapi::WindowsDpapiKeyCustody;
use super::handle::{OwnedHandle, path_to_wide_null, secure_zero, to_wide_null};
use super::inventory::{
    OwnedVolumeFindHandle, collect_hardware_and_os, collect_hardware_inventory, collect_os_inventory,
    collect_pending_reboot, probe_windows_capabilities, read_own_name, read_volume_mount_paths,
    read_windows_hello_os_info, read_windows_hostname, read_windows_timezone_detailed,
};
use super::inventory_net_accounts::{collect_accounts_inventory, collect_network_inventory};
use super::inventory_readiness::collect_readiness_inventory;
use super::inventory_software_services::{collect_services_inventory, collect_software_inventory};
use super::process::{WindowsProcessRunner, resolve_trusted_interpreter};
use super::storage::WindowsStorage;
use super::terminal::ConPtyHost;
use super::update::{WindowsUpdates, update_is_there};
use crate::os::config::{MAX_CONFIG_BYTES, ServiceConfig};
use crate::os::metrics_parse::{
    CpuUsageSampler, RawCpuTimes, RawMemoryStatus, build_heartbeat_disk, finalize_heartbeat_disks, parse_memory_kib,
    select_canonical_volume_mount,
};
use crate::os::msi_setup::{
    CONFIG_FILE_NAME, ENROLL_INPUT_FILE_NAME, EnrollInput, is_left_over, keep_join, settle_trust,
};
use crate::os::{trust_local, update_local};

/// Maximum log file size before rotating `agent.log` -> `agent.log.1` (`4 MiB`).
const MAX_LOG_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum enrollment token file size accepted (`1 KiB`).
const MAX_ENROLL_TOKEN_FILE_BYTES: usize = 1024;

/// Reserved Windows environment variable names that script parameters may never override (`PR-150`).
///
/// Mirrors `ownrmm_proto::job::RESERVED_ENV_NAMES` (plus `RESERVED_ENV_PREFIXES` enforced by
/// `ownrmm_proto::job::is_reserved_env_name` in both `AgentLoop` and `WindowsProcessRunner`).
pub const WINDOWS_RESERVED_ENV_NAMES: &[&str] = ownrmm_proto::job::RESERVED_ENV_NAMES;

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

/// Shared shutdown, power-resume, and WSC provider-change signal between the Windows SCM control handler,
/// Windows Security Center callback (`DF-47`), and [`WindowsAgentDriver`].
///
/// Backed by Win32 Event handles (`CreateEventW`) so [`WindowsAgentDriver::wait_ms`] wakes in sub-millisecond
/// time on SCM `SERVICE_CONTROL_STOP`/`SHUTDOWN`/`PRESHUTDOWN`, `PBT_APMRESUME*`, or `WscRegisterForChanges`.
#[derive(Debug)]
pub struct ServiceSignal {
    shutdown_requested: AtomicBool,
    shutdown_by_os: AtomicBool,
    resume_pending: AtomicBool,
    wsc_change_pending: AtomicBool,
    /// Somebody says that a request about trust waits in the state folder (`SI-57`). It is `true` at the start, because one
    /// may have been left while the service was starting.
    local_request_pending: AtomicBool,
    /// The same call, for the open update (`UP-19`).
    update_wake_pending: AtomicBool,
    stop_event: OwnedHandle,
    wake_event: OwnedHandle,
}

impl ServiceSignal {
    /// Creates an unsignaled [`ServiceSignal`] with non-inheritable Win32 stop (manual-reset) and wake
    /// (auto-reset, for immediate post-resume and WSC provider-change wakeup per `DF-47`/`DF-50`) events.
    pub fn new() -> Result<Self, CustodyError> {
        // SAFETY: manual-reset (`1`), initially non-signaled (`0`), unnamed, default non-inheritable handle.
        let raw_stop = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        let stop_event = OwnedHandle::new(raw_stop).ok_or_else(|| {
            // SAFETY: thread-local error code.
            map_win32_error(unsafe { GetLastError() })
        })?;
        // SAFETY: auto-reset (`0`), initially non-signaled (`0`), unnamed, default non-inheritable handle.
        let raw_wake = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        let wake_event = OwnedHandle::new(raw_wake).ok_or_else(|| {
            // SAFETY: thread-local error code.
            map_win32_error(unsafe { GetLastError() })
        })?;
        Ok(Self {
            shutdown_requested: AtomicBool::new(false),
            shutdown_by_os: AtomicBool::new(false),
            resume_pending: AtomicBool::new(false),
            wsc_change_pending: AtomicBool::new(false),
            local_request_pending: AtomicBool::new(true),
            update_wake_pending: AtomicBool::new(false),
            stop_event,
            wake_event,
        })
    }

    /// Requests immediate clean shutdown (from `SERVICE_CONTROL_STOP`) and wakes any thread blocked in
    /// [`Self::wait_ms`].
    pub fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        // SAFETY: `self.stop_event` is a valid event handle owned by `self`.
        unsafe {
            let _ = SetEvent(self.stop_event.raw());
        }
    }

    /// Requests immediate clean shutdown caused by OS reboot/shutdown (`SERVICE_CONTROL_SHUTDOWN` /
    /// `PRESHUTDOWN`) so any stale staged uninstall file is never treated as a local uninstall.
    pub fn request_os_shutdown(&self) {
        self.shutdown_by_os.store(true, Ordering::SeqCst);
        self.request_shutdown();
    }

    /// Returns `true` if shutdown was triggered by OS shutdown/reboot rather than `SERVICE_CONTROL_STOP`.
    #[must_use]
    pub fn is_os_shutdown(&self) -> bool {
        self.shutdown_by_os.load(Ordering::SeqCst)
    }

    /// Returns `true` if shutdown has been requested.
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    /// Notes a Windows `PBT_APMRESUME*` power event from the SCM control handler (`PR-53`, `PR-146`, `DF-50`)
    /// and immediately wakes any thread waiting in [`Self::wait_ms`].
    pub fn notify_resume(&self) {
        self.resume_pending.store(true, Ordering::SeqCst);
        // SAFETY: `self.wake_event` is a valid event handle owned by `self`.
        unsafe {
            let _ = SetEvent(self.wake_event.raw());
        }
    }

    /// Consumes a pending resume event.
    #[must_use]
    pub fn take_resume_event(&self) -> bool {
        self.resume_pending.swap(false, Ordering::SeqCst)
    }

    /// Notes a Windows Security Center provider-change notification (`WscRegisterForChanges`, `DF-47`, `DF-50`)
    /// and immediately wakes any thread waiting in [`Self::wait_ms`].
    pub fn notify_wsc_change(&self) {
        self.wsc_change_pending.store(true, Ordering::SeqCst);
        // SAFETY: `self.wake_event` is a valid event handle owned by `self`.
        unsafe {
            let _ = SetEvent(self.wake_event.raw());
        }
    }

    /// Consumes a pending Windows Security Center provider-change event (`DF-47`, `DF-50`).
    #[must_use]
    pub fn take_wsc_change_event(&self) -> bool {
        self.wsc_change_pending.swap(false, Ordering::SeqCst)
    }

    /// Notes that a request about trust waits in the state folder (`SI-57`), and wakes any thread waiting in
    /// [`Self::wait_ms`].
    pub fn notify_local_request(&self) {
        self.local_request_pending.store(true, Ordering::SeqCst);
        self.update_wake_pending.store(true, Ordering::SeqCst);
        // SAFETY: `self.wake_event` is a valid event handle owned by `self`.
        unsafe {
            let _ = SetEvent(self.wake_event.raw());
        }
    }

    /// Consumes [`Self::notify_local_request`].
    #[must_use]
    pub fn take_local_request(&self) -> bool {
        self.local_request_pending.swap(false, Ordering::SeqCst)
    }

    /// Consumes [`Self::notify_local_request`] for the open update.
    #[must_use]
    pub fn take_update_wake(&self) -> bool {
        self.update_wake_pending.swap(false, Ordering::SeqCst)
    }

    /// Waits up to `duration_ms` milliseconds, returning immediately if shutdown, power-resume, or a WSC
    /// provider-change wake occurs.
    pub fn wait_ms(&self, duration_ms: u64) {
        if self.is_shutdown_requested()
            || self.resume_pending.load(Ordering::SeqCst)
            || self.wsc_change_pending.load(Ordering::SeqCst)
            || duration_ms == 0
        {
            return;
        }
        let clamped = u32::try_from(duration_ms.min(60_000)).unwrap_or(60_000);
        let handles = [self.stop_event.raw(), self.wake_event.raw()];
        // SAFETY: both handles in `handles` are valid Win32 event handles owned by `self`.
        unsafe {
            let _ = WaitForMultipleObjects(2, handles.as_ptr(), 0, clamped);
        }
    }
}

type WscCallbackFn = unsafe extern "system" fn(*mut c_void) -> u32;
type WscRegisterForChangesFn =
    unsafe extern "system" fn(*mut c_void, *mut HANDLE, WscCallbackFn, *mut c_void) -> HRESULT;
type WscUnRegisterChangesFn = unsafe extern "system" fn(HANDLE) -> HRESULT;

unsafe extern "system" fn wsc_change_callback(context: *mut c_void) -> u32 {
    if !context.is_null() {
        // SAFETY: `context` was created with `Arc::into_raw` by `WscChangeRegistration::try_register` and is
        // reclaimed only after `WscUnRegisterChanges` succeeds in `Drop`.
        let signal = unsafe { &*context.cast::<ServiceSignal>() };
        signal.notify_wsc_change();
    }
    0
}

/// Dynamic RAII registration for Windows Security Center provider-change notifications (`WscRegisterForChanges`
/// / `WscUnRegisterChanges`, `DF-47`, `DF-48`, §11 item 12).
///
/// Loads `wscapi.dll` dynamically from `%SystemRoot%\System32` via `LoadLibraryExW(...,
/// LOAD_LIBRARY_SEARCH_SYSTEM32)` — NEVER statically importing `wscapi.dll` so Windows Server (where
/// `wscapi.dll` is absent) starts cleanly and falls back to `DF-50` monotonic-clock scheduling.
pub(crate) struct WscChangeRegistration {
    module: HMODULE,
    unregister_fn: WscUnRegisterChangesFn,
    reg_handle: HANDLE,
    ctx_ptr: *const ServiceSignal,
}

// SAFETY: `WscChangeRegistration` holds a Win32 `HMODULE`, a WSC registration `HANDLE`, a function pointer
// into `wscapi.dll`, and an `Arc<ServiceSignal>` raw pointer; `WscUnRegisterChanges` and `FreeLibrary` are
// thread-safe and may be called from any thread on drop.
unsafe impl Send for WscChangeRegistration {}

impl WscChangeRegistration {
    /// Attempts to register for Windows Security Center change notifications on `signal`.
    ///
    /// Returns `None` cleanly on Windows Server (where `wscapi.dll` does not exist) or when the Windows
    /// Security Center service (`wscsvc`) is stopped/disabled (`DF-48`).
    #[must_use]
    pub fn try_register(signal: Arc<ServiceSignal>) -> Option<Self> {
        let dll_wide = to_wide_null("wscapi.dll").ok()?;
        // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` prevents DLL search-order hijacking (`TM-39`, `DF-48`).
        let module = unsafe { LoadLibraryExW(dll_wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return None;
        }

        // SAFETY: `module` is a valid `HMODULE` for `wscapi.dll`; both symbol names are NUL-terminated ASCII.
        let reg_proc = unsafe { GetProcAddress(module, c"WscRegisterForChanges".as_ptr().cast::<u8>()) };
        let unreg_proc = unsafe { GetProcAddress(module, c"WscUnRegisterChanges".as_ptr().cast::<u8>()) };
        let (Some(reg_proc), Some(unreg_proc)) = (reg_proc, unreg_proc) else {
            // SAFETY: `module` was returned by `LoadLibraryExW`.
            unsafe {
                let _ = FreeLibrary(module);
            }
            return None;
        };

        // SAFETY: `WscRegisterForChanges` and `WscUnRegisterChanges` signatures match `wscapi.h` (`DF-48`).
        let register_fn: WscRegisterForChangesFn = unsafe { mem::transmute(reg_proc) };
        let unregister_fn: WscUnRegisterChangesFn = unsafe { mem::transmute(unreg_proc) };

        let ctx_ptr = Arc::into_raw(signal);
        let mut reg_handle: HANDLE = ptr::null_mut();
        // SAFETY: `Reserved` is NULL, `reg_handle` is a valid out-pointer, `wsc_change_callback` matches
        // `LPTHREAD_START_ROUTINE`, and `ctx_ptr` remains valid until `WscUnRegisterChanges` completes.
        let hr = unsafe {
            register_fn(ptr::null_mut(), &mut reg_handle, wsc_change_callback, ctx_ptr.cast_mut().cast::<c_void>())
        };
        if hr < 0 || reg_handle.is_null() {
            // Registration failed (e.g. `wscsvc` stopped/disabled): reclaim the `Arc` and unload `wscapi.dll`.
            // SAFETY: callback was never registered, so `ctx_ptr` is exclusively owned here.
            unsafe {
                drop(Arc::from_raw(ctx_ptr));
                let _ = FreeLibrary(module);
            }
            return None;
        }

        Some(Self { module, unregister_fn, reg_handle, ctx_ptr })
    }
}

impl Drop for WscChangeRegistration {
    fn drop(&mut self) {
        // SAFETY: `reg_handle` came from a successful `WscRegisterForChanges` call on `self.module`.
        let hr = unsafe { (self.unregister_fn)(self.reg_handle) };
        if hr >= 0 {
            // `WscUnRegisterChanges` succeeded and no further callbacks will invoke `ctx_ptr`: safe to reclaim
            // the `Arc<ServiceSignal>` and release `wscapi.dll`. (If unregistration unexpectedly failed, keep
            // the module and `Arc` alive rather than risking a callback use-after-free.)
            // SAFETY: `ctx_ptr` came from `Arc::into_raw` and `module` came from `LoadLibraryExW`.
            unsafe {
                drop(Arc::from_raw(self.ctx_ptr));
                let _ = FreeLibrary(self.module);
            }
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
        // PK-44. FILETIME can exceed the JSON integer limit. Keep it exact and local to these three events.
        let instance = || {
            super::recovery::process(std::process::id())
                .map_or_else(String::new, |p| format!(r#","pid":{},"created":"{}""#, p.pid, p.created))
        };
        let line = match event {
            LogEvent::StoreLoaded {
                has_policy,
                spooled_results,
                journal_entries,
                stale_temps_removed,
                policy_corrupt,
                spool_corrupt,
                journal_corrupt,
                inventory_corrupt,
            } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"store_loaded\",\"has_policy\":{has_policy},\"spooled_results\":{spooled_results},\"journal_entries\":{journal_entries},\"stale_temps_removed\":{stale_temps_removed},\"policy_corrupt\":{policy_corrupt},\"spool_corrupt\":{spool_corrupt},\"journal_corrupt\":{journal_corrupt},\"inventory_corrupt\":{inventory_corrupt}{}}}\n",
                instance()
            ),
            LogEvent::Enrolled { device_id } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"enrolled\",\"device_id\":\"{device_id}\"}}\n")
            }
            LogEvent::EnrollmentRefused => {
                format!("{{\"ts_ms\":{ts},\"event\":\"enrollment_refused\"{}}}\n", instance())
            }
            LogEvent::TlsFailure(cause) => {
                format!("{{\"ts_ms\":{ts},\"event\":\"tls_failure\",\"cause\":\"{}\"}}\n", cause.code())
            }
            LogEvent::ChannelAuthenticated { session_id, heartbeat_interval_s } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"channel_authenticated\",\"session_id\":\"{session_id}\",\"heartbeat_interval_s\":{heartbeat_interval_s}{}}}\n",
                instance()
            ),
            LogEvent::ChannelEnded { ending, wait_ms } => {
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"channel_ended\",\"ending\":\"{ending:?}\",\"wait_ms\":{wait_ms}}}\n"
                )
            }
            LogEvent::DeviceRevoked => format!("{{\"ts_ms\":{ts},\"event\":\"device_revoked\"}}\n"),
            LogEvent::RevocationCleared => format!("{{\"ts_ms\":{ts},\"event\":\"revocation_cleared\"}}\n"),
            LogEvent::TrustUnreadable => format!("{{\"ts_ms\":{ts},\"event\":\"trust_unreadable\"}}\n"),
            LogEvent::TrustChanged { what } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"trust_changed\",\"what\":\"{what}\"}}\n")
            }
            LogEvent::TrustRefused { what, reason } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"trust_refused\",\"what\":\"{what}\",\"reason\":\"{reason}\"}}\n")
            }
            LogEvent::UnsignedRefused { what } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"unsigned_refused\",\"what\":\"{what}\"}}\n")
            }
            LogEvent::IdentityReset => format!("{{\"ts_ms\":{ts},\"event\":\"identity_reset\"}}\n"),
            LogEvent::InventoryDelivered { section, generation, unchanged } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"inventory_delivered\",\"section\":\"{}\",\"generation\":{generation},\"unchanged\":{unchanged}}}\n",
                section.as_str()
            ),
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
            LogEvent::PolicyCacheCorrupt => format!("{{\"ts_ms\":{ts},\"event\":\"policy_cache_corrupt\"}}\n"),
            LogEvent::PolicyReportDelivered { family, sequence, duplicate } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"policy_report_delivered\",\"family\":\"{family}\",\"sequence\":{sequence},\"duplicate\":{duplicate}}}\n"
            ),
            LogEvent::PatchScanFinished { trigger, result, source, hresult } => {
                let hresult = hresult.map_or_else(|| "null".to_owned(), |code| format!("\"0x{code:08x}\""));
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"patch_scan_finished\",\"trigger\":\"{trigger}\",\"result\":\"{result}\",\"source\":\"{source}\",\"hresult\":{hresult}}}\n"
                )
            }
            LogEvent::PatchWorkStarted { operation, updates } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"patch_work_started\",\"operation\":\"{operation}\",\"updates\":{updates}}}\n"
            ),
            LogEvent::PatchWorkFinished { operation, code, hresult } => {
                let code = code.map_or_else(|| "null".to_owned(), |code| code.to_string());
                let hresult = hresult.map_or_else(|| "null".to_owned(), |code| format!("\"0x{code:08x}\""));
                format!(
                    "{{\"ts_ms\":{ts},\"event\":\"patch_work_finished\",\"operation\":\"{operation}\",\"code\":{code},\"hresult\":{hresult}}}\n"
                )
            }
            LogEvent::Update(status) => update_event(ts, &status),
            LogEvent::CandidateCannotRead { file } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"candidate_cannot_read\",\"file\":\"{file}\"}}\n")
            }
            LogEvent::UpdateRecordUnreadable => {
                format!("{{\"ts_ms\":{ts},\"event\":\"update_record_unreadable\"}}\n")
            }
            LogEvent::PolicyCheckLost => format!("{{\"ts_ms\":{ts},\"event\":\"policy_check_lost\"}}\n"),
            LogEvent::Terminal { terminal_id, state } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"terminal\",\"terminal_id\":\"{}\",\"state\":\"{state}\"}}\n",
                terminal_id.as_str()
            ),
            LogEvent::PatchScanStuck => format!("{{\"ts_ms\":{ts},\"event\":\"patch_scan_stuck\"}}\n"),
            LogEvent::Restart { result, error } => {
                let error = error.map_or_else(|| "null".to_owned(), |code| code.to_string());
                format!("{{\"ts_ms\":{ts},\"event\":\"restart\",\"result\":\"{result}\",\"error\":{error}}}\n")
            }
            LogEvent::Notice { state, people, shown, agreed, snoozes_used, fault } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"notice\",\"state\":\"{state}\",\"people\":{people},\"shown\":{shown},\"agreed\":{agreed},\"snoozes_used\":{snoozes_used},\"fault\":\"{}\"}}\n",
                fault.unwrap_or("none")
            ),
            LogEvent::PatchReportDelivered { sequence, duplicate } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"patch_report_delivered\",\"sequence\":{sequence},\"duplicate\":{duplicate}}}\n"
            ),
            LogEvent::PatchReportRejected { reason } => {
                format!("{{\"ts_ms\":{ts},\"event\":\"patch_report_rejected\",\"reason\":\"{reason}\"}}\n")
            }
            LogEvent::PolicyReportStale { family, accepted_sequence } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"policy_report_stale\",\"family\":\"{family}\",\"accepted_sequence\":{accepted_sequence}}}\n"
            ),
            LogEvent::PolicyReportRejected { family, sequence, reason } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"policy_report_rejected\",\"family\":\"{family}\",\"sequence\":{sequence},\"reason\":\"{}\"}}\n",
                reason.as_str()
            ),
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
            LogEvent::UninstallReportSent { report_id, source, mechanism } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"uninstall_report_sent\",\"report_id\":\"{report_id}\",\"source\":\"{}\",\"mechanism\":\"{}\"}}\n",
                source.as_str(),
                mechanism.as_str()
            ),
            LogEvent::UninstallReceiptReceived { report_id, status, confirmed_at_ms } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"uninstall_receipt_received\",\"report_id\":\"{report_id}\",\"status\":\"{}\",\"confirmed_at_ms\":{confirmed_at_ms}}}\n",
                status.as_str()
            ),
            LogEvent::UninstallReportRejected { report_id, reason } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"uninstall_report_rejected\",\"report_id\":\"{report_id}\",\"reason\":\"{}\"}}\n",
                reason.as_str()
            ),
            LogEvent::UninstallReceiptMissing { report_id, source } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"uninstall_receipt_missing\",\"report_id\":\"{report_id}\",\"source\":\"{}\"}}\n",
                source.as_str()
            ),
            LogEvent::UninstallSkippedUnsupported => {
                format!("{{\"ts_ms\":{ts},\"event\":\"uninstall_skipped_unsupported\"}}\n")
            }
            LogEvent::RemoteUninstallInitiated { request_id, report_id } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"remote_uninstall_initiated\",\"request_id\":\"{request_id}\",\"report_id\":\"{report_id}\"}}\n"
            ),
            LogEvent::RemoteUninstallFailed { request_id, report_id } => format!(
                "{{\"ts_ms\":{ts},\"event\":\"remote_uninstall_failed\",\"request_id\":\"{request_id}\",\"report_id\":\"{report_id}\"}}\n"
            ),
        };
        self.append_line(&line);
    }
}

/// Bounded single-worker background Windows inventory collector (`P1.6f`, `IN-1` to `IN-15`).
///
/// Keeps WMI/COM, Registry, SCM, and offline `NTUSER.DAT` collection off the main channel loop so
/// heartbeats, job offers, cancellations, and SCM shutdown signals are never delayed.
struct InventoryWorker {
    rx: mpsc::Receiver<Vec<InventoryReading>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for InventoryWorker {
    fn drop(&mut self) {
        // Reap finished thread handle cleanly without blocking SCM shutdown if WMI is mid-query.
        if let Some(handle) = self.handle.take()
            && handle.is_finished()
        {
            let _ = handle.join();
        }
    }
}

/// Collects the requested native Windows inventory sections, reusing `hardware` for both `os` and
/// `readiness` to avoid duplicate WMI/SMBIOS probes (`P1.6d`, `P1.6e`, `P1.6f`).
#[must_use]
pub fn collect_windows_inventory_sections(
    boot_time_ms: u64,
    sections: &[InventorySection],
    clock: &InventoryClock,
) -> Vec<InventoryReading> {
    let want_hw = sections.contains(&InventorySection::Hardware);
    let want_os = sections.contains(&InventorySection::Os);
    let (hw_opt, os_opt) = match (want_hw, want_os) {
        (true, true) => {
            let (hw, os) = collect_hardware_and_os(boot_time_ms);
            (Some(hw), Some(os))
        }
        (true, false) => (Some(collect_hardware_inventory()), None),
        (false, true) => (None, Some(collect_os_inventory(boot_time_ms))),
        (false, false) => (None, None),
    };

    let finish = || clock.finish(&WindowsMonotonicClock, &SystemWallClock);
    let platform_time = (want_hw || want_os).then(finish);
    let mut out = Vec::with_capacity(sections.len());
    for &section in sections {
        let data = match section {
            InventorySection::Hardware => hw_opt.clone().map(|hw| InventorySectionData::Hardware(Box::new(hw))),
            InventorySection::Os => os_opt.clone().map(|os| InventorySectionData::Os(Box::new(os))),
            InventorySection::Network => Some(InventorySectionData::Network(Box::new(collect_network_inventory()))),
            InventorySection::Software => Some(InventorySectionData::Software(Box::new(collect_software_inventory()))),
            InventorySection::Services => Some(InventorySectionData::Services(Box::new(collect_services_inventory()))),
            InventorySection::Accounts => Some(InventorySectionData::Accounts(Box::new(collect_accounts_inventory()))),
            InventorySection::Readiness => {
                Some(InventorySectionData::Readiness(Box::new(collect_readiness_inventory(hw_opt.as_ref()))))
            }
        };
        if let Some(data) = data {
            let time = match section {
                InventorySection::Hardware | InventorySection::Os => platform_time,
                _ => Some(finish()),
            };
            if let Some(time) = time {
                out.push(InventoryReading { data, time });
            }
        }
    }
    out
}

/// How long the service waits for the first look at the capabilities before its loop begins without it.
const FIRST_LOOK: Duration = Duration::from_secs(120);
/// How old the machine's capabilities may be before they are asked for again.
const CAPABILITIES_AGE: Duration = Duration::from_secs(60);
/// After this time a thread that asks for them counts as lost.
const CAPABILITIES_LOST: Duration = Duration::from_secs(600);

/// What the machine can do, as it was seen last (`PR-67`). To find out takes a tenth of a second, and minutes if an interface
/// of Windows hangs. So a thread asks for it: once before the loop begins, and then whenever the answer is old (`RT-51`).
#[derive(Clone)]
struct Capabilities {
    seen: Arc<Mutex<Seen>>,
    /// Asks Windows, and waits for it.
    probe: fn() -> BTreeMap<String, Capability>,
}

#[derive(Default)]
struct Seen {
    what: Option<BTreeMap<String, Capability>>,
    at: Option<Instant>,
    /// Since when a thread has been asking.
    asking_since: Option<Instant>,
}

impl Capabilities {
    fn new(probe: fn() -> BTreeMap<String, Capability>) -> Self {
        Self { seen: Arc::default(), probe }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Asks Windows, here and now.
    fn ask(&self) -> BTreeMap<String, Capability> {
        let what = (self.probe)();
        let mut seen = self.seen();
        (seen.what, seen.at) = (Some(what.clone()), Some(Instant::now()));
        what
    }

    /// Waits for the first look, unless the service is told to stop meanwhile.
    fn first(&self, stops: impl Fn() -> bool) {
        let (here, began) = (self.clone(), Instant::now());
        if thread::Builder::new().name("ownrmm-caps".to_owned()).spawn(move || drop(here.ask())).is_err() {
            return;
        }
        while self.seen().what.is_none() && !stops() && began.elapsed() < FIRST_LOOK {
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Gives what was seen last, and has a thread look again if that is too long ago.
    fn last(&self) -> BTreeMap<String, Capability> {
        let mut seen = self.seen();
        let Some(what) = seen.what.clone() else {
            drop(seen);
            return self.ask();
        };
        let is_older = |at: Option<Instant>, age| at.is_none_or(|at| at.elapsed() >= age);
        if is_older(seen.at, CAPABILITIES_AGE) && is_older(seen.asking_since, CAPABILITIES_LOST) {
            let here = self.clone();
            let asks = move || {
                here.ask();
                here.seen().asking_since = None;
            };
            if thread::Builder::new().name("ownrmm-caps".to_owned()).spawn(asks).is_ok() {
                seen.asking_since = Some(Instant::now());
            }
        }
        what
    }
}

/// What a policy cycle asks of Windows, on whatever thread it runs.
struct WindowsPolicyMachine {
    defender: super::defender::WindowsDefenderBackend,
    capabilities: Capabilities,
}

impl PolicyMachine for WindowsPolicyMachine {
    fn os_info(&self) -> OsInfo {
        read_windows_hello_os_info()
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.capabilities.ask()
    }

    fn observe_defender(&mut self) -> DefenderObservationSnapshot {
        super::defender::observe_windows_defender()
    }

    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        Some(&mut self.defender)
    }

    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        Some(Box::new(WindowsMonotonicClock))
    }
}

/// Production Windows [`AgentDriver`] wiring `WindowsStorage`, `WindowsDpapiKeyCustody`,
/// `WindowsMonotonicClock`, `WindowsProcessRunner`, `ServiceSignal`, and `ServiceFileEventLog`.
pub struct WindowsAgentDriver {
    storage: WindowsStorage,
    keys: WindowsDpapiKeyCustody,
    mono: WindowsMonotonicClock,
    wall: SystemWallClock,
    rng: OsRandom,
    log: ServiceFileEventLog,
    processes: Box<dyn ProcessRunner>,
    signal: Arc<ServiceSignal>,
    wsc_watcher: Option<WscChangeRegistration>,
    enroll_token_path: PathBuf,
    boot_time_ms: u64,
    cpu_sampler: Mutex<CpuUsageSampler>,
    inventory_worker: Option<InventoryWorker>,
    defender: super::defender::WindowsDefenderBackend,
    capabilities: Capabilities,
    terminals: Terminals<ConPtyHost>,
    updates: super::wua::WuaBackend,
    notices: NoticeThread<super::notice::WindowsDesk>,
    rustdesk_id: Arc<super::rustdesk_ask::IdOfRustDesk>,
    rustdesk_observer: crate::os::remote_access_parse::BoundedRustDeskObserver,
    service_name: Option<String>,
    exe_path: Option<PathBuf>,
    /// The agent's own update. Only the service has it.
    own_updates: Option<WindowsUpdates>,
    /// When it was last tried to set that up, and for which version.
    own_updates_ms: u64,
    version: Version,
    /// Somebody woke the service because of a request, and it may be one about the update record (`UP-3`).
    looks_for_new_record: bool,
    /// This process is the service, and says so to whoever asks on this PC (`SI-74`).
    speaks: bool,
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
    /// Looks at what the machine can do, before the agent's loop begins: `hello` needs it, and the server waits for a `hello`
    /// for 10 seconds only (`RT-51`, `PR-58`).
    pub fn look_at_capabilities(&self) {
        self.capabilities.first(|| self.signal.is_shutdown_requested());
    }

    /// The same terminals, for whoever hears of a stop or a sleep before the agent's loop does (`RT-36`, `RT-49`).
    #[must_use]
    pub fn terminals(&self) -> Terminals<ConPtyHost> {
        self.terminals.clone()
    }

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
        let now_mono = mono.now_ms();
        let now_awake = super::update::awake_ms().unwrap_or(now_mono);
        let now_wall = wall.unix_ms();
        let boot_time_ms = now_wall.saturating_sub(now_mono);
        let boot_id = super::boot_id::ensure_boot_id();
        let rustdesk_id = Arc::new(super::rustdesk_ask::IdOfRustDesk::open(
            Arc::new(storage.clone()),
            Arc::new(OsRandom),
            boot_id,
            now_awake,
            now_wall,
        ));
        let mut cpu_sampler = CpuUsageSampler::new();
        if let Some(raw_cpu) = read_windows_cpu_times() {
            cpu_sampler.seed(now_mono, raw_cpu);
        }
        trust_local::forget_answers(&storage);
        update_local::forget_answers(&storage);
        let processes = Box::new(WindowsProcessRunner::for_service(storage.clone()));
        let wsc_watcher = WscChangeRegistration::try_register(Arc::clone(&signal));
        let terminals = Terminals::new(ConPtyHost::new(storage.root()));
        Self {
            storage,
            keys,
            mono,
            wall,
            rng: OsRandom,
            log: ServiceFileEventLog::new(log_path),
            processes,
            signal,
            wsc_watcher,
            enroll_token_path,
            boot_time_ms,
            cpu_sampler: Mutex::new(cpu_sampler),
            inventory_worker: None,
            defender: super::defender::WindowsDefenderBackend,
            capabilities: Capabilities::new(|| probe_windows_capabilities(None, None)),
            terminals,
            updates: super::wua::WuaBackend::default(),
            notices: NoticeThread::new(super::notice::WindowsDesk::new),
            rustdesk_id,
            rustdesk_observer: crate::os::remote_access_parse::BoundedRustDeskObserver::new(
                crate::os::remote_access_parse::DEFAULT_RUSTDESK_QUICK_WAIT,
            ),
            service_name: None,
            exe_path: None,
            own_updates: None,
            own_updates_ms: 0,
            version: Version::new(0, 0, 0),
            looks_for_new_record: false,
            speaks: false,
        }
    }

    /// Configures the registered SCM service name and custody-verified executable path for detached remote
    /// uninstall cleanup (`PR-183`, `PR-185`).
    #[must_use]
    pub fn with_uninstall_context(mut self, service_name: String, exe_path: PathBuf) -> Self {
        self.service_name = Some(service_name);
        self.exe_path = Some(exe_path);
        self
    }

    /// Lets this process say on this PC what it enforces (`SI-74`). Only the service does: a word counts beside the process
    /// that Windows names for the service, and another process would only wipe out the one that counts.
    #[must_use]
    pub fn speaking_for_the_service(mut self, version: Version) -> Self {
        self.speaks = true;
        self.version = version;
        self.find_own_updates();
        self
    }

    /// An agent that trusts no release key has this too and announces nothing (`PR-209`). It has to read its own program for
    /// it, which somebody can have open for themselves alone. So it is asked again.
    fn find_own_updates(&mut self) {
        if self.speaks
            && self.own_updates.is_none()
            && let (Some(program), Some(service)) = (self.exe_path.clone(), self.service_name.clone())
        {
            self.own_updates_ms = self.awake_ms();
            let state_dir = self.storage.root().to_path_buf();
            self.own_updates = WindowsUpdates::new(program, state_dir, service, self.version);
        }
    }

    /// Returns `true` iff dynamic `wscapi.dll` `WscRegisterForChanges` registration succeeded (`DF-47`, `DF-48`).
    #[must_use]
    pub const fn is_wsc_change_watcher_active(&self) -> bool {
        self.wsc_watcher.is_some()
    }

    /// Replaces the process runner (used by tests and `P1.6g`).
    #[cfg(test)]
    pub fn with_process_runner(mut self, runner: Box<dyn ProcessRunner>) -> Self {
        self.processes = runner;
        self
    }

    /// Swaps the shutdown signal handle between synthetic loopback verification sessions (`P1.6f`).
    pub(super) fn replace_signal(&mut self, signal: Arc<ServiceSignal>) {
        self.wsc_watcher = None;
        self.wsc_watcher = WscChangeRegistration::try_register(Arc::clone(&signal));
        self.signal = signal;
    }
}

/// Maximum volume enumeration iterations when collecting heartbeat disk metrics (`P2.6b`).
const MAX_HEARTBEAT_VOLUME_ITERATIONS: usize = 512;

/// Reads cumulative idle/kernel/user CPU times via Win32 `GetSystemTimes` (`PR-60`, `P2.6b`).
pub(crate) fn read_windows_cpu_times() -> Option<RawCpuTimes> {
    let mut idle = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: all three `FILETIME` out-pointers are valid writable stack structs.
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(RawCpuTimes::from_filetime_parts(
        idle.dwLowDateTime,
        idle.dwHighDateTime,
        kernel.dwLowDateTime,
        kernel.dwHighDateTime,
        user.dwLowDateTime,
        user.dwHighDateTime,
    ))
}

fn query_fixed_disk(mount: &str) -> Option<Disk> {
    let mount_wide = to_wide_null(mount).ok()?;
    // SAFETY: `mount_wide` is NUL-terminated UTF-16.
    let drive_type = unsafe { GetDriveTypeW(mount_wide.as_ptr()) };
    if drive_type != DRIVE_FIXED {
        return None;
    }
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `mount_wide` is NUL-terminated UTF-16 and all three output pointers are valid.
    let ok = unsafe { GetDiskFreeSpaceExW(mount_wide.as_ptr(), &mut free_avail, &mut total_bytes, &mut total_free) };
    if ok == 0 {
        return None;
    }
    build_heartbeat_disk(mount, total_bytes, total_free)
}

/// Enumerates all accessible local fixed volumes for `heartbeat.disks` (`PR-60`, `P2.6b`).
///
/// Uses `FindFirstVolumeW` / `FindNextVolumeW` with one canonical mount per volume GUID so volumes mounted
/// at multiple paths are never double-counted; falls back to `GetLogicalDrives()` if volume enumeration is
/// unavailable (e.g. restricted token). Missing, offline, or zero-byte volumes are skipped cleanly.
pub(super) fn collect_windows_heartbeat_disks() -> Vec<Disk> {
    let mut disks = Vec::new();
    let mut vol_name_buf = [0u16; 128];
    // SAFETY: `vol_name_buf` is valid for 128 UTF-16 code units.
    let raw_find = unsafe { FindFirstVolumeW(vol_name_buf.as_mut_ptr(), vol_name_buf.len() as u32) };
    if let Some(find_handle) = OwnedVolumeFindHandle::new(raw_find) {
        let mut iterations = 0usize;
        loop {
            iterations += 1;
            let end = vol_name_buf.iter().position(|&u| u == 0).unwrap_or(vol_name_buf.len());
            if let Some(mounts) = read_volume_mount_paths(&vol_name_buf[..=end.min(vol_name_buf.len() - 1)])
                && let Some(canonical) = select_canonical_volume_mount(&mounts)
                && let Some(disk) = query_fixed_disk(&canonical)
            {
                disks.push(disk);
            }
            if iterations >= MAX_HEARTBEAT_VOLUME_ITERATIONS {
                break;
            }
            vol_name_buf.fill(0);
            // SAFETY: `find_handle` is valid and `vol_name_buf` holds 128 UTF-16 code units.
            if unsafe { FindNextVolumeW(find_handle.raw(), vol_name_buf.as_mut_ptr(), vol_name_buf.len() as u32) } == 0
            {
                break;
            }
        }
    } else {
        // Fallback when volume-GUID enumeration is unavailable: scan fixed drive letters `A:\`..`Z:\`.
        // SAFETY: `GetLogicalDrives` takes no arguments and returns a 26-bit drive mask.
        let mask = unsafe { GetLogicalDrives() };
        for bit in 0..26u8 {
            if (mask & (1u32 << bit)) != 0 {
                let letter = (b'A' + bit) as char;
                let mount = format!("{letter}:\\");
                if let Some(disk) = query_fixed_disk(&mount) {
                    disks.push(disk);
                }
            }
        }
    }
    finalize_heartbeat_disks(disks)
}

pub(crate) fn read_windows_telemetry(
    mono: &WindowsMonotonicClock,
    cpu_sampler: &Mutex<CpuUsageSampler>,
) -> HostTelemetry {
    let now_mono = mono.now_ms();
    let uptime_s = now_mono / 1_000;

    let cpu_permille = {
        let mut guard = cpu_sampler.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match read_windows_cpu_times() {
            Some(raw) => guard.record(now_mono, raw),
            None => {
                guard.reset();
                0
            }
        }
    };

    let mut mem_status: MEMORYSTATUSEX = unsafe { mem::zeroed() };
    mem_status.dwLength = u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(0);
    // SAFETY: `dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()`.
    let raw_mem = if unsafe { GlobalMemoryStatusEx(&mut mem_status) } != 0 {
        Some(RawMemoryStatus { total_phys_bytes: mem_status.ullTotalPhys, avail_phys_bytes: mem_status.ullAvailPhys })
    } else {
        None
    };
    let (mem_total_kib, mem_used_kib) = parse_memory_kib(raw_mem);
    let disks = collect_windows_heartbeat_disks();
    let pending_reboot = collect_pending_reboot().value.is_some_and(|p| p.required);

    HostTelemetry { uptime_s, cpu_permille, mem_total_kib, mem_used_kib, disks, pending_reboot }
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
            let mut zeroes = [0u8; MAX_ENROLL_TOKEN_FILE_BYTES];
            let mut written: u32 = 0;
            // SAFETY: overwrite up to `MAX_ENROLL_TOKEN_FILE_BYTES` with zeroes before unlinking (`PR-133`).
            let _ = unsafe {
                WriteFile(
                    handle.raw(),
                    zeroes.as_ptr(),
                    u32::try_from(zeroes.len()).unwrap_or(0),
                    &mut written,
                    ptr::null_mut(),
                )
            };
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

/// A line about the agent's own update. Its reason is from a fixed list (`PR-102`).
fn update_event(ts: u64, status: &UpdateStatus) -> String {
    let state = match status.state {
        UpdateState::Refused => "refused",
        UpdateState::Downloading => "downloading",
        UpdateState::Verified => "verified",
        UpdateState::Installed => "installed",
        UpdateState::Failed => "failed",
        UpdateState::RolledBack => "rolled_back",
    };
    let reason = status.reason.as_deref().unwrap_or("none");
    let version = status.version;
    format!(
        "{{\"ts_ms\":{ts},\"event\":\"agent_update\",\"state\":\"{state}\",\"version\":\"{version}\",\"reason\":\"{reason}\"}}\n"
    )
}

/// The policies that this agent enforces, with the highest schema of each (`PR-65`).
///
/// The policy of the updates is among them only when `windows-updates` is enabled (`WU-140`, `WU-147`).
/// `P3.2d5` turns that feature on by default.
pub(super) fn policy_schemas() -> BTreeMap<String, u16> {
    let mut schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)]);
    if ownrmm_agent_core::patch::WINDOWS_UPDATES {
        schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
    }
    schemas
}

#[cfg(target_arch = "aarch64")]
pub(crate) const WINDOWS_TARGET: &str = "aarch64-pc-windows-msvc";

#[cfg(not(target_arch = "aarch64"))]
pub(crate) const WINDOWS_TARGET: &str = "x86_64-pc-windows-msvc";

impl AgentDriver for WindowsAgentDriver {
    fn storage(&self) -> &dyn Storage {
        &self.storage
    }

    fn keys(&self) -> &dyn KeyCustody {
        &self.keys
    }

    fn policy_cache(&self) -> Option<&dyn PolicyCacheCustody> {
        Some(&self.keys)
    }

    fn mono_clock(&self) -> &dyn MonotonicClock {
        &self.mono
    }

    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        Some(Box::new(WindowsMonotonicClock))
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
        read_windows_hello_os_info()
    }

    fn agent_target(&self) -> String {
        WINDOWS_TARGET.to_owned()
    }

    fn timezone(&self) -> Timezone {
        read_windows_timezone_detailed()
    }

    fn boot_time_ms(&self) -> u64 {
        self.boot_time_ms
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.capabilities.last()
    }

    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        policy_schemas()
    }

    fn telemetry(&self) -> HostTelemetry {
        read_windows_telemetry(&self.mono, &self.cpu_sampler)
    }

    fn metered_state(&self) -> MeteredState {
        MeteredState::Unmetered
    }

    fn supports_interpreter(&self, interpreter: Interpreter) -> bool {
        resolve_trusted_interpreter(interpreter).is_ok()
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

    fn log_policy_refusal(&mut self, settings: &[String], count: u32) {
        let message = trust_local::format_policy_refusal_event(settings, count);
        super::msi::log_event(EVENTLOG_WARNING_TYPE, super::msi::EVENT_POLICY_REFUSED, &message);
    }

    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        read_protected_enroll_token(&self.enroll_token_path)
    }

    fn erase_enrollment_token(&mut self) {
        erase_protected_enroll_token(&self.enroll_token_path);
    }

    fn finish_installation(&mut self, in_force: Option<&TrustAnchor>) {
        // Only the fixed place. What a job named elsewhere is the job's to delete.
        if let Some(folder) = self.enroll_token_path.parent() {
            let left_over = |input: &EnrollInput| is_left_over(input, in_force);
            let _ = super::msi::erase_input(&folder.join(ENROLL_INPUT_FILE_NAME), &left_over);
        }
        if in_force.is_some() {
            let _ = keep_join(&self.storage, &self.rng);
        }
    }

    fn settle_trust(&self) -> Result<(), StorageError> {
        settle_trust(&self.storage, &self.rng).map_err(|_| StorageError::Io(std::io::ErrorKind::Other))
    }

    fn say_enforced(&self, in_force: Option<&TrustAnchor>) -> Result<(), StorageError> {
        match in_force {
            _ if !self.speaks => Ok(()),
            Some(anchor) => super::state_value::say(anchor),
            None => super::state_value::take_back(),
        }
    }

    fn own_name(&self) -> Option<String> {
        read_own_name()
    }

    fn trust_text(&self) -> TrustText {
        super::trust::read_text(&self.storage)
    }

    fn set_trust_text(&self, text: &TrustText) -> Result<(), StorageError> {
        let damaged = StorageError::Io(std::io::ErrorKind::InvalidData);
        let raw = self.storage.read_file(CONFIG_FILE_NAME, MAX_CONFIG_BYTES)?;
        let mut config = ServiceConfig::parse_bytes(&raw).map_err(|_| damaged)?;
        if config.trust == *text {
            return Ok(());
        }
        config.trust.clone_from(text);
        let raw = config.to_canonical_bytes().map_err(|_| damaged)?;
        write_atomic(&self.storage, CONFIG_FILE_NAME, &raw, &self.rng).map_err(|error| match error {
            StoreError::Storage(error) => error,
            _ => StorageError::Io(std::io::ErrorKind::Other),
        })
    }

    fn take_local_trust_request(&mut self) -> Option<LocalTrustRequest> {
        if !self.signal.take_local_request() {
            return None;
        }
        self.looks_for_new_record = true;
        let request = trust_local::take_request(&self.storage, self.wall.unix_ms());
        if request.is_some() {
            // There may be another one. It is looked for at the next turn.
            self.signal.notify_local_request();
        }
        request
    }

    fn answer_local_trust_request(&mut self, request_id: &Id, outcome: LocalTrustOutcome) {
        trust_local::leave_answer(&self.storage, &self.rng, request_id, outcome);
    }

    fn answer_local_trust_request_with_weaker(
        &mut self,
        request_id: &Id,
        outcome: LocalTrustOutcome,
        weaker: &[String],
    ) {
        trust_local::leave_answer_with_weaker(&self.storage, &self.rng, request_id, outcome, weaker);
    }

    fn awake_ms(&self) -> u64 {
        // Windows gives no reason for which this could fail. The other clock runs through a sleep and is otherwise as good.
        super::update::awake_ms().unwrap_or_else(|| self.mono.now_ms())
    }

    fn can_update(&self) -> bool {
        self.own_updates.is_some()
    }

    fn update_backend(&mut self) -> Option<&mut dyn UpdateBackend> {
        self.own_updates.as_mut().map(|updates| updates as &mut dyn UpdateBackend)
    }

    fn update_phase(&self) -> Phase {
        match (&self.own_updates, &self.exe_path, &self.service_name) {
            (Some(updates), ..) => updates.phase(),
            // This service could not read its own program. If there is anything of an update, it may be the candidate.
            (None, Some(program), Some(service)) if self.speaks && update_is_there(program, service) => {
                Phase::Probation
            }
            _ => Phase::NoUpdate,
        }
    }

    fn take_update_wake(&mut self) -> bool {
        if self.own_updates.is_none() && self.awake_ms().saturating_sub(self.own_updates_ms) >= PHASE_LOOK_MS {
            self.find_own_updates();
        }
        self.signal.take_update_wake()
    }

    fn take_new_record_request(&mut self) -> Option<NewRecordRequest> {
        if !std::mem::take(&mut self.looks_for_new_record) {
            return None;
        }
        let request = update_local::take_request(&self.storage, self.wall.unix_ms());
        self.looks_for_new_record = request.is_some();
        request
    }

    fn answer_new_record_request(&mut self, request_id: &Id, outcome: NewRecordOutcome) {
        update_local::leave_answer(&self.storage, &self.rng, request_id, outcome);
    }

    fn take_resume_event(&mut self) -> bool {
        let resumed = self.signal.take_resume_event();
        if resumed {
            // Re-baseline CPU times on sleep/hibernate resume so sleep intervals never skew cpu_permille.
            let mut guard = self.cpu_sampler.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.reset();
            if let Some(raw) = read_windows_cpu_times() {
                guard.seed(self.mono.now_ms(), raw);
            }
        }
        resumed
    }

    fn take_wsc_change_event(&mut self) -> bool {
        self.signal.take_wsc_change_event()
    }

    fn is_shutdown_requested(&self) -> bool {
        self.signal.is_shutdown_requested()
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        self.signal.wait_ms(duration_ms);
    }

    fn start_inventory_collection(&mut self, sections: &[InventorySection], clock: InventoryClock) -> bool {
        if self.inventory_worker.is_some() {
            return false;
        }
        let sections_owned = sections.to_vec();
        let boot_time_ms = self.boot_time_ms;
        let (tx, rx) = mpsc::sync_channel(1);
        match thread::Builder::new().name("ownrmm-inv".to_owned()).spawn(move || {
            let collected = collect_windows_inventory_sections(boot_time_ms, &sections_owned, &clock);
            let _ = tx.send(collected);
        }) {
            Ok(handle) => {
                self.inventory_worker = Some(InventoryWorker { rx, handle: Some(handle) });
                true
            }
            Err(_) => false,
        }
    }

    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
        let state = self.inventory_worker.as_ref()?.rx.try_recv();
        match state {
            Ok(collected) => {
                if let Some(mut worker) = self.inventory_worker.take()
                    && let Some(handle) = worker.handle.take()
                {
                    let _ = handle.join();
                }
                Some(collected)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                if let Some(mut worker) = self.inventory_worker.take()
                    && let Some(handle) = worker.handle.take()
                {
                    let _ = handle.join();
                }
                Some(Vec::new())
            }
        }
    }

    fn observe_defender(&self) -> DefenderObservationSnapshot {
        super::defender::observe_windows_defender()
    }

    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        Some(&mut self.defender)
    }

    /// Each of these questions waits for other programs, some for 30 seconds, so none belongs on the loop (`RT-51`).
    fn detached_machine(&self) -> Option<Box<dyn PolicyMachine + Send>> {
        Some(Box::new(WindowsPolicyMachine {
            defender: super::defender::WindowsDefenderBackend,
            capabilities: self.capabilities.clone(),
        }))
    }

    fn terminal_backend(&mut self) -> Option<&mut dyn TerminalBackend> {
        Some(&mut self.terminals)
    }

    fn patch_backend(&mut self) -> Option<&mut dyn PatchBackend> {
        Some(&mut self.updates)
    }

    fn local_clock(&self) -> Box<dyn ownrmm_agent_core::os::LocalClock> {
        Box::new(super::local_clock::ZoneClock::read())
    }

    /// Only the service can start a process in somebody's session, so only it has this (`WU-85`).
    fn notice_backend(&mut self) -> Option<&mut dyn NoticeBackend> {
        if self.speaks { Some(&mut self.notices) } else { None }
    }

    // Without the feature the trait's own answer stands: it cannot (`WU-136`).
    #[cfg(feature = "windows-updates")]
    fn restart_machine(&mut self, has_people: bool) -> Result<(), u32> {
        super::restarting::restart_machine(has_people)
    }

    fn is_on_battery(&self) -> bool {
        super::local_clock::is_on_battery()
    }

    fn poll_event_log_matches(
        &self,
        rules: &[EventLogWatchSpec],
        local_wall_now_ms: u64,
        scan_cap: u32,
    ) -> Vec<EventLogRuleObservation> {
        super::event_log::poll_windows_event_log_matches(rules, local_wall_now_ms, scan_cap)
    }

    fn detached_event_log(&self) -> Option<ownrmm_agent_core::event_log::ReadsEventLog> {
        Some(Box::new(super::event_log::poll_windows_event_log_matches))
    }

    fn backup_machine(&self) -> Option<Box<dyn ownrmm_agent_core::backup::BackupMachine>> {
        Some(Box::new(super::backup::WindowsBackupMachine))
    }

    fn observe_running_processes(&self) -> ObservedProcesses {
        super::remote_access::collect_windows_running_processes()
    }

    fn observe_rustdesk_state(&self) -> ObservedRustDeskState {
        // `RT-51`, `TM-39`, `TM-40`: run user-profile `RustDesk2.toml` and RustDesk helper probes on a
        // bounded background worker so an obstructed profile can never freeze the main `AgentLoop` thread.
        let id = Arc::clone(&self.rustdesk_id);
        let awake_ms = self.awake_ms();
        let wall_ms = self.wall.unix_ms();
        self.rustdesk_observer
            .observe(move || super::remote_access::collect_windows_rustdesk_state(&id, awake_ms, wall_ms))
    }

    fn uninstall_actor(&self) -> UninstallActorReport {
        super::uninstall::capture_current_windows_actor()
    }

    fn take_local_uninstall_request(&mut self) -> Option<LocalUninstallRequest> {
        if self.signal.is_os_shutdown() {
            return None;
        }
        super::uninstall::take_staged_uninstall_request(&self.storage, self.wall.unix_ms())
    }

    fn on_local_uninstall_outcome(&mut self, outcome: &UninstallReportOutcome) {
        super::uninstall::write_staged_uninstall_status(&self.storage, outcome);
    }

    fn begin_remote_uninstall(
        &mut self,
        _request_id: &Id,
        _leave: ownrmm_agent_core::trust::UninstallLeave,
    ) -> LocalUninstallAction {
        super::uninstall::begin_windows_remote_uninstall(
            self.service_name.as_deref(),
            &self.storage,
            &self.keys,
            self.exe_path.as_deref(),
        )
    }
}

#[cfg(test)]
mod door_tests {
    use super::*;

    /// `WU-147`: a build without `windows-updates` does not read the policy of the updates. `main.rs` has the rest of it.
    #[test]
    fn wu_147_only_a_windows_updates_build_reads_the_policy_of_the_updates() {
        assert_eq!(policy_schemas().contains_key(WINDOWS_UPDATE_FAMILY), cfg!(feature = "windows-updates"));
        assert!(policy_schemas().contains_key(DEFENDER_FAMILY));
    }
}

#[cfg(test)]
mod capability_tests {
    use std::sync::atomic::AtomicU32;

    use super::*;

    /// How often the stand-in for Windows was asked, and whether it answers.
    static ASKED: AtomicU32 = AtomicU32::new(0);
    static ANSWERS: AtomicBool = AtomicBool::new(false);

    fn probe() -> BTreeMap<String, Capability> {
        let number = ASKED.fetch_add(1, Ordering::SeqCst) + 1;
        while !ANSWERS.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(5));
        }
        let what = Capability { available: true, value: Some(number.to_string()), detail: None };
        BTreeMap::from([("answer".to_owned(), what)])
    }

    fn number(what: &BTreeMap<String, Capability>) -> Option<&str> {
        what.get("answer")?.value.as_deref()
    }

    /// Waits until the thread is done.
    fn settles(capabilities: &Capabilities) {
        ANSWERS.store(true, Ordering::SeqCst);
        let end = Instant::now() + Duration::from_secs(20);
        while capabilities.seen().what.is_none() || capabilities.seen().asking_since.is_some() {
            assert!(Instant::now() < end, "the thread never came back");
            thread::sleep(Duration::from_millis(5));
        }
        ANSWERS.store(false, Ordering::SeqCst);
    }

    #[test]
    fn rt_51_the_loop_gets_the_last_answer_and_a_thread_looks_again() {
        let capabilities = Capabilities::new(probe);
        // Windows does not answer, and the service is told to stop after a moment.
        let began = Instant::now();
        capabilities.first(|| began.elapsed() > Duration::from_millis(200));
        // Without the stop it would be two minutes.
        assert!(began.elapsed() < Duration::from_secs(60));
        settles(&capabilities);
        assert_eq!(number(&capabilities.last()), Some("1"));
        assert_eq!(ASKED.load(Ordering::SeqCst), 1, "the answer is young");

        // It is a minute old, and Windows does not answer again until the test lets it. The loop gets the old one, and one thread
        // asks. A look that waited would never come back.
        capabilities.seen().at = Instant::now().checked_sub(CAPABILITIES_AGE);
        for _ in 0..20 {
            assert_eq!(number(&capabilities.last()), Some("1"));
        }
        settles(&capabilities);
        assert_eq!((number(&capabilities.last()), ASKED.load(Ordering::SeqCst)), (Some("2"), 2));
    }
}
