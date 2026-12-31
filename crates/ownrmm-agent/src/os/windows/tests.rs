//! Windows custody, DPAPI, ACL, reparse-point, delete-pending, handle/port hygiene, SCM service lifecycle,
//! boot-before-network, crash recovery, and SCM-stop-while-running tests (`P1.6c`, `TM-9`, `TM-16`, `TM-39`,
//! `TM-40`, `PR-53`, `PR-78`, `PR-133`, `PR-141`, `PR-146`).

#![expect(unsafe_code, reason = "Windows tests construct real NTFS reparse points, ACLs, and delete-pending handles")]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::os::windows::fs::{symlink_dir, symlink_file};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::agent::{
    AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, ChannelTransport, LoopStep, OpenedChannel,
};
use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, ServerTimeEstimator};
use ownrmm_agent_core::os::{
    AgentDriver, KeyCustody, KeySlot, ProcessError, ProcessExit, ProcessHandle, ProcessRunner, ProcessSpec, Storage,
    StorageError,
};
use ownrmm_agent_core::store::{IdentityState, SpooledOutputChunk, write_atomic};
use ownrmm_agent_core::transport::{EnrollResult, TransportError};
use ownrmm_proto::channel::{Framed, ServerFrame, Welcome, close};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken};
use ownrmm_proto::job::{Interpreter, JobOffer, START_GRANT_FEATURE};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::sign::SigningKey;
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, FILETIME, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    UNPROTECTED_DACL_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, DeleteFileW, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, OPEN_EXISTING, READ_CONTROL, SetFileInformationByHandle,
    WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{SERVICE_AUTO_START, SERVICE_WIN32_OWN_PROCESS};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    TerminateProcess, WaitForSingleObject,
};

use super::acl::{
    AclPolicy, AclViolation, CustodyError, OwnedSecurityDescriptor, SDDL_PROGRAM_DIR, SDDL_STATE_DIR, SidBuf,
    apply_protected_dacl, ensure_protected_dir, open_no_follow, verify_ancestors, verify_handle_custody,
    verify_path_custody,
};
use super::dpapi::WindowsDpapiKeyCustody;
use super::driver::{ServiceSignal, WindowsAgentDriver, WindowsMonotonicClock};
use super::handle::{OwnedHandle, path_to_wide_null};
use super::inspect::{current_pid, current_process_handle_count, process_listening_ports, verify_non_admin_denied};
use super::service::{
    ENROLL_TOKEN_FILE_NAME, FAILURE_RESET_PERIOD_S, FAILURE_RESTART_DELAYS_MS, InstallOptions,
    RESET_IDENTITY_REQUEST_PATH, install_service, process_pending_identity_reset, query_service_config,
    request_identity_reset, stage_enrollment_token, uninstall_service,
};
use super::storage::WindowsStorage;
use crate::os::service_path::verify_quoted_service_command;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Coordinates process-wide `GetProcessHandleCount` assertions against sibling tests running in the same
/// `ownrmm_agent` test binary: handle-measuring tests take an exclusive write guard so concurrent child
/// processes, pipes, SCM handles, or COM/WMI threads from other tests never distort the process-wide handle
/// count, while non-measuring tests take a shared read guard and still execute in parallel with each other.
static PROCESS_HANDLE_BARRIER: std::sync::RwLock<()> = std::sync::RwLock::new(());

pub(super) fn handle_measurement_exclusive() -> std::sync::RwLockWriteGuard<'static, ()> {
    PROCESS_HANDLE_BARRIER.write().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn handle_activity_shared() -> std::sync::RwLockReadGuard<'static, ()> {
    PROCESS_HANDLE_BARRIER.read().unwrap_or_else(|e| e.into_inner())
}

/// RAII temporary directory that resets ACLs to allow cleanup even after `SYSTEM`-only or restrictive ACL tests.
struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
        let pid = current_pid();
        let dir = std::env::temp_dir().join(format!("ownrmm-p16c-{label}-{pid}-{seq}"));
        let _ = fs::create_dir_all(&dir);
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        // Restore Administrators + SYSTEM full control recursively before deleting test files.
        relax_tree_for_cleanup(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn relax_tree_for_cleanup(path: &Path) {
    let _ = apply_protected_dacl(path, SDDL_STATE_DIR);
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(h) = open_no_follow(&p, 0) {
                let is_rp = super::acl::handle_is_reparse_point(h.raw()).unwrap_or(false);
                let is_dir = super::acl::handle_is_directory(h.raw()).unwrap_or(false);
                drop(h);
                if is_rp {
                    let _ = if is_dir { fs::remove_dir(&p) } else { fs::remove_file(&p) };
                } else if is_dir {
                    relax_tree_for_cleanup(&p);
                } else {
                    let _ = apply_protected_dacl(&p, SDDL_STATE_DIR);
                }
            }
        }
    }
}

/// Applies an arbitrary (potentially insecure) DACL for negative testing.
fn apply_test_dacl(path: &Path, sddl: Option<&str>, protected: bool) {
    let h = open_no_follow(path, WRITE_DAC | READ_CONTROL).expect("open for test WRITE_DAC");
    let flags = DACL_SECURITY_INFORMATION
        | if protected { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
    match sddl {
        Some(spec) => {
            let sd = OwnedSecurityDescriptor::from_sddl(spec).expect("valid test SDDL");
            let dacl = sd.dacl_ptr().expect("test DACL pointer");
            // SAFETY: `h` has `WRITE_DAC`, `dacl` lives inside `sd`.
            let rc = unsafe {
                SetSecurityInfo(h.raw(), SE_FILE_OBJECT, flags, ptr::null_mut(), ptr::null_mut(), dacl, ptr::null_mut())
            };
            assert_eq!(rc, ERROR_SUCCESS, "SetSecurityInfo(test DACL) failed with {rc}");
        }
        None => {
            // NULL DACL grants Everyone Full Control — used solely to prove custody checks reject it.
            // SAFETY: `h` has `WRITE_DAC`; passing null `pDacl` sets a NULL DACL.
            let rc = unsafe {
                SetSecurityInfo(
                    h.raw(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, ERROR_SUCCESS, "SetSecurityInfo(NULL DACL) failed with {rc}");
        }
    }
}

#[test]
fn p1_6c_tm_39_acl_custody_accepts_hardened_and_rejects_invalid_acls_and_writable_ancestors() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("acl");
    let state_dir = root.path().join("state");
    ensure_protected_dir(&state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false)
        .expect("hardened state dir should pass ProtectedState");

    let cfg_file = state_dir.join("config.json");
    fs::write(&cfg_file, br#"{"format":1,"origin_host":"agent.example.test"}"#).expect("write config");
    apply_protected_dacl(&cfg_file, SDDL_STATE_DIR).expect("harden config");
    verify_path_custody(&cfg_file, AclPolicy::ProtectedState, false).expect("hardened config passes");

    // 1. Standard user (`BUILTIN\Users`) write ACE must be rejected!
    apply_test_dacl(&cfg_file, Some("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)"), true);
    assert_eq!(
        verify_path_custody(&cfg_file, AclPolicy::ProtectedState, false),
        Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed))
    );
    assert_eq!(
        verify_path_custody(&cfg_file, AclPolicy::ProgramBinary, false),
        Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed))
    );

    // 2. Standard user read-only ACE is allowed on ProgramBinary, but forbidden on ProtectedState!
    apply_test_dacl(&cfg_file, Some(SDDL_PROGRAM_DIR), true);
    verify_path_custody(&cfg_file, AclPolicy::ProgramBinary, false).expect("Users RX allowed on ProgramBinary");
    assert_eq!(
        verify_path_custody(&cfg_file, AclPolicy::ProtectedState, false),
        Err(CustodyError::InvalidAcl(AclViolation::UnauthorizedPrincipalAccess))
    );

    // 3. NULL DACL (world-writable) must be rejected!
    apply_test_dacl(&cfg_file, None, true);
    assert_eq!(
        verify_path_custody(&cfg_file, AclPolicy::ProgramBinary, false),
        Err(CustodyError::InvalidAcl(AclViolation::NullDacl))
    );

    // 4. Unprotected DACL (inheritance enabled) must be rejected!
    apply_test_dacl(&cfg_file, Some("D:(A;;FA;;;SY)(A;;FA;;;BA)"), false);
    assert_eq!(
        verify_path_custody(&cfg_file, AclPolicy::ProtectedState, false),
        Err(CustodyError::InvalidAcl(AclViolation::UnprotectedDacl))
    );

    // 5. SystemOnlyKey must reject Administrators read/write ACE!
    apply_test_dacl(&cfg_file, Some(SDDL_STATE_DIR), true);
    assert!(matches!(
        verify_path_custody(&cfg_file, AclPolicy::SystemOnlyKey, false),
        Err(CustodyError::InvalidAcl(AclViolation::UntrustedOwner | AclViolation::UnauthorizedPrincipalAccess))
    ));

    // 6. Writable non-admin ancestor directory must be rejected when ancestor check is enabled (TM-39)!
    let user_writable_parent = root.path().join("user_writable_parent");
    fs::create_dir(&user_writable_parent).expect("create parent");
    apply_test_dacl(&user_writable_parent, Some("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"), true);
    let inner_exe = user_writable_parent.join("ownrmm-agent.exe");
    fs::write(&inner_exe, b"stub").expect("write stub exe");
    apply_protected_dacl(&inner_exe, SDDL_PROGRAM_DIR).expect("harden leaf");
    assert_eq!(
        verify_path_custody(&inner_exe, AclPolicy::ProgramBinary, true),
        Err(CustodyError::WritableNonAdminAncestor)
    );

    // 7. Standard Windows OS ancestors (`C:\`, `C:\ProgramData`, `C:\Program Files`, owned by TrustedInstaller/SYSTEM)
    //    pass admin-only ancestor verification (`TM-39`).
    verify_ancestors(Path::new(r"C:\ProgramData\OwnRMM-nonexistent-check"), true)
        .expect("C:\\ and C:\\ProgramData must pass ancestor check");
    verify_ancestors(Path::new(r"C:\Program Files\OwnRMM-nonexistent-check\ownrmm-agent.exe"), true)
        .expect("C:\\ and C:\\Program Files must pass ancestor check");

    // 8. A file owned by a user SID (neither `SYSTEM` nor `BUILTIN\Administrators`) is rejected as
    //    `UntrustedOwner` even when its DACL is otherwise protected, and re-hardening with `SDDL_STATE_DIR`
    //    restores `BUILTIN\Administrators` ownership so it passes.
    let cur_user = SidBuf::current_process_user().expect("current process user SID");
    let sys_sid = SidBuf::well_known(WinLocalSystemSid).expect("SYSTEM SID");
    let admins_sid = SidBuf::well_known(WinBuiltinAdministratorsSid).expect("Administrators SID");
    if !sys_sid.equals(cur_user.as_psid()) && !admins_sid.equals(cur_user.as_psid()) {
        let user_owned = state_dir.join("user_owned.json");
        fs::write(&user_owned, b"{}").expect("write user-owned file");
        let h = open_no_follow(&user_owned, WRITE_OWNER | WRITE_DAC | READ_CONTROL).expect("open for user owner");
        let sd = OwnedSecurityDescriptor::from_sddl("D:P(A;;FA;;;SY)(A;;FA;;;BA)").expect("dacl");
        let dacl = sd.dacl_ptr().expect("dacl ptr");
        // SAFETY: `h` has `WRITE_OWNER | WRITE_DAC`; `cur_user` is the calling process's own `TokenUser`.
        let rc = unsafe {
            SetSecurityInfo(
                h.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                cur_user.as_psid(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        assert_eq!(rc, ERROR_SUCCESS, "SetSecurityInfo(user owner) failed with {rc}");
        drop(h);
        assert_eq!(
            verify_path_custody(&user_owned, AclPolicy::ProtectedState, false),
            Err(CustodyError::InvalidAcl(AclViolation::UntrustedOwner))
        );
        assert_eq!(
            verify_path_custody(&user_owned, AclPolicy::ProgramBinary, false),
            Err(CustodyError::InvalidAcl(AclViolation::UntrustedOwner))
        );
        apply_protected_dacl(&user_owned, SDDL_STATE_DIR).expect("restore BA owner");
        verify_path_custody(&user_owned, AclPolicy::ProtectedState, false).expect("restored BA owner passes");
    }
}

#[test]
fn p1_6c_tm_39_non_administrator_restricted_token_is_denied_protected_paths() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("nonadmin");
    let state_dir = root.path().join("state");
    ensure_protected_dir(&state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("create protected dir");

    let config_file = state_dir.join("config.json");
    fs::write(&config_file, br#"{"format":1,"origin_host":"agent.example.test"}"#).expect("write config");
    apply_protected_dacl(&config_file, SDDL_STATE_DIR).expect("harden config");

    let prog_file = state_dir.join("ownrmm-agent.exe");
    fs::write(&prog_file, b"binary").expect("write binary");
    apply_protected_dacl(&prog_file, SDDL_PROGRAM_DIR).expect("harden binary");

    // Non-admin restricted token must be denied READ and WRITE on ProtectedState config.json,
    // and denied WRITE on ProgramBinary ownrmm-agent.exe!
    assert!(
        verify_non_admin_denied(&config_file, GENERIC_WRITE).expect("restricted write check on config"),
        "non-admin must be denied WRITE to config.json"
    );
    assert!(
        verify_non_admin_denied(&config_file, GENERIC_READ).expect("restricted read check on config"),
        "non-admin must be denied READ to ProtectedState config.json"
    );
    assert!(
        verify_non_admin_denied(&prog_file, GENERIC_WRITE).expect("restricted write check on program"),
        "non-admin must be denied WRITE to program binary"
    );
}

#[test]
fn p1_6c_tm_39_reparse_points_symlinks_and_junctions_are_rejected() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("reparse");
    let state_dir = root.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open WindowsStorage");
    let mut tested_any = false;

    // 1. Symlink file inside state directory must be refused by WindowsStorage and verify_path_custody.
    let target_file = root.path().join("outside.txt");
    fs::write(&target_file, b"secret-outside").expect("write outside target");
    let link_file = state_dir.join("symlink.cache");
    if symlink_file(&target_file, &link_file).is_ok() {
        tested_any = true;
        assert_eq!(verify_path_custody(&link_file, AclPolicy::ProtectedState, false), Err(CustodyError::ReparsePoint));
        assert_eq!(storage.read_file("symlink.cache", 4096), Err(StorageError::PermissionDenied));
        assert_eq!(storage.remove_file("symlink.cache"), Err(StorageError::PermissionDenied));
    }

    // 2. Directory symlink inside state directory must be refused as an ancestor too!
    let outside_dir = root.path().join("outside_dir");
    fs::create_dir(&outside_dir).expect("create outside dir");
    fs::write(outside_dir.join("escaped.txt"), b"nope").expect("write escaped");
    let link_dir = state_dir.join("sub");
    if symlink_dir(&outside_dir, &link_dir).is_ok() {
        tested_any = true;
        assert_eq!(verify_path_custody(&link_dir, AclPolicy::ProtectedState, false), Err(CustodyError::ReparsePoint));
        assert_eq!(storage.read_file("sub/escaped.txt", 4096), Err(StorageError::PermissionDenied));
        assert_eq!(storage.ensure_dir("sub/nested"), Err(StorageError::PermissionDenied));
        assert_eq!(storage.remove_dir("sub"), Err(StorageError::PermissionDenied));
    }

    // 3. NTFS directory junction (works even without SeCreateSymbolicLinkPrivilege!) must also be refused!
    let junction_dir = state_dir.join("junc");
    let status = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_dir)
        .arg(&outside_dir)
        .status();
    if status.is_ok_and(|s| s.success()) {
        tested_any = true;
        assert_eq!(
            verify_path_custody(&junction_dir, AclPolicy::ProtectedState, false),
            Err(CustodyError::ReparsePoint)
        );
        assert_eq!(storage.read_file("junc/escaped.txt", 4096), Err(StorageError::PermissionDenied));
        assert_eq!(storage.remove_dir("junc"), Err(StorageError::PermissionDenied));
    }

    assert!(tested_any, "at least one NTFS reparse point (symlink or junction) must be created and rejected");
}

#[test]
fn p1_6c_d11_tm_1_dpapi_key_custody_protects_and_persists_across_restarts() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("dpapi");
    let keys_dir = root.path().join("keys");

    let mut active_seed = [0u8; 32];
    let mut pending_seed = [0u8; 32];
    OsRandom.fill_bytes(&mut active_seed).expect("draw active seed");
    OsRandom.fill_bytes(&mut pending_seed).expect("draw pending seed");

    {
        let custody = WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("open dpapi custody");
        assert_eq!(custody.load_seed(KeySlot::Active).expect("empty active"), None);
        custody.store_seed(KeySlot::Active, &active_seed).expect("store active");
        custody.store_seed(KeySlot::Pending, &pending_seed).expect("store pending");

        // Debug output must never reveal key bytes (`TM-1`).
        let dbg = format!("{custody:?}");
        assert!(!dbg.contains(&ownrmm_proto::encoding::hex_encode(&active_seed)));

        // Raw on-disk file must be DPAPI ciphertext, never containing the plaintext seed (`D-11`).
        let raw_active = fs::read(keys_dir.join("device.active.dpapi")).expect("read raw active blob");
        assert!(raw_active.len() > 32);
        assert!(!raw_active.windows(32).any(|w| w == active_seed), "plaintext seed leaked on disk");
    }

    // Re-open fresh custody instance (simulating service restart) and confirm exact seed recovery!
    let reopened = WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("reopen dpapi custody");
    assert_eq!(reopened.load_seed(KeySlot::Active).expect("reload active"), Some(active_seed));
    assert_eq!(reopened.load_seed(KeySlot::Pending).expect("reload pending"), Some(pending_seed));

    // Cross-slot substitution must fail DPAPI entropy check!
    let pending_blob = fs::read(keys_dir.join("device.pending.dpapi")).expect("read pending blob");
    fs::write(keys_dir.join("device.active.dpapi"), &pending_blob).expect("swap blobs");
    assert_eq!(reopened.load_seed(KeySlot::Active), Err(StorageError::PermissionDenied));

    // Erase removes the files cleanly.
    reopened.erase_seed(KeySlot::Active).expect("erase active");
    reopened.erase_seed(KeySlot::Pending).expect("erase pending");
    assert_eq!(reopened.load_seed(KeySlot::Active).expect("erased active"), None);
    assert_eq!(reopened.load_seed(KeySlot::Pending).expect("erased pending"), None);
}

#[test]
fn p1_6c_tm_40_file_pending_deletion_is_detected_and_handled_without_corruption() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("delpend");
    let state_dir = root.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open WindowsStorage");

    write_atomic(&storage, "policy.cache", b"version-1", &OsRandom).expect("write v1");
    let target = state_dir.join("policy.cache");
    let target_w = path_to_wide_null(&target).expect("wide target");

    // Part A: Classic Win32 `FileDispositionInfo` (non-POSIX) delete-pending state.
    // Unlike `DeleteFileW` on Windows 10 1903+/Server 2022+ (which uses POSIX unlink semantics when the
    // handle shares delete access), `FileDispositionInfo` keeps the directory entry blocked in
    // `STATUS_DELETE_PENDING` until the last open handle closes.
    // SAFETY: valid wide path, handle wrapped in `OwnedHandle`.
    let raw_holder = unsafe {
        CreateFileW(
            target_w.as_ptr(),
            GENERIC_READ | READ_CONTROL | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    assert_ne!(raw_holder, INVALID_HANDLE_VALUE, "open holder failed: {}", unsafe { GetLastError() });
    let holder = OwnedHandle::new(raw_holder).expect("holder handle");

    let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `holder` is open with `DELETE` and `disp` matches `FileDispositionInfo`.
    let set_ok = unsafe {
        SetFileInformationByHandle(
            holder.raw(),
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast::<c_void>(),
            u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(0),
        )
    };
    assert_ne!(set_ok, 0, "SetFileInformationByHandle(FileDispositionInfo) failed: {}", unsafe { GetLastError() });

    // 1. `verify_handle_custody` on the open handle detects `DeletePending` explicitly!
    assert_eq!(verify_handle_custody(holder.raw(), AclPolicy::ProtectedState), Err(CustodyError::DeletePending));

    // 2. Reading a delete-pending path fails cleanly (Win32 maps `STATUS_DELETE_PENDING` to `ERROR_ACCESS_DENIED`),
    //    never returning truncated or corrupt bytes.
    assert!(matches!(
        storage.read_file("policy.cache", 1024),
        Err(StorageError::PermissionDenied | StorageError::InterruptedReplace)
    ));

    // 3. Attempting an atomic replace while the namespace entry is blocked in classic `DeletePending` fails
    //    cleanly with `InterruptedReplace` (after bounded retries) rather than hanging or panicking, and
    //    removes its temporary file cleanly.
    let err =
        write_atomic(&storage, "policy.cache", b"version-2", &OsRandom).expect_err("replace while delete-pending");
    assert_eq!(err, ownrmm_agent_core::store::StoreError::Storage(StorageError::InterruptedReplace));
    let remaining = storage.list_dir("").expect("list state dir after interrupted replace");
    assert!(
        !remaining.iter().any(|name| name.contains(".tmp")),
        "interrupted replace left temporary files behind: {remaining:?}"
    );

    // 4. Release the holder handle: NTFS finalizes deletion and the very next atomic write succeeds!
    drop(holder);
    write_atomic(&storage, "policy.cache", b"version-2", &OsRandom).expect("write v2 after holder closed");
    assert_eq!(storage.read_file("policy.cache", 1024).expect("read v2"), b"version-2");

    // Part B: Modern `DeleteFileW` while a `FILE_SHARE_DELETE` handle stays open.
    // On Windows 10 1903+ / Server 2022+ NTFS this uses POSIX unlink semantics (the handle reports
    // `DeletePending` while the directory name is freed immediately); on older NTFS it behaves like Part A.
    // In both cases `verify_handle_custody` detects `DeletePending` and atomic replace never corrupts state.
    // SAFETY: valid wide path, handle wrapped in `OwnedHandle`.
    let raw_holder2 = unsafe {
        CreateFileW(
            target_w.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    assert_ne!(raw_holder2, INVALID_HANDLE_VALUE, "open holder2 failed: {}", unsafe { GetLastError() });
    let holder2 = OwnedHandle::new(raw_holder2).expect("holder2 handle");

    // SAFETY: marks `policy.cache` for deletion while `holder2` keeps the old inode alive.
    assert_ne!(unsafe { DeleteFileW(target_w.as_ptr()) }, 0, "DeleteFileW failed");
    assert_eq!(verify_handle_custody(holder2.raw(), AclPolicy::ProtectedState), Err(CustodyError::DeletePending));

    match write_atomic(&storage, "policy.cache", b"version-3", &OsRandom) {
        Ok(()) => {
            // POSIX-delete NTFS: replacement succeeded atomically without corrupting the new target.
            assert_eq!(storage.read_file("policy.cache", 1024).expect("read v3 while holder2 open"), b"version-3");
            drop(holder2);
        }
        Err(ownrmm_agent_core::store::StoreError::Storage(StorageError::InterruptedReplace)) => {
            // Classic NTFS: replacement refused cleanly until the last handle closes.
            drop(holder2);
            write_atomic(&storage, "policy.cache", b"version-3", &OsRandom).expect("write v3 after holder2 closed");
        }
        Err(other) => panic!("unexpected error replacing after DeleteFileW: {other:?}"),
    }
    assert_eq!(storage.read_file("policy.cache", 1024).expect("read final v3"), b"version-3");
    assert_eq!(storage.list_dir("").expect("list final state dir"), vec!["policy.cache".to_owned()]);
}

#[test]
fn p1_6c_tm_9_tm_16_handle_hygiene_and_zero_listening_ports() {
    let _exclusive = handle_measurement_exclusive();
    let root = TempTestDir::new("hygiene");
    let state_dir = root.path().join("state");
    let keys_dir = root.path().join("keys");
    let storage = WindowsStorage::for_test_dir(state_dir).expect("open storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir).expect("open dpapi");

    // Warm up once so OS lazily initialized handles (e.g. DPAPI RPC / crypto provider) are already open.
    write_atomic(&storage, "warm.cache", b"warm", &OsRandom).expect("warm write");
    let seed = [0x42u8; 32];
    keys.store_seed(KeySlot::Active, &seed).expect("warm dpapi store");
    let _ = keys.load_seed(KeySlot::Active).expect("warm dpapi load");

    let before = current_process_handle_count().expect("handle count before");
    for i in 0..60u32 {
        let payload = format!("iteration-{i}");
        write_atomic(&storage, "loop.cache", payload.as_bytes(), &OsRandom).expect("atomic write");
        let read = storage.read_file("loop.cache", 1024).expect("read");
        assert_eq!(read, payload.as_bytes());
        let _ = storage.list_dir("").expect("list");
        keys.store_seed(KeySlot::Pending, &seed).expect("dpapi store");
        assert_eq!(keys.load_seed(KeySlot::Pending).expect("dpapi load"), Some(seed));
    }
    let after = current_process_handle_count().expect("handle count after");
    assert!(
        after <= before.saturating_add(32),
        "possible Win32 handle leak across 60 custody cycles: before={before}, after={after}"
    );

    // TM-9: agent process owns zero listening TCP ports and zero bound UDP ports.
    let ports = process_listening_ports(current_pid()).expect("query listening ports");
    assert!(ports.is_empty(), "agent process must open no listening port (TM-9), found: {ports:?}");
}

#[test]
fn p1_6c_pr_53_windows_monotonic_clock_counts_sleep_and_is_monotonic() {
    let clock = WindowsMonotonicClock;
    assert!(clock.counts_sleep(), "GetTickCount64 counts system sleep (PR-53, PR-146)");
    let t1 = clock.now_ms();
    thread::sleep(Duration::from_millis(30));
    let t2 = clock.now_ms();
    assert!(t2 >= t1.saturating_add(15), "monotonic clock did not advance: t1={t1}, t2={t2}");
}

/// RAII cleanup guard for SCM test service registration so a panicked test never leaves a service behind.
struct ScmTestServiceGuard {
    name: String,
}

impl Drop for ScmTestServiceGuard {
    fn drop(&mut self) {
        let _ = uninstall_service(&self.name);
    }
}

#[test]
fn p1_6c_scm_service_install_query_quoted_path_failure_actions_and_uninstall() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("scm");
    let exe_copy = root.path().join("OwnRMM Service Dir").join("ownrmm-agent.exe");
    fs::create_dir_all(exe_copy.parent().expect("parent")).expect("create dir with space");
    fs::write(&exe_copy, b"stub-agent-binary").expect("write stub exe");
    apply_protected_dacl(&exe_copy, SDDL_PROGRAM_DIR).expect("harden stub exe");

    let state_dir = root.path().join("state");
    let svc_name = format!("OwnRMMAgentTest_{}", current_pid());
    let _guard = ScmTestServiceGuard { name: svc_name.clone() };

    let opts = InstallOptions {
        service_name: svc_name.clone(),
        display_name: format!("OwnRMM Agent Test {}", current_pid()),
        exe_path: exe_copy.clone(),
        state_dir: state_dir.clone(),
        config: Some(crate::os::config::ServiceConfig {
            origin: ownrmm_agent_core::transport::AgentOrigin::new("agent.example.test").expect("origin"),
            pins: ownrmm_agent_core::tls::TlsPinSet::empty(),
            proxy: None,
            trust: ownrmm_agent_core::trust::TrustText::Absent,
            #[cfg(feature = "dev-ca")]
            dev_ca_path: None,
            #[cfg(feature = "dev-ca")]
            connect_addr: None,
        }),
        enroll_token: None,
        trust: crate::os::msi_setup::Asked::Unsigned,
        check_ancestors_admin_only: false,
    };

    // PK-22: while a removal is not finished, its clean-up may still delete what is written here.
    ensure_protected_dir(&state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("protected state folder");
    let mark = state_dir.join(crate::os::msi_setup::REMOVAL_MARK);
    fs::write(&mark, "").expect("write the removal mark");
    let refused = install_service(&opts).expect_err("installed in the middle of a removal");
    assert!(refused.contains("msiexec"), "it does not say what to do: {refused}");
    assert!(mark.exists() && !state_dir.join("config.json").exists());
    fs::remove_file(&mark).expect("remove the removal mark");

    let info = match install_service(&opts) {
        Ok(info) => info,
        Err(msg) if msg.contains("administrator privilege required") => {
            eprintln!("SKIPPED SCM registration check: {msg}");
            return;
        }
        Err(msg) => panic!("install_service failed: {msg}"),
    };

    // Verify LocalSystem, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, quoted path with spaces, and
    // escalating failure recovery actions!
    assert_eq!(info.service_type, SERVICE_WIN32_OWN_PROCESS);
    assert_eq!(info.start_type, SERVICE_AUTO_START);
    assert!(
        info.service_start_name.eq_ignore_ascii_case("LocalSystem"),
        "expected LocalSystem, got `{}`",
        info.service_start_name
    );
    let parsed = verify_quoted_service_command(&info.binary_path_name).expect("SCM path must be strictly quoted");
    assert_eq!(PathBuf::from(parsed.exe_path), exe_copy);
    assert_eq!(info.failure_reset_period_s, FAILURE_RESET_PERIOD_S);
    assert_eq!(info.failure_restart_delays_ms.as_slice(), FAILURE_RESTART_DELAYS_MS.as_slice());
    assert!(info.failure_actions_on_non_crash, "non-crash failure actions flag must be enabled");

    // Independent read-back via `query_service_config`.
    let queried = query_service_config(&svc_name).expect("query installed service");
    assert_eq!(queried, info);

    // Uninstall cleanly and verify SCM reports it gone (`ERROR_SERVICE_DOES_NOT_EXIST` = 1060).
    uninstall_service(&svc_name).expect("uninstall test service");
    let deadline = Instant::now() + Duration::from_secs(2);
    let after_err = loop {
        match query_service_config(&svc_name) {
            Err(err) if err.contains("1060") => break err,
            other if Instant::now() >= deadline => {
                panic!("expected ERROR_SERVICE_DOES_NOT_EXIST (1060) after uninstall, got: {other:?}");
            }
            _ => thread::sleep(Duration::from_millis(25)),
        }
    };
    assert!(after_err.contains("1060"), "expected ERROR_SERVICE_DOES_NOT_EXIST (1060), got: {after_err}");
}

// ---------------------------------------------------------------------------------------------------------
// Real Windows Storage + DPAPI + ServiceSignal runtime proofs:
// boot-before-network, crash recovery, and SCM stop while work is running
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct BlockingTestProcessRunner {
    started: Arc<AtomicBool>,
    killed: Arc<AtomicBool>,
    next_handle: u64,
    active: Vec<ProcessHandle>,
}

impl ProcessRunner for BlockingTestProcessRunner {
    fn spawn(&mut self, _spec: ProcessSpec) -> Result<ProcessHandle, ProcessError> {
        let h = ProcessHandle(self.next_handle);
        self.next_handle += 1;
        self.active.push(h);
        self.started.store(true, Ordering::SeqCst);
        Ok(h)
    }

    fn drain_output(&mut self, _handle: ProcessHandle) -> Result<Vec<SpooledOutputChunk>, ProcessError> {
        Ok(Vec::new())
    }

    fn try_wait(&mut self, _handle: ProcessHandle) -> Result<Option<ProcessExit>, ProcessError> {
        Ok(None)
    }

    fn kill_tree(&mut self, handle: ProcessHandle) -> Result<(), ProcessError> {
        self.active.retain(|&h| h != handle);
        self.killed.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn kill_all(&mut self) {
        if !self.active.is_empty() {
            self.active.clear();
            self.killed.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Debug)]
struct ScriptedSession {
    offer: Option<JobOffer>,
    closed_with_going_away: Arc<AtomicBool>,
    open: bool,
    seq: u64,
}

impl ChannelSession for ScriptedSession {
    fn send_text(&mut self, _text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if let Some(offer) = self.offer.take() {
            let framed = Framed { seq: self.seq, re: None, frame: ServerFrame::JobOffer(offer) };
            self.seq += 1;
            let bytes = framed.encode(&EffectiveLimits::BUILT_IN).expect("encode offer");
            return Ok(ChannelEvent::Text(bytes));
        }
        thread::sleep(timeout.min(Duration::from_millis(25)));
        Ok(ChannelEvent::Timeout)
    }

    fn send_close(&mut self, code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.open = false;
        if code == close::GOING_AWAY {
            self.closed_with_going_away.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.open
    }
}

#[derive(Debug)]
struct BootAndStopTransport {
    network_up: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    closed_with_going_away: Arc<AtomicBool>,
    authenticated: Arc<AtomicBool>,
}

impl ChannelTransport for BootAndStopTransport {
    fn enroll(
        &mut self,
        _signing_key: &SigningKey,
        _token: &EnrollmentToken,
        _facts: EnrollFacts,
    ) -> Result<EnrollResult, TransportError> {
        Err(TransportError::DnsFailed)
    }

    fn open_channel(
        &mut self,
        _signing_key: &SigningKey,
        _device_id: &Id,
        _agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, TransportError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if !self.network_up.load(Ordering::SeqCst) {
            return Err(TransportError::DnsFailed);
        }
        let now_ms = 1_800_000_000_000u64;
        time_estimator.on_welcome(now_ms, mono_clock.now_ms(), mono_clock.counts_sleep()).expect("anchor clock");
        self.authenticated.store(true, Ordering::SeqCst);
        Ok(OpenedChannel {
            session: Box::new(ScriptedSession {
                offer: None,
                closed_with_going_away: Arc::clone(&self.closed_with_going_away),
                open: true,
                seq: 1,
            }),
            welcome: Welcome {
                session_id: Id::parse("01960000-0000-7000-8000-000000000010").expect("session id"),
                server_time_ms: now_ms,
                heartbeat_interval_s: 60,
                limits: Limits::default(),
                features: vec![START_GRANT_FEATURE.to_owned()],
            },
            effective_limits: EffectiveLimits::BUILT_IN,
        })
    }
}

#[test]
fn p1_6c_boot_before_network_scm_stop_and_crash_recovery_with_dpapi_identity() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("lifecycle");
    let state_dir = root.path().join("state");
    let keys_dir = root.path().join("keys");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("open dpapi");

    // Pre-seed a DPAPI-protected enrolled device identity (`D-11`).
    let mut seed = [0u8; 32];
    OsRandom.fill_bytes(&mut seed).expect("draw seed");
    let signing_key = SigningKey::from_seed(ownrmm_proto::sign::KeyFamily::Device, &seed);
    let device_id = Id::parse("01960000-0000-7000-8000-000000000099").expect("device id");
    keys.store_seed(KeySlot::Active, &seed).expect("store dpapi seed");

    // Seed an orphaned temp file (simulating crash mid-write, `TM-40`) and an enrolled identity.
    write_atomic(&storage, "policy.cache.tmp.deadbeef01020304", b"partial-crash", &OsRandom)
        .expect("write orphan temp");
    {
        let signal = Arc::new(ServiceSignal::new().expect("signal"));
        let driver = WindowsAgentDriver::new(
            storage.clone(),
            WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("keys"),
            state_dir.join("agent.log"),
            state_dir.join("enroll.token"),
            signal,
        );
        let mut agent =
            AgentLoop::open(AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0)), &driver).expect("open");
        // Orphaned temp must have been cleaned on startup (`TM-40`).
        assert!(!storage.list_dir("").expect("list").iter().any(|n| n.contains(".tmp.")));
        agent
            .store_mut()
            .save_identity(
                driver.storage(),
                IdentityState::Enrolled {
                    device_id: device_id.clone(),
                    public_key: signing_key.public_key().to_bytes(),
                    revoked: false,
                    pending_reenroll: None,
                },
                &OsRandom,
            )
            .expect("save enrolled identity");
    }

    // Now simulate boot BEFORE network is up, followed by network coming up, followed by SCM STOP while running!
    let signal = Arc::new(ServiceSignal::new().expect("signal"));
    let started = Arc::new(AtomicBool::new(false));
    let killed = Arc::new(AtomicBool::new(false));
    let mut runner = BlockingTestProcessRunner {
        started: Arc::clone(&started),
        killed: Arc::clone(&killed),
        next_handle: 1,
        active: Vec::new(),
    };
    // Simulate a running child process active at the moment SCM STOP arrives.
    let _running_handle = runner
        .spawn(ProcessSpec {
            job_id: Id::parse("01960000-0000-7000-8000-0000000000aa").expect("job id"),
            interpreter: Interpreter::Powershell,
            script_rel_path: "jobs/test/script.ps1".to_owned(),
            body: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            timeout_s: 60,
            output_cap_bytes: 1024,
        })
        .expect("spawn simulated running work");
    assert!(started.load(Ordering::SeqCst));

    let mut driver = WindowsAgentDriver::new(
        storage.clone(),
        WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("keys"),
        state_dir.join("agent.log"),
        state_dir.join("enroll.token"),
        Arc::clone(&signal),
    )
    .with_process_runner(Box::new(runner));

    let network_up = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicU64::new(0));
    let closed_with_going_away = Arc::new(AtomicBool::new(false));
    let authenticated = Arc::new(AtomicBool::new(false));
    let mut transport = BootAndStopTransport {
        network_up: Arc::clone(&network_up),
        attempts: Arc::clone(&attempts),
        closed_with_going_away: Arc::clone(&closed_with_going_away),
        authenticated: Arc::clone(&authenticated),
    };

    let mut loop_cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    loop_cfg.poll_slice_ms = 50;
    let mut agent = AgentLoop::open(loop_cfg, &driver).expect("reopen after restart");
    assert_eq!(agent.store().identity().device_id(), Some(&device_id));

    // Phase 1: network is down (boot before network) — wait until the first failed dial enters offline
    // backoff, then trigger SCM stop to confirm `wait_ms` wakes immediately on `request_shutdown()`.
    let sig_clone = Arc::clone(&signal);
    let attempts_clone = Arc::clone(&attempts);
    let stop_thread = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while attempts_clone.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(25));
        sig_clone.request_shutdown();
    });
    let t_start = Instant::now();
    let step = agent.step(&mut driver, &mut transport);
    stop_thread.join().expect("join stop thread");
    assert!(
        t_start.elapsed() < Duration::from_secs(3),
        "SCM stop during boot-before-network backoff must wake immediately (elapsed {:?})",
        t_start.elapsed()
    );
    assert!(matches!(step, LoopStep::SessionEnded { .. } | LoopStep::Shutdown));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    // Phase 2: fresh signal, network comes up, authenticates with DPAPI identity, then SCM STOP kills
    // running work and sends WebSocket close `1001` (`going away`) cleanly!
    let signal2 = Arc::new(ServiceSignal::new().expect("signal2"));
    let mut driver2 = WindowsAgentDriver::new(
        storage,
        WindowsDpapiKeyCustody::for_current_user_test(keys_dir).expect("keys"),
        state_dir.join("agent.log"),
        state_dir.join("enroll.token"),
        Arc::clone(&signal2),
    )
    .with_process_runner(Box::new(BlockingTestProcessRunner {
        started: Arc::new(AtomicBool::new(true)),
        killed: Arc::clone(&killed),
        next_handle: 2,
        active: vec![ProcessHandle(1)],
    }));
    network_up.store(true, Ordering::SeqCst);

    let sig2_clone = Arc::clone(&signal2);
    let auth_clone = Arc::clone(&authenticated);
    let stop_thread2 = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !auth_clone.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        sig2_clone.request_shutdown();
    });

    let t_stop = Instant::now();
    agent.run(&mut driver2, &mut transport);
    stop_thread2.join().expect("join stop thread 2");

    assert!(authenticated.load(Ordering::SeqCst), "agent must authenticate once network comes up");
    assert!(closed_with_going_away.load(Ordering::SeqCst), "SCM stop must send WebSocket close 1001");
    assert!(killed.load(Ordering::SeqCst), "SCM stop while work is running must terminate running process trees");
    assert!(
        t_stop.elapsed() < Duration::from_secs(5),
        "SCM stop while work is running took too long: {:?}",
        t_stop.elapsed()
    );
}

// ---------------------------------------------------------------------------------------------------------
// P1.6g · Run scripts in Session 0: Windows Job Object, dual-pipe streaming/cap, handle & PATH hygiene
// ---------------------------------------------------------------------------------------------------------

/// Serializes live PowerShell/CMD tests so `cargo test` neither starves 2-vCPU CI runners with parallel cold
/// .NET/PowerShell startups nor races `std::env::set_var("PATH", ...)` inside `verify_scripts`.
static WINDOWS_PROCESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// How long the first PowerShell of this test program may take. The longest one seen took more than 75 seconds.
const FIRST_POWERSHELL_LIMIT_S: u32 = 300;

/// Waits until one PowerShell has started, run a script and ended: once for this test program, whoever asks first.
///
/// On a CI runner that has just been made, the first one can need longer than the scripts of the tests may run
/// (`P1.16`, `P4.5b`). Those limits are what the tests are about, so they stay, and the first start is not one of the
/// things that they time. It is started as the agent starts a script, and it is not tried a second time.
///
/// Call it with the test's guards held, because it has open handles while it waits. It takes no lock itself.
fn wait_for_first_powershell() {
    static FIRST: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    if let Err(why) = FIRST.get_or_init(first_powershell) {
        panic!("the first PowerShell of this machine is not ready, so no test can time one: {why}");
    }
}

fn first_powershell() -> Result<(), String> {
    use std::io::Write as _;

    use super::process::WindowsProcessRunner;

    let root = TempTestDir::new("first-powershell");
    let storage = WindowsStorage::for_test_dir(root.path().join("state")).map_err(|error| error.to_string())?;
    storage.ensure_dir("jobs/first").map_err(|error| error.to_string())?;
    // It also loads the two modules that the tests' own scripts use.
    let body = "$me = Get-Process -Id $PID\nWrite-Output \"READY=$($me.Id -eq $PID)\"\n".to_owned();
    write_atomic(&storage, "jobs/first/script", body.as_bytes(), &OsRandom).map_err(|error| error.to_string())?;
    let mut runner = WindowsProcessRunner::for_dir(storage, false);
    let began = Instant::now();
    let handle = runner
        .spawn(ProcessSpec {
            job_id: Id::from_bytes([0xF1; 16]),
            interpreter: Interpreter::Powershell,
            script_rel_path: "jobs/first/script".to_owned(),
            body,
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            timeout_s: FIRST_POWERSHELL_LIMIT_S,
            output_cap_bytes: 65_536,
        })
        .map_err(|error| error.to_string())?;
    let mut output = Vec::new();
    // The runner ends the script at its limit. The second limit is for a runner that does not.
    let deadline = began + Duration::from_secs(u64::from(FIRST_POWERSHELL_LIMIT_S) + 15);
    let exit = loop {
        output.extend(runner.drain_output(handle).map_err(|error| error.to_string())?);
        if let Some(exit) = runner.try_wait(handle).map_err(|error| error.to_string())? {
            output.extend(runner.drain_output(handle).unwrap_or_default());
            break exit;
        }
        if Instant::now() >= deadline {
            let _ = runner.kill_tree(handle);
            return Err(format!("it was neither done nor ended after {:.0?}", began.elapsed()));
        }
        thread::sleep(Duration::from_millis(15));
    };
    let took = began.elapsed();
    let output: Vec<u8> = output.into_iter().flat_map(|chunk| chunk.data).collect();
    let output = String::from_utf8_lossy(&output);
    if exit != ProcessExit::Exited(0) || !output.contains("READY=True") {
        return Err(format!("after {took:.1?} of at most {FIRST_POWERSHELL_LIMIT_S} s: {exit:?}, output {output:?}"));
    }
    // Past the capture of a test that passes, so that every CI log says how long it was.
    let _ = writeln!(std::io::stderr(), "the first PowerShell was ready after {took:.1?}");
    Ok(())
}

#[test]
fn p1_6g_pr_138_tm_49_resolves_trusted_fixed_interpreters_and_ignores_poisoned_path() {
    use super::process::{resolve_trusted_interpreter, windows_system_directory};

    let _shared = handle_activity_shared();
    let sys_dir = windows_system_directory().expect("GetSystemDirectoryW");
    let ps = resolve_trusted_interpreter(Interpreter::Powershell).expect("PowerShell 5.1 must resolve");
    let cmd = resolve_trusted_interpreter(Interpreter::Cmd).expect("cmd.exe must resolve");
    assert!(
        ps.to_string_lossy().to_ascii_lowercase().starts_with(&sys_dir.to_ascii_lowercase()),
        "powershell path must live under System32: {ps:?}"
    );
    assert!(
        cmd.to_string_lossy().to_ascii_lowercase().starts_with(&sys_dir.to_ascii_lowercase()),
        "cmd path must live under System32: {cmd:?}"
    );
    assert_eq!(resolve_trusted_interpreter(Interpreter::Bash), Err(ProcessError::InterpreterUnavailable));
    assert_eq!(resolve_trusted_interpreter(Interpreter::Sh), Err(ProcessError::InterpreterUnavailable));
    assert_eq!(resolve_trusted_interpreter(Interpreter::Python3), Err(ProcessError::InterpreterUnavailable));

    // WindowsAgentDriver::supports_interpreter reports true ONLY for verified Windows interpreters.
    let root = TempTestDir::new("p16g-interp");
    let state_dir = root.path().join("state");
    let keys_dir = root.path().join("keys");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir).expect("open keys");
    let signal = Arc::new(ServiceSignal::new().expect("signal"));
    let driver = WindowsAgentDriver::new(storage, keys, state_dir.join("agent.log"), state_dir.join("tok"), signal);
    assert!(driver.supports_interpreter(Interpreter::Powershell));
    assert!(driver.supports_interpreter(Interpreter::Cmd));
    assert!(!driver.supports_interpreter(Interpreter::Bash));
    assert!(!driver.supports_interpreter(Interpreter::Osascript));
}

#[test]
fn p1_6g_verify_scripts_proves_powershell_cmd_unicode_metacharacters_flood_descendants_timeout_stop_and_handles() {
    use super::process::verify_scripts;

    let _exclusive = handle_measurement_exclusive();
    let _guard = WINDOWS_PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    wait_for_first_powershell();
    let root = TempTestDir::new("p16g-verify");
    let state_dir = root.path().join("state");
    let report = verify_scripts(&state_dir, false, false).expect("verify_scripts suite must pass on Windows");
    assert_eq!(report.checks_passed, 8, "all 8 built-in P1.6g script verification checks must pass");
    assert!(report.powershell_path.to_ascii_lowercase().ends_with(r"\windowspowershell\v1.0\powershell.exe"));
    assert!(report.cmd_path.to_ascii_lowercase().ends_with(r"\cmd.exe"));
    let drift = report.handles_after.saturating_sub(report.handles_before);
    assert!(
        drift <= 16,
        "handle count must stay stable across script runs (before={}, after={}, drift={})",
        report.handles_before,
        report.handles_after,
        drift
    );
}

/// A process of a script's tree. The open handle keeps its identifier from being given to another process.
struct TreeProcess {
    pid: u32,
    name: String,
    handle: OwnedHandle,
}

impl TreeProcess {
    fn open(pid: u32, name: &str) -> Option<Self> {
        let rights = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
        // SAFETY: takes no pointer; the handle cannot be inherited and is closed by `OwnedHandle`.
        let raw = unsafe { OpenProcess(rights, 0, pid) };
        Some(Self { pid, name: name.to_ascii_lowercase(), handle: OwnedHandle::new(raw)? })
    }

    fn has_ended(&self) -> bool {
        // SAFETY: the handle is open and has the right to wait.
        unsafe { WaitForSingleObject(self.handle.raw(), 0) == WAIT_OBJECT_0 }
    }

    /// For a test that failed, so that it leaves nothing behind.
    fn end(&self) {
        // SAFETY: the handle is open and has the right to end the process.
        let _ = unsafe { TerminateProcess(self.handle.raw(), 1) };
    }

    fn started(&self) -> u64 {
        let [mut created, mut exited, mut kernel, mut user] = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
        // SAFETY: the handle is open with the right to query, and the four places can be written.
        let ok = unsafe { GetProcessTimes(self.handle.raw(), &mut created, &mut exited, &mut kernel, &mut user) };
        assert_ne!(ok, 0, "the times of process {}", self.pid);
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)
    }

    /// The programs called `names` that this one started and that run now, as Windows itself lists them. Windows
    /// gives an identifier again, so one that is older than its parent is somebody else's child.
    fn children(&self, names: &[&str]) -> Vec<Self> {
        // SAFETY: takes no pointer; the handle it returns is closed by `OwnedHandle`.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        let snapshot = OwnedHandle::new(raw).expect("a snapshot of the processes");
        // SAFETY: `PROCESSENTRY32W` is plain data, for which all zeroes is a valid value.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).expect("a small structure");
        let mut children = Vec::new();
        // SAFETY: `snapshot` is an open Toolhelp snapshot and `entry.dwSize` is set.
        let mut more = unsafe { Process32FirstW(snapshot.raw(), &mut entry) };
        while more != 0 {
            let name = String::from_utf16_lossy(entry.szExeFile.split(|unit| *unit == 0).next().unwrap_or_default());
            if entry.th32ParentProcessID == self.pid
                && names.iter().any(|wanted| name.eq_ignore_ascii_case(wanted))
                && let Some(child) = Self::open(entry.th32ProcessID, &name)
                && child.started() >= self.started()
                && !child.has_ended()
            {
                children.push(child);
            }
            // SAFETY: as above.
            more = unsafe { Process32NextW(snapshot.raw(), &mut entry) };
        }
        children
    }
}

impl std::fmt::Debug for TreeProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.name, self.pid)
    }
}

#[test]
fn p1_6g_pr_141_tm_16_drop_of_runner_kills_entire_process_tree_via_job_object_kill_on_close() {
    use super::process::WindowsProcessRunner;

    let _shared = handle_activity_shared();
    let _guard = WINDOWS_PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = TempTestDir::new("p16g-drop");
    let state_dir = root.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir).expect("open storage");

    // `cmd.exe` and not PowerShell, and the tree is read from Windows and not from the script's output. With the first
    // PowerShell of a CI runner this test took 18 to 62 seconds, and once PowerShell had written nothing after 75
    // (`P1.16`). `verify_scripts` has the processes that a PowerShell script starts. The script here starts a second
    // `cmd.exe` that it does not wait for, and that one starts `ping`. Nothing ends by itself for ten minutes.
    storage.ensure_dir("jobs/drop-tree").expect("ensure_dir");
    let body = "@start \"\" /b \"%ComSpec%\" /d /c \"ping -n 600 127.0.0.1 >nul\"\n@ping -n 600 127.0.0.1 >nul\n";
    write_atomic(&storage, "jobs/drop-tree/script", body.as_bytes(), &OsRandom).expect("write script");

    let mut runner = WindowsProcessRunner::for_dir(storage.clone(), false);
    let handle = runner
        .spawn(ProcessSpec {
            job_id: Id::parse("01960000-0000-7000-8000-0000000000c1").expect("id"),
            interpreter: Interpreter::Cmd,
            script_rel_path: "jobs/drop-tree/script".to_owned(),
            body: body.to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            timeout_s: 600,
            output_cap_bytes: 65_536,
        })
        .expect("spawn");
    let script = TreeProcess::open(runner.child_pid(handle).expect("child pid"), "cmd.exe").expect("the script runs");

    // The whole tree stands: the script, the two that it started, and the one that the first of those started. The
    // console's own `conhost.exe` is left out: it is Windows' process, and ends when nobody uses the console.
    let deadline = Instant::now() + Duration::from_secs(75);
    let mut tree = loop {
        let mut children = script.children(&["cmd.exe", "ping.exe"]);
        let grandchildren: Vec<_> = children.iter().flat_map(|child| child.children(&["ping.exe"])).collect();
        if children.len() == 2 && grandchildren.len() == 1 {
            children.extend(grandchildren);
            break children;
        }
        let early_exit = runner.try_wait(handle).expect("the script is known");
        assert!(
            early_exit.is_none() && Instant::now() < deadline,
            "the script never had its tree (script={script:?}, children={children:?}, \
             grandchildren={grandchildren:?}, early_exit={early_exit:?}, output={:?})",
            runner.drain_output(handle)
        );
        thread::sleep(Duration::from_millis(25));
    };
    tree.push(script);
    for process in &tree {
        assert!(!process.has_ended(), "{process:?} should be running before the drop");
    }

    // Dropping the runner ends the Job Object, and with it every process in it. The drop is watched from outside: it
    // also reads the script's output to its end, and would come back late, but come back, from a tree that nothing
    // killed and that ended by itself (`P1.16`).
    let dropping = thread::spawn(move || drop(runner));
    let kill_deadline = Instant::now() + Duration::from_secs(10);
    while !tree.iter().all(TreeProcess::has_ended) && Instant::now() < kill_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let survivors: Vec<_> = tree.iter().filter(|process| !process.has_ended()).collect();
    for process in &survivors {
        process.end();
    }
    assert!(survivors.is_empty(), "of the tree {tree:?} these survived the drop: {survivors:?}");
    dropping.join().expect("the drop comes back");
}

#[test]
fn p1_6g_agent_loop_end_to_end_executes_real_powershell_and_cmd_jobs_through_start_grant() {
    use ownrmm_proto::channel::AgentFrame;
    use ownrmm_proto::encoding::Sha256Hex;
    use ownrmm_proto::job::{AgentJobState, FullOffer, JobAck, JobOutputAck, JobRef, JobResult, Script, StartGrant};

    use super::process::WindowsProcessRunner;

    let _shared = handle_activity_shared();
    let _guard = WINDOWS_PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    wait_for_first_powershell();

    #[derive(Debug)]
    struct JobScriptSession {
        offers: Vec<FullOffer>,
        offers_sent: bool,
        outputs: Arc<std::sync::Mutex<BTreeMap<Id, Vec<u8>>>>,
        results: Vec<JobResult>,
        inbound: std::collections::VecDeque<Vec<u8>>,
        seq: u64,
        open: bool,
        signal: Arc<ServiceSignal>,
    }

    impl ChannelSession for JobScriptSession {
        fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
            let framed = ownrmm_proto::channel::decode_agent_frame(text, &EffectiveLimits::BUILT_IN)
                .map_err(|_| TransportError::ProtocolEncode)?;
            match framed.frame {
                AgentFrame::Hello(_) => {
                    if !self.offers_sent {
                        self.offers_sent = true;
                        for offer in self.offers.clone() {
                            self.seq += 1;
                            let enc = Framed {
                                seq: self.seq,
                                re: None,
                                frame: ServerFrame::JobOffer(JobOffer::Full(Box::new(offer))),
                            }
                            .encode(&EffectiveLimits::BUILT_IN)
                            .expect("encode offer");
                            self.inbound.push_back(enc);
                        }
                    }
                }
                AgentFrame::JobAck(ack) => {
                    assert!(matches!(ack, JobAck::Accepted { .. }), "expected Accepted ack, got {ack:?}");
                }
                AgentFrame::JobStartRequest(req) => {
                    self.seq += 1;
                    let enc = Framed {
                        seq: self.seq,
                        re: Some(framed.seq),
                        frame: ServerFrame::JobStartGrant(StartGrant { job_id: req.job_id, nonce: req.nonce }),
                    }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("encode grant");
                    self.inbound.push_back(enc);
                }
                AgentFrame::JobOutput(piece) => {
                    let new_len = {
                        let mut guard = self.outputs.lock().expect("outputs lock");
                        let buf = guard.entry(piece.job_id.clone()).or_default();
                        if piece.offset == buf.len() as u64 {
                            buf.extend_from_slice(&piece.data.0);
                        }
                        buf.len() as u64
                    };
                    self.seq += 1;
                    let enc = Framed {
                        seq: self.seq,
                        re: None,
                        frame: ServerFrame::JobOutputAck(JobOutputAck { job_id: piece.job_id, received: new_len }),
                    }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("encode output_ack");
                    self.inbound.push_back(enc);
                }
                AgentFrame::JobResult(res) => {
                    let jid = res.job_id.clone();
                    self.results.push(res);
                    self.seq += 1;
                    let enc =
                        Framed { seq: self.seq, re: None, frame: ServerFrame::JobResultAck(JobRef { job_id: jid }) }
                            .encode(&EffectiveLimits::BUILT_IN)
                            .expect("encode result_ack");
                    self.inbound.push_back(enc);
                }
                _ => {}
            }
            Ok(())
        }

        fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
            if let Some(frame) = self.inbound.pop_front() {
                return Ok(ChannelEvent::Text(frame));
            }
            if self.results.len() >= self.offers.len() && self.open {
                self.open = false;
                self.signal.request_shutdown();
                return Ok(ChannelEvent::Closed { code: Some(close::GOING_AWAY), reason: String::new() });
            }
            if !timeout.is_zero() {
                thread::sleep(timeout.min(Duration::from_millis(25)));
            }
            Ok(ChannelEvent::Timeout)
        }

        fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
            self.open = false;
            Ok(())
        }

        fn is_open(&self) -> bool {
            self.open
        }
    }

    #[derive(Debug)]
    struct SingleSessionTransport {
        session: Option<JobScriptSession>,
        now_ms: u64,
    }

    impl ChannelTransport for SingleSessionTransport {
        fn enroll(
            &mut self,
            _signing_key: &SigningKey,
            _token: &EnrollmentToken,
            _facts: EnrollFacts,
        ) -> Result<EnrollResult, TransportError> {
            Err(TransportError::DnsFailed)
        }

        fn open_channel(
            &mut self,
            _signing_key: &SigningKey,
            _device_id: &Id,
            _agent_version: Version,
            mono_clock: &dyn MonotonicClock,
            time_estimator: &mut ServerTimeEstimator,
        ) -> Result<OpenedChannel, TransportError> {
            let sess = self.session.take().ok_or(TransportError::DnsFailed)?;
            time_estimator
                .on_welcome(self.now_ms, mono_clock.now_ms(), mono_clock.counts_sleep())
                .expect("anchor clock");
            let welcome = Welcome {
                session_id: Id::parse("01960000-0000-7000-8000-0000000000d0").expect("sid"),
                server_time_ms: self.now_ms,
                heartbeat_interval_s: 60,
                limits: Limits::default(),
                features: vec![START_GRANT_FEATURE.to_owned()],
            };
            Ok(OpenedChannel { welcome, effective_limits: EffectiveLimits::BUILT_IN, session: Box::new(sess) })
        }
    }

    let root = TempTestDir::new("p16g-loop");
    let state_dir = root.path().join("state");
    let keys_dir = root.path().join("keys");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir).expect("open dpapi");

    let mut seed = [0u8; 32];
    OsRandom.fill_bytes(&mut seed).expect("seed");
    let signing_key = SigningKey::from_seed(ownrmm_proto::sign::KeyFamily::Device, &seed);
    let device_id = Id::parse("01960000-0000-7000-8000-0000000000d1").expect("dev id");
    keys.store_seed(KeySlot::Active, &seed).expect("store seed");

    // Without a configuration it could not tell whether it is in signed-script mode, and would run nothing (`SI-9`).
    let config = br#"{"allow_unsigned_scripts":true,"format":1,"origin_host":"agent.example.test"}"#;
    ownrmm_agent_core::store::write_atomic(&storage, "config.json", config, &OsRandom).expect("write config");

    let signal = Arc::new(ServiceSignal::new().expect("signal"));
    let mut driver = WindowsAgentDriver::new(
        storage.clone(),
        keys,
        state_dir.join("agent.log"),
        state_dir.join("enroll.token"),
        Arc::clone(&signal),
    )
    .with_process_runner(Box::new(WindowsProcessRunner::for_dir(storage.clone(), false)));

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.poll_slice_ms = 25;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    agent
        .store_mut()
        .save_identity(
            driver.storage(),
            IdentityState::Enrolled {
                device_id,
                public_key: signing_key.public_key().to_bytes(),
                revoked: false,
                pending_reenroll: None,
            },
            &OsRandom,
        )
        .expect("save identity");

    let now_ms = 1_760_800_000_000u64;
    let ps_job_id = Id::parse("01960000-0000-7000-8000-0000000000d2").expect("ps job id");
    let cmd_job_id = Id::parse("01960000-0000-7000-8000-0000000000d3").expect("cmd job id");

    let mut ps_script = Script::new(
        Interpreter::Powershell,
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\nWrite-Output \"PS=$($env:P_TOKEN)\"\n"
            .to_owned(),
    );
    ps_script.env.insert("P_TOKEN".to_owned(), "café-Ω-&|<>".to_owned());
    ps_script.secret_env.push("P_TOKEN".to_owned());

    let mut cmd_script =
        Script::new(Interpreter::Cmd, "setlocal EnableDelayedExpansion\necho CMD=!C_TOKEN!\nexit /b 7\n".to_owned());
    cmd_script.env.insert("C_TOKEN".to_owned(), "safe&meta".to_owned());

    let offers = vec![
        FullOffer {
            job_id: ps_job_id.clone(),
            created_ms: now_ms - 1_000,
            expires_ms: now_ms + 300_000,
            timeout_s: 45,
            output_cap_bytes: 65_536,
            script: ps_script,
        },
        FullOffer {
            job_id: cmd_job_id.clone(),
            created_ms: now_ms - 1_000,
            expires_ms: now_ms + 300_000,
            timeout_s: 45,
            output_cap_bytes: 65_536,
            script: cmd_script,
        },
    ];

    let captured_outputs = Arc::new(std::sync::Mutex::new(BTreeMap::<Id, Vec<u8>>::new()));
    let mut transport = SingleSessionTransport {
        session: Some(JobScriptSession {
            offers,
            offers_sent: false,
            outputs: Arc::clone(&captured_outputs),
            results: Vec::new(),
            inbound: std::collections::VecDeque::new(),
            seq: 0,
            open: true,
            signal,
        }),
        now_ms,
    };

    let step = agent.step(&mut driver, &mut transport);

    // Both jobs must be durably finished, result-acked, with exact streamed output & SHA-256 (`PR-129`, `PR-138`, `PR-144`).
    let ps_entry = agent.store().journal().get(&ps_job_id).expect("ps journal entry");
    let cmd_entry = agent.store().journal().get(&cmd_job_id).expect("cmd journal entry");
    let outputs_guard = captured_outputs.lock().expect("outputs lock");
    let ps_res = ps_entry
        .result
        .as_ref()
        .unwrap_or_else(|| panic!("ps result missing (step={step:?}, ps_entry={ps_entry:?}, cmd_entry={cmd_entry:?})"));
    assert_eq!(
        ps_res.state,
        AgentJobState::Finished,
        "ps_res={ps_res:?} cmd_entry={cmd_entry:?} ps_out={:?}",
        outputs_guard.get(&ps_job_id).map(|b| String::from_utf8_lossy(b).into_owned())
    );
    assert_eq!(
        ps_res.exit_code,
        Some(0),
        "ps_res={ps_res:?} ps_out={:?}",
        outputs_guard.get(&ps_job_id).map(|b| String::from_utf8_lossy(b).into_owned())
    );
    let ps_out = outputs_guard
        .get(&ps_job_id)
        .unwrap_or_else(|| panic!("ps streamed output missing (ps_res={ps_res:?}, cmd_entry={cmd_entry:?})"));
    let ps_out_str = String::from_utf8_lossy(ps_out);
    assert!(ps_out_str.contains("PS=café-Ω-&|<>"), "PowerShell streamed output mismatch: {ps_out_str}");
    assert_eq!(ps_res.output_kept_bytes, ps_out.len() as u64);
    assert_eq!(ps_res.output_sha256, Sha256Hex::of(ps_out));
    assert!(ps_entry.result_acked);

    let cmd_res = cmd_entry.result.as_ref().expect("cmd result");
    assert_eq!(cmd_res.state, AgentJobState::Finished, "cmd_res={cmd_res:?}");
    assert_eq!(cmd_res.exit_code, Some(7), "cmd_res={cmd_res:?}");
    let cmd_out =
        outputs_guard.get(&cmd_job_id).unwrap_or_else(|| panic!("cmd streamed output missing (cmd_res={cmd_res:?})"));
    let cmd_out_str = String::from_utf8_lossy(cmd_out);
    assert!(cmd_out_str.contains("CMD=safe&meta"), "CMD streamed output mismatch: {cmd_out_str}");
    assert_eq!(cmd_res.output_kept_bytes, cmd_out.len() as u64);
    assert_eq!(cmd_res.output_sha256, Sha256Hex::of(cmd_out));
    assert!(cmd_entry.result_acked);

    // Confirm parameter files and script files were erased from protected storage (`PR-138`, `PR-144`, `TM-50`).
    assert!(storage.read_file(&format!("jobs/{ps_job_id}/params.bin"), 4096).is_err());
    assert!(storage.read_file(&format!("jobs/{ps_job_id}/script"), 4096).is_err());
    assert!(storage.read_file(&format!("jobs/{cmd_job_id}/params.bin"), 4096).is_err());
    assert!(storage.read_file(&format!("jobs/{cmd_job_id}/script"), 4096).is_err());
}

#[test]
fn p1_6d_hardware_and_os_collectors_produce_valid_canonical_independent_hashed_sections() {
    use ownrmm_proto::encoding::OsFamily;
    use ownrmm_proto::inventory::{INVENTORY_MAX_SECTION_BYTES, ObservationStatus};

    use super::inventory::{collect_hardware_and_os, collect_hardware_inventory, collect_os_inventory};
    use crate::os::inventory_parse::{
        D9_CAPABILITY_KEYS, contains_product_key_pattern, finalize_hardware_section, finalize_os_section,
    };

    let _exclusive = handle_measurement_exclusive();
    let fixed_boot_ms: u64 = 1_700_000_000_000;

    // First cycle warms one-time Windows COM/RPC runtime thread-pool initialization; then measure steady-state handles.
    let (hw1, os1) = collect_hardware_and_os(fixed_boot_ms);
    let handles_before = current_process_handle_count().expect("handle count before");
    let hw2 = collect_hardware_inventory();
    let os2 = collect_os_inventory(fixed_boot_ms);
    let handles_after = current_process_handle_count().expect("handle count after");

    let f_hw1 = finalize_hardware_section(hw1.clone()).expect("hardware 1 finalizes cleanly (IN-5..IN-8)");
    let f_hw2 = finalize_hardware_section(hw2).expect("hardware 2 finalizes cleanly");
    let f_os1 = finalize_os_section(os1.clone()).expect("os 1 finalizes cleanly (IN-5..IN-8)");
    let f_os2 = finalize_os_section(os2).expect("os 2 finalizes cleanly");

    // Independent caps and domain-separated hashes (IN-6, IN-8).
    assert!(f_hw1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
    assert!(f_os1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
    assert_ne!(f_hw1.section_sha256, f_os1.section_sha256);

    // Back-to-back collections must produce identical canonical bytes and hashes (no volatile churn, IN-1).
    assert_eq!(f_hw1.section_sha256, f_hw2.section_sha256, "hardware canonical hash drifted across back-to-back runs");
    assert_eq!(f_os1.section_sha256, f_os2.section_sha256, "os canonical hash drifted across back-to-back runs");

    // Core hardware facts must populate cleanly on any Windows 10/11/Server host.
    let cpu = hw1.cpu.value.as_ref().expect("cpu observed on Windows");
    assert!(cpu.physical_cores >= 1);
    assert!(cpu.logical_cores >= cpu.physical_cores);
    let mem = hw1.memory.value.as_ref().expect("memory observed on Windows");
    assert!(mem.total_kib > 0);
    let vols = hw1.volumes.value.as_ref().expect("volumes observed on Windows");
    assert!(vols.iter().any(|v| v.mount.eq_ignore_ascii_case(r"C:\")), "C:\\ missing from volumes: {vols:?}");
    for vol in vols {
        if let Some(bl) = vol.bitlocker.value.as_ref() {
            assert_ne!(
                bl.conversion_status,
                ownrmm_proto::inventory::BitLockerConversionStatus::Unknown,
                "BitLocker conversion_status must be populated via GetConversionStatus on {}: {bl:?}",
                vol.mount
            );
            assert_ne!(
                bl.lock_status,
                ownrmm_proto::inventory::BitLockerLockStatus::Unknown,
                "BitLocker lock_status must be populated via GetLockStatus on {}: {bl:?}",
                vol.mount
            );
        }
    }
    assert!(hw1.firmware.value.is_some(), "firmware must be observed");

    // Core OS facts and all 7 D-9 / PR-67 capability flags must populate cleanly.
    assert!(!os1.hostname.is_empty());
    assert_eq!(os1.os.family, OsFamily::Windows);
    assert!(!os1.os.build.is_empty(), "Windows CurrentBuildNumber should be populated");
    assert!(!os1.os.edition.is_empty(), "Windows EditionID should be populated");
    assert_eq!(
        os1.activation.status,
        ObservationStatus::Ok,
        "Windows host must observe os.activation cleanly (got {:?})",
        os1.activation
    );
    assert_eq!(os1.boot_time_ms.status, ObservationStatus::Ok);
    assert_eq!(os1.boot_time_ms.value, Some(fixed_boot_ms));
    assert!(os1.join.value.is_some(), "directory join must be observed");
    assert!(os1.pending_reboot.value.is_some(), "pending reboot must be observed");
    assert_eq!(os1.capabilities.len(), D9_CAPABILITY_KEYS.len());
    for key in D9_CAPABILITY_KEYS {
        assert!(os1.capabilities.contains_key(key), "missing D-9 capability `{key}`");
    }
    assert!(os1.capabilities["conpty"].available, "Windows 10 1809+ / Server 2019+ must report conpty available");
    assert!(os1.capabilities["ps_version"].available, "Windows PowerShell 5.1 must report available");
    assert!(
        os1.capabilities["ps_version"].value.as_deref().is_some_and(|v| v.starts_with("5.")),
        "ps_version should report 5.x, got {:?}",
        os1.capabilities["ps_version"]
    );

    // IN-12 privacy check: no 5x5 product key pattern or recovery password label appears in serialized JSON.
    let hw_json = String::from_utf8_lossy(&f_hw1.canonical_bytes);
    let os_json = String::from_utf8_lossy(&f_os1.canonical_bytes);
    assert!(!contains_product_key_pattern(&os_json), "product key leaked into os inventory");
    assert!(!hw_json.contains("NumericalPassword"), "BitLocker recovery key leaked into hardware inventory");

    // Verify steady-state handle count stability across standalone hardware + os collections (no COM/Win32 leaks).
    assert!(
        handles_after <= handles_before.saturating_add(32),
        "unexpected handle growth during inventory collection: before={handles_before}, after={handles_after}"
    );
}

#[test]
fn p1_6d_in_3_registry_and_wmi_errors_map_explicitly_to_not_applicable_and_unavailable() {
    use super::registry::{enum_hklm_subkeys, hklm_key_exists, read_hklm_string};
    use super::wmi::{DEFAULT_WMI_TIMEOUT, WmiError, query_rows};

    let _shared = handle_activity_shared();

    // Absent registry keys/values return Ok(false) / Ok(None), never panicking or fabricating data.
    assert_eq!(hklm_key_exists(r"SOFTWARE\OwnRMM_NonExistent_Test_Key_P16d"), Ok(false));
    assert_eq!(read_hklm_string(r"SOFTWARE\OwnRMM_NonExistent_Test_Key_P16d", "MissingValue"), Ok(None));
    assert_eq!(enum_hklm_subkeys(r"SOFTWARE\OwnRMM_NonExistent_Test_Key_P16d", 16), Ok(None));

    // Nonexistent WMI namespace and class classify explicitly as `WmiError::NotApplicable` (D-9, IN-3).
    let ns_err = query_rows(
        r"root\OwnRMM_NonExistent_Namespace_P16d",
        "SELECT * FROM FakeClass",
        &["Name"],
        1,
        DEFAULT_WMI_TIMEOUT,
    )
    .expect_err("nonexistent WMI namespace must fail");
    assert_eq!(ns_err, WmiError::NotApplicable);

    let class_err =
        query_rows(r"root\cimv2", "SELECT * FROM OwnRMM_NonExistent_Class_P16d", &["Name"], 1, DEFAULT_WMI_TIMEOUT)
            .expect_err("nonexistent WMI class must fail");
    assert_eq!(class_err, WmiError::NotApplicable);
}

#[test]
fn f120_in_3_checked_subkey_enumeration_distinguishes_exact_cap_and_cap_plus_one() {
    use std::ptr;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_VOLATILE, RegCreateKeyExW, RegDeleteTreeW,
        RegOpenKeyExW,
    };

    use super::handle::to_wide_null;
    use super::registry::{OwnedHkey, enum_hklm_subkeys_checked, enum_key_subkeys_checked};

    let _shared = handle_activity_shared();

    assert_eq!(enum_hklm_subkeys_checked(r"SOFTWARE\OwnRMM_NonExistent_Test_Key_F120", 16), Ok(None));

    struct TempHkcuKey {
        path: String,
    }
    impl Drop for TempHkcuKey {
        fn drop(&mut self) {
            if let Ok(wide) = to_wide_null(&self.path) {
                // SAFETY: `HKEY_CURRENT_USER` is predefined and `wide` is NUL-terminated.
                unsafe {
                    let _ = RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr());
                }
            }
        }
    }

    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let base_path = format!(r"Software\OwnRMM_F120_EnumChecked_{}_{nonce}", std::process::id());
    let _guard = TempHkcuKey { path: base_path.clone() };

    let create_volatile = |path: &str| -> OwnedHkey {
        let wide = to_wide_null(path).expect("wide path");
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: `HKEY_CURRENT_USER` is predefined; `wide` is NUL-terminated; `hkey` receives a valid handle.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_READ | KEY_WRITE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        assert_eq!(rc, ERROR_SUCCESS, "create volatile HKCU key `{path}` failed: {rc}");
        OwnedHkey::new(hkey)
    };

    let parent_handle = create_volatile(&base_path);
    // Empty key: exact cap 0 and cap 1 are both non-truncated.
    let empty_zero = enum_key_subkeys_checked(&parent_handle, 0).expect("enum empty key cap 0");
    assert!(empty_zero.names.is_empty());
    assert!(!empty_zero.truncated);
    let empty_one = enum_key_subkeys_checked(&parent_handle, 1).expect("enum empty key cap 1");
    assert!(empty_one.names.is_empty());
    assert!(!empty_one.truncated);

    // Create 4 direct subkeys.
    for i in 0..4usize {
        let _child = create_volatile(&format!(r"{base_path}\sub_{i}"));
    }

    let wide_base = to_wide_null(&base_path).expect("wide base");
    let mut ro_raw: HKEY = ptr::null_mut();
    // SAFETY: `HKEY_CURRENT_USER` is predefined and `wide_base` is NUL-terminated.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide_base.as_ptr(), 0, KEY_READ, &mut ro_raw) };
    assert_eq!(rc, ERROR_SUCCESS, "open volatile HKCU key read-only failed: {rc}");
    let ro = OwnedHkey::new(ro_raw);

    // Exact cap (4 of 4): truncated == false.
    let exact = enum_key_subkeys_checked(&ro, 4).expect("enum exact cap");
    assert_eq!(exact.names.len(), 4);
    assert!(!exact.truncated);

    // Above cap (5 for 4): truncated == false.
    let above = enum_key_subkeys_checked(&ro, 5).expect("enum above cap");
    assert_eq!(above.names.len(), 4);
    assert!(!above.truncated);

    // Cap + 1 present (cap 3 with 4 subkeys): truncated == true.
    let over = enum_key_subkeys_checked(&ro, 3).expect("enum cap+1");
    assert_eq!(over.names.len(), 3);
    assert!(over.truncated);

    // Zero cap with subkeys present: truncated == true, zero names.
    let zero_cap = enum_key_subkeys_checked(&ro, 0).expect("enum zero cap");
    assert!(zero_cap.names.is_empty());
    assert!(zero_cap.truncated);
}

#[test]
fn p1_6d_driver_hello_and_telemetry_report_real_windows_os_and_capabilities() {
    let _shared = handle_activity_shared();
    let dir = TempTestDir::new("driver-inv");
    let state_dir = dir.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(state_dir.join("keys")).expect("open keys");
    let signal = Arc::new(ServiceSignal::new().expect("signal"));
    let driver = WindowsAgentDriver::new(
        storage,
        keys,
        state_dir.join("logs").join("agent.log"),
        state_dir.join("enroll.token"),
        signal,
    );

    let os_info = driver.os_info();
    assert!(!os_info.build.is_empty(), "driver.os_info() must populate real build number");
    assert!(!os_info.edition.is_empty(), "driver.os_info() must populate real edition");

    let caps = driver.capabilities();
    assert_eq!(caps.len(), 7);
    assert!(caps["conpty"].available);
    assert!(caps["ps_version"].available);
    for (name, cap) in &caps {
        assert_ne!(
            cap.detail.as_deref(),
            Some("not probed before P1.6d"),
            "capability `{name}` still holds placeholder detail"
        );
    }

    let telemetry = driver.telemetry();
    assert!(telemetry.mem_total_kib > 0);
}

#[test]
fn p1_6d_network_and_accounts_collectors_produce_valid_canonical_independent_hashed_sections() {
    use ownrmm_proto::inventory::{AdapterKind, INVENTORY_MAX_SECTION_BYTES, ObservationStatus};

    use super::inventory_net_accounts::{collect_accounts_inventory, collect_network_inventory};
    use crate::os::inventory_net_accounts_parse::{finalize_accounts_section, finalize_network_section};

    let _exclusive = handle_measurement_exclusive();

    // Warm up one-time Win32 COM/RPC/NetAPI runtime initialization, then measure steady-state handle count.
    let net1 = collect_network_inventory();
    let acc1 = collect_accounts_inventory();
    let handles_before = current_process_handle_count().expect("handle count before");
    let net2 = collect_network_inventory();
    let acc2 = collect_accounts_inventory();
    let handles_after = current_process_handle_count().expect("handle count after");

    let f_net1 = finalize_network_section(net1.clone()).expect("network 1 finalizes cleanly (IN-5..IN-8)");
    let f_net2 = finalize_network_section(net2).expect("network 2 finalizes cleanly");
    let f_acc1 = finalize_accounts_section(acc1.clone()).expect("accounts 1 finalizes cleanly (IN-5..IN-8)");
    let f_acc2 = finalize_accounts_section(acc2).expect("accounts 2 finalizes cleanly");

    // Independent caps and domain-separated hashes (IN-6, IN-8).
    assert!(f_net1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
    assert!(f_acc1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
    assert_ne!(f_net1.section_sha256, f_acc1.section_sha256);

    // Back-to-back collections must produce identical canonical bytes and hashes (no volatile churn, IN-1).
    assert_eq!(f_net1.section_sha256, f_net2.section_sha256, "network canonical hash drifted across back-to-back runs");
    assert_eq!(
        f_acc1.section_sha256, f_acc2.section_sha256,
        "accounts canonical hash drifted across back-to-back runs"
    );

    // Network: every Windows host exposes at least the loopback adapter plus active interfaces, and never
    // emits volatile `speed_mbps` or Microsoft's placeholder IPv6 DNS stubs `fec0:0:0:ffff::1..=3`.
    assert!(matches!(net1.adapters.status, ObservationStatus::Ok | ObservationStatus::Partial));
    let adapters = net1.adapters.value.as_ref().expect("network adapters observed on Windows");
    assert!(!adapters.is_empty(), "Windows must report at least one network adapter");
    assert!(
        adapters.iter().any(|a| a.kind == AdapterKind::Loopback),
        "loopback adapter missing from Windows network inventory: {adapters:?}"
    );
    let net_json = String::from_utf8_lossy(&f_net1.canonical_bytes);
    assert!(!net_json.contains("speed_mbps"), "volatile speed_mbps must never appear in network inventory");
    assert!(!net_json.contains("fec0:0:0:ffff::"), "placeholder IPv6 DNS stubs must be filtered out");

    // Accounts: Builtin Administrators group always has at least one member (e.g. Administrator / runner admin),
    // and signed_in_users / last_signed_in_user must carry explicit Observed<T> status.
    assert!(matches!(acc1.local_administrators.status, ObservationStatus::Ok | ObservationStatus::Partial));
    let admins = acc1.local_administrators.value.as_ref().expect("local administrators observed on Windows");
    assert!(!admins.is_empty(), "Builtin Administrators group must have at least one member");
    assert!(
        admins.iter().any(|a| a.sid.as_deref().is_some_and(|s| s.starts_with("S-1-"))),
        "local administrators should carry resolved SIDs: {admins:?}"
    );
    assert!(matches!(
        acc1.signed_in_users.status,
        ObservationStatus::Ok
            | ObservationStatus::Partial
            | ObservationStatus::Unavailable
            | ObservationStatus::AccessDenied
    ));
    assert_eq!(acc1.last_signed_in_user.status, ObservationStatus::Ok);

    // Steady-state handle count stability across standalone network + accounts collections (no Win32/COM leaks).
    assert!(
        handles_after <= handles_before.saturating_add(32),
        "unexpected handle growth during network/accounts collection: before={handles_before}, after={handles_after}"
    );
}

#[test]
fn p1_6d_software_and_services_collectors_produce_valid_canonical_independent_hashed_sections() {
    use ownrmm_proto::inventory::{INVENTORY_MAX_SECTION_BYTES, ObservationStatus, SoftwareScope};

    use super::inventory_software_services::{collect_services_inventory, collect_software_inventory};
    use crate::os::inventory_parse::contains_product_key_pattern;
    use crate::os::inventory_software_services_parse::{finalize_services_section, finalize_software_section};

    let _exclusive = handle_measurement_exclusive();

    // Warm up one-time Win32 Registry/SCM/LSA runtime handles, then measure steady-state handle count.
    let sw1 = collect_software_inventory();
    let svc1 = collect_services_inventory();
    let handles_before = current_process_handle_count().expect("handle count before");
    let sw2 = collect_software_inventory();
    let svc2 = collect_services_inventory();
    let handles_after = current_process_handle_count().expect("handle count after");

    let f_sw1 = finalize_software_section(sw1.clone()).expect("software 1 finalizes cleanly (IN-5..IN-8)");
    let f_sw2 = finalize_software_section(sw2).expect("software 2 finalizes cleanly");
    let f_svc1 = finalize_services_section(svc1.clone()).expect("services 1 finalizes cleanly (IN-5..IN-8)");
    let f_svc2 = finalize_services_section(svc2).expect("services 2 finalizes cleanly");

    // Independent caps and domain-separated hashes (IN-6, IN-8).
    assert!(f_sw1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
    assert!(f_svc1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
    assert_ne!(f_sw1.section_sha256, f_svc1.section_sha256);

    // Back-to-back collections must produce identical canonical bytes and hashes (no volatile churn, IN-1).
    assert_eq!(f_sw1.section_sha256, f_sw2.section_sha256, "software canonical hash drifted across back-to-back runs");
    assert_eq!(
        f_svc1.section_sha256, f_svc2.section_sha256,
        "services canonical hash drifted across back-to-back runs"
    );

    // Software: machine & user scope invariants + unloaded_profiles summary + IN-12 privacy checks.
    assert!(matches!(sw1.packages.status, ObservationStatus::Ok | ObservationStatus::Partial));
    let pkgs = sw1.packages.value.as_ref().expect("software packages observed on Windows");
    assert!(!pkgs.is_empty(), "Windows host should report at least one installed software package");
    for pkg in pkgs {
        if pkg.scope != SoftwareScope::User {
            assert!(
                pkg.account_name.is_none() && pkg.account_sid.is_none(),
                "machine-scope software must never carry user account fields: {pkg:?}"
            );
        }
    }
    let sw_json = String::from_utf8_lossy(&f_sw1.canonical_bytes);
    assert!(!contains_product_key_pattern(&sw_json), "product key pattern leaked into software inventory");
    assert!(!sw_json.contains("UninstallString"), "UninstallString must not appear in software inventory");

    // Services: every Windows host has core services (EventLog, RpcSs, etc.), zero volatile PIDs,
    // and every `svchost.exe` service must have its `-k <group>` command-line arguments stripped (`IN-12`).
    assert!(matches!(svc1.services.status, ObservationStatus::Ok | ObservationStatus::Partial));
    let svcs = svc1.services.value.as_ref().expect("services observed on Windows");
    assert!(!svcs.is_empty(), "Windows SCM must report Win32 services");
    assert!(
        svcs.iter().any(|s| s.name.eq_ignore_ascii_case("EventLog") || s.name.eq_ignore_ascii_case("RpcSs")),
        "expected core Windows services (EventLog/RpcSs) missing"
    );
    let mut saw_svchost = false;
    for svc in svcs {
        if let Some(exe) = &svc.executable_path {
            assert!(
                !exe.to_ascii_lowercase().contains(" -k ") && !exe.to_ascii_lowercase().contains(" --"),
                "IN-12 violation: command-line arguments leaked into executable_path for {}: {exe}",
                svc.name
            );
            if exe.to_ascii_lowercase().ends_with("svchost.exe") {
                saw_svchost = true;
            }
        }
    }
    assert!(saw_svchost, "expected at least one svchost.exe service with stripped arguments");
    let svc_json = String::from_utf8_lossy(&f_svc1.canonical_bytes);
    assert!(!svc_json.contains("\"process_id\""), "volatile PID must not appear in services inventory");

    // Steady-state handle count stability across standalone software + services collections.
    assert!(
        handles_after <= handles_before.saturating_add(32),
        "unexpected handle growth during software/services collection: before={handles_before}, after={handles_after}"
    );
}

#[test]
fn p1_6d_unloaded_profile_ntuser_hive_inspection_reads_real_and_synthetic_hives_and_refuses_reparse_points() {
    use ownrmm_proto::inventory::{ObservationStatus, SoftwareArch, SoftwareScope, SoftwareSource};

    use super::inventory_software_services::{UnloadedProfileError, inspect_unloaded_profile_dir};
    use crate::os::inventory_software_services_parse::{
        HiveError, RawUninstallEntry, UnloadedProfileScanCounts, build_test_regf_hive, normalize_uninstall_entry,
    };

    let _shared = handle_activity_shared();

    // 1. Real Windows-generated `C:\Users\Default\NTUSER.DAT` parses cleanly read-only without mounting.
    let default_profile = Path::new(r"C:\Users\Default");
    if default_profile.join("NTUSER.DAT").exists() {
        let entries = inspect_unloaded_profile_dir(default_profile)
            .expect("genuine Windows Default NTUSER.DAT must parse cleanly read-only");
        // Verify every parsed entry (if any) normalizes without panicking.
        for (arch, raw) in entries {
            let _ = normalize_uninstall_entry(&raw, SoftwareScope::User, arch, Some("Default"), None);
        }
    }

    // 2. Synthetic unloaded profile hive on real Windows NTFS extracts 64-bit & 32-bit per-user software
    //    while filtering SystemComponent=1 and ignoring UninstallString secrets (`IN-12`).
    let root = TempTestDir::new("unloaded-prof");
    let profile_dir = root.path().join("alice");
    fs::create_dir(&profile_dir).expect("create synthetic profile dir");
    let hive_bytes = build_test_regf_hive(
        &[
            (
                "UserApp64",
                RawUninstallEntry {
                    display_name: Some("OwnRMM Offline User App".to_owned()),
                    display_version: Some("3.4.5".to_owned()),
                    publisher: Some("Example Corp".to_owned()),
                    install_date: Some("20261215".to_owned()),
                    windows_installer: Some(0),
                    ..Default::default()
                },
            ),
            (
                "HiddenSysComp",
                RawUninstallEntry {
                    display_name: Some("Hidden System Component".to_owned()),
                    system_component: Some(1),
                    ..Default::default()
                },
            ),
        ],
        &[(
            "UserApp32",
            RawUninstallEntry {
                display_name: Some("OwnRMM Offline Legacy 32".to_owned()),
                display_version: Some("1.0".to_owned()),
                windows_installer: Some(1),
                ..Default::default()
            },
        )],
    );
    fs::write(profile_dir.join("NTUSER.DAT"), &hive_bytes).expect("write synthetic NTUSER.DAT");

    let parsed = inspect_unloaded_profile_dir(&profile_dir).expect("inspect synthetic unloaded profile");
    let pkgs: Vec<_> = parsed
        .iter()
        .filter_map(|(arch, raw)| {
            normalize_uninstall_entry(
                raw,
                SoftwareScope::User,
                *arch,
                Some(r"LAB\alice"),
                Some("S-1-5-21-100-200-300-1009"),
            )
        })
        .collect();
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0].name, "OwnRMM Offline User App");
    assert_eq!(pkgs[0].scope, SoftwareScope::User);
    assert_eq!(pkgs[0].arch, SoftwareArch::Unknown);
    assert_eq!(pkgs[0].source, SoftwareSource::RegistryUninstall);
    assert_eq!(pkgs[0].account_name.as_deref(), Some(r"LAB\alice"));
    assert_eq!(pkgs[1].name, "OwnRMM Offline Legacy 32");
    assert_eq!(pkgs[1].arch, SoftwareArch::X86);
    assert_eq!(pkgs[1].source, SoftwareSource::Msi);

    // 3. Missing and corrupt NTUSER.DAT hives fail explicitly (never fabricated as ok, `IN-3`).
    let empty_profile = root.path().join("empty_user");
    fs::create_dir(&empty_profile).expect("create empty profile dir");
    assert_eq!(inspect_unloaded_profile_dir(&empty_profile), Err(UnloadedProfileError::NotFound));

    let corrupt_profile = root.path().join("corrupt_user");
    fs::create_dir(&corrupt_profile).expect("create corrupt profile dir");
    fs::write(corrupt_profile.join("NTUSER.DAT"), vec![0xAAu8; 8192]).expect("write corrupt hive");
    assert_eq!(
        inspect_unloaded_profile_dir(&corrupt_profile),
        Err(UnloadedProfileError::Unreadable(HiveError::BadMagic))
    );

    // 4. NTFS directory junction and file symlink MUST be refused (`TM-39`) and counted in `UnloadedProfilesSummary`.
    let mut tested_reparse = false;
    let junction_profile = root.path().join("junction_user");
    let junc_status = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&junction_profile)
        .arg(&profile_dir)
        .status();
    if junc_status.is_ok_and(|s| s.success()) {
        tested_reparse = true;
        assert_eq!(inspect_unloaded_profile_dir(&junction_profile), Err(UnloadedProfileError::ReparsePoint));
        let _ = fs::remove_dir(&junction_profile);
    }

    let symlink_profile = root.path().join("symlink_file_user");
    fs::create_dir(&symlink_profile).expect("create symlink profile dir");
    if symlink_file(profile_dir.join("NTUSER.DAT"), symlink_profile.join("NTUSER.DAT")).is_ok() {
        tested_reparse = true;
        assert_eq!(inspect_unloaded_profile_dir(&symlink_profile), Err(UnloadedProfileError::ReparsePoint));
    }
    assert!(tested_reparse, "at least one reparse-point profile fixture must be created and rejected");

    let summary = UnloadedProfileScanCounts {
        scanned: 1,
        reparse_rejected: 1,
        unavailable: 1,
        access_denied: 0,
        list_truncated: false,
    }
    .into_summary();
    assert_eq!(summary.status, ObservationStatus::Partial);
    assert_eq!(summary.scanned_count, 1);
    assert_eq!(summary.failed_count, 2);
}

#[test]
fn p1_6e_collect_readiness_inventory_matches_host_invariants_and_is_hash_and_handle_stable() {
    use ownrmm_proto::inventory::{EsuStatus, InventorySection, ReadinessCheckStatus, TriState};

    use super::inspect::current_process_handle_count;
    use super::inventory_readiness::collect_readiness_inventory;
    use crate::os::inventory_parse::contains_product_key_pattern;
    use crate::os::inventory_readiness_parse::finalize_readiness_section;

    let _exclusive = handle_measurement_exclusive();

    // Warm up COM/WMI + registry once so steady-state handle checks reflect collection itself.
    let warmup = collect_readiness_inventory(None);
    let warmup_fin = finalize_readiness_section(warmup).expect("warmup readiness finalization");
    assert_eq!(warmup_fin.section, InventorySection::Readiness);

    let handles_before = current_process_handle_count().expect("handles before readiness");
    let rd1 = collect_readiness_inventory(None);
    let rd2 = collect_readiness_inventory(None);
    let handles_after = current_process_handle_count().expect("handles after readiness");

    // No handle leaks across back-to-back readiness collections (allow small COM/WMI pool jitter).
    assert!(
        handles_after <= handles_before.saturating_add(16),
        "readiness collector leaked handles: before={handles_before}, after={handles_after}"
    );

    let fin1 = finalize_readiness_section(rd1.clone()).expect("first readiness finalization");
    let fin2 = finalize_readiness_section(rd2).expect("second readiness finalization");
    assert_eq!(fin1.section_sha256, fin2.section_sha256, "readiness canonical hash must be deterministic");
    assert_eq!(fin1.canonical_bytes, fin2.canonical_bytes);

    // IN-12: canonical readiness JSON must never contain any 5x5 Windows or ESU product key pattern.
    let json_text = String::from_utf8(fin1.canonical_bytes.clone()).expect("canonical UTF-8");
    assert!(!contains_product_key_pattern(&json_text), "readiness JSON leaked a product key pattern");

    // IN-11 consistency invariants on the live Windows host:
    if rd1.windows_11.applicable {
        assert_eq!(rd1.windows_11.eligible, rd1.windows_11.checks.derive_eligible());
        for check in [
            &rd1.windows_11.checks.tpm_2_0,
            &rd1.windows_11.checks.uefi_secure_boot,
            &rd1.windows_11.checks.cpu_supported,
            &rd1.windows_11.checks.memory_4gib,
            &rd1.windows_11.checks.storage_64gb,
        ] {
            assert_ne!(check.status, ReadinessCheckStatus::NotApplicable);
        }
    } else {
        assert_eq!(rd1.windows_11.eligible, TriState::NotApplicable);
        assert!(matches!(rd1.windows_11.detail.as_deref(), Some("already_windows_11" | "windows_server")));
    }

    if !rd1.esu.applicable {
        assert_eq!(rd1.esu.status, EsuStatus::NotApplicable);
        assert_eq!(rd1.esu.licensed_year, None);
        assert_eq!(rd1.esu.activation_id, None);
    }

    if matches!(rd1.secure_boot_2023.firmware_capable, TriState::No | TriState::NotApplicable) {
        assert_ne!(rd1.secure_boot_2023.certificates_present, TriState::Yes);
    }
    assert_ne!(rd1.secure_boot_2023.error_code, Some(0));
}

#[test]
fn p1_6e_collect_inventory_facade_supports_all_seven_sections_independently() {
    use ownrmm_proto::inventory::InventorySection;

    let _shared = handle_activity_shared();

    let all = crate::os::collect_inventory(&[
        InventorySection::Hardware,
        InventorySection::Os,
        InventorySection::Network,
        InventorySection::Accounts,
        InventorySection::Software,
        InventorySection::Services,
        InventorySection::Readiness,
    ])
    .expect("collect-inventory facade must succeed for all seven inventory sections");
    assert_eq!(all.len(), 7);
    assert_eq!(all[0].section, InventorySection::Hardware);
    assert_eq!(all[1].section, InventorySection::Os);
    assert_eq!(all[2].section, InventorySection::Network);
    assert_eq!(all[3].section, InventorySection::Accounts);
    assert_eq!(all[4].section, InventorySection::Software);
    assert_eq!(all[5].section, InventorySection::Services);
    assert_eq!(all[6].section, InventorySection::Readiness);

    // Every section produces a distinct domain-separated SHA-256 digest.
    let hashes: std::collections::BTreeSet<_> = all.iter().map(|s| s.section_sha256).collect();
    assert_eq!(hashes.len(), 7, "all seven inventory sections must have distinct domain-separated hashes");

    // Standalone `readiness` collection matches cached-hardware `all` collection byte-for-byte.
    let standalone = crate::os::collect_inventory(&[InventorySection::Readiness])
        .expect("standalone readiness collection must succeed");
    assert_eq!(standalone.len(), 1);
    assert_eq!(
        standalone[0].section_sha256, all[6].section_sha256,
        "standalone readiness hash must match cached-hardware readiness hash"
    );
}

#[test]
fn p1_6f_windows_driver_delivers_all_seven_sections_suppresses_unchanged_and_recovers_lost_ack() {
    let _exclusive = handle_measurement_exclusive();
    let dir = TempTestDir::new("p16f-inv-delivery");
    let report = super::verify_inventory::verify_inventory_delivery_for_test(dir.path())
        .expect("native Windows inventory delivery verification must succeed");
    assert_eq!(report.sections_delivered, 7, "all 7 real Windows inventory sections must be delivered");
    assert_eq!(report.daily_refresh_history_duplicates, 0, "daily refresh must produce 0 duplicate history rows");
    assert!(report.multi_chunk_stopped_at_chunk_0, "unchanged multi-chunk daily refresh must stop after chunk 0");
    assert!(report.lost_ack_recovered, "lost inventory.ack must recover cleanly across AgentLoop restart");
    assert_eq!(
        report.offline_double_change_duplicates, 0,
        "offline double-change coalescing on WindowsStorage must produce 0 duplicate history entries"
    );
    assert_eq!(report.listening_tcp_ports, 0, "TM-9: agent must never open a listening TCP port");
    assert_eq!(report.bound_udp_ports, 0, "TM-9: agent must never open a listening UDP port");
    assert!(
        report.handles_after <= report.handles_before.saturating_add(48),
        "unexpected handle growth during Windows inventory delivery: before={}, after={}",
        report.handles_before,
        report.handles_after
    );
}

#[test]
fn p1_6h_pr_133_tm_39_protected_token_staging_wipe_and_local_identity_reset() {
    let _shared = handle_activity_shared();
    let root = TempTestDir::new("p16h-token-reset");
    let state_dir = root.path().join("state");
    let logs_dir = state_dir.join("logs");
    let keys_dir = state_dir.join("keys");
    ensure_protected_dir(&state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("state dir");
    ensure_protected_dir(&logs_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("logs dir");

    let tok1 = EnrollmentToken::from_random(&[0x61u8; 32]);
    let tok2 = EnrollmentToken::from_random(&[0x62u8; 32]);
    let tok1_raw = tok1.expose().to_owned();
    let tok2_raw = tok2.expose().to_owned();

    // 1. Stage enrollment token atomically with `SE_DACL_PROTECTED` (`TM-39`, `TM-40`, `PR-133`).
    stage_enrollment_token(&state_dir, &tok1, false).expect("stage protected token");
    let token_path = state_dir.join(ENROLL_TOKEN_FILE_NAME);
    verify_path_custody(&token_path, AclPolicy::ProtectedState, false)
        .expect("enroll.token must carry SE_DACL_PROTECTED and ProtectedState ACL");
    assert!(
        verify_non_admin_denied(&token_path, GENERIC_READ).expect("restricted read check"),
        "standard user must be denied READ on enroll.token"
    );
    assert!(
        verify_non_admin_denied(&token_path, GENERIC_WRITE).expect("restricted write check"),
        "standard user must be denied WRITE on enroll.token"
    );

    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir).expect("dpapi keys");
    let log_path = logs_dir.join("agent.log");
    let signal = Arc::new(ServiceSignal::new().expect("signal"));
    let mut driver = WindowsAgentDriver::new(storage, keys, log_path.clone(), token_path.clone(), signal);

    // 2. Driver reads the protected token, then erases (wipes + unlinks) it cleanly (`PR-133`).
    assert_eq!(driver.pending_enrollment_token().as_ref().map(EnrollmentToken::expose), Some(tok1_raw.as_str()));
    driver.erase_enrollment_token();
    assert!(!token_path.exists(), "erase_enrollment_token must remove enroll.token from disk");
    assert!(driver.pending_enrollment_token().is_none());

    // 3. Seed an enrolled DPAPI identity, then stage a protected `reset-identity` request + replacement token
    //    and execute `process_pending_identity_reset` (`PR-133`, `Q-55`).
    let mut active_seed = [0u8; 32];
    OsRandom.fill_bytes(&mut active_seed).expect("seed");
    let active_key = SigningKey::from_seed(ownrmm_proto::sign::KeyFamily::Device, &active_seed);
    driver.keys().store_seed(KeySlot::Active, &active_seed).expect("store active dpapi key");
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");
    let dev_id = Id::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").expect("uuid");
    agent
        .store_mut()
        .save_identity(
            driver.storage(),
            IdentityState::Enrolled {
                device_id: dev_id,
                public_key: active_key.public_key().to_bytes(),
                revoked: false,
                pending_reenroll: None,
            },
            &OsRandom,
        )
        .expect("save enrolled identity");

    assert!(!process_pending_identity_reset(&mut agent, &mut driver).expect("no reset pending"));
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { .. }));

    request_identity_reset(&state_dir, Some(&tok2), false).expect("stage identity reset + replacement token");
    let reset_req_path = state_dir.join(RESET_IDENTITY_REQUEST_PATH);
    verify_path_custody(&reset_req_path, AclPolicy::ProtectedState, false)
        .expect("reset-identity.request must carry ProtectedState ACL");
    assert!(process_pending_identity_reset(&mut agent, &mut driver).expect("execute pending identity reset"));

    assert_eq!(agent.store().identity(), &IdentityState::Unenrolled, "identity must reset to Unenrolled");
    assert_eq!(driver.keys().load_seed(KeySlot::Active).expect("active key erased"), None);
    assert!(!reset_req_path.exists(), "reset-identity.request must be removed after reset");
    // Replacement token staged alongside reset-identity must remain ready for fresh enrollment!
    assert_eq!(driver.pending_enrollment_token().as_ref().map(EnrollmentToken::expose), Some(tok2_raw.as_str()));

    // 4. Verify agent.log recorded `identity_reset` and ZERO occurrences of either token (`PR-8`, `PR-133`).
    let log_text = fs::read_to_string(&log_path).expect("read agent.log");
    assert!(log_text.contains("\"event\":\"identity_reset\""), "expected identity_reset event in {log_text}");
    assert!(!log_text.contains(&tok1_raw), "token 1 leaked into agent.log");
    assert!(!log_text.contains(&tok2_raw), "token 2 leaked into agent.log");
}

#[test]
fn p2_6b_pr_60_windows_telemetry_reads_real_cpu_memory_and_fixed_disks_and_resets_on_resume() {
    use super::driver::{collect_windows_heartbeat_disks, read_windows_cpu_times};
    use crate::os::metrics_parse::CpuUsageSampler;
    use ownrmm_proto::channel::{AgentFrame, Framed, Heartbeat};
    use ownrmm_proto::metrics::MetricSampleValues;

    let _shared = handle_activity_shared();

    // 1. Real Win32 `GetSystemTimes` returns positive kernel ticks and tracks CPU work cleanly.
    let t0 = read_windows_cpu_times().expect("GetSystemTimes succeeds on Windows");
    assert!(t0.kernel > 0, "cumulative kernel ticks must be positive");
    let mut sampler = CpuUsageSampler::new();
    sampler.seed(1_000, t0);

    // Perform brief CPU work + wait >1 system timer tick (15.6 ms) so GetSystemTimes advances.
    let spin_start = std::time::Instant::now();
    let mut acc = 0u64;
    while spin_start.elapsed() < std::time::Duration::from_millis(60) {
        acc = acc.wrapping_add(1);
    }
    std::hint::black_box(acc);
    let t1 = read_windows_cpu_times().expect("second GetSystemTimes succeeds");
    let permille = sampler.record(1_060, t1);
    assert!(permille <= 1_000, "cpu_permille must be in 0..=1000, got {permille}");
    assert!(t1.kernel >= t0.kernel && t1.user >= t0.user, "system CPU counters advanced");

    // 2. Real Win32 fixed-volume enumeration returns bounded, deduplicated fixed disks.
    let disks = collect_windows_heartbeat_disks();
    assert!(!disks.is_empty(), "Windows host must report at least one fixed disk");
    assert!(disks.len() <= 16, "PR-60 caps disks at 16, got {}", disks.len());
    for d in &disks {
        assert!(!d.mount.is_empty() && d.mount.len() <= 128);
        assert!(d.total_kib > 0);
        assert!(d.free_kib <= d.total_kib);
    }

    // 3. Full `WindowsAgentDriver::telemetry()` produces a valid, encodable PR-60 Heartbeat and
    //    converts cleanly through `MetricSampleValues::from_heartbeat`, and `take_resume_event()` resets CPU.
    let root = TempTestDir::new("p26b-telemetry");
    let state_dir = root.path().join("state");
    let logs_dir = state_dir.join("logs");
    let keys_dir = state_dir.join("keys");
    ensure_protected_dir(&state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("state dir");
    ensure_protected_dir(&logs_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false).expect("logs dir");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("protected storage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(keys_dir).expect("protected keys");
    let signal = Arc::new(ServiceSignal::new().expect("signal"));
    let mut driver = WindowsAgentDriver::new(
        storage,
        keys,
        logs_dir.join("agent.log"),
        state_dir.join("enroll.token"),
        Arc::clone(&signal),
    );

    std::thread::sleep(std::time::Duration::from_millis(40));
    let telem = driver.telemetry();
    assert!(telem.mem_total_kib > 0, "GlobalMemoryStatusEx must report physical memory");
    assert!(telem.mem_used_kib <= telem.mem_total_kib);
    assert!(telem.cpu_permille <= 1_000);
    assert!(!telem.disks.is_empty());

    let hb = Heartbeat {
        time_ms: driver.wall_clock().unix_ms(),
        uptime_s: telem.uptime_s,
        cpu_permille: telem.cpu_permille,
        mem_total_kib: telem.mem_total_kib,
        mem_used_kib: telem.mem_used_kib,
        disks: telem.disks,
        policy_sha256: None,
        pending_reboot: telem.pending_reboot,
        jobs_running: 0,
    };
    let encoded = Framed { seq: 1, re: None, frame: AgentFrame::Heartbeat(hb.clone()) }
        .encode(&ownrmm_proto::limits::Limits::defaults().effective())
        .expect("PR-60 heartbeat encodes");
    assert!(encoded.len() <= 4_096, "PR-60 heartbeat must fit 4 KiB");
    let sample = MetricSampleValues::from_heartbeat(&hb).expect("MetricSampleValues converts cleanly");
    assert!(sample.memory_total_bytes > 0);
    assert!(sample.disk_total_bytes > 0);
    sample.validate().expect("sample satisfies metric_samples_ranges");

    // Power resume re-baselines CPU sampler without panicking or reporting >1000.
    signal.notify_resume();
    assert!(driver.take_resume_event());
    let post_resume = driver.telemetry();
    assert!(post_resume.cpu_permille <= 1_000);

    // 4. Read-only `observe_heartbeat` helper emits valid PR-60 framed heartbeats with zero listening ports.
    let observed = crate::os::observe_heartbeat(2, 150).expect("observe_heartbeat succeeds on Windows");
    assert_eq!(observed.count, 2);
    assert_eq!(observed.interval_ms, 150);
    assert_eq!(observed.listening_tcp_ports, 0);
    assert_eq!(observed.bound_udp_ports, 0);
    assert_eq!(observed.frames_json.len(), 2);
    let limits = ownrmm_proto::limits::Limits::defaults().effective();
    let f1 = ownrmm_proto::channel::decode_agent_frame(observed.frames_json[0].as_bytes(), &limits)
        .expect("decode observed heartbeat 1");
    let f2 = ownrmm_proto::channel::decode_agent_frame(observed.frames_json[1].as_bytes(), &limits)
        .expect("decode observed heartbeat 2");
    assert_eq!(f1.seq, 1);
    assert_eq!(f2.seq, 2);
    match (f1.frame, f2.frame) {
        (AgentFrame::Heartbeat(h1), AgentFrame::Heartbeat(h2)) => {
            assert!(h1.mem_total_kib > 0 && h1.mem_used_kib <= h1.mem_total_kib);
            assert!(h2.mem_total_kib > 0 && h2.mem_used_kib <= h2.mem_total_kib);
            assert!(!h1.disks.is_empty() && !h2.disks.is_empty());
            assert!(h2.time_ms >= h1.time_ms);
            assert!(h2.uptime_s >= h1.uptime_s);
        }
        other => panic!("expected two Heartbeat frames, got {other:?}"),
    }
}

#[test]
fn p2_2b_df_7_df_11_df_40_df_48_defender_readonly_observation_and_policy_report() {
    use ownrmm_agent_core::clock::{SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{observe_with_builtin_policy, parse_gpo_registry_snapshot};
    use ownrmm_proto::channel::{AgentFrame, Framed, decode_agent_frame};
    use ownrmm_proto::limits::EffectiveLimits;

    let _guard = handle_activity_shared();

    // 1. `DF-11` schema-only capability probe (`GetObject` on `MSFT_MpComputerStatus` + `MSFT_MpPreference`).
    let def_cap = super::defender::probe_defender_modern_capability();
    assert!(def_cap.available, "Windows host with Defender WMI must report defender_modern available: {def_cap:?}");

    // 2. `DF-48` WSC COM probe never statically imports `wscapi.dll`; succeeds on Win10/11 client and
    //    cleanly reports unavailable on Windows Server without crashing.
    let wsc_cap = super::defender::probe_security_center2_capability();
    let os_info = super::inventory::read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    if is_server {
        assert!(!wsc_cap.available, "DF-48: Windows Server must report security_center2 unavailable: {wsc_cap:?}");
    }

    // 3. `DF-40` read-only registry value enumeration works on standard HKLM keys and `collect_defender_registry`
    //    never panics or misclassifies empty policy keys.
    let current_ver_names =
        super::registry::enum_hklm_value_names(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 256)
            .expect("enum CurrentVersion values")
            .expect("CurrentVersion key exists");
    assert!(
        current_ver_names.iter().any(|n| n.eq_ignore_ascii_case("CurrentBuildNumber")),
        "enum_hklm_value_names must see CurrentBuildNumber"
    );
    let reg_snap = super::defender::collect_defender_registry();
    let _parsed_reg = parse_gpo_registry_snapshot(&reg_snap);

    // 4. Full read-only Defender observation (`observe_windows_defender`) never modifies host Defender state,
    //    discovers `MSFT_MpPreference` schema parameters (`DF-7`), reads status + Tamper Protection + signature
    //    age + exclusions, and produces a strictly valid `PR-173` `policy.report` frame.
    let snapshot = super::defender::observe_windows_defender();
    assert!(snapshot.defender_modern_available, "snapshot must reflect defender_modern availability");
    let params = snapshot.available_wmi_parameters.as_ref().expect("DF-7 schema parameters discovered");
    for required in [
        "DisableRealtimeMonitoring",
        "EnableNetworkProtection",
        "PUAProtection",
        "CloudBlockLevel",
        "AttackSurfaceReductionRules_Ids",
        "ExclusionPath",
    ] {
        assert!(params.contains(required), "DF-7: missing expected MSFT_MpPreference parameter {required}");
    }
    let status = snapshot.status.as_ref().expect("MSFT_MpComputerStatus readable on Windows host");
    assert!(status.product_version.is_some(), "AMProductVersion must be present");

    let caps = super::inventory::probe_windows_capabilities(None, None);
    let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
    let uptime_ms = WindowsMonotonicClock.now_ms();
    let eval = observe_with_builtin_policy(&snapshot, &os_info, &caps, now_utc_ms, uptime_ms)
        .expect("observe_with_builtin_policy succeeds read-only");
    eval.report.validate().expect("PR-173 report validates");

    // Verify wire round-trip through strict protocol decoder.
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(eval.report.clone())) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("policy.report frame encodes");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("policy.report frame decodes");
    assert_eq!(decoded, framed);

    // Verify `os::observe_defender()` CLI entry point returns valid output and zero listening ports (`TM-9`).
    let cli_out = crate::os::observe_defender().expect("os::observe_defender succeeds read-only");
    assert!(
        cli_out.wmi_parameter_count >= 50,
        "expected >= 50 Defender schema parameters, got {}",
        cli_out.wmi_parameter_count
    );
    assert!(cli_out.report_json.contains("\"t\":\"policy.report\""));
    let ports = process_listening_ports(current_pid()).expect("inspect ports");
    assert!(ports.tcp_listening.is_empty() && ports.udp_bound.is_empty(), "TM-9: observation must open zero sockets");
}

/// Asserts what a Windows Server whose primary antivirus is undeclared (`DF-60`) reports for `key`.
///
/// Defender's own state decides it (`DF-51`), and a test cannot choose that state: the CI image has Defender on,
/// but one run found it off. While Defender is active the setting is `not_enforced(server_antivirus_undeclared)`.
/// While it is not, `DF-46` governs and the setting is `defender_off`. A status that could not be read is
/// `error(status_read_error)`, which is neither and fails here.
fn assert_undeclared_server_setting(
    evaluation: &ownrmm_agent_core::defender::DefenderObservationEvaluation,
    key: &str,
) {
    use ownrmm_agent_core::defender::{AntivirusOwnership, AntivirusUnknownReason, AntivirusUnprotectedReason};
    use ownrmm_proto::policy_report::{ComplianceState, DefenderRunningMode};

    let mode = evaluation.actual.running_mode;
    let raw_mode = evaluation.report.defender.as_ref().and_then(|defender| defender.raw_running_mode.as_deref());
    let (state, reason, ownership) = match mode {
        DefenderRunningMode::Active => (
            ComplianceState::NotEnforced,
            Some("server_antivirus_undeclared"),
            AntivirusOwnership::Unknown(AntivirusUnknownReason::ServerAntivirusUndeclared),
        ),
        DefenderRunningMode::Passive => (
            ComplianceState::DefenderOff,
            None,
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderPassiveNoOtherAv),
        ),
        DefenderRunningMode::Off => (
            ComplianceState::DefenderOff,
            None,
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv),
        ),
    };
    let setting = &evaluation.report.settings[key];
    assert_eq!(setting.state, state, "{key} with Defender {mode:?} ({raw_mode:?})");
    assert_eq!(setting.reason.as_deref(), reason, "{key} with Defender {mode:?} ({raw_mode:?})");
    assert_eq!(evaluation.antivirus_ownership, ownership, "Defender {mode:?} ({raw_mode:?})");
}

#[test]
fn p2_2c_df_51_df_60_windows_defender_backend_readonly_queries_and_lab_guard() {
    use ownrmm_agent_core::clock::{SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{
        DefenderBackend, DefenderEnforcementState, DefenderObservationContext, DeviceProfile,
        compile_local_defender_policy, enforce_defender_family1,
    };
    use ownrmm_proto::inventory::InventoryTimeSource;

    let _guard = handle_activity_shared();

    // 1. Lab verification helper MUST refuse when `OWNRMM_LAB_DEFENDER_WRITE` is unset (never alter CI/dev Defender).
    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        let err = super::defender::verify_defender_family1_lab(None, None)
            .expect_err("verify_defender_family1_lab must refuse without OWNRMM_LAB_DEFENDER_WRITE=1");
        assert!(err.contains("OWNRMM_LAB_DEFENDER_WRITE=1"), "unexpected error: {err}");
    }

    // 2. Lightweight post-write read-back WMI queries (`DF-38`, `DF-39`, `DF-51`) succeed under PKT_PRIVACY,
    //    and `DF-7` method-signature introspection (`IWbemClassObject::GetMethod` slot 19) discovers `Force`
    //    (a `Set`/`Add`/`Remove` `[in]` parameter that is NOT a class property of `MSFT_MpPreference`).
    let mut backend = super::defender::WindowsDefenderBackend;
    let obs = backend.observe_defender();
    let params = obs.available_wmi_parameters.as_ref().expect("DF-7 schema parameters discovered");
    assert!(
        params.contains("Force"),
        "DF-7: IWbemClassObject::GetMethod('Set') must discover method-only [in] parameter `Force`"
    );
    let status = backend.read_defender_status().expect("query_defender_status_only succeeds");
    assert!(status.product_version.is_some(), "AMProductVersion must be present");
    let _prefs = backend.read_defender_preferences().expect("query_defender_preferences_only succeeds");

    // 3. On Windows Server (such as CI's `windows-latest` runner), built-in policy (`server_primary_antivirus =
    //    undeclared`) MUST execute zero writes (`DF-60`) and report `not_enforced(server_antivirus_undeclared)`.
    let os_info = super::inventory::read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    if is_server {
        let caps = super::inventory::probe_windows_capabilities(None, None);
        let profile = DeviceProfile::from_hello(&os_info, &caps);
        let compiled = compile_local_defender_policy(None).expect("compile built-in policy");
        let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
        let uptime_ms = WindowsMonotonicClock.now_ms();
        let report_id = Id::parse("00000000-0000-0000-0000-000000000023").expect("report id");
        let ctx = DefenderObservationContext::read_only(
            report_id,
            1,
            now_utc_ms,
            InventoryTimeSource::DeviceWallClock,
            uptime_ms,
        );
        let mut state = DefenderEnforcementState::default();
        let outcome = enforce_defender_family1(
            &mut backend,
            &compiled.settings,
            compiled.sha256,
            compiled.schema_version,
            &profile,
            &ctx,
            &mut state,
        )
        .expect("enforce_defender_family1 on Server undeclared");
        assert_eq!(outcome.writes_attempted, 0, "DF-60: zero writes on Windows Server undeclared");
        assert_undeclared_server_setting(&outcome.evaluation, "realtime_protection");
    }
}

#[test]
fn p2_2c_df_25_df_60_windows_defender_family2_add_schema_and_lab_guard() {
    use ownrmm_agent_core::clock::{SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{
        DefenderEnforcementState, DefenderObservationContext, DeviceProfile, compile_local_defender_policy,
        enforce_defender_family2,
    };
    use ownrmm_proto::inventory::InventoryTimeSource;

    let _guard = handle_activity_shared();

    // 1. Lab verification helper MUST refuse when `OWNRMM_LAB_DEFENDER_WRITE` is unset (never alter CI/dev Defender).
    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        let err = super::defender::verify_defender_family2_lab(None, None)
            .expect_err("verify_defender_family2_lab must refuse without OWNRMM_LAB_DEFENDER_WRITE=1");
        assert!(err.contains("OWNRMM_LAB_DEFENDER_WRITE=1"), "unexpected error: {err}");
    }

    // 2. Strictly read-only `MSFT_MpPreference.Add` schema CIMTYPE discovery + SAFEARRAY Put round-trip
    //    (NEVER calls `ExecMethod`, so zero Defender state is altered on CI runners).
    let sample_pairs = [
        ("56a863a9-875e-4185-98a7-b882c64b5ce5", 1u8),
        ("d1e49aac-8f56-4280-b9ba-993a6d77406c", 2u8),
        ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", 6u8),
        ("33ddedf1-c6e0-47cb-833e-de6133960387", 0u8),
    ];
    let (ids_cim, actions_cim, rb_ids, rb_actions) =
        super::wmi::verify_defender_add_asr_param_encoding_readonly(&sample_pairs, super::wmi::DEFENDER_WMI_TIMEOUT)
            .expect("MSFT_MpPreference.Add ASR parameter SAFEARRAY Put round-trip must succeed");
    assert_ne!(ids_cim, 0, "AttackSurfaceReductionRules_Ids CIMTYPE must be non-zero");
    assert_ne!(actions_cim, 0, "AttackSurfaceReductionRules_Actions CIMTYPE must be non-zero");
    assert_eq!(
        rb_ids,
        vec![
            "56a863a9-875e-4185-98a7-b882c64b5ce5",
            "d1e49aac-8f56-4280-b9ba-993a6d77406c",
            "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
            "33ddedf1-c6e0-47cb-833e-de6133960387",
        ]
    );
    assert_eq!(rb_actions, vec![1u64, 2, 6, 0]);

    // 3. On Windows Server (such as CI's `windows-latest` runner), built-in Family 2 enforcement MUST execute
    //    zero writes (`DF-60`) and report `not_enforced(server_antivirus_undeclared)` on applicable rules and
    //    `not_applicable(client_only)` on Rule 18 (`DF-24`).
    let os_info = super::inventory::read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    if is_server {
        let caps = super::inventory::probe_windows_capabilities(None, None);
        let profile = DeviceProfile::from_hello(&os_info, &caps);
        let compiled = compile_local_defender_policy(None).expect("compile built-in policy");
        let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
        let uptime_ms = WindowsMonotonicClock.now_ms();
        let report_id = Id::parse("00000000-0000-0000-0000-000000000024").expect("report id");
        let ctx = DefenderObservationContext::read_only(
            report_id,
            1,
            now_utc_ms,
            InventoryTimeSource::DeviceWallClock,
            uptime_ms,
        );
        let mut backend = super::defender::WindowsDefenderBackend;
        let mut state = DefenderEnforcementState::default();
        let outcome = enforce_defender_family2(
            &mut backend,
            &compiled.settings,
            compiled.sha256,
            compiled.schema_version,
            &profile,
            &ctx,
            &mut state,
        )
        .expect("enforce_defender_family2 on Server undeclared");
        assert_eq!(outcome.writes_attempted, 0, "DF-60: zero ASR writes on Windows Server undeclared");
        assert_undeclared_server_setting(&outcome.evaluation, "asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5");
        assert_eq!(
            outcome.evaluation.report.settings["asr_rules.92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"].state,
            ownrmm_proto::policy_report::ComplianceState::NotApplicable
        );
        assert_eq!(
            outcome.evaluation.report.settings["asr_rules.92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"].reason.as_deref(),
            Some("client_only")
        );
    }
}

#[test]
fn p2_2c_df_32_df_60_q_105_windows_defender_family3_exclusion_schema_and_lab_guard() {
    use ownrmm_agent_core::clock::{SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{
        DefenderEnforcementState, DefenderObservationContext, DeviceProfile, compile_local_defender_policy,
        enforce_defender_family3,
    };
    use ownrmm_proto::inventory::InventoryTimeSource;

    let _guard = handle_activity_shared();

    // 1. Lab verification helper MUST refuse when `OWNRMM_LAB_DEFENDER_WRITE` is unset (never alter CI/dev Defender).
    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        let err = super::defender::verify_defender_family3_lab(None, None)
            .expect_err("verify_defender_family3_lab must refuse without OWNRMM_LAB_DEFENDER_WRITE=1");
        assert!(err.contains("OWNRMM_LAB_DEFENDER_WRITE=1"), "unexpected error: {err}");
    }

    // 2. Strictly read-only `MSFT_MpPreference.Add` and `Remove` exclusion parameter CIMTYPE discovery +
    //    `SAFEARRAY` / scalar `BSTR` `Put` round-trip (NEVER calls `ExecMethod`, zero Defender mutation).
    let schema =
        super::wmi::verify_defender_family3_exclusion_param_encoding_readonly(super::wmi::DEFENDER_WMI_TIMEOUT)
            .expect("MSFT_MpPreference Add/Remove exclusion schema Put round-trip must succeed");
    assert_eq!(schema.global_params.len(), 5, "all 5 global exclusion sets must be verified");
    for (name, add_cim, rem_cim) in &schema.global_params {
        assert_ne!(*add_cim, 0, "{name} Add CIMTYPE must be non-zero");
        assert_ne!(*rem_cim, 0, "{name} Remove CIMTYPE must be non-zero");
    }
    if let Some((add_id_cim, add_excl_cim, rem_id_cim, rem_excl_cim)) = schema.per_rule_cims {
        // `P2.2a` Item 8: `Add` takes `StringArray` (`8 | 0x2000`), `Remove` takes scalar `String` (`8`).
        assert_ne!(add_id_cim, 0);
        assert_ne!(add_excl_cim, 0);
        assert_ne!(rem_id_cim, 0);
        assert_ne!(rem_excl_cim, 0);
    }

    // 3. On Windows Server (such as CI's `windows-latest` runner), built-in Family 3 enforcement MUST execute
    //    zero writes (`DF-60`) and report `not_enforced(server_antivirus_undeclared)`.
    let os_info = super::inventory::read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    if is_server {
        let caps = super::inventory::probe_windows_capabilities(None, None);
        let profile = DeviceProfile::from_hello(&os_info, &caps);
        let compiled = compile_local_defender_policy(None).expect("compile built-in policy");
        let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
        let uptime_ms = WindowsMonotonicClock.now_ms();
        let report_id = Id::parse("00000000-0000-0000-0000-000000000025").expect("report id");
        let ctx = DefenderObservationContext::read_only(
            report_id,
            1,
            now_utc_ms,
            InventoryTimeSource::DeviceWallClock,
            uptime_ms,
        );
        let mut backend = super::defender::WindowsDefenderBackend;
        let mut state = DefenderEnforcementState::default();
        let outcome = enforce_defender_family3(
            &mut backend,
            &compiled.settings,
            compiled.sha256,
            compiled.schema_version,
            &profile,
            &ctx,
            &mut state,
        )
        .expect("enforce_defender_family3 on Server undeclared");
        assert_eq!(outcome.writes_attempted, 0, "DF-60: zero exclusion writes on Windows Server undeclared");
        assert_undeclared_server_setting(&outcome.evaluation, "exclusion_paths");
    }
}

#[test]
fn p2_2_df_41_df_60_df_63_windows_defender_integration_all_scope_and_lab_guard() {
    use ownrmm_agent_core::clock::{SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{
        DefenderEnforcementState, DefenderObservationContext, DeviceProfile, compile_local_defender_policy,
        enforce_defender_all,
    };
    use ownrmm_proto::channel::{AgentFrame, Framed, decode_agent_frame};
    use ownrmm_proto::inventory::InventoryTimeSource;
    use ownrmm_proto::limits::EffectiveLimits;

    let _guard = handle_activity_shared();

    // 1. Unified lab integration helper MUST refuse when `OWNRMM_LAB_DEFENDER_WRITE` is unset (never alter CI/dev
    //    Defender state).
    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        let err = super::defender::verify_defender_integration_lab(None, None)
            .expect_err("verify_defender_integration_lab must refuse without OWNRMM_LAB_DEFENDER_WRITE=1");
        assert!(err.contains("OWNRMM_LAB_DEFENDER_WRITE=1"), "unexpected error: {err}");
    }

    // 2. On Windows Server (such as CI's `windows-latest` runner), unified `DefenderEnforcementScope::All`
    //    under built-in policy (`server_primary_antivirus = undeclared`) MUST execute zero writes (`DF-60`),
    //    produce a strictly valid `PR-173` `policy.report` frame covering all three families, and open zero
    //    listening sockets (`TM-9`).
    let os_info = super::inventory::read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    if is_server {
        let caps = super::inventory::probe_windows_capabilities(None, None);
        let profile = DeviceProfile::from_hello(&os_info, &caps);
        let compiled = compile_local_defender_policy(None).expect("compile built-in policy");
        let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
        let uptime_ms = WindowsMonotonicClock.now_ms();
        let report_id = Id::parse("00000000-0000-0000-0000-000000000026").expect("report id");
        let ctx = DefenderObservationContext::read_only(
            report_id,
            1,
            now_utc_ms,
            InventoryTimeSource::DeviceWallClock,
            uptime_ms,
        );
        let mut backend = super::defender::WindowsDefenderBackend;
        let mut state = DefenderEnforcementState::default();
        let outcome = enforce_defender_all(
            &mut backend,
            &compiled.settings,
            compiled.sha256,
            compiled.schema_version,
            &profile,
            &ctx,
            &mut state,
        )
        .expect("enforce_defender_all on Server undeclared");
        assert_eq!(outcome.writes_attempted, 0, "DF-60: zero unified writes on Windows Server undeclared");
        assert!(outcome.write_errors.is_empty());
        assert!(outcome.settings_failed_readback.is_empty());

        for key in ["realtime_protection", "asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5", "exclusion_paths"] {
            assert_undeclared_server_setting(&outcome.evaluation, key);
        }
        assert_eq!(
            outcome.evaluation.report.settings["asr_rules.92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"].state,
            ownrmm_proto::policy_report::ComplianceState::NotApplicable
        );
        assert_eq!(
            outcome.evaluation.report.settings["asr_rules.92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"].reason.as_deref(),
            Some("client_only")
        );

        // Verify `PR-173` wire round-trip and `DF-55` canonical state persistence round-trip.
        outcome.evaluation.report.validate().expect("PR-173 report validates");
        let framed =
            Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(outcome.evaluation.report.clone())) };
        let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("policy.report frame encodes");
        let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("policy.report frame decodes");
        assert_eq!(decoded, framed);

        let state_bytes = state.to_canonical_bytes().expect("DF-55 encode state");
        let restored = DefenderEnforcementState::from_bytes(&state_bytes).expect("DF-55 decode state");
        assert_eq!(restored, state);

        let ports = process_listening_ports(current_pid()).expect("inspect ports");
        assert!(
            ports.tcp_listening.is_empty() && ports.udp_bound.is_empty(),
            "TM-9: unified read-only check must open zero sockets"
        );
    }
}

#[test]
fn p2_4b_df_55_pr_108_windows_dpapi_policy_cache_roundtrip_tamper_cross_slot_and_acl() {
    use ownrmm_agent_core::os::PolicyCacheCustody;
    use ownrmm_agent_core::store::{AgentStore, SpoolLimits};

    let _shared = handle_activity_shared();

    // 1. Offline lab verification helper MUST refuse without `OWNRMM_LAB_DEFENDER_WRITE=1`.
    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        let err = super::defender::verify_offline_policy_lab(
            Path::new(r"C:\ProgramData\OwnRMM-unused"),
            super::defender::OfflinePolicyVerifyMode::CycleOnly,
            None,
        )
        .expect_err("verify_offline_policy_lab must refuse without OWNRMM_LAB_DEFENDER_WRITE=1");
        assert!(err.contains("OWNRMM_LAB_DEFENDER_WRITE=1"), "unexpected error: {err}");
    }

    let root = TempTestDir::new("p24b-dpapi-policy");
    let state_dir = root.path().join("state");
    let keys_dir = state_dir.join("keys");
    let storage = WindowsStorage::for_test_dir(state_dir).expect("open WindowsStorage");
    let custody = WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("open dpapi custody");

    // 2. Round-trip a > 24 KiB policy cache record (proving > 16 KiB key limit works) and verify ciphertext on disk.
    let marker = b"OWNRMM_P24B_POLICY_PLAINTEXT_SENTINEL_1234567890";
    let mut payload = Vec::with_capacity(28 * 1024);
    while payload.len() < 28 * 1024 {
        payload.extend_from_slice(marker);
    }
    assert_eq!(custody.load_policy_record(1024 * 1024).expect("empty policy cache"), None);
    custody.store_policy_record(&payload, &OsRandom).expect("store DPAPI policy record");

    let dpapi_path = custody.policy_cache_path();
    let raw_blob = fs::read(&dpapi_path).expect("read policy.cache.dpapi");
    assert!(raw_blob.len() > payload.len());
    assert!(
        !raw_blob.windows(marker.len()).any(|w| w == marker),
        "DPAPI policy.cache.dpapi must never contain plaintext marker on disk"
    );

    // Reopen fresh custody instance and confirm exact round-trip recovery.
    let reopened = WindowsDpapiKeyCustody::for_current_user_test(keys_dir.clone()).expect("reopen dpapi custody");
    assert_eq!(reopened.load_policy_record(1024 * 1024).expect("reload policy record"), Some(payload.clone()));

    // 3. Cross-slot entropy separation: device key blob cannot decrypt as policy cache and vice versa!
    let key_seed = [0x99u8; 32];
    reopened.store_seed(KeySlot::Active, &key_seed).expect("store active key");
    let key_blob = fs::read(keys_dir.join("device.active.dpapi")).expect("read active key blob");
    fs::write(&dpapi_path, &key_blob).expect("swap key blob into policy slot");
    assert_eq!(reopened.load_policy_record(1024 * 1024), Err(StorageError::PermissionDenied));

    // Restore valid policy blob, then flip one ciphertext byte -> DPAPI tamper detection + `AgentStore` refuses!
    reopened.store_policy_record(&payload, &OsRandom).expect("restore valid policy record");
    let mut tampered = fs::read(&dpapi_path).expect("read restored policy blob");
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    fs::write(&dpapi_path, &tampered).expect("write tampered policy blob");
    assert_eq!(reopened.load_policy_record(1024 * 1024), Err(StorageError::PermissionDenied));

    let schemas = BTreeMap::from([("defender".to_owned(), 1u16)]);
    let (store, load_report) =
        AgentStore::open_with_policy_cache(&storage, &reopened, &schemas, SpoolLimits::DEFAULT, &OsRandom)
            .expect("open store with tampered DPAPI policy cache");
    assert!(load_report.policy_corrupt, "tampered DPAPI policy cache must set policy_corrupt = true");
    assert!(store.policy().is_none(), "tampered DPAPI policy cache must never be loaded");

    // 4. Erase removes `policy.cache.dpapi` cleanly.
    reopened.erase_policy_record().expect("erase policy record");
    assert_eq!(reopened.load_policy_record(1024 * 1024).expect("erased policy cache"), None);
    assert!(!dpapi_path.exists());
}

#[test]
fn p2_4b_df_50_service_signal_notify_resume_wakes_wait_immediately() {
    let _shared = handle_activity_shared();
    let signal = Arc::new(ServiceSignal::new().expect("ServiceSignal::new"));
    let signal_bg = Arc::clone(&signal);
    let started = Instant::now();
    let waiter = thread::spawn(move || {
        signal_bg.wait_ms(60_000);
    });
    thread::sleep(Duration::from_millis(50));
    signal.notify_resume();
    waiter.join().expect("waiter thread joined");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "notify_resume must wake wait_ms immediately instead of sleeping 60s (elapsed {:?})",
        started.elapsed()
    );
    assert!(signal.take_resume_event(), "resume event must be pending once");
    assert!(!signal.take_resume_event(), "resume event must clear after take_resume_event");
}

#[test]
fn p2_3a_df_45_df_48_df_60_windows_antivirus_ownership_wsc_and_server_declaration() {
    use ownrmm_agent_core::clock::{SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{
        AntivirusOwnership, DefenderEnforcementState, DefenderObservationContext, DeviceProfile,
        compile_local_defender_policy, enforce_defender_all, evaluate_defender_observation,
        report_counts_as_df49_unprotected,
    };
    use ownrmm_proto::channel::{AgentFrame, Framed, decode_agent_frame};
    use ownrmm_proto::inventory::InventoryTimeSource;
    use ownrmm_proto::limits::EffectiveLimits;
    use ownrmm_proto::policy_report::{ComplianceState, DefenderRunningMode, PolicyOwner};

    let _guard = handle_activity_shared();

    let os_info = super::inventory::read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    let caps = super::inventory::probe_windows_capabilities(None, None);
    let profile = DeviceProfile::from_hello(&os_info, &caps);
    let snapshot = super::defender::observe_windows_defender();
    assert!(snapshot.defender_modern_available, "DF-11: Windows host must expose Defender WMI classes");

    let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
    let uptime_ms = WindowsMonotonicClock.now_ms();
    let report_id = Id::parse("00000000-0000-0000-0000-00000000023a").expect("report id");
    let ctx = DefenderObservationContext::read_only(
        report_id,
        1,
        now_utc_ms,
        InventoryTimeSource::DeviceWallClock,
        uptime_ms,
    );

    if is_server {
        // 1. Windows Server (`DF-48`, §11 item 12): WSC unavailable without crashing or statically importing wscapi.dll.
        assert_eq!(snapshot.security_center_available, Some(false));
        assert!(snapshot.registered_antivirus.is_empty());

        // 2. Built-in policy (`server_primary_antivirus = undeclared`) -> ZERO writes. What is reported follows
        //    Defender's own state: `assert_undeclared_server_setting`.
        let mut backend = super::defender::WindowsDefenderBackend;
        let mut state = DefenderEnforcementState::default();
        let builtin = compile_local_defender_policy(None).expect("compile builtin");
        let out_undec = enforce_defender_all(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            builtin.schema_version,
            &profile,
            &ctx,
            &mut state,
        )
        .expect("server undeclared enforce");
        assert_eq!(out_undec.writes_attempted, 0, "DF-60: zero writes on Server undeclared");
        assert_undeclared_server_setting(&out_undec.evaluation, "realtime_protection");

        // 3. Explicit `server_primary_antivirus = third_party` -> ZERO writes, OtherAntivirusDeclared,
        //    `managed_elsewhere(other_antivirus)` (never drift), and DF-49 does NOT count it as unprotected!
        let tp_json = br#"{"server_primary_antivirus":{"value":"third_party"}}"#;
        let tp_policy = compile_local_defender_policy(Some(tp_json)).expect("compile third_party");
        let out_tp = enforce_defender_all(
            &mut backend,
            &tp_policy.settings,
            tp_policy.sha256,
            tp_policy.schema_version,
            &profile,
            &ctx,
            &mut state,
        )
        .expect("server third_party enforce");
        assert_eq!(out_tp.writes_attempted, 0, "DF-60: zero writes on Server third_party");
        assert_eq!(out_tp.evaluation.antivirus_ownership, AntivirusOwnership::OtherAntivirusDeclared);
        assert_eq!(out_tp.evaluation.report.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
        assert_eq!(out_tp.evaluation.report.settings["realtime_protection"].owner, Some(PolicyOwner::OtherAntivirus));
        assert!(!report_counts_as_df49_unprotected(&out_tp.evaluation.report, &profile, &tp_policy.settings));

        // 4. Explicit `server_primary_antivirus = defender` evaluated strictly READ-ONLY (zero mutations on CI!).
        let def_json = br#"{"server_primary_antivirus":{"value":"defender"}}"#;
        let def_policy = compile_local_defender_policy(Some(def_json)).expect("compile defender");
        let eval_def = evaluate_defender_observation(
            &snapshot,
            Some(&def_policy.settings),
            Some(def_policy.sha256),
            def_policy.schema_version,
            &profile,
            &ctx,
        )
        .expect("server defender readonly eval");
        if eval_def.actual.running_mode == DefenderRunningMode::Active {
            assert_eq!(eval_def.antivirus_ownership, AntivirusOwnership::DefenderActive);
        }
        eval_def.report.validate().expect("PR-173 report validates");
    } else {
        // Windows 10/11 client: WSC COM (`IWSCProductList`) should be available when `wscsvc` is running and
        // report every registered AV product cleanly.
        assert_eq!(snapshot.security_center_available, Some(true));
        assert!(
            !snapshot.registered_antivirus.is_empty(),
            "DF-48: Windows 10/11 client with WSC running must list at least one registered antivirus product"
        );
        for av in &snapshot.registered_antivirus {
            av.validate().expect("registered AV validates under PR-173");
        }
    }

    // Read-only `os::observe_defender_with_policy(None)` reports `antivirus_ownership`, passes strict PR-173
    // wire round-trip, and opens zero listening sockets (`TM-9`).
    let cli_out = crate::os::observe_defender_with_policy(None).expect("observe_defender_with_policy succeeds");
    assert!(!cli_out.antivirus_ownership.is_empty());
    let decoded = decode_agent_frame(cli_out.report_json.as_bytes(), &EffectiveLimits::BUILT_IN)
        .expect("CLI observe-defender report_json decodes as PR-173 frame");
    assert!(matches!(decoded, Framed { frame: AgentFrame::PolicyReport(_), .. }));
    let ports = process_listening_ports(current_pid()).expect("inspect ports");
    assert!(ports.tcp_listening.is_empty() && ports.udp_bound.is_empty(), "TM-9: observation must open zero sockets");
}

#[test]
fn p2_3_df_47_df_48_windows_wsc_change_registration_dynamic_load_and_service_signal_wakeup() {
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use ownrmm_agent_core::os::AgentDriver;

    use super::driver::{ServiceSignal, WindowsAgentDriver, WscChangeRegistration};
    use super::inventory::read_windows_hello_os_info;

    let _shared = handle_activity_shared();

    // 1. `ServiceSignal::notify_wsc_change` must wake `wait_ms` immediately and consume cleanly once (`DF-47`).
    let signal = Arc::new(ServiceSignal::new().expect("ServiceSignal::new"));
    assert!(!signal.take_wsc_change_event());

    let signal_bg = Arc::clone(&signal);
    let started = Instant::now();
    let waker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        signal_bg.notify_wsc_change();
    });
    signal.wait_ms(30_000);
    let elapsed = started.elapsed();
    waker.join().expect("waker thread");
    assert!(
        elapsed < Duration::from_secs(5),
        "DF-47: notify_wsc_change must wake wait_ms immediately, got {elapsed:?}"
    );
    assert!(signal.take_wsc_change_event(), "pending WSC change event must be reported once");
    assert!(!signal.take_wsc_change_event(), "consumed WSC change event must clear");

    // 2. Dynamic `wscapi.dll` `WscRegisterForChanges` / `WscUnRegisterChanges` (`DF-47`, `DF-48`, §11 item 12):
    //    - On Windows Server: `wscapi.dll` is absent -> returns `None` cleanly with zero static import / crash.
    //    - On Windows 10/11 client (with `wscsvc` running): registers cleanly and unregisters on `Drop`.
    let os_info = read_windows_hello_os_info();
    let is_server =
        os_info.name.to_ascii_lowercase().contains("server") || os_info.edition.to_ascii_lowercase().contains("server");
    let reg = WscChangeRegistration::try_register(Arc::clone(&signal));
    if is_server {
        assert!(reg.is_none(), "DF-48: Windows Server lacks wscapi.dll and must return None cleanly");
    } else {
        // On a client OS where `wscsvc` is running, registration succeeds and drops cleanly.
        if super::defender::probe_security_center2_capability().available {
            assert!(
                reg.is_some(),
                "DF-47: Windows 10/11 client with Security Center running must register WscRegisterForChanges"
            );
        }
    }
    drop(reg);

    // 3. `WindowsAgentDriver` exposes `is_wsc_change_watcher_active` + `AgentDriver::take_wsc_change_event` and
    //    opens zero listening sockets (`TM-9`).
    let root = TempTestDir::new("p23-wsc-driver");
    let state_dir = root.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open WindowsStorage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(state_dir.join("keys")).expect("open dpapi");
    let driver_signal = Arc::new(ServiceSignal::new().expect("driver ServiceSignal"));
    let mut driver = WindowsAgentDriver::new(
        storage,
        keys,
        state_dir.join("agent.log"),
        state_dir.join("enroll.token"),
        Arc::clone(&driver_signal),
    );
    if is_server {
        assert!(!driver.is_wsc_change_watcher_active());
    }
    driver_signal.notify_wsc_change();
    assert!(driver.take_wsc_change_event(), "WindowsAgentDriver must forward WSC change signal");
    assert!(!driver.take_wsc_change_event());

    let ports = process_listening_ports(current_pid()).expect("inspect ports");
    assert!(ports.tcp_listening.is_empty() && ports.udp_bound.is_empty(), "TM-9: WSC watcher opens zero sockets");
}

#[test]
fn pr_178_al_12_windows_event_log_query_reads_system_channel_maps_missing_and_leaks_zero_handles() {
    use ownrmm_proto::event_log::{
        DEFAULT_EVENT_LOG_SCAN_CAP, DEFAULT_EVENT_LOG_WATCH_SPECS, EventLogMinLevel, EventLogWatchSpec,
        default_event_log_watch_specs,
    };
    use ownrmm_proto::inventory::ObservationStatus;

    use super::event_log::{poll_windows_event_log_matches, query_windows_event_log_rule};

    let _exclusive = handle_measurement_exclusive();

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let builtin_rules = default_event_log_watch_specs();
    assert_eq!(builtin_rules.len(), DEFAULT_EVENT_LOG_WATCH_SPECS.len());

    // Warm up Windows Event Log RPC client handles before measuring steady-state handle count.
    let warmup = poll_windows_event_log_matches(&builtin_rules, now_ms, DEFAULT_EVENT_LOG_SCAN_CAP);
    assert_eq!(warmup.len(), builtin_rules.len());
    for (spec, obs) in builtin_rules.iter().zip(warmup.iter()) {
        assert_eq!(obs.rule_key, spec.rule_key);
        assert_eq!(obs.channel, spec.channel);
        assert_eq!(obs.status, ObservationStatus::Ok, "System channel query must succeed: {obs:?}");
        assert_eq!(obs.window_ms, spec.match_window_ms);
        obs.validate().expect("PR-178 built-in System observation must validate");
    }

    // Nonexistent channel maps fail-closed to `NotApplicable` with zero matches (`PR-178`).
    let missing_spec = EventLogWatchSpec {
        rule_key: "missing_channel_test".to_owned(),
        channel: "OwnRMM-Nonexistent-Channel-Test".to_owned(),
        event_ids: vec![7],
        providers: Vec::new(),
        min_level: EventLogMinLevel::Error,
        min_matches: 1,
        match_window_ms: 900_000,
        quiet_recovery_ms: 900_000,
        severity: ownrmm_proto::alert::AlertSeverity::Warning,
    };
    let missing_obs = query_windows_event_log_rule(&missing_spec, now_ms, DEFAULT_EVENT_LOG_SCAN_CAP);
    assert_eq!(missing_obs.status, ObservationStatus::NotApplicable);
    assert_eq!(missing_obs.match_count, 0);
    assert!(!missing_obs.truncated);
    missing_obs.validate().expect("missing channel observation must validate");

    // Tiny scan cap (`scan_cap = 1`) stays strictly bounded and valid even on an active System channel.
    let capped_spec = EventLogWatchSpec {
        rule_key: "system_cap_probe".to_owned(),
        channel: "System".to_owned(),
        event_ids: Vec::new(),
        providers: Vec::new(),
        min_level: EventLogMinLevel::Information,
        min_matches: 1,
        match_window_ms: 86_400_000,
        quiet_recovery_ms: 900_000,
        severity: ownrmm_proto::alert::AlertSeverity::Info,
    };
    let capped_obs = query_windows_event_log_rule(&capped_spec, now_ms, 1);
    assert!(matches!(capped_obs.status, ObservationStatus::Ok | ObservationStatus::Partial));
    assert!(capped_obs.match_count <= 1);
    capped_obs.validate().expect("capped System observation must validate");

    // Exercise `WindowsAgentDriver::poll_event_log_matches` and confirm steady-state handle hygiene + zero sockets.
    let root = TempTestDir::new("p26c-event-log");
    let state_dir = root.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir.clone()).expect("open WindowsStorage");
    let keys = WindowsDpapiKeyCustody::for_current_user_test(state_dir.join("keys")).expect("open dpapi");
    let signal = Arc::new(ServiceSignal::new().expect("ServiceSignal"));
    let driver =
        WindowsAgentDriver::new(storage, keys, state_dir.join("agent.log"), state_dir.join("enroll.token"), signal);

    let handles_before = current_process_handle_count().expect("handle count before");
    for _ in 0..5 {
        let obs = driver.poll_event_log_matches(&builtin_rules, now_ms, DEFAULT_EVENT_LOG_SCAN_CAP);
        assert_eq!(obs.len(), builtin_rules.len());
        for item in &obs {
            assert_eq!(item.status, ObservationStatus::Ok);
            item.validate().expect("driver observation validates");
        }
    }
    let handles_after = current_process_handle_count().expect("handle count after");
    assert!(
        handles_after <= handles_before.saturating_add(4),
        "PR-178: repeated Event Log queries leaked handles: before={handles_before}, after={handles_after}"
    );

    let ports = process_listening_ports(current_pid()).expect("inspect ports");
    assert!(ports.tcp_listening.is_empty() && ports.udp_bound.is_empty(), "TM-9: Event Log query opens zero sockets");
}

#[test]
fn p2_6f_pr_184_windows_actor_capture_staged_request_and_custody_hygiene() {
    use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
    use ownrmm_agent_core::os::Storage;
    use ownrmm_agent_core::store::write_atomic;
    use ownrmm_agent_core::uninstall::{UninstallReportOutcome, generate_report_id};
    use ownrmm_proto::uninstall::{UninstallAckStatus, UninstallActorKind, UninstallMechanism};

    use super::uninstall::{
        capture_current_windows_actor, take_staged_uninstall_request, write_staged_uninstall_status,
    };
    use crate::os::uninstall_actor::{
        MAX_STAGED_UNINSTALL_STATUS_BYTES, STAGED_UNINSTALL_REQUEST_PATH, STAGED_UNINSTALL_STATUS_PATH,
        StagedUninstallRequest, StagedUninstallStatus,
    };

    let _exclusive = handle_measurement_exclusive();
    // Warm up the first account lookup so handles Windows opens once per process are not counted.
    let _ = capture_current_windows_actor();
    let handles_before = current_process_handle_count().expect("handle count before");

    // 1. Live Win32 token actor capture returns a valid WindowsAccount or System actor with a canonical SID.
    let actor = capture_current_windows_actor();
    actor.validate().expect("captured Windows uninstall actor must satisfy PR-184");
    assert!(
        matches!(actor.kind, UninstallActorKind::WindowsAccount | UninstallActorKind::System),
        "expected WindowsAccount or System on Windows runner, got {actor:?}"
    );
    assert!(actor.sid.as_deref().is_some_and(|s| s.starts_with("S-1-")), "expected real Windows SID: {actor:?}");

    // 2. Staged request round-trip & one-shot consumption inside custody-verified WindowsStorage.
    let root = TempTestDir::new("p26f-uninstall");
    let state_dir = root.path().join("state");
    let storage = WindowsStorage::for_test_dir(state_dir).expect("open WindowsStorage");
    let now_ms = SystemWallClock.unix_ms();
    let report_id = generate_report_id(&OsRandom).expect("report id");
    let staged = StagedUninstallRequest {
        report_id: report_id.clone(),
        mechanism: UninstallMechanism::Script,
        actor: actor.clone(),
        staged_at_ms: now_ms,
        receipt_timeout_ms: 8_000,
    };
    let bytes = staged.to_canonical_bytes().expect("encode staged request");
    write_atomic(&storage, STAGED_UNINSTALL_REQUEST_PATH, &bytes, &OsRandom).expect("write staged request");

    let consumed = take_staged_uninstall_request(&storage, now_ms + 1_000).expect("consume fresh staged request");
    assert_eq!(consumed.report_id, report_id);
    assert_eq!(consumed.mechanism, UninstallMechanism::Script);
    assert_eq!(consumed.actor, actor);
    assert_eq!(consumed.receipt_timeout_ms, 8_000);
    // Second read returns None (file removed atomically on first read).
    assert!(take_staged_uninstall_request(&storage, now_ms + 1_000).is_none());

    // 3. Stale staged request (> 5 min old) is discarded and removed cleanly.
    write_atomic(&storage, STAGED_UNINSTALL_REQUEST_PATH, &bytes, &OsRandom).expect("write stale request");
    assert!(take_staged_uninstall_request(&storage, now_ms + 600_000).is_none());
    assert!(storage.read_file(STAGED_UNINSTALL_REQUEST_PATH, 4096).is_err());

    // 4. Secret-free status round-trip.
    write_staged_uninstall_status(
        &storage,
        &UninstallReportOutcome::Confirmed {
            report_id: report_id.clone(),
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: now_ms + 2_000,
        },
    );
    let raw_status =
        storage.read_file(STAGED_UNINSTALL_STATUS_PATH, MAX_STAGED_UNINSTALL_STATUS_BYTES).expect("read status");
    let parsed_status = StagedUninstallStatus::parse_bytes(&raw_status).expect("parse status");
    assert_eq!(parsed_status.status, "confirmed");
    assert_eq!(parsed_status.ack_status, Some(UninstallAckStatus::Accepted));
    assert_eq!(parsed_status.report_id.as_ref(), Some(&report_id));

    let handles_after = current_process_handle_count().expect("handle count after");
    assert!(
        handles_after <= handles_before.saturating_add(4),
        "PR-184: Windows uninstall helpers leaked handles: before={handles_before}, after={handles_after}"
    );
    let ports = process_listening_ports(current_pid()).expect("inspect ports");
    assert!(ports.tcp_listening.is_empty() && ports.udp_bound.is_empty(), "TM-9: zero listening ports");
}

#[test]
fn p2_6f_pr_183_detached_cleanup_worker_runs_powershell_5_1_and_deletes_only_the_program() {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, WaitForSingleObject,
    };

    use super::uninstall::{DETACHED_CLEANUP_CREATION_FLAGS, launch_detached_cleanup_worker};

    let _shared = handle_activity_shared();
    wait_for_first_powershell();
    // Regression guard: `CREATE_NO_WINDOW` combined with `DETACHED_PROCESS` is ignored by Windows and
    // causes PowerShell 5.1 ConsoleHost to exit 0 without executing `-File cleanup.ps1`.
    assert_eq!(DETACHED_CLEANUP_CREATION_FLAGS & DETACHED_PROCESS, 0);
    assert_ne!(DETACHED_CLEANUP_CREATION_FLAGS & CREATE_NO_WINDOW, 0);
    assert_ne!(DETACHED_CLEANUP_CREATION_FLAGS & CREATE_NEW_PROCESS_GROUP, 0);
    assert_ne!(DETACHED_CLEANUP_CREATION_FLAGS & CREATE_UNICODE_ENVIRONMENT, 0);

    // A stand-in for the agent's program: it writes down how it was called and ends as its name says.
    let root = PathBuf::from(format!(r"C:\ProgramData\OwnRMM-test-worker-{}", current_pid()));
    ensure_protected_dir(&root, SDDL_STATE_DIR, AclPolicy::ProtectedState, true).expect("protected folder");
    let source = "using System; static class P { static int Main(string[] a) { \
                  System.IO.File.WriteAllText(AppDomain.CurrentDomain.BaseDirectory + @\"..\\called.txt\", string.Join(\"|\", a)); \
                  if (AppDomain.CurrentDomain.BaseDirectory.Contains(\"fails\")) { return 3; } \
                  string me = System.Reflection.Assembly.GetExecutingAssembly().Location; \
                  System.IO.File.Move(me, me + \".removed\"); return 0; } }";
    let build = root.join("build.ps1");
    fs::write(
        &build,
        format!(
            "Add-Type -TypeDefinition '{source}' -OutputAssembly '{}\\stand-in.exe' -OutputType ConsoleApplication",
            root.display()
        ),
    )
    .expect("write");
    let powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let built = std::process::Command::new(powershell)
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&build)
        .output()
        .expect("PowerShell");
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));

    let state_dir = root.join("a state");
    let storage = WindowsStorage::for_admin_dir(state_dir.clone()).expect("open WindowsStorage");
    for (name, goes) in [("OwnRMM fails", false), ("OwnRMM", true)] {
        let program = root.join(name);
        ensure_protected_dir(&program, SDDL_PROGRAM_DIR, AclPolicy::ProgramBinary, true).expect("program folder");
        let exe = program.join("ownrmm-agent.exe");
        fs::copy(root.join("stand-in.exe"), &exe).expect("copy");
        apply_protected_dacl(&exe, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)").expect("protect");
        fs::write(state_dir.join("config.json"), "x").expect("write");
        let worker =
            launch_detached_cleanup_worker(&storage, Some(&exe), 0).expect("detached cleanup spawn must succeed");
        // Wait for the worker itself: the same run needs 0.3 s on an idle lab VM and 44 s on a VM short of processor
        // time. The bound only stops a hung worker from hanging the suite.
        // SAFETY: `worker` owns a valid process handle with `SYNCHRONIZE` access for the whole wait.
        assert_eq!(unsafe { WaitForSingleObject(worker.raw(), 120_000) }, WAIT_OBJECT_0, "the worker did not end");
        assert_eq!(
            fs::read_to_string(root.join("called.txt")).expect("the program was not run"),
            format!("msi|finish-console-removal|--state-dir|{}", state_dir.display()),
        );
        assert_eq!(exe.exists(), !goes, "{name}: the program");
        assert_eq!(program.exists(), !goes, "{name}: its folder");
        // PK-22: the state folder is the program's business and never the script's.
        assert!(state_dir.join("config.json").is_file(), "{name}: the worker deleted something in the state folder");
        fs::remove_file(root.join("called.txt")).expect("next");
    }
    relax_tree_for_cleanup(&root);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p2_6_pr_190_windows_rustdesk_config_reader_bounds_directory_refusal_and_handle_hygiene() {
    use ownrmm_proto::remote_access::{RUSTDESK_TOML_MAX_BYTES, RustDeskConfigSource, RustDeskObservationStatus};

    use super::inspect::{current_pid, current_process_handle_count, process_listening_ports};
    use super::remote_access::{collect_windows_rustdesk_state, read_windows_rustdesk_config};
    use crate::os::remote_access_parse::{
        RUSTDESK_CONFIG_DIR_SEGMENTS, RUSTDESK_CONFIG_FILE_NAME, RustDeskFileRead, interpret_rustdesk_file,
    };

    let _exclusive = handle_measurement_exclusive();
    let handles_before = current_process_handle_count().expect("handle count before");

    let root = TempTestDir::new("p26-rustdesk");
    // 1. Absent config -> NotFound -> NotInstalled.
    assert_eq!(read_windows_rustdesk_config(root.path()), RustDeskFileRead::NotFound);

    // 2. Valid `RustDesk2.toml` inside `<root>\AppData\Roaming\RustDesk\config\RustDesk2.toml`.
    let mut cfg_dir = root.path().to_path_buf();
    for seg in RUSTDESK_CONFIG_DIR_SEGMENTS {
        cfg_dir.push(seg);
    }
    fs::create_dir_all(&cfg_dir).expect("create config dir");
    let toml_path = cfg_dir.join(RUSTDESK_CONFIG_FILE_NAME);
    let valid_toml = "\
rendezvous_server = 'relay.example.invalid:21116'
[options]
custom-rendezvous-server = 'relay.example.invalid:21116'
key = 'WinTestKeyBase64Value0123456789+/='
";
    fs::write(&toml_path, valid_toml.as_bytes()).expect("write valid RustDesk2.toml");
    let read_ok = read_windows_rustdesk_config(root.path());
    let parsed = interpret_rustdesk_file(RustDeskConfigSource::LocalService, read_ok);
    assert_eq!(parsed.status, RustDeskObservationStatus::Configured);
    assert_eq!(parsed.server_host.as_deref(), Some("relay.example.invalid"));
    assert_eq!(parsed.server_port, Some(21116));
    assert_eq!(parsed.public_key.as_deref(), Some("WinTestKeyBase64Value0123456789+/="));
    assert!(parsed.validate().is_ok());

    // 3. Oversized (> 64 KiB) file -> TooLarge -> ParseError.
    let oversized = vec![b'#'; RUSTDESK_TOML_MAX_BYTES + 1];
    fs::write(&toml_path, &oversized).expect("write oversized RustDesk2.toml");
    assert_eq!(read_windows_rustdesk_config(root.path()), RustDeskFileRead::TooLarge);

    // 4. Directory in place of `RustDesk2.toml` -> Unreadable.
    fs::remove_file(&toml_path).expect("remove file");
    fs::create_dir(&toml_path).expect("create dir in place of file");
    assert_eq!(read_windows_rustdesk_config(root.path()), RustDeskFileRead::Unreadable);

    // `PR-310`: `RustDesk.toml` lies beside it with the password and the private key. Here nobody else can open it, and the
    // reader does not miss it.
    fs::remove_dir(&toml_path).expect("remove dir");
    fs::write(&toml_path, valid_toml).expect("write toml");
    let keys = std::os::windows::fs::OpenOptionsExt::share_mode(fs::OpenOptions::new().write(true).create(true), 0)
        .open(cfg_dir.join("RustDesk.toml"))
        .expect("held alone");
    assert!(matches!(read_windows_rustdesk_config(root.path()), RustDeskFileRead::Bytes(_)));
    drop(keys);

    // 5. Live host RustDesk scan produces a valid observation, leaks zero handles, and opens zero ports.
    let ids = super::rustdesk_ask::IdOfRustDesk::open(
        Arc::new(ownrmm_agent_core::sim::SimulatedStorage::new()),
        Arc::new(ownrmm_agent_core::sim::SimulatedRandom::new(1)),
        None,
        0,
        0,
    );
    let host_obs = collect_windows_rustdesk_state(&ids, 0, 0);
    assert!(host_obs.validate().is_ok());
    let ports = process_listening_ports(current_pid()).expect("listening ports");
    assert!(ports.is_empty(), "PR-190 / TM-9: agent must never open listening ports");
    let handles_after = current_process_handle_count().expect("handle count after");
    assert!(
        handles_after <= handles_before.saturating_add(16),
        "Windows RustDesk config reader leaked handles: before={handles_before}, after={handles_after}"
    );
}

#[test]
fn p2_6_pr_188_windows_toolhelp_running_processes_contains_current_exe_and_no_handle_leak() {
    use ownrmm_proto::inventory::ObservationStatus;
    use ownrmm_proto::remote_access::{MAX_RUNNING_PROCESS_EXECUTABLES, sanitize_process_executable};

    use super::inspect::{current_pid, current_process_handle_count, process_listening_ports};
    use super::remote_access::collect_windows_running_processes;

    let _exclusive = handle_measurement_exclusive();
    let handles_before = current_process_handle_count().expect("handle count before");

    let obs = collect_windows_running_processes();
    assert!(obs.validate().is_ok(), "Toolhelp observation must satisfy PR-188 wire invariants");
    assert!(
        matches!(obs.status, ObservationStatus::Ok | ObservationStatus::Partial),
        "expected Ok or Partial Toolhelp snapshot status, got {:?}",
        obs.status
    );
    assert!(!obs.executables.is_empty(), "live Windows host must have running processes");
    assert!(obs.executables.len() <= MAX_RUNNING_PROCESS_EXECUTABLES);

    let current_exe_raw = std::env::current_exe().expect("current_exe").to_string_lossy().into_owned();
    let current_basename = sanitize_process_executable(&current_exe_raw).expect("sanitize current_exe basename");
    if obs.status == ObservationStatus::Ok {
        assert!(
            obs.executables.contains(&current_basename),
            "PR-188: live Toolhelp snapshot must contain current test process basename ({current_basename})"
        );
    }

    let ports = process_listening_ports(current_pid()).expect("listening ports");
    assert!(ports.is_empty(), "PR-188 / TM-9: process observer must never open listening ports");

    let handles_after = current_process_handle_count().expect("handle count after");
    assert!(
        handles_after <= handles_before.saturating_add(16),
        "Toolhelp snapshot leaked handles: before={handles_before}, after={handles_after}"
    );
}

/// One test at a time talks to the Windows Update Agent, as the agent does with its one thread (`WU-26`). With two of them
/// in one process Windows sometimes could not list the registered services (3 of 19 runs, and 0 of 20 in turn).
fn update_interface() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Waits for the update thread's next answer, at most `limit`.
fn update_event(
    backend: &mut super::wua::WuaBackend,
    limit: std::time::Duration,
) -> Option<ownrmm_agent_core::patch::PatchEvent> {
    use ownrmm_agent_core::patch::PatchBackend;
    let end = std::time::Instant::now() + limit;
    while std::time::Instant::now() < end {
        if let Some(event) = backend.poll() {
            return Some(event);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    None
}

#[test]
fn wu_13_wu_14_a_look_reads_the_services_the_policy_and_the_restart_and_never_blocks() {
    use ownrmm_agent_core::patch::{PatchBackend, PatchEvent};
    let _shared = handle_activity_shared();
    let _turn = update_interface();
    let mut backend = super::wua::WuaBackend::default();
    assert_eq!(backend.poll(), None, "nothing was asked");
    let begun = std::time::Instant::now();
    assert!(backend.start_look(false));
    assert!(begun.elapsed() < std::time::Duration::from_secs(2), "the caller does not wait for COM");
    let Some(PatchEvent::Look(env)) = update_event(&mut backend, std::time::Duration::from_secs(60)) else {
        panic!("a look ends with a look");
    };
    let services = env.services.expect("the registered services are readable");
    assert!(services.iter().all(|service| service.service_id.len() == 36), "{services:?}");
    assert!(env.policy.is_some(), "no policy is an empty list, and not a failed read");
    // Windows refuses this one to a network logon, such as an SSH session, also an administrator's. The service is SYSTEM.
    let system = super::acl::is_current_process_local_system().unwrap_or(false);
    assert!(env.restart_required.is_some() || !system);
    assert!(env.mdm_policy.is_some() && env.configuration_manager.is_some());
    // The thread takes the next command.
    assert!(backend.start_look(true));
    assert!(update_event(&mut backend, std::time::Duration::from_secs(60)).is_some());
}

fn some_work(kind: ownrmm_proto::patch::OperationKind) -> ownrmm_agent_core::patch::WorkRequest {
    let nobody = "0a0a0a0a-1111-4222-8333-444444444444";
    let update = ownrmm_proto::patch::UpdateIdentity::from_windows(nobody, 1).expect("an identity");
    ownrmm_agent_core::patch::WorkRequest { number: 3, kind, updates: vec![update], watch_cost: false }
}

/// `WU-4`: whatever asks for it, a shipped agent has nothing that could download or install.
#[cfg(not(feature = "windows-updates"))]
#[test]
fn wu_4_the_shipped_backend_refuses_every_download_and_install() {
    use ownrmm_agent_core::patch::{PatchBackend, WorkOrder};
    use ownrmm_proto::patch::OperationKind;
    let _shared = handle_activity_shared();
    let _turn = update_interface();
    let mut backend = super::wua::WuaBackend::default();
    for kind in [OperationKind::Download, OperationKind::Install] {
        let request = some_work(kind);
        let order = WorkOrder { number: request.number, updates: request.updates.clone(), accept_licences: true };
        assert!(!backend.start_work(request));
        assert!(!backend.go_on(order));
    }
    assert_eq!(backend.poll(), None);
    assert_eq!(ownrmm_agent_core::patch::PatchPermission::from_policy(None), None);
}

/// Prepares work for an update that does not exist and gives it up. Nothing can be downloaded or installed by it.
#[cfg(feature = "windows-updates")]
#[test]
fn wu_117_work_is_prepared_and_given_up_without_starting_anything() {
    use ownrmm_agent_core::patch::{PatchBackend, PatchEvent};
    use ownrmm_proto::patch::OperationKind;
    let _shared = handle_activity_shared();
    let _turn = update_interface();
    let mut backend = super::wua::WuaBackend::default();
    let limit = std::time::Duration::from_secs(120);
    for kind in [OperationKind::Download, OperationKind::Install] {
        assert!(backend.start_work(some_work(kind)));
        let Some(PatchEvent::Ready(ready)) = update_event(&mut backend, limit) else { panic!("it is prepared") };
        assert_eq!(ready.number, 3);
        let machine = match ready.machine {
            Ok(machine) => machine,
            // Windows refuses installers and downloads to a network logon, such as an SSH session.
            Err(error) => {
                println!("SKIPPED: {error:x?}");
                assert!(!super::acl::is_current_process_local_system().unwrap_or(false), "SYSTEM is not refused");
                return;
            }
        };
        println!("{kind:?}: {machine:?}");
        assert_eq!(machine.found.iter().map(|found| found.returned).collect::<Vec<_>>(), [0]);
        assert!(machine.busy.is_some() && machine.restart_first.is_some());
        assert!(machine.free_bytes.is_some_and(|bytes| bytes > 0));
        assert_eq!(machine.metered.is_some(), kind == OperationKind::Download);
        backend.stand_down(3);
        // The thread is free again.
        assert!(backend.start_look(true));
        let Some(PatchEvent::Look(look)) = update_event(&mut backend, limit) else { panic!("a look") };
        assert!(look.busy.is_some());
    }
}

/// A real online search. It needs the network and can take minutes, so it runs only when asked for.
#[test]
#[ignore = "a real online search for updates; set OWNRMM_TEST_WUA_SCAN=1 on a lab machine"]
fn wu_19_a_real_scan_ends_and_answers_for_its_own_number() {
    use ownrmm_agent_core::patch::{PatchBackend, PatchEvent, ScanRequest};
    if std::env::var("OWNRMM_TEST_WUA_SCAN").as_deref() != Ok("1") {
        println!("SKIPPED: OWNRMM_TEST_WUA_SCAN is not 1");
        return;
    }
    let _shared = handle_activity_shared();
    let _turn = update_interface();
    let mut backend = super::wua::WuaBackend::default();
    assert!(backend.start_scan(ScanRequest { number: 7, ..ScanRequest::default() }));
    let Some(PatchEvent::Scan(raw)) = update_event(&mut backend, std::time::Duration::from_secs(600)) else {
        panic!("a scan ends with a scan");
    };
    assert_eq!(raw.number, 7);
    let search = raw.search.expect("a machine with a network can search");
    assert_eq!(usize::try_from(search.returned).ok(), Some(search.updates.len()));
    assert!(search.warnings.is_some());
    assert!(search.updates.iter().all(|update| update.update_id.is_some() && update.deployment_action.is_some()));
}

/// A cancellation is a request (`WU-28`). Whether Windows honours it or not, the search ends, the thread is free
/// again and the next scan answers for its own number.
#[test]
#[ignore = "a real online search for updates; set OWNRMM_TEST_WUA_SCAN=1 on a lab machine"]
fn wu_28_a_cancelled_search_ends_and_the_next_one_works() {
    use ownrmm_agent_core::patch::{PatchBackend, PatchEvent, ScanRequest};
    if std::env::var("OWNRMM_TEST_WUA_SCAN").as_deref() != Ok("1") {
        println!("SKIPPED: OWNRMM_TEST_WUA_SCAN is not 1");
        return;
    }
    let _shared = handle_activity_shared();
    let _turn = update_interface();
    let mut backend = super::wua::WuaBackend::default();
    let limit = std::time::Duration::from_secs(300);
    assert!(backend.start_scan(ScanRequest { number: 1, ..ScanRequest::default() }));
    backend.request_abort(1);
    let Some(PatchEvent::Scan(cancelled)) = update_event(&mut backend, limit) else { panic!("it ends") };
    println!("cancelled: {:x?}", cancelled.search.as_ref().map(|search| (search.code, search.returned)));
    assert_eq!(cancelled.number, 1);
    assert!(backend.start_scan(ScanRequest { number: 2, ..ScanRequest::default() }));
    let Some(PatchEvent::Scan(next)) = update_event(&mut backend, limit) else { panic!("the next one ends") };
    assert_eq!((next.number, next.search.expect("a good search").code), (2, 2));
}

/// The protection of a key as text: its owner and who may do what.
fn key_protection(key: &str) -> String {
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    use windows_sys::Win32::System::Registry::RegGetKeySecurity;
    let key = super::registry::open_hklm_readonly(key).expect("registry").expect("a key");
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut buffer = vec![0_u64; 512];
    let mut size = u32::try_from(buffer.len() * 8).expect("small");
    // SAFETY: `buffer` is aligned and has `size` bytes.
    assert_eq!(unsafe { RegGetKeySecurity(key.raw(), what, buffer.as_mut_ptr().cast(), &mut size) }, 0);
    let mut text = std::ptr::null_mut();
    // SAFETY: `buffer` holds the descriptor, and `text` receives a `LocalAlloc` string.
    let done = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            buffer.as_mut_ptr().cast(),
            1,
            what,
            &mut text,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(done, 0);
    // SAFETY: the string is NUL-terminated and is freed after it was copied.
    unsafe {
        let length = (0..).take_while(|index| *text.add(*index) != 0).count();
        let shown = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        windows_sys::Win32::Foundation::LocalFree(text.cast());
        shown
    }
}

#[test]
fn si_74_only_administrators_can_say_it_and_nothing_is_left_after_the_service() {
    use super::registry::{hklm_key_exists, read_hklm_string};
    use super::state_value::{delete_key, say_in, take_back_in};
    let key = format!(r"SOFTWARE\OwnRMM-test-state-{}", std::process::id());
    assert_eq!(take_back_in(&key), Ok(()), "there is nothing to take back");
    say_in(&key, "one").expect("said");
    assert_eq!(read_hklm_string(&key, "State"), Ok(Some("one".to_owned())));
    let protected = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)";
    assert_eq!(key_protection(&key), protected);
    take_back_in(&key).expect("taken back");
    assert_eq!(read_hklm_string(&key, "State"), Ok(None));

    // A key that somebody left open to everybody is closed before anything is said in it.
    delete_key(&key);
    let opened = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "$k=[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('{key}'); \
             $s=New-Object Security.AccessControl.RegistrySecurity; \
             $s.SetSecurityDescriptorSddlForm('D:(A;;KA;;;WD)'); $k.SetAccessControl($s)"
        ))
        .status()
        .expect("powershell");
    assert!(opened.success() && key_protection(&key).contains("WD"), "{}", key_protection(&key));
    say_in(&key, "two").expect("said");
    assert_eq!(key_protection(&key), protected);
    delete_key(&key);
    assert_eq!(hklm_key_exists(&key), Ok(false));
}

#[test]
fn tm_39_tm_40_relative_user_file_open_rejects_hardlink_and_reads_regular() {
    use super::acl::{RelativeOpenError, open_user_file_no_follow};
    use super::remote_access::read_windows_rustdesk_config;
    use crate::os::remote_access_parse::RustDeskFileRead;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;

    let _shared = handle_activity_shared();
    let root = TempTestDir::new("sr025-rel");
    let cfg_dir = root.path().join("AppData").join("Roaming").join("RustDesk").join("config");
    fs::create_dir_all(&cfg_dir).expect("create config dir");
    let toml_path = cfg_dir.join("RustDesk2.toml");
    fs::write(&toml_path, b"rendezvous_server = 'relay.example.com'\n").expect("write toml");

    // Regular single-link file succeeds via NtCreateFile relative walk.
    let handle = open_user_file_no_follow(
        root.path(),
        &["AppData", "Roaming", "RustDesk", "config"],
        "RustDesk2.toml",
        FILE_READ_DATA,
        0,
    )
    .expect("regular file opens cleanly");
    drop(handle);
    assert!(matches!(read_windows_rustdesk_config(root.path()), RustDeskFileRead::Bytes(_)));

    // Hardlink (`nNumberOfLinks > 1`) is rejected fail-closed (`TM-39`).
    let hardlink = root.path().join("alias.toml");
    fs::hard_link(&toml_path, &hardlink).expect("create hardlink");
    assert_eq!(
        open_user_file_no_follow(
            root.path(),
            &["AppData", "Roaming", "RustDesk", "config"],
            "RustDesk2.toml",
            FILE_READ_DATA,
            0,
        )
        .expect_err("hardlink must be rejected"),
        RelativeOpenError::Hardlinked
    );
    assert_eq!(read_windows_rustdesk_config(root.path()), RustDeskFileRead::Unreadable);
}

#[test]
fn pk_9_tm_39_ensure_own_protected_dir_rejects_shared_os_root_parents() {
    use super::acl::{AclPolicy, CustodyError, SDDL_STATE_DIR, ensure_own_protected_dir, is_shared_windows_root};
    use super::update::WindowsUpdates;
    use crate::os::service_path::{has_shared_windows_root_parent_str, is_shared_windows_root_str};
    use ownrmm_proto::encoding::Version;

    let _shared = handle_activity_shared();
    for forbidden in [
        r"C:\OwnRMM Update",
        "C:/OwnRMM Update",
        r"C:\\OwnRMM Update",
        r"C:\ProgramData\OwnRMM-non-msi-update",
        r"C:\ProgramData\OwnRMM",
        "C:/ProgramData/OwnRMM",
        r"C:/ProgramData\OwnRMM",
        r"C:\\ProgramData\OwnRMM",
        r"\\?\C:\OwnRMM Update",
        r"\\?\C:\ProgramData\OwnRMM",
    ] {
        let path = Path::new(forbidden);
        assert!(
            path.parent().is_none_or(is_shared_windows_root),
            "PK-9: is_shared_windows_root must catch normalized parent for {forbidden:?}"
        );
        assert!(
            has_shared_windows_root_parent_str(forbidden),
            "PK-9: portable shared-root helper must agree with Windows for {forbidden:?}"
        );
        assert_eq!(
            ensure_own_protected_dir(path, SDDL_STATE_DIR, AclPolicy::ProtectedState),
            Err(CustodyError::WritableNonAdminAncestor),
            "PK-9: ensure_own_protected_dir must refuse shared OS root parent for {}",
            path.display()
        );
        assert_eq!(
            WindowsStorage::for_admin_dir(path.to_path_buf()).unwrap_err(),
            CustodyError::WritableNonAdminAncestor,
            "PK-9: WindowsStorage::for_admin_dir must refuse shared OS root parent for {}",
            path.display()
        );
    }

    for sample_root in [
        r"C:\",
        "C:/",
        r"C:\\",
        r"\\?\C:\",
        r"C:\ProgramData",
        "C:/ProgramData",
        r"C:\\ProgramData",
        r"\\?\C:\ProgramData",
        r"C:\Program Files",
        r"C:\Users",
        r"C:\Windows",
        r"C:\ProgramData\OwnRMM",
    ] {
        assert_eq!(
            is_shared_windows_root(Path::new(sample_root)),
            is_shared_windows_root_str(sample_root),
            "PK-9: Windows and portable shared-root classifiers must agree on {sample_root:?}"
        );
    }

    let state_dir = PathBuf::from(r"C:\ProgramData\OwnRMM");
    for forbidden_exe in [
        r"C:\\ProgramData\OwnRMM\ownrmm-agent.exe",
        r"C:\ProgramData/OwnRMM\ownrmm-agent.exe",
        r"C:/ProgramData/OwnRMM\ownrmm-agent.exe",
        r"C:\\OwnRMM\ownrmm-agent.exe",
        r"\\?\C:\ProgramData\OwnRMM\ownrmm-agent.exe",
    ] {
        assert!(
            WindowsUpdates::new(
                PathBuf::from(forbidden_exe),
                state_dir.clone(),
                "OwnRMMAgent".to_owned(),
                Version::new(1, 0, 0),
            )
            .is_none(),
            "PK-9: WindowsUpdates::new must refuse shared OS root sibling update folder for {forbidden_exe:?}"
        );
    }
}

#[test]
fn tm_45_aligned_win32_queries_succeed_without_misaligned_deref() {
    use super::acl::SidBuf;
    use super::inspect::process_listening_ports;

    let _shared = handle_activity_shared();
    let _sid = SidBuf::current_process_user().expect("TokenUser query with 8-byte aligned Vec<u64>");
    let _ports = process_listening_ports(std::process::id()).expect("MIB table queries with 8-byte aligned Vec<u64>");
}
