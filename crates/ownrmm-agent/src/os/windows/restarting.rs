//! Asking Windows to restart the machine (`docs/spec/patching.md`, `WU-82`; `P3.2d2`).
//!
//! **Not part of a shipped agent yet.** This file is compiled only with the feature `windows-updates`, until `P3.2d5` turns it on by default.
//! Whether to call it is decided in one place, `ownrmm_agent_core::restart`, after the checks of `WU-158`.

#![expect(unsafe_code, reason = "Win32 calls for a restart live only under crates/ownrmm-agent/src/os/")]

use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Shutdown::{
    InitiateShutdownW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OPERATINGSYSTEM, SHTDN_REASON_MINOR_SECURITYFIX,
    SHUTDOWN_FORCE_OTHERS, SHUTDOWN_RESTART,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::handle::OwnedHandle;

/// *Operating system, security fix, planned* (`WU-82`).
const REASON: u32 = SHTDN_REASON_MAJOR_OPERATINGSYSTEM | SHTDN_REASON_MINOR_SECURITYFIX | SHTDN_REASON_FLAG_PLANNED;

/// Asks for a restart now, without a grace period. `has_people`: somebody is signed in, who had their notice. Without that
/// Windows refuses if somebody is there after all (`WU-160`, row 31).
///
/// # Errors
///
/// Windows' error.
pub(super) fn restart_machine(has_people: bool) -> Result<(), u32> {
    enable_shutdown()?;
    let others = if has_people { SHUTDOWN_FORCE_OTHERS } else { 0 };
    // SAFETY: no machine name and no message are allowed, and the rest are numbers. Nothing is kept.
    let error = unsafe { InitiateShutdownW(ptr::null(), ptr::null(), 0, SHUTDOWN_RESTART | others, REASON) };
    if error == ERROR_SUCCESS { Ok(()) } else { Err(error) }
}

/// Enables the privilege that `LocalSystem` has and that is off by default.
fn enable_shutdown() -> Result<(), u32> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: a pseudo-handle to this process, and a valid place for the answer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    let token = OwnedHandle::new(token).ok_or(0_u32)?;
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    // SAFETY: the name is a constant that ends with a zero, and `luid` is a valid place.
    if unsafe { LookupPrivilegeValueW(ptr::null(), SE_SHUTDOWN_NAME, &mut luid) } == 0 {
        return Err(last_error());
    }
    let wanted = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    // SAFETY: `token` is open with the right to adjust, `wanted` holds the one entry that it counts, and the state before
    // is not asked for.
    let ok = unsafe { AdjustTokenPrivileges(token.raw(), 0, &wanted, 0, ptr::null_mut(), ptr::null_mut()) };
    // The call succeeds also when it has changed nothing, and says so here.
    match last_error() {
        _ if ok == 0 => Err(last_error()),
        ERROR_NOT_ALL_ASSIGNED => Err(ERROR_NOT_ALL_ASSIGNED),
        _ => Ok(()),
    }
}

fn last_error() -> u32 {
    // SAFETY: it only reads this thread's last error.
    unsafe { GetLastError() }
}
