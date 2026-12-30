//! Process handle count, listening-port inspection (`TM-9`), and restricted-token non-admin access checks
//! (`TM-39`, `P1.6c`).

#![expect(
    unsafe_code,
    reason = "Win32 IpHelper, Process handle count, and restricted-token checks live under crates/ownrmm-agent/src/os/"
)]

use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::thread;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR, STILL_ACTIVE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
    MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf, SID_AND_ATTRIBUTES,
    TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessHandleCount, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::acl::{CustodyError, SidBuf, map_win32_error};
use super::handle::{OwnedHandle, path_to_wide_null};

/// Listening TCP and bound UDP ports owned by a specific Windows PID (`TM-9`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListeningPorts {
    /// Listening IPv4/IPv6 TCP ports owned by the process (must always be empty for `ownrmm-agent`).
    pub tcp_listening: Vec<u16>,
    /// Bound IPv4/IPv6 UDP ports owned by the process (must always be empty for `ownrmm-agent`).
    pub udp_bound: Vec<u16>,
}

impl ListeningPorts {
    /// Returns `true` when the process has neither listening TCP sockets nor bound UDP sockets (`TM-9`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tcp_listening.is_empty() && self.udp_bound.is_empty()
    }
}

/// Returns the current process's active Win32 kernel handle count via `GetProcessHandleCount`.
pub fn current_process_handle_count() -> Result<u32, CustodyError> {
    let mut count: u32 = 0;
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle; `count` is a valid output pointer.
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    Ok(count)
}

/// Returns the current Windows process ID.
#[must_use]
pub fn current_pid() -> u32 {
    // SAFETY: `GetCurrentProcessId` takes no parameters and has no preconditions.
    unsafe { GetCurrentProcessId() }
}

/// Returns the Windows Terminal Services session ID for `pid` (`0` for Session 0 services, `P1.6g`).
pub fn process_session_id(pid: u32) -> Result<u32, CustodyError> {
    let mut session_id: u32 = u32::MAX;
    // SAFETY: `session_id` is a valid output pointer.
    if unsafe { ProcessIdToSessionId(pid, &mut session_id) } == 0 {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    Ok(session_id)
}

/// Returns `true` if the Windows process with `pid` still exists and has not exited (`STILL_ACTIVE`).
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: opens the process with query-limited permission only; non-inheritable handle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(handle) = OwnedHandle::new(raw) else {
        return false;
    };
    let mut code: u32 = 0;
    // SAFETY: `handle` has `PROCESS_QUERY_LIMITED_INFORMATION` and `code` is valid.
    if unsafe { GetExitCodeProcess(handle.raw(), &mut code) } == 0 {
        return false;
    }
    code == (STILL_ACTIVE as u32)
}

fn port_from_network_u32(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

/// Queries IPv4 + IPv6 TCP listener tables and UDP owner-PID tables for `pid` (`TM-9`).
pub fn process_listening_ports(pid: u32) -> Result<ListeningPorts, CustodyError> {
    let mut ports = ListeningPorts::default();
    collect_tcp4_listeners(pid, &mut ports.tcp_listening)?;
    collect_tcp6_listeners(pid, &mut ports.tcp_listening)?;
    collect_udp4_bound(pid, &mut ports.udp_bound)?;
    collect_udp6_bound(pid, &mut ports.udp_bound)?;
    ports.tcp_listening.sort_unstable();
    ports.udp_bound.sort_unstable();
    Ok(ports)
}

fn collect_tcp4_listeners(pid: u32, out: &mut Vec<u16>) -> Result<(), CustodyError> {
    let mut size: u32 = 0;
    // SAFETY: initial buffer-size probe with null buffer.
    let _ = unsafe {
        GetExtendedTcpTable(ptr::null_mut(), &mut size, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_LISTENER, 0)
    };
    if size == 0 {
        return Ok(());
    }
    let mut buf = vec![0u64; (size as usize).saturating_add(64).div_ceil(std::mem::size_of::<u64>())];
    let mut actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
    // SAFETY: `buf` is 8-byte aligned and sized to hold the table returned by `GetExtendedTcpTable`.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast::<c_void>(),
            &mut actual_size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc == ERROR_INSUFFICIENT_BUFFER {
        buf.resize((actual_size as usize).saturating_add(256).div_ceil(std::mem::size_of::<u64>()), 0);
        actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
        // SAFETY: resized 8-byte-aligned buffer meets `actual_size`.
        let rc2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut actual_size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc2 != NO_ERROR {
            return Err(map_win32_error(rc2));
        }
    } else if rc != NO_ERROR {
        return Err(map_win32_error(rc));
    }
    let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
    if buf_bytes < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
        return Ok(());
    }
    // SAFETY: `buf` is 8-byte aligned (>= `align_of::<MIB_TCPTABLE_OWNER_PID>()`) and starts with
    // `MIB_TCPTABLE_OWNER_PID` (`dwNumEntries` followed by `dwNumEntries` rows).
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let max_fit = buf_bytes.saturating_sub(rows_offset) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let safe_count = count.min(max_fit);
    // SAFETY: `buf` is 8-byte aligned and `rows_offset` preserves `align_of::<MIB_TCPROW_OWNER_PID>()`;
    // `safe_count` rows fit completely within `buf_bytes`.
    let rows = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<u8>().add(rows_offset).cast::<MIB_TCPROW_OWNER_PID>(),
            safe_count,
        )
    };
    for row in rows {
        if row.dwOwningPid == pid {
            out.push(port_from_network_u32(row.dwLocalPort));
        }
    }
    Ok(())
}

fn collect_tcp6_listeners(pid: u32, out: &mut Vec<u16>) -> Result<(), CustodyError> {
    let mut size: u32 = 0;
    // SAFETY: initial buffer-size probe.
    let _ = unsafe {
        GetExtendedTcpTable(ptr::null_mut(), &mut size, 0, u32::from(AF_INET6), TCP_TABLE_OWNER_PID_LISTENER, 0)
    };
    if size == 0 {
        return Ok(());
    }
    let mut buf = vec![0u64; (size as usize).saturating_add(64).div_ceil(std::mem::size_of::<u64>())];
    let mut actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
    // SAFETY: `buf` is 8-byte aligned and holds `MIB_TCP6TABLE_OWNER_PID`.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast::<c_void>(),
            &mut actual_size,
            0,
            u32::from(AF_INET6),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER {
        // Systems with IPv6 disabled may return an error for AF_INET6; treat empty cleanly if unavailable.
        return Ok(());
    }
    if rc == ERROR_INSUFFICIENT_BUFFER {
        buf.resize((actual_size as usize).saturating_add(256).div_ceil(std::mem::size_of::<u64>()), 0);
        actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
        // SAFETY: resized 8-byte-aligned buffer meets `actual_size`.
        let rc2 = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut actual_size,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc2 != NO_ERROR {
            return Err(map_win32_error(rc2));
        }
    }
    let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
    if buf_bytes < std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
        return Ok(());
    }
    // SAFETY: `buf` is 8-byte aligned and starts with `MIB_TCP6TABLE_OWNER_PID`.
    let table_ptr = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let max_fit = buf_bytes.saturating_sub(rows_offset) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let safe_count = count.min(max_fit);
    // SAFETY: `safe_count` properly aligned rows fit within `buf_bytes`.
    let rows = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<u8>().add(rows_offset).cast::<MIB_TCP6ROW_OWNER_PID>(),
            safe_count,
        )
    };
    for row in rows {
        if row.dwOwningPid == pid {
            out.push(port_from_network_u32(row.dwLocalPort));
        }
    }
    Ok(())
}

fn collect_udp4_bound(pid: u32, out: &mut Vec<u16>) -> Result<(), CustodyError> {
    let mut size: u32 = 0;
    // SAFETY: initial buffer-size probe.
    let _ = unsafe { GetExtendedUdpTable(ptr::null_mut(), &mut size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0) };
    if size == 0 {
        return Ok(());
    }
    let mut buf = vec![0u64; (size as usize).saturating_add(64).div_ceil(std::mem::size_of::<u64>())];
    let mut actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
    // SAFETY: `buf` is 8-byte aligned and holds `MIB_UDPTABLE_OWNER_PID`.
    let rc = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast::<c_void>(),
            &mut actual_size,
            0,
            u32::from(AF_INET),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc == ERROR_INSUFFICIENT_BUFFER {
        buf.resize((actual_size as usize).saturating_add(256).div_ceil(std::mem::size_of::<u64>()), 0);
        actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
        // SAFETY: resized 8-byte-aligned buffer meets `actual_size`.
        let rc2 = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut actual_size,
                0,
                u32::from(AF_INET),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc2 != NO_ERROR {
            return Err(map_win32_error(rc2));
        }
    } else if rc != NO_ERROR {
        return Err(map_win32_error(rc));
    }
    let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
    if buf_bytes < std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
        return Ok(());
    }
    // SAFETY: `buf` is 8-byte aligned and starts with `MIB_UDPTABLE_OWNER_PID`.
    let table_ptr = buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    let max_fit = buf_bytes.saturating_sub(rows_offset) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let safe_count = count.min(max_fit);
    // SAFETY: `safe_count` properly aligned rows fit within `buf_bytes`.
    let rows = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<u8>().add(rows_offset).cast::<MIB_UDPROW_OWNER_PID>(),
            safe_count,
        )
    };
    for row in rows {
        if row.dwOwningPid == pid {
            out.push(port_from_network_u32(row.dwLocalPort));
        }
    }
    Ok(())
}

fn collect_udp6_bound(pid: u32, out: &mut Vec<u16>) -> Result<(), CustodyError> {
    let mut size: u32 = 0;
    // SAFETY: initial buffer-size probe.
    let _ = unsafe { GetExtendedUdpTable(ptr::null_mut(), &mut size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0) };
    if size == 0 {
        return Ok(());
    }
    let mut buf = vec![0u64; (size as usize).saturating_add(64).div_ceil(std::mem::size_of::<u64>())];
    let mut actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
    // SAFETY: `buf` is 8-byte aligned and holds `MIB_UDP6TABLE_OWNER_PID`.
    let rc = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast::<c_void>(),
            &mut actual_size,
            0,
            u32::from(AF_INET6),
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER {
        return Ok(());
    }
    if rc == ERROR_INSUFFICIENT_BUFFER {
        buf.resize((actual_size as usize).saturating_add(256).div_ceil(std::mem::size_of::<u64>()), 0);
        actual_size = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())).unwrap_or(u32::MAX);
        // SAFETY: resized 8-byte-aligned buffer meets `actual_size`.
        let rc2 = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut actual_size,
                0,
                u32::from(AF_INET6),
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc2 != NO_ERROR {
            return Err(map_win32_error(rc2));
        }
    }
    let buf_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
    if buf_bytes < std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() {
        return Ok(());
    }
    // SAFETY: `buf` is 8-byte aligned and starts with `MIB_UDP6TABLE_OWNER_PID`.
    let table_ptr = buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let rows_offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    let max_fit = buf_bytes.saturating_sub(rows_offset) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let safe_count = count.min(max_fit);
    // SAFETY: `safe_count` properly aligned rows fit within `buf_bytes`.
    let rows = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<u8>().add(rows_offset).cast::<MIB_UDP6ROW_OWNER_PID>(),
            safe_count,
        )
    };
    for row in rows {
        if row.dwOwningPid == pid {
            out.push(port_from_network_u32(row.dwLocalPort));
        }
    }
    Ok(())
}

/// Verifies on a dedicated helper thread that a restricted non-administrator token (with
/// `BUILTIN\Administrators` disabled and `DISABLE_MAX_PRIVILEGE` set) is DENIED (`ERROR_ACCESS_DENIED`)
/// when attempting `desired_access` on `path` (`TM-39`, `P1.6c`).
///
/// Running impersonation on a dedicated thread guarantees the calling thread's security context is never
/// altered even on panic.
pub fn verify_non_admin_denied(path: &Path, desired_access: u32) -> Result<bool, CustodyError> {
    let owned_path = path.to_path_buf();
    let handle = thread::spawn(move || -> Result<bool, CustodyError> {
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `raw_token` is wrapped immediately.
        if unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE, &mut raw_token)
        } == 0
        {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let token = OwnedHandle::new(raw_token).ok_or(CustodyError::Win32(0))?;
        let admins_sid = SidBuf::well_known(WinBuiltinAdministratorsSid)?;
        let disable_sids = [SID_AND_ATTRIBUTES { Sid: admins_sid.as_psid(), Attributes: 0 }];

        let mut restricted_raw: HANDLE = ptr::null_mut();
        // SAFETY: creates a restricted token with `BUILTIN\Administrators` marked deny-only and privileges stripped.
        if unsafe {
            CreateRestrictedToken(
                token.raw(),
                DISABLE_MAX_PRIVILEGE,
                1,
                disable_sids.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &mut restricted_raw,
            )
        } == 0
        {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let restricted = OwnedHandle::new(restricted_raw).ok_or(CustodyError::Win32(0))?;

        let wide = path_to_wide_null(&owned_path).map_err(|_| CustodyError::InvalidPath)?;

        // SAFETY: impersonates the restricted non-admin token on this disposable thread only, attempts the
        // file open, and unconditionally calls `RevertToSelf()` immediately afterwards.
        if unsafe { ImpersonateLoggedOnUser(restricted.raw()) } == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let open_raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        let err_code = if open_raw == INVALID_HANDLE_VALUE {
            // SAFETY: read last error before `RevertToSelf`.
            unsafe { GetLastError() }
        } else {
            let _opened = OwnedHandle::new(open_raw);
            0
        };
        // SAFETY: restores the helper thread's original token.
        let _ = unsafe { RevertToSelf() };

        Ok(open_raw == INVALID_HANDLE_VALUE && err_code == ERROR_ACCESS_DENIED)
    });

    handle.join().map_err(|_| CustodyError::Win32(0))?
}
