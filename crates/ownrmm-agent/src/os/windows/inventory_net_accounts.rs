//! Windows native `network` and `accounts` inventory collectors (`P1.6d` Session 2, `D-20`, `IN-1` to
//! `IN-15`).
//!
//! Uses native Win32 IP Helper (`GetAdaptersAddresses`, `GetIfEntry2`), Network List Manager COM
//! (`INetworkListManager` / `INetworkConnectionCost` on the bounded COM worker thread), NetAPI
//! (`NetLocalGroupGetMembers`, `NetUserModalsGet`, `NetUserGetInfo`), Remote Desktop Services
//! (`WTSEnumerateSessionsW`, `WTSQuerySessionInformationW`, `WTSQueryUserToken`), Security SID lookup
//! (`CreateWellKnownSid`, `LookupAccountSidW`, `LookupAccountNameW`, `ConvertSidToStringSidW`), and
//! Registry (`LogonUI`, `ProfileList`) — zero PowerShell processes, zero remote Domain Controller calls,
//! zero secrets collected (`IN-12`), and explicit `Observed<T>` status on denied/unavailable sources (`IN-3`).

#![expect(
    unsafe_code,
    reason = "Win32 IpHelper, NetAPI, WTS, and Security SID FFI calls live exclusively under crates/ownrmm-agent/src/os/"
)]

use std::ffi::c_void;
use std::mem::{self, size_of};
use std::ptr;
use std::time::Duration;

use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, AdapterKind, LastSignedInRecord, LocalAdmin, NetworkAdapter, NetworkInventory,
    Observed, PrincipalType, SignedInUser,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NO_DATA,
    ERROR_SUCCESS, GetLastError, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIfEntry2, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusDown;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH, NERR_Success, NetApiBufferFree, NetLocalGroupGetMembers,
    NetUserGetInfo, NetUserModalsGet, UF_ACCOUNTDISABLE, USER_INFO_1, USER_INFO_2, USER_MODALS_INFO_2,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, GetTokenInformation, LookupAccountNameW, LookupAccountSidW, PSID, SECURITY_MAX_SID_SIZE,
    SID_NAME_USE, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSClientProtocolType, WTSDomainName, WTSEnumerateSessionsW,
    WTSFreeMemory, WTSINFOEXW, WTSINFOW, WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfo,
    WTSSessionInfoEx, WTSUserName, WTSWinStationName,
};
use windows_sys::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};

use super::handle::{OwnedHandle, OwnedLocalAlloc, to_wide_null, wide_ptr_to_string};
use super::inventory::read_windows_hostname;
use super::registry::{RegReadError, enum_hklm_subkeys, read_hklm_string, read_hklm_u32};
use super::wmi::query_network_adapter_metered_map;
use crate::os::inventory_net_accounts_parse::{
    LastSignedInCandidate, cap_and_finalize_adapters, cap_and_finalize_local_admins, cap_and_finalize_signed_in_users,
    classify_adapter_kind, classify_adapter_status, classify_local_admin_principal, classify_session_kind,
    classify_session_state, filetime_i64_to_unix_ms, filetime_parts_to_unix_ms, format_ipv4_host, format_ipv4_unicast,
    format_ipv6_dns, format_ipv6_gateway, format_ipv6_unicast, format_mac_address, is_user_profile_sid,
    normalize_adapter_guid_key, select_last_signed_in_user, split_domain_account, unix_secs_u32_to_ms,
};
use crate::os::inventory_parse::{sanitize_opt_text, sanitize_text};

/// Maximum buffer allocated for `GetAdaptersAddresses` (`4 MiB`).
const MAX_ADAPTERS_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Maximum linked-list nodes traversed for adapters or per-adapter addresses.
const MAX_ADAPTER_NODES: usize = 512;
const MAX_ADDR_NODES: usize = 512;
/// Maximum `NetLocalGroupGetMembers` pagination rounds.
const MAX_NETAPI_PAGES: usize = 64;
/// Maximum WTS sessions examined in one collection.
const MAX_WTS_SESSIONS: usize = 1_024;
/// Maximum `ProfileList` subkeys examined when falling back for `last_signed_in_user`.
const MAX_PROFILE_LIST_KEYS: usize = 512;
/// Bounded wall-clock timeout for optional Network List Manager metered status query.
const NLM_METERED_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------------------
// RAII guards for NetAPI and WTS allocations
// ---------------------------------------------------------------------------------------------------------

struct OwnedNetApiPtr(*mut u8);

impl Drop for OwnedNetApiPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 NetAPI function (`NetLocalGroupGetMembers` /
            // `NetUserGetInfo` / `NetUserModalsGet`).
            unsafe {
                let _ = NetApiBufferFree(self.0.cast::<c_void>());
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedWtsMem(*mut c_void);

impl OwnedWtsMem {
    fn new(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self(ptr)) }
    }
}

impl Drop for OwnedWtsMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `WTSEnumerateSessionsW` or `WTSQuerySessionInformationW`.
            unsafe {
                WTSFreeMemory(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Decodes a NUL-terminated ASCII C string (`PSTR`) bounded to `max_bytes`.
///
/// # Safety
///
/// `ptr` must be null or point to a readable NUL-terminated byte sequence.
unsafe fn ascii_ptr_to_string(ptr: *const u8, max_bytes: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < max_bytes {
        // SAFETY: caller guarantees `ptr` points to a readable NUL-terminated byte buffer.
        let b = unsafe { *ptr.add(len) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` bytes were verified readable above.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf8_lossy(slice).into_owned())
}

// ---------------------------------------------------------------------------------------------------------
// Section 3: `network` (`GetAdaptersAddresses` + `GetIfEntry2` + NLM metered status)
// ---------------------------------------------------------------------------------------------------------

/// Collects the `network` inventory section (`P1.6d` Session 2, `IN-1`, `IN-3`, `IN-14`).
#[must_use]
pub fn collect_network_inventory() -> NetworkInventory {
    let adapters = collect_network_adapters();
    NetworkInventory { adapters }
}

fn read_sockaddr_ipv4(addr: &SOCKET_ADDRESS) -> Option<[u8; 4]> {
    if addr.lpSockaddr.is_null() || addr.iSockaddrLength < i32::try_from(size_of::<SOCKADDR_IN>()).ok()? {
        return None;
    }
    // SAFETY: `lpSockaddr` is non-null and `iSockaddrLength >= size_of::<SOCKADDR_IN>()`.
    let family = unsafe { (*addr.lpSockaddr).sa_family };
    if family != AF_INET {
        return None;
    }
    // SAFETY: `sa_family == AF_INET` and buffer holds a `SOCKADDR_IN`; use `read_unaligned` for safety.
    let sa = unsafe { ptr::read_unaligned(addr.lpSockaddr.cast::<SOCKADDR_IN>()) };
    // SAFETY: `S_addr` is valid for any initialized `IN_ADDR`.
    let raw_be = unsafe { sa.sin_addr.S_un.S_addr };
    Some(raw_be.to_ne_bytes())
}

fn read_sockaddr_ipv6(addr: &SOCKET_ADDRESS) -> Option<[u8; 16]> {
    if addr.lpSockaddr.is_null() || addr.iSockaddrLength < i32::try_from(size_of::<SOCKADDR_IN6>()).ok()? {
        return None;
    }
    // SAFETY: `lpSockaddr` is non-null and `iSockaddrLength >= size_of::<SOCKADDR_IN6>()`.
    let family = unsafe { (*addr.lpSockaddr).sa_family };
    if family != AF_INET6 {
        return None;
    }
    // SAFETY: `sa_family == AF_INET6` and buffer holds a `SOCKADDR_IN6`; use `read_unaligned` for safety.
    let sa = unsafe { ptr::read_unaligned(addr.lpSockaddr.cast::<SOCKADDR_IN6>()) };
    // SAFETY: `Byte` is valid for any initialized `IN6_ADDR`.
    let bytes = unsafe { sa.sin6_addr.u.Byte };
    Some(bytes)
}

fn query_if_row_admin_and_media(luid_value: u64) -> (Option<i32>, Option<i32>) {
    // SAFETY: `MIB_IF_ROW2` is a plain C struct; zero-initializing before setting `InterfaceLuid` is required
    // by Microsoft's `GetIfEntry2` documentation.
    let mut row: MIB_IF_ROW2 = unsafe { mem::zeroed() };
    row.InterfaceLuid.Value = luid_value;
    // SAFETY: `row` is initialized with `InterfaceLuid`.
    let rc = unsafe { GetIfEntry2(&mut row) };
    if rc == ERROR_SUCCESS { (Some(row.AdminStatus), Some(row.MediaConnectState)) } else { (None, None) }
}

fn collect_network_adapters() -> Observed<Vec<NetworkAdapter>> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut last_rc: u32 = ERROR_BUFFER_OVERFLOW;

    for _ in 0..4usize {
        let cap = (buf_len as usize).clamp(4096, MAX_ADAPTERS_BUFFER_BYTES);
        let words = cap.div_ceil(size_of::<u64>());
        buf.resize(words, 0);
        let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
        buf_len = u32::try_from(buf_bytes).unwrap_or(u32::MAX);
        // SAFETY: `buf` is 8-byte aligned and has length `buf_len` bytes, writable by `GetAdaptersAddresses`.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
        last_rc = rc;
        match rc {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => {
                if (buf_len as usize) > MAX_ADAPTERS_BUFFER_BYTES {
                    return Observed::unavailable(Some(
                        "GetAdaptersAddresses buffer exceeded 4 MiB safety cap".to_owned(),
                    ));
                }
            }
            ERROR_NO_DATA => return Observed::ok(Vec::new()),
            ERROR_ACCESS_DENIED => {
                return Observed::access_denied(Some("GetAdaptersAddresses: access denied".to_owned()));
            }
            other => {
                return Observed::unavailable(Some(format!("GetAdaptersAddresses failed (win32 {other})")));
            }
        }
    }
    if last_rc != ERROR_SUCCESS {
        return Observed::unavailable(Some(format!("GetAdaptersAddresses did not succeed (win32 {last_rc})")));
    }
    let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
    if buf_bytes < size_of::<IP_ADAPTER_ADDRESSES_LH>() {
        return Observed::ok(Vec::new());
    }

    // Best-effort metered network status via Network List Manager COM; unavailable NLM leaves `metered: None`.
    let metered_map = query_network_adapter_metered_map(NLM_METERED_TIMEOUT).unwrap_or_default();

    let mut adapters = Vec::new();
    let mut cursor: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut visited = 0usize;

    while !cursor.is_null() && visited < MAX_ADAPTER_NODES {
        visited += 1;
        // SAFETY: `cursor` points to an `IP_ADAPTER_ADDRESSES_LH` node inside `buf` populated by Win32.
        let node = unsafe { &*cursor };

        // SAFETY: `FriendlyName`, `Description`, and `AdapterName` are NUL-terminated pointers inside `buf`.
        let friendly = unsafe { wide_ptr_to_string(node.FriendlyName, 512) };
        let description = unsafe { wide_ptr_to_string(node.Description, 512) };
        let adapter_guid_raw = unsafe { ascii_ptr_to_string(node.AdapterName, 256) };

        let name = sanitize_opt_text(friendly.as_deref(), 128)
            .or_else(|| sanitize_opt_text(adapter_guid_raw.as_deref(), 128))
            .unwrap_or_else(|| format!("adapter-{visited}"));
        let desc_clean = sanitize_opt_text(description.as_deref(), 256);

        let phys_len = (node.PhysicalAddressLength as usize).min(node.PhysicalAddress.len());
        let mac_address = format_mac_address(&node.PhysicalAddress[..phys_len]);

        let kind = classify_adapter_kind(node.IfType, &name, desc_clean.as_deref());

        let (admin_status, media_connect_state) = if node.OperStatus == IfOperStatusDown {
            // SAFETY: `node.Luid.Value` is a plain `u64` union member populated by `GetAdaptersAddresses`.
            let luid_val = unsafe { node.Luid.Value };
            query_if_row_admin_and_media(luid_val)
        } else {
            (None, None)
        };
        let status = classify_adapter_status(node.OperStatus, admin_status, media_connect_state);

        // SAFETY: `Anonymous2.Flags` is the `u32` view of the adapter flags bitfield.
        let adapter_flags = unsafe { node.Anonymous2.Flags };
        let dhcp_enabled =
            if kind == AdapterKind::Loopback { None } else { Some((adapter_flags & IP_ADAPTER_DHCP_ENABLED) != 0) };

        // Unicast IPv4 + IPv6 addresses.
        let mut ipv4_addresses = Vec::new();
        let mut ipv6_addresses = Vec::new();
        let mut u_ptr = node.FirstUnicastAddress;
        let mut u_count = 0usize;
        while !u_ptr.is_null() && u_count < MAX_ADDR_NODES {
            u_count += 1;
            // SAFETY: `u_ptr` points to a valid `IP_ADAPTER_UNICAST_ADDRESS_LH` inside `buf`.
            let u = unsafe { &*u_ptr };
            if let Some(v4) = read_sockaddr_ipv4(&u.Address) {
                if let Some(formatted) = format_ipv4_unicast(v4, u.OnLinkPrefixLength) {
                    ipv4_addresses.push(formatted);
                }
            } else if let Some(v6) = read_sockaddr_ipv6(&u.Address)
                && let Some(formatted) = format_ipv6_unicast(v6, u.OnLinkPrefixLength)
            {
                ipv6_addresses.push(formatted);
            }
            u_ptr = u.Next;
        }

        // Default gateways.
        let mut gateways = Vec::new();
        let mut g_ptr = node.FirstGatewayAddress;
        let mut g_count = 0usize;
        while !g_ptr.is_null() && g_count < MAX_ADDR_NODES {
            g_count += 1;
            // SAFETY: `g_ptr` points to a valid `IP_ADAPTER_GATEWAY_ADDRESS_LH` inside `buf`.
            let g = unsafe { &*g_ptr };
            if let Some(v4) = read_sockaddr_ipv4(&g.Address) {
                if let Some(formatted) = format_ipv4_host(v4) {
                    gateways.push(formatted);
                }
            } else if let Some(v6) = read_sockaddr_ipv6(&g.Address)
                && let Some(formatted) = format_ipv6_gateway(v6)
            {
                gateways.push(formatted);
            }
            g_ptr = g.Next;
        }

        // DNS servers (filtering Microsoft's unconfigured fec0:0:0:ffff::1..=3 stubs).
        let mut dns_servers = Vec::new();
        let mut d_ptr = node.FirstDnsServerAddress;
        let mut d_count = 0usize;
        while !d_ptr.is_null() && d_count < MAX_ADDR_NODES {
            d_count += 1;
            // SAFETY: `d_ptr` points to a valid `IP_ADAPTER_DNS_SERVER_ADDRESS_XP` inside `buf`.
            let d = unsafe { &*d_ptr };
            if let Some(v4) = read_sockaddr_ipv4(&d.Address) {
                if let Some(formatted) = format_ipv4_host(v4) {
                    dns_servers.push(formatted);
                }
            } else if let Some(v6) = read_sockaddr_ipv6(&d.Address)
                && let Some(formatted) = format_ipv6_dns(v6)
            {
                dns_servers.push(formatted);
            }
            d_ptr = d.Next;
        }

        let metered = adapter_guid_raw
            .as_deref()
            .and_then(normalize_adapter_guid_key)
            .and_then(|key| metered_map.get(&key).copied());

        adapters.push(NetworkAdapter {
            name,
            description: desc_clean,
            mac_address,
            kind,
            status,
            dhcp_enabled,
            ipv4_addresses,
            ipv6_addresses,
            gateways,
            dns_servers,
            metered,
        });

        cursor = node.Next;
    }

    cap_and_finalize_adapters(adapters, None)
}

// ---------------------------------------------------------------------------------------------------------
// Section 6: `accounts` (local Administrators + WTS signed-in sessions + last signed-in user)
// ---------------------------------------------------------------------------------------------------------

/// Collects the `accounts` inventory section (`P1.6d` Session 2, `D-20`, `IN-1`, `IN-3`, `IN-14`).
#[must_use]
pub fn collect_accounts_inventory() -> AccountsInventory {
    let local_computer_name = read_local_netbios_name().or_else(|| {
        let host = read_windows_hostname();
        if host.is_empty() { None } else { Some(host) }
    });
    let local_machine_domain_sid = read_local_machine_domain_sid();

    let local_administrators =
        collect_local_administrators(local_computer_name.as_deref(), local_machine_domain_sid.as_deref());
    let signed_in_users = collect_signed_in_users();
    let signed_in_slice = signed_in_users.value.as_deref().unwrap_or(&[]);
    let last_signed_in_user = collect_last_signed_in_user(
        local_computer_name.as_deref(),
        local_machine_domain_sid.as_deref(),
        signed_in_slice,
    );

    AccountsInventory { local_administrators, signed_in_users, last_signed_in_user }
}

fn read_local_netbios_name() -> Option<String> {
    let mut len: u32 = 0;
    // SAFETY: length query with null buffer.
    let _ = unsafe { GetComputerNameExW(ComputerNameNetBIOS, ptr::null_mut(), &mut len) };
    if len == 0 || len > 256 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` has capacity `len` UTF-16 code units.
    if unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    let actual = (len as usize).min(buf.len());
    sanitize_opt_text(Some(&String::from_utf16_lossy(&buf[..actual])), 128)
}

fn sid_ptr_to_string(psid: PSID) -> Option<String> {
    if psid.is_null() {
        return None;
    }
    let mut wide_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `psid` is a valid Win32 SID pointer; output string is allocated by `LocalAlloc` and freed by
    // `OwnedLocalAlloc`.
    if unsafe { ConvertSidToStringSidW(psid, &mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return None;
    }
    let _guard = OwnedLocalAlloc::new(wide_ptr.cast::<c_void>());
    // SAFETY: `wide_ptr` is NUL-terminated UTF-16 allocated by `ConvertSidToStringSidW`.
    let text = unsafe { wide_ptr_to_string(wide_ptr, 256) }?;
    sanitize_opt_text(Some(&text), 128)
}

fn read_local_machine_domain_sid() -> Option<String> {
    let mut raw: *mut u8 = ptr::null_mut();
    // SAFETY: level 2 returns `USER_MODALS_INFO_2` allocated by NetAPI and freed via `OwnedNetApiPtr`.
    let rc = unsafe { NetUserModalsGet(ptr::null(), 2, &mut raw) };
    if rc != NERR_Success || raw.is_null() {
        return None;
    }
    let _guard = OwnedNetApiPtr(raw);
    // SAFETY: `NetUserModalsGet` level 2 guarantees `raw` points to a valid `USER_MODALS_INFO_2`.
    let info = unsafe { &*(raw.cast::<USER_MODALS_INFO_2>()) };
    sid_ptr_to_string(info.usrmod2_domain_id)
}

fn lookup_account_name_by_psid(psid: PSID) -> Result<(Option<String>, String), u32> {
    let mut name_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_kind: SID_NAME_USE = 0;
    // SAFETY: first call probes required UTF-16 buffer lengths.
    let _ = unsafe {
        LookupAccountSidW(
            ptr::null(),
            psid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    // SAFETY: thread-local error code.
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER || name_len == 0 || name_len > 512 || dom_len > 512 {
        return Err(err);
    }
    let mut name_buf = vec![0u16; name_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: both buffers have lengths matching `name_len` and `dom_len`.
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            psid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    }
    let name = sanitize_text(&String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]), 128);
    let domain =
        sanitize_opt_text(Some(&String::from_utf16_lossy(&dom_buf[..(dom_len as usize).min(dom_buf.len())])), 128);
    if name.is_empty() { Err(ERROR_NO_DATA) } else { Ok((domain, name)) }
}

pub(crate) fn lookup_account_name_by_sid_str(sid_str: &str) -> Option<(Option<String>, String)> {
    let wide = to_wide_null(sid_str).ok()?;
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16; `psid` is freed by `OwnedLocalAlloc`.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return None;
    }
    let _guard = OwnedLocalAlloc::new(psid);
    lookup_account_name_by_psid(psid).ok()
}

fn lookup_account_sid_by_name(domain: Option<&str>, username: &str) -> Option<String> {
    let qualified = match domain {
        Some(d) if !d.is_empty() => format!("{d}\\{username}"),
        _ => username.to_owned(),
    };
    let wide = to_wide_null(&qualified).ok()?;
    let mut sid_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_kind: SID_NAME_USE = 0;
    // SAFETY: length probe for `LookupAccountNameW`.
    let _ = unsafe {
        LookupAccountNameW(
            ptr::null(),
            wide.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    if sid_len == 0 || sid_len > 1024 || dom_len > 512 {
        return None;
    }
    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: `sid_buf` and `dom_buf` match probed lengths.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            wide.as_ptr(),
            sid_buf.as_mut_ptr().cast::<c_void>(),
            &mut sid_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    if ok == 0 {
        return None;
    }
    sid_ptr_to_string(sid_buf.as_mut_ptr().cast::<c_void>())
}

fn resolve_builtin_administrators_group_name() -> Result<String, u32> {
    let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid_size = u32::try_from(sid_buf.len()).unwrap_or(68);
    // SAFETY: `sid_buf` has size `SECURITY_MAX_SID_SIZE`.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid_buf.as_mut_ptr().cast::<c_void>(),
            &mut sid_size,
        )
    };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    }
    lookup_account_name_by_psid(sid_buf.as_mut_ptr().cast::<c_void>()).map(|(_dom, name)| name)
}

fn read_local_user_enabled(username: &str) -> Option<bool> {
    let wide = to_wide_null(username).ok()?;
    let mut raw: *mut u8 = ptr::null_mut();
    // SAFETY: level 1 reads `USER_INFO_1` for local SAM user (`servername = NULL`, never hits remote DC).
    // `usri1_password` is always NULL and never accessed (`IN-12`).
    let rc = unsafe { NetUserGetInfo(ptr::null(), wide.as_ptr(), 1, &mut raw) };
    if rc != NERR_Success || raw.is_null() {
        return None;
    }
    let _guard = OwnedNetApiPtr(raw);
    // SAFETY: `NetUserGetInfo` level 1 guarantees a valid `USER_INFO_1`.
    let info = unsafe { &*(raw.cast::<USER_INFO_1>()) };
    Some((info.usri1_flags & UF_ACCOUNTDISABLE) == 0)
}

fn read_local_user_last_logon_ms(username: &str) -> Option<u64> {
    let wide = to_wide_null(username).ok()?;
    let mut raw: *mut u8 = ptr::null_mut();
    // SAFETY: level 2 reads `USER_INFO_2` for local SAM user (`servername = NULL`).
    // `usri2_password` is always NULL and never accessed (`IN-12`).
    let rc = unsafe { NetUserGetInfo(ptr::null(), wide.as_ptr(), 2, &mut raw) };
    if rc != NERR_Success || raw.is_null() {
        return None;
    }
    let _guard = OwnedNetApiPtr(raw);
    // SAFETY: `NetUserGetInfo` level 2 guarantees a valid `USER_INFO_2`.
    let info = unsafe { &*(raw.cast::<USER_INFO_2>()) };
    unix_secs_u32_to_ms(info.usri2_last_logon)
}

fn collect_local_administrators(
    local_computer_name: Option<&str>,
    local_machine_domain_sid: Option<&str>,
) -> Observed<Vec<LocalAdmin>> {
    let group_name = match resolve_builtin_administrators_group_name() {
        Ok(name) => name,
        Err(ERROR_ACCESS_DENIED) => {
            return Observed::access_denied(Some("LookupAccountSidW(S-1-5-32-544): access denied".to_owned()));
        }
        Err(_) => "Administrators".to_owned(),
    };

    let Ok(group_wide) = to_wide_null(&group_name) else {
        return Observed::unavailable(Some("invalid Builtin Administrators group name".to_owned()));
    };

    let mut admins = Vec::new();
    let mut resume_handle: usize = 0;
    let mut partial_note: Option<String> = None;

    for page in 0..MAX_NETAPI_PAGES {
        let mut raw_buf: *mut u8 = ptr::null_mut();
        let mut entries_read: u32 = 0;
        let mut total_entries: u32 = 0;
        // SAFETY: `group_wide` is NUL-terminated; level 2 returns an array of `entries_read`
        // `LOCALGROUP_MEMBERS_INFO_2` entries freed via `OwnedNetApiPtr`.
        let rc = unsafe {
            NetLocalGroupGetMembers(
                ptr::null(),
                group_wide.as_ptr(),
                2,
                &mut raw_buf,
                MAX_PREFERRED_LENGTH,
                &mut entries_read,
                &mut total_entries,
                &mut resume_handle,
            )
        };
        let _guard = OwnedNetApiPtr(raw_buf);

        if rc != NERR_Success && rc != ERROR_MORE_DATA {
            if page == 0 {
                if rc == ERROR_ACCESS_DENIED {
                    return Observed::access_denied(Some("NetLocalGroupGetMembers: access denied".to_owned()));
                }
                return Observed::unavailable(Some(format!("NetLocalGroupGetMembers failed (win32 {rc})")));
            }
            partial_note = Some(format!("NetLocalGroupGetMembers stopped on page {page} (win32 {rc})"));
            break;
        }

        if !raw_buf.is_null() && entries_read > 0 {
            // SAFETY: NetAPI returned `entries_read` initialized `LOCALGROUP_MEMBERS_INFO_2` structs.
            let slice = unsafe {
                std::slice::from_raw_parts(raw_buf.cast::<LOCALGROUP_MEMBERS_INFO_2>(), entries_read as usize)
            };
            for entry in slice {
                let sid = sid_ptr_to_string(entry.lgrmi2_sid);
                // SAFETY: `lgrmi2_domainandname` is a NUL-terminated UTF-16 string (or null).
                let domain_and_name = unsafe { wide_ptr_to_string(entry.lgrmi2_domainandname, 512) };
                let display_name =
                    sanitize_opt_text(domain_and_name.as_deref(), 256).or_else(|| sid.clone()).unwrap_or_default();
                if display_name.is_empty() {
                    continue;
                }
                let (principal_type, source) = classify_local_admin_principal(
                    sid.as_deref(),
                    domain_and_name.as_deref(),
                    entry.lgrmi2_sidusage,
                    local_computer_name,
                    local_machine_domain_sid,
                );
                let enabled = if principal_type == PrincipalType::LocalUser && source == AccountSource::LocalSam {
                    split_domain_account(&display_name, local_computer_name)
                        .and_then(|(_dom, bare_user)| read_local_user_enabled(&bare_user))
                } else {
                    None
                };
                admins.push(LocalAdmin { name: display_name, sid, principal_type, enabled, source });
            }
        }

        if rc == NERR_Success {
            break;
        }
        if page + 1 == MAX_NETAPI_PAGES {
            partial_note = Some("NetLocalGroupGetMembers reached pagination limit".to_owned());
        }
    }

    cap_and_finalize_local_admins(admins, partial_note)
}

fn wts_query_string(session_id: u32, info_class: i32) -> Result<Option<String>, u32> {
    let mut ptr_out: *mut u16 = ptr::null_mut();
    let mut bytes_returned: u32 = 0;
    // SAFETY: `WTSQuerySessionInformationW` allocates `ptr_out`, freed by `OwnedWtsMem`.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            info_class,
            &mut ptr_out,
            &mut bytes_returned,
        )
    };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    }
    let _guard = OwnedWtsMem::new(ptr_out.cast::<c_void>());
    if ptr_out.is_null() || bytes_returned < 2 {
        return Ok(None);
    }
    let units = (bytes_returned as usize / 2).min(512);
    // SAFETY: `ptr_out` holds `units` UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr_out, units) };
    let end = slice.iter().position(|&u| u == 0).unwrap_or(slice.len());
    Ok(sanitize_opt_text(Some(&String::from_utf16_lossy(&slice[..end])), 128))
}

fn wts_query_u16(session_id: u32, info_class: i32) -> Option<u16> {
    let mut ptr_out: *mut u16 = ptr::null_mut();
    let mut bytes_returned: u32 = 0;
    // SAFETY: `WTSQuerySessionInformationW` allocates `ptr_out`, freed by `OwnedWtsMem`.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            info_class,
            &mut ptr_out,
            &mut bytes_returned,
        )
    };
    if ok == 0 {
        return None;
    }
    let _guard = OwnedWtsMem::new(ptr_out.cast::<c_void>());
    if ptr_out.is_null() || (bytes_returned as usize) < size_of::<u16>() {
        return None;
    }
    // SAFETY: `bytes_returned >= 2`.
    Some(unsafe { ptr::read_unaligned(ptr_out) })
}

struct WtsSessionDetail {
    session_flags: Option<u32>,
    logon_time_ms: Option<u64>,
    connect_state: Option<i32>,
}

fn wts_query_session_detail(session_id: u32) -> WtsSessionDetail {
    // Primary: `WTSSessionInfoEx` carries both lock state (`SessionFlags`) and `LogonTime`.
    let mut ptr_out: *mut u16 = ptr::null_mut();
    let mut bytes_returned: u32 = 0;
    // SAFETY: `WTSQuerySessionInformationW` allocates `ptr_out`, freed by `OwnedWtsMem`.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfoEx,
            &mut ptr_out,
            &mut bytes_returned,
        )
    };
    if ok != 0 {
        let _guard = OwnedWtsMem::new(ptr_out.cast::<c_void>());
        if !ptr_out.is_null() && (bytes_returned as usize) >= size_of::<WTSINFOEXW>() {
            // SAFETY: `bytes_returned >= size_of::<WTSINFOEXW>()`.
            let ex = unsafe { ptr::read_unaligned(ptr_out.cast::<WTSINFOEXW>()) };
            if ex.Level == 1 {
                // SAFETY: `Level == 1` guarantees `WTSInfoExLevel1` is the active union member.
                let lvl1 = unsafe { ex.Data.WTSInfoExLevel1 };
                return WtsSessionDetail {
                    session_flags: Some(lvl1.SessionFlags as u32),
                    logon_time_ms: filetime_i64_to_unix_ms(lvl1.LogonTime),
                    connect_state: Some(lvl1.SessionState),
                };
            }
        }
    }

    // Fallback: `WTSSessionInfo` carries `LogonTime` and `State` (no lock flags).
    let mut ptr_info: *mut u16 = ptr::null_mut();
    let mut info_bytes: u32 = 0;
    // SAFETY: `WTSQuerySessionInformationW` allocates `ptr_info`, freed by `OwnedWtsMem`.
    let ok_info = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfo,
            &mut ptr_info,
            &mut info_bytes,
        )
    };
    if ok_info != 0 {
        let _guard = OwnedWtsMem::new(ptr_info.cast::<c_void>());
        if !ptr_info.is_null() && (info_bytes as usize) >= size_of::<WTSINFOW>() {
            // SAFETY: `info_bytes >= size_of::<WTSINFOW>()`.
            let info = unsafe { ptr::read_unaligned(ptr_info.cast::<WTSINFOW>()) };
            return WtsSessionDetail {
                session_flags: None,
                logon_time_ms: filetime_i64_to_unix_ms(info.LogonTime),
                connect_state: Some(info.State),
            };
        }
    }

    WtsSessionDetail { session_flags: None, logon_time_ms: None, connect_state: None }
}

fn query_wts_session_sid(session_id: u32) -> Option<String> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `WTSQueryUserToken` succeeds under `LocalSystem` (`SE_TCB_NAME`) and returns a token closed by
    // `OwnedHandle`. Fails cleanly with `ERROR_PRIVILEGE_NOT_HELD` under non-SYSTEM accounts.
    if unsafe { WTSQueryUserToken(session_id, &mut raw_token) } == 0 {
        return None;
    }
    let token = OwnedHandle::new(raw_token)?;
    let mut needed: u32 = 0;
    // SAFETY: length probe for `GetTokenInformation(TokenUser)`.
    let _ = unsafe { GetTokenInformation(token.raw(), TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        return None;
    }
    let min_words = size_of::<TOKEN_USER>().div_ceil(size_of::<u64>());
    let words = (needed as usize).div_ceil(size_of::<u64>()).max(min_words);
    let mut buf = vec![0u64; words];
    let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
    let buf_bytes_u32 = u32::try_from(buf_bytes).ok()?;
    let mut returned: u32 = 0;
    // SAFETY: `buf` is 8-byte aligned and has length `buf_bytes` (>= `size_of::<TOKEN_USER>()`).
    if unsafe {
        GetTokenInformation(token.raw(), TokenUser, buf.as_mut_ptr().cast::<c_void>(), buf_bytes_u32, &mut returned)
    } == 0
    {
        return None;
    }
    if (returned as usize) < size_of::<TOKEN_USER>() || buf_bytes < size_of::<TOKEN_USER>() {
        return None;
    }
    // SAFETY: `buf` is 8-byte aligned (>= `align_of::<TOKEN_USER>()`) and `TokenUser` populated a `TOKEN_USER`.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    sid_ptr_to_string(user.User.Sid)
}

fn collect_signed_in_users() -> Observed<Vec<SignedInUser>> {
    let mut raw_sessions: *mut WTS_SESSION_INFOW = ptr::null_mut();
    let mut count: u32 = 0;
    // SAFETY: `WTSEnumerateSessionsW` allocates `raw_sessions`, freed by `OwnedWtsMem`.
    let ok = unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut raw_sessions, &mut count) };
    if ok == 0 {
        // SAFETY: thread-local error code.
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Observed::access_denied(Some("WTSEnumerateSessionsW: access denied".to_owned()));
        }
        return Observed::unavailable(Some(format!("WTSEnumerateSessionsW failed (win32 {err})")));
    }
    let _guard = OwnedWtsMem::new(raw_sessions.cast::<c_void>());
    if raw_sessions.is_null() || count == 0 {
        return Observed::ok(Vec::new());
    }

    let capped_count = (count as usize).min(MAX_WTS_SESSIONS);
    // SAFETY: `WTSEnumerateSessionsW` returned `count` valid `WTS_SESSION_INFOW` entries.
    let sessions = unsafe { std::slice::from_raw_parts(raw_sessions, capped_count) };

    let mut users = Vec::new();
    let mut failed_queries = 0u32;

    for session in sessions {
        let username = match wts_query_string(session.SessionId, WTSUserName) {
            Ok(Some(name)) => name,
            Ok(None) => continue, // Session 0 Services, listener, or idle logon screen.
            Err(ERROR_ACCESS_DENIED) => {
                failed_queries += 1;
                continue;
            }
            Err(_) => continue,
        };
        let domain = wts_query_string(session.SessionId, WTSDomainName).ok().flatten();
        let protocol_type = wts_query_u16(session.SessionId, WTSClientProtocolType);
        // SAFETY: `pWinStationName` is a NUL-terminated UTF-16 string (or null) owned by `raw_sessions`.
        let station_name = unsafe { wide_ptr_to_string(session.pWinStationName, 128) }
            .and_then(|s| sanitize_opt_text(Some(&s), 128))
            .or_else(|| wts_query_string(session.SessionId, WTSWinStationName).ok().flatten());
        let detail = wts_query_session_detail(session.SessionId);

        let sid = query_wts_session_sid(session.SessionId)
            .or_else(|| lookup_account_sid_by_name(domain.as_deref(), &username));

        let session_kind = classify_session_kind(protocol_type, station_name.as_deref());
        let session_state = classify_session_state(detail.connect_state.unwrap_or(session.State), detail.session_flags);

        users.push(SignedInUser {
            username,
            domain,
            sid,
            session_kind,
            session_state,
            logon_time_ms: detail.logon_time_ms,
        });
    }

    let partial_note =
        if failed_queries > 0 { Some(format!("access denied reading {failed_queries} WTS session(s)")) } else { None };
    cap_and_finalize_signed_in_users(users, partial_note)
}

fn read_profile_load_time_ms(sid: &str) -> Option<u64> {
    let subkey = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let high = read_hklm_u32(&subkey, "LocalProfileLoadTimeHigh").ok().flatten()?;
    let low = read_hklm_u32(&subkey, "LocalProfileLoadTimeLow").ok().flatten()?;
    filetime_parts_to_unix_ms(high, low)
}

fn collect_profile_list_candidates() -> Vec<LastSignedInCandidate> {
    let Ok(Some(subkeys)) =
        enum_hklm_subkeys(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", MAX_PROFILE_LIST_KEYS)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sid in subkeys {
        if !is_user_profile_sid(&sid) {
            continue;
        }
        let Some(load_ms) = read_profile_load_time_ms(&sid) else {
            continue;
        };
        if let Some((domain, username)) = lookup_account_name_by_sid_str(&sid) {
            out.push(LastSignedInCandidate {
                username,
                domain,
                sid: sanitize_opt_text(Some(&sid), 128),
                last_logon_ms: Some(load_ms),
            });
        }
    }
    out
}

fn collect_last_signed_in_user(
    local_computer_name: Option<&str>,
    local_machine_domain_sid: Option<&str>,
    signed_in_users: &[SignedInUser],
) -> Observed<LastSignedInRecord> {
    const LOGON_UI_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI";

    let sam_user = match read_hklm_string(LOGON_UI_KEY, "LastLoggedOnSAMUser") {
        Ok(v) => v,
        Err(RegReadError::AccessDenied) => {
            return Observed::access_denied(Some("LogonUI registry key: access denied".to_owned()));
        }
        Err(err) => {
            return Observed::unavailable(Some(format!("LogonUI registry read failed ({err:?})")));
        }
    };
    let logon_user = match read_hklm_string(LOGON_UI_KEY, "LastLoggedOnUser") {
        Ok(v) => v,
        Err(RegReadError::AccessDenied) => {
            return Observed::access_denied(Some("LogonUI registry key: access denied".to_owned()));
        }
        Err(err) => {
            return Observed::unavailable(Some(format!("LogonUI registry read failed ({err:?})")));
        }
    };
    let logon_sid = match read_hklm_string(LOGON_UI_KEY, "LastLoggedOnUserSID") {
        Ok(v) => sanitize_opt_text(v.as_deref(), 128),
        Err(RegReadError::AccessDenied) => {
            return Observed::access_denied(Some("LogonUI registry key: access denied".to_owned()));
        }
        Err(err) => {
            return Observed::unavailable(Some(format!("LogonUI registry read failed ({err:?})")));
        }
    };

    let raw_name =
        sanitize_opt_text(sam_user.as_deref(), 256).or_else(|| sanitize_opt_text(logon_user.as_deref(), 256));

    let logon_ui_candidate = {
        let parsed_from_name = raw_name.as_deref().and_then(|s| split_domain_account(s, local_computer_name));
        let parsed_from_sid = logon_sid.as_deref().and_then(lookup_account_name_by_sid_str);

        let name_pair = match (parsed_from_name, parsed_from_sid) {
            (Some((dom, user)), Some((sid_dom, _))) => Some((dom.or(sid_dom), user)),
            (Some(pair), None) | (None, Some(pair)) => Some(pair),
            (None, None) => None,
        };

        name_pair.map(|(domain, username)| {
            let sid = logon_sid.clone().or_else(|| lookup_account_sid_by_name(domain.as_deref(), &username));
            let mut last_logon_ms = sid.as_deref().and_then(read_profile_load_time_ms);
            if last_logon_ms.is_none() {
                let is_local = match (sid.as_deref(), local_machine_domain_sid) {
                    (Some(s), Some(local_dom)) => s.starts_with(local_dom),
                    _ => match (domain.as_deref(), local_computer_name) {
                        (Some(d), Some(c)) => d.eq_ignore_ascii_case(c),
                        _ => false,
                    },
                };
                if is_local {
                    last_logon_ms = read_local_user_last_logon_ms(&username);
                }
            }
            LastSignedInCandidate { username, domain, sid, last_logon_ms }
        })
    };

    let profile_candidates = if logon_ui_candidate.is_none() && signed_in_users.is_empty() {
        collect_profile_list_candidates()
    } else {
        Vec::new()
    };

    Observed::ok(select_last_signed_in_user(logon_ui_candidate, signed_in_users, &profile_candidates))
}
