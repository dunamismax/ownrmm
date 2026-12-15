//! Portable, zero-`unsafe` parsing, normalization, capping, and canonical hashing for the `network` and
//! `accounts` inventory sections (`P1.6d` Session 2, `IN-1` to `IN-15`, `D-20`).
//!
//! All Win32/NDIS/NetAPI/WTS/LogonUI classification, formatting, bounds enforcement, and privacy-safe
//! normalization live here so they compile and are unit-tested on every platform.

#![cfg_attr(not(windows), allow(dead_code))]

use std::net::{Ipv4Addr, Ipv6Addr};

use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, AdapterKind, AdapterStatus, InventorySectionData, LastSignedInRecord,
    LastSignedInUser, LocalAdmin, MAX_ADAPTERS, MAX_DNS_SERVERS, MAX_GATEWAYS, MAX_IP_ADDRESSES, MAX_LOCAL_ADMINS,
    MAX_SIGNED_IN_USERS, NetworkAdapter, NetworkInventory, Observed, PrincipalType, SessionKind, SessionState,
    SignedInUser,
};

use super::inventory_parse::{FinalizedSection, finalize_section, sanitize_opt_text, sanitize_text};

/// Windows `FILETIME` (100-ns intervals since 1601-01-01T00:00:00Z) offset at Unix epoch 1970-01-01T00:00:00Z.
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Win32 `IF_TYPE_*` constants (`ipifcons.h`).
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_FASTETHER: u32 = 62;
const IF_TYPE_FASTETHER_FX: u32 = 69;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_GIGABITETHERNET: u32 = 117;
const IF_TYPE_TUNNEL: u32 = 131;

/// Win32 `IF_OPER_STATUS` values (`ifdef.h`).
const IF_OPER_STATUS_UP: i32 = 1;
const IF_OPER_STATUS_DOWN: i32 = 2;
const IF_OPER_STATUS_NOT_PRESENT: i32 = 6;
const IF_OPER_STATUS_LOWER_LAYER_DOWN: i32 = 7;

/// Win32 `NET_IF_ADMIN_STATUS` values (`ifdef.h`).
const NET_IF_ADMIN_STATUS_UP: i32 = 1;
const NET_IF_ADMIN_STATUS_DOWN: i32 = 2;

/// Win32 `NET_IF_MEDIA_CONNECT_STATE` values (`ifdef.h`).
const MEDIA_CONNECT_STATE_DISCONNECTED: i32 = 2;

/// Win32 `NLM_CONNECTION_COST` bitflags (`netlistmgr.h`).
const NLM_CONNECTION_COST_UNRESTRICTED: u32 = 0x0000_0001;
const NLM_CONNECTION_COST_METERED_MASK: u32 = 0x0000_0002 // FIXED
    | 0x0000_0004 // VARIABLE
    | 0x0001_0000 // OVERDATALIMIT
    | 0x0002_0000 // CONGESTED
    | 0x0004_0000 // ROAMING
    | 0x0008_0000; // APPROACHINGDATALIMIT

/// Win32 `SID_NAME_USE` values (`winnt.h`).
const SID_TYPE_USER: i32 = 1;
const SID_TYPE_GROUP: i32 = 2;
const SID_TYPE_ALIAS: i32 = 4;
const SID_TYPE_WELL_KNOWN_GROUP: i32 = 5;

/// Win32 `WTS_CONNECTSTATE_CLASS` values (`wtsapi32.h`).
const WTS_ACTIVE: i32 = 0;
const WTS_CONNECTED: i32 = 1;
const WTS_DISCONNECTED: i32 = 4;

/// Win32 `WTS_PROTOCOL_TYPE_*` values (`wtsapi32.h`).
const WTS_PROTOCOL_TYPE_CONSOLE: u16 = 0;
const WTS_PROTOCOL_TYPE_ICA: u16 = 1;
const WTS_PROTOCOL_TYPE_RDP: u16 = 2;

/// Win32 `WTS_SESSIONSTATE_LOCK` / `UNLOCK` values on Windows 8+/10/11/Server (`wtsapi32.h`, `D-26`).
const WTS_SESSIONSTATE_LOCK: u32 = 0;
const WTS_SESSIONSTATE_UNLOCK: u32 = 1;

// ---------------------------------------------------------------------------------------------------------
// Network helpers
// ---------------------------------------------------------------------------------------------------------

/// Formats a 6-byte MAC address as exact 17-byte lowercase colon-separated `xx:xx:xx:xx:xx:xx` (`IN-1`).
///
/// Returns `None` when the slice is not 6 bytes or is all zeroes (`00:00:00:00:00:00`, common on loopback
/// and software tunnel interfaces).
#[must_use]
pub fn format_mac_address(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// Normalizes a Windows adapter GUID string (with or without `{}` braces) to lowercase canonical form.
#[must_use]
pub fn normalize_adapter_guid_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}').trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Formats raw Win32 `GUID` fields to canonical lowercase `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
#[must_use]
pub fn format_guid_key(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> String {
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        data4[0], data4[1], data4[2], data4[3], data4[4], data4[5], data4[6], data4[7]
    )
}

/// Maps Windows `NLM_CONNECTION_COST` bitmask to `Option<bool>` metered state (`netlistmgr.h`).
#[must_use]
pub const fn classify_nlm_connection_cost(cost: u32) -> Option<bool> {
    if (cost & NLM_CONNECTION_COST_METERED_MASK) != 0 {
        Some(true)
    } else if (cost & NLM_CONNECTION_COST_UNRESTRICTED) != 0 {
        Some(false)
    } else {
        None
    }
}

/// Classifies a Windows network interface into [`AdapterKind`] from its IANA `IfType`, friendly name, and
/// hardware description.
#[must_use]
pub fn classify_adapter_kind(if_type: u32, name: &str, description: Option<&str>) -> AdapterKind {
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return AdapterKind::Loopback;
    }
    if if_type == IF_TYPE_IEEE80211 {
        return AdapterKind::Wifi;
    }
    if matches!(if_type, IF_TYPE_TUNNEL | IF_TYPE_PPP) {
        return AdapterKind::Tunnel;
    }

    let combined = match description {
        Some(desc) => format!("{} {}", name.to_ascii_lowercase(), desc.to_ascii_lowercase()),
        None => name.to_ascii_lowercase(),
    };

    const TUNNEL_MARKERS: [&str; 12] = [
        "wireguard",
        "tailscale",
        "wintun",
        "openvpn",
        "tap-windows",
        "zerotier",
        "anyconnect",
        "globalprotect",
        "pan-gp",
        "fortinet",
        "nordlynx",
        "vpn",
    ];
    if TUNNEL_MARKERS.iter().any(|m| combined.contains(m)) {
        return AdapterKind::Tunnel;
    }

    if if_type == IF_TYPE_PROP_VIRTUAL {
        return AdapterKind::Virtual;
    }

    const VIRTUAL_MARKERS: [&str; 11] = [
        "hyper-v",
        "vethernet",
        "vmware",
        "virtualbox",
        "vbox",
        "virtio",
        "virtual switch",
        "microsoft km-test",
        "wsl",
        "docker",
        "virtual ethernet",
    ];
    if VIRTUAL_MARKERS.iter().any(|m| combined.contains(m)) {
        return AdapterKind::Virtual;
    }

    match if_type {
        IF_TYPE_ETHERNET_CSMACD | IF_TYPE_FASTETHER | IF_TYPE_FASTETHER_FX | IF_TYPE_GIGABITETHERNET => {
            AdapterKind::Ethernet
        }
        _ => AdapterKind::Other,
    }
}

/// Maps Windows `IF_OPER_STATUS` (optionally refined by `MIB_IF_ROW2.AdminStatus` and `MediaConnectState`)
/// to [`AdapterStatus`].
#[must_use]
pub const fn classify_adapter_status(
    oper_status: i32,
    admin_status: Option<i32>,
    media_connect_state: Option<i32>,
) -> AdapterStatus {
    match oper_status {
        IF_OPER_STATUS_UP => AdapterStatus::Up,
        IF_OPER_STATUS_NOT_PRESENT | IF_OPER_STATUS_LOWER_LAYER_DOWN => AdapterStatus::Disconnected,
        IF_OPER_STATUS_DOWN => match (admin_status, media_connect_state) {
            (Some(NET_IF_ADMIN_STATUS_DOWN), _) => AdapterStatus::Down,
            (Some(NET_IF_ADMIN_STATUS_UP), Some(MEDIA_CONNECT_STATE_DISCONNECTED)) => AdapterStatus::Disconnected,
            _ => AdapterStatus::Down,
        },
        _ => AdapterStatus::Unknown,
    }
}

/// Formats an IPv4 unicast address with optional CIDR prefix length (`0..=32`). Rejects `0.0.0.0`.
#[must_use]
pub fn format_ipv4_unicast(octets: [u8; 4], prefix_len: u8) -> Option<String> {
    let ip = Ipv4Addr::from(octets);
    if ip.is_unspecified() {
        return None;
    }
    if prefix_len <= 32 { Some(format!("{ip}/{prefix_len}")) } else { Some(ip.to_string()) }
}

/// Formats an IPv6 unicast address with optional CIDR prefix length (`0..=128`). Rejects `::`.
#[must_use]
pub fn format_ipv6_unicast(bytes: [u8; 16], prefix_len: u8) -> Option<String> {
    let ip = Ipv6Addr::from(bytes);
    if ip.is_unspecified() {
        return None;
    }
    if prefix_len <= 128 { Some(format!("{ip}/{prefix_len}")) } else { Some(ip.to_string()) }
}

/// Formats an IPv4 gateway or DNS server address. Rejects `0.0.0.0`.
#[must_use]
pub fn format_ipv4_host(octets: [u8; 4]) -> Option<String> {
    let ip = Ipv4Addr::from(octets);
    if ip.is_unspecified() { None } else { Some(ip.to_string()) }
}

/// Formats an IPv6 gateway address. Rejects `::`.
#[must_use]
pub fn format_ipv6_gateway(bytes: [u8; 16]) -> Option<String> {
    let ip = Ipv6Addr::from(bytes);
    if ip.is_unspecified() { None } else { Some(ip.to_string()) }
}

/// Formats an IPv6 DNS server address, filtering out `::` and Microsoft's unconfigured site-local DNS
/// placeholders (`fec0:0:0:ffff::1`, `::2`, `::3`).
#[must_use]
pub fn format_ipv6_dns(bytes: [u8; 16]) -> Option<String> {
    let ip = Ipv6Addr::from(bytes);
    if ip.is_unspecified() {
        return None;
    }
    let segs = ip.segments();
    if segs[0] == 0xfec0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0xffff
        && segs[4] == 0
        && segs[5] == 0
        && segs[6] == 0
        && matches!(segs[7], 1..=3)
    {
        return None;
    }
    Some(ip.to_string())
}

fn cap_sorted_unique_texts(items: &mut Vec<String>, max_items: usize, max_bytes: usize) -> bool {
    let mut cleaned: Vec<String> =
        items.drain(..).map(|s| sanitize_text(&s, max_bytes)).filter(|s| !s.is_empty()).collect();
    cleaned.sort();
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    *items = cleaned;
    truncated
}

/// Normalizes, sorts canonically, deduplicates address lists, and enforces every `IN-14` bound on
/// `network.adapters` (`<= 64` adapters, `<= 32` IPv4/IPv6, `<= 16` gateways/DNS).
#[must_use]
pub fn cap_and_finalize_adapters(
    mut adapters: Vec<NetworkAdapter>,
    partial_note: Option<String>,
) -> Observed<Vec<NetworkAdapter>> {
    let mut truncated_lists = false;
    for (idx, adapter) in adapters.iter_mut().enumerate() {
        let name = sanitize_text(&adapter.name, 128);
        adapter.name = if name.is_empty() { format!("adapter-{idx}") } else { name };
        adapter.description = sanitize_opt_text(adapter.description.as_deref(), 256);
        adapter.mac_address = adapter.mac_address.as_deref().and_then(|mac| {
            let clean = mac.trim().to_ascii_lowercase();
            let bytes = clean.as_bytes();
            let valid = bytes.len() == 17
                && bytes.iter().enumerate().all(|(i, &b)| {
                    if i % 3 == 2 { b == b':' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) }
                });
            if valid { Some(clean) } else { None }
        });
        truncated_lists |= cap_sorted_unique_texts(&mut adapter.ipv4_addresses, MAX_IP_ADDRESSES, 64);
        truncated_lists |= cap_sorted_unique_texts(&mut adapter.ipv6_addresses, MAX_IP_ADDRESSES, 64);
        truncated_lists |= cap_sorted_unique_texts(&mut adapter.gateways, MAX_GATEWAYS, 64);
        truncated_lists |= cap_sorted_unique_texts(&mut adapter.dns_servers, MAX_DNS_SERVERS, 64);
    }

    let mut inv = NetworkInventory { adapters: Observed::ok(adapters) };
    inv.canonicalize();
    let mut sorted = inv.adapters.value.unwrap_or_default();

    let total_adapters = sorted.len();
    let truncated_adapters = total_adapters > MAX_ADAPTERS;
    if truncated_adapters {
        sorted.truncate(MAX_ADAPTERS);
    }

    let mut notes = Vec::new();
    if let Some(note) = sanitize_opt_text(partial_note.as_deref(), 256) {
        notes.push(note);
    }
    if truncated_adapters {
        notes.push(format!("adapter list capped at {MAX_ADAPTERS} of {total_adapters} (IN-14)"));
    }
    if truncated_lists {
        notes.push("one or more adapter address/gateway/DNS lists capped per IN-14".to_owned());
    }

    if notes.is_empty() {
        Observed::ok(sorted)
    } else {
        Observed::partial(sorted, Some(sanitize_text(&notes.join("; "), 256)))
    }
}

/// Validates and finalizes a `network` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation or canonical encoding fails.
pub fn finalize_network_section(net: NetworkInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Network(Box::new(net)))
}

// ---------------------------------------------------------------------------------------------------------
// Accounts helpers
// ---------------------------------------------------------------------------------------------------------

/// Converts an unsigned Win32 `FILETIME` (100-ns intervals since 1601-01-01 UTC) to Unix milliseconds
/// (`PR-15`). Returns `None` for zero or timestamps preceding 1970-01-01T00:00:00Z.
#[must_use]
pub const fn filetime_to_unix_ms(filetime_100ns: u64) -> Option<u64> {
    if filetime_100ns < FILETIME_UNIX_EPOCH_TICKS {
        None
    } else {
        Some((filetime_100ns - FILETIME_UNIX_EPOCH_TICKS) / 10_000)
    }
}

/// Converts a signed Win32 `LARGE_INTEGER` `FILETIME` (such as `WTSINFOEX_LEVEL1_W.LogonTime`) to Unix ms.
#[must_use]
pub fn filetime_i64_to_unix_ms(filetime_100ns: i64) -> Option<u64> {
    if filetime_100ns <= 0 {
        return None;
    }
    filetime_to_unix_ms(u64::try_from(filetime_100ns).ok()?)
}

/// Combines `LocalProfileLoadTimeHigh` and `LocalProfileLoadTimeLow` `REG_DWORD`s into Unix milliseconds.
#[must_use]
pub const fn filetime_parts_to_unix_ms(high: u32, low: u32) -> Option<u64> {
    let ticks = ((high as u64) << 32) | (low as u64);
    filetime_to_unix_ms(ticks)
}

/// Converts a Win32 `NetUserGetInfo` `usri2_last_logon` (`u32` Unix seconds, `0` = never) to Unix ms.
#[must_use]
pub const fn unix_secs_u32_to_ms(secs: u32) -> Option<u64> {
    if secs == 0 { None } else { Some((secs as u64) * 1_000) }
}

/// Splits a Windows account string (`"DOMAIN\\user"`, `".\\user"`, `"user@domain"`, or `"user"`) into
/// `(domain, username)`. Replaces `"."` with `local_computer_name` when available.
#[must_use]
pub fn split_domain_account(raw: &str, local_computer_name: Option<&str>) -> Option<(Option<String>, String)> {
    let clean = sanitize_text(raw, 256);
    if clean.is_empty() {
        return None;
    }
    if let Some((dom_raw, user_raw)) = clean.split_once('\\') {
        let user = sanitize_text(user_raw, 128);
        if user.is_empty() {
            return None;
        }
        let dom_trimmed = dom_raw.trim();
        let domain = if dom_trimmed == "." {
            sanitize_opt_text(local_computer_name, 128)
        } else {
            sanitize_opt_text(Some(dom_trimmed), 128)
        };
        return Some((domain, user));
    }
    if let Some((user_raw, dom_raw)) = clean.split_once('@') {
        let user = sanitize_text(user_raw, 128);
        let domain = sanitize_opt_text(Some(dom_raw), 128);
        if !user.is_empty() && domain.is_some() {
            return Some((domain, user));
        }
    }
    let user = sanitize_text(&clean, 128);
    if user.is_empty() { None } else { Some((None, user)) }
}

/// Extracts the machine/AD domain SID prefix (`S-1-5-21-<a>-<b>-<c>`) from a user or group SID.
#[must_use]
pub fn extract_domain_sid_prefix(sid: &str) -> Option<&str> {
    let trimmed = sid.trim();
    if !trimmed.starts_with("S-1-5-21-") {
        return None;
    }
    let rest = &trimmed["S-1-5-21-".len()..];
    let mut parts = rest.split('-');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    if a.is_empty()
        || b.is_empty()
        || c.is_empty()
        || !a.bytes().all(|x| x.is_ascii_digit())
        || !b.bytes().all(|x| x.is_ascii_digit())
        || !c.bytes().all(|x| x.is_ascii_digit())
    {
        return None;
    }
    // Length of "S-1-5-21-<a>-<b>-<c>"
    let prefix_len = "S-1-5-21-".len() + a.len() + 1 + b.len() + 1 + c.len();
    trimmed.get(..prefix_len)
}

/// Returns `true` when `sid` is a real user/domain/Entra profile SID (`S-1-5-21-<a>-<b>-<c>-<rid>` or
/// `S-1-12-1-<a>-<b>-<c>-<d>`) rather than a built-in service account (`S-1-5-18`, `S-1-5-19`, `S-1-5-20`),
/// a `*_Classes` subkey in `HKEY_USERS`, or a `*.bak` temporary profile entry.
#[must_use]
pub fn is_user_profile_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    if let Some(rest) = trimmed.strip_prefix("S-1-12-1-") {
        let mut count = 0usize;
        for part in rest.split('-') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            count += 1;
        }
        return count >= 1;
    }
    // Real user SIDs under S-1-5-21 have one or more numeric RID sub-authorities after the 3 domain sub-authorities.
    if let Some(prefix) = extract_domain_sid_prefix(trimmed)
        && let Some(rest) = trimmed[prefix.len()..].strip_prefix('-')
    {
        let mut count = 0usize;
        for part in rest.split('-') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            count += 1;
        }
        return count >= 1;
    }
    false
}

/// Classifies a local Administrators group member's [`PrincipalType`] and [`AccountSource`] from its SID,
/// `"DOMAIN\\name"`, `SID_NAME_USE`, local computer NetBIOS name, and local SAM account domain SID.
#[must_use]
pub fn classify_local_admin_principal(
    sid: Option<&str>,
    domain_and_name: Option<&str>,
    sid_usage: i32,
    local_computer_name: Option<&str>,
    local_machine_domain_sid: Option<&str>,
) -> (PrincipalType, AccountSource) {
    let sid_clean = sid.map(str::trim).filter(|s| !s.is_empty());
    let domain_part = domain_and_name.and_then(|s| s.split_once('\\').map(|(d, _)| d.trim())).filter(|d| !d.is_empty());
    let is_group = matches!(sid_usage, SID_TYPE_GROUP | SID_TYPE_ALIAS);

    // 1. Microsoft Entra ID (`S-1-12-1-*` or `AzureAD\...`).
    if sid_clean.is_some_and(|s| s.starts_with("S-1-12-1-"))
        || domain_part.is_some_and(|d| d.eq_ignore_ascii_case("AzureAD"))
    {
        let ptype = if is_group { PrincipalType::Group } else { PrincipalType::EntraUser };
        return (ptype, AccountSource::EntraId);
    }

    // 2. BUILTIN local aliases (`S-1-5-32-*` or `BUILTIN\...`).
    if sid_clean.is_some_and(|s| s.starts_with("S-1-5-32-"))
        || domain_part.is_some_and(|d| d.eq_ignore_ascii_case("BUILTIN"))
    {
        let ptype = match sid_usage {
            SID_TYPE_GROUP | SID_TYPE_ALIAS => PrincipalType::Group,
            SID_TYPE_WELL_KNOWN_GROUP => PrincipalType::WellKnown,
            _ => PrincipalType::WellKnown,
        };
        return (ptype, AccountSource::LocalSam);
    }

    // 3. NT AUTHORITY and generic well-known SIDs (`S-1-1-*`, `S-1-2-*`, `S-1-3-*`, `S-1-5-1`..`20`).
    let is_non_domain_well_known_sid = sid_clean.is_some_and(|s| {
        s.starts_with("S-1-1-")
            || s.starts_with("S-1-2-")
            || s.starts_with("S-1-3-")
            || (s.starts_with("S-1-5-") && !s.starts_with("S-1-5-21-"))
    });
    if sid_usage == SID_TYPE_WELL_KNOWN_GROUP
        || is_non_domain_well_known_sid
        || domain_part.is_some_and(|d| d.eq_ignore_ascii_case("NT AUTHORITY"))
    {
        return (PrincipalType::WellKnown, AccountSource::Unknown);
    }

    // 4. Local SAM vs Active Directory (`S-1-5-21-<domain>-<rid>`).
    let member_domain_sid = sid_clean.and_then(extract_domain_sid_prefix);
    let local_dom_sid = local_machine_domain_sid.and_then(|s| {
        let t = s.trim();
        extract_domain_sid_prefix(t).or_else(|| if t.starts_with("S-1-5-21-") { Some(t) } else { None })
    });

    let is_local_sam = match (member_domain_sid, local_dom_sid) {
        (Some(member_dom), Some(local_dom)) => member_dom.eq_ignore_ascii_case(local_dom),
        _ => match (domain_part, local_computer_name) {
            (Some(dom), Some(comp)) => dom.eq_ignore_ascii_case(comp.trim()),
            _ => false,
        },
    };

    if is_local_sam {
        let ptype = match sid_usage {
            SID_TYPE_USER => PrincipalType::LocalUser,
            SID_TYPE_GROUP | SID_TYPE_ALIAS => PrincipalType::Group,
            SID_TYPE_WELL_KNOWN_GROUP => PrincipalType::WellKnown,
            _ => PrincipalType::Unknown,
        };
        return (ptype, AccountSource::LocalSam);
    }

    if member_domain_sid.is_some() || domain_part.is_some() {
        let ptype = match sid_usage {
            SID_TYPE_USER => PrincipalType::DomainUser,
            SID_TYPE_GROUP | SID_TYPE_ALIAS => PrincipalType::Group,
            SID_TYPE_WELL_KNOWN_GROUP => PrincipalType::WellKnown,
            _ => PrincipalType::Unknown,
        };
        return (ptype, AccountSource::ActiveDirectory);
    }

    let ptype = match sid_usage {
        SID_TYPE_GROUP | SID_TYPE_ALIAS => PrincipalType::Group,
        SID_TYPE_WELL_KNOWN_GROUP => PrincipalType::WellKnown,
        _ => PrincipalType::Unknown,
    };
    (ptype, AccountSource::Unknown)
}

/// Classifies a Windows Terminal Services session kind from `WTSClientProtocolType` and `WinStationName`.
#[must_use]
pub fn classify_session_kind(protocol_type: Option<u16>, station_name: Option<&str>) -> SessionKind {
    match protocol_type {
        Some(WTS_PROTOCOL_TYPE_RDP) => return SessionKind::Rdp,
        Some(WTS_PROTOCOL_TYPE_ICA) => return SessionKind::Other,
        _ => {}
    }
    if let Some(station) = station_name {
        let lower = station.trim().to_ascii_lowercase();
        if lower.starts_with("rdp-") || lower.starts_with("rdp") {
            return SessionKind::Rdp;
        }
        if lower == "console" {
            return SessionKind::Console;
        }
    }
    match protocol_type {
        Some(WTS_PROTOCOL_TYPE_CONSOLE) => SessionKind::Console,
        _ => SessionKind::Other,
    }
}

/// Classifies a Windows Terminal Services session state from `WTS_CONNECTSTATE_CLASS` and
/// `WTSINFOEX_LEVEL1_W.SessionFlags` (`WTS_SESSIONSTATE_LOCK` / `UNLOCK` on Windows 10/11/Server, `D-26`).
#[must_use]
pub const fn classify_session_state(connect_state: i32, session_flags: Option<u32>) -> SessionState {
    match connect_state {
        WTS_DISCONNECTED => SessionState::Disconnected,
        WTS_ACTIVE | WTS_CONNECTED => match session_flags {
            Some(WTS_SESSIONSTATE_LOCK) => SessionState::Locked,
            Some(WTS_SESSIONSTATE_UNLOCK) | None => SessionState::Active,
            Some(_) => SessionState::Active,
        },
        _ => SessionState::Unknown,
    }
}

/// Normalizes, sorts canonically, and caps `accounts.local_administrators` at `MAX_LOCAL_ADMINS` (256, `IN-14`).
#[must_use]
pub fn cap_and_finalize_local_admins(
    mut admins: Vec<LocalAdmin>,
    partial_note: Option<String>,
) -> Observed<Vec<LocalAdmin>> {
    admins.retain_mut(|admin| {
        admin.sid = sanitize_opt_text(admin.sid.as_deref(), 128);
        let clean_name = sanitize_text(&admin.name, 256);
        if clean_name.is_empty() {
            if let Some(sid) = &admin.sid {
                admin.name = sid.clone();
                true
            } else {
                false
            }
        } else {
            admin.name = clean_name;
            true
        }
    });

    let mut inv = AccountsInventory {
        local_administrators: Observed::ok(admins),
        signed_in_users: Observed::ok(Vec::new()),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    };
    inv.canonicalize();
    let mut sorted = inv.local_administrators.value.unwrap_or_default();

    let total = sorted.len();
    let truncated = total > MAX_LOCAL_ADMINS;
    if truncated {
        sorted.truncate(MAX_LOCAL_ADMINS);
    }

    let mut notes = Vec::new();
    if let Some(note) = sanitize_opt_text(partial_note.as_deref(), 256) {
        notes.push(note);
    }
    if truncated {
        notes.push(format!("local administrators capped at {MAX_LOCAL_ADMINS} of {total} (IN-14)"));
    }

    if notes.is_empty() {
        Observed::ok(sorted)
    } else {
        Observed::partial(sorted, Some(sanitize_text(&notes.join("; "), 256)))
    }
}

/// Normalizes, sorts canonically, and caps `accounts.signed_in_users` at `MAX_SIGNED_IN_USERS` (128, `IN-14`).
#[must_use]
pub fn cap_and_finalize_signed_in_users(
    mut users: Vec<SignedInUser>,
    partial_note: Option<String>,
) -> Observed<Vec<SignedInUser>> {
    users.retain_mut(|u| {
        u.username = sanitize_text(&u.username, 128);
        u.domain = sanitize_opt_text(u.domain.as_deref(), 128);
        u.sid = sanitize_opt_text(u.sid.as_deref(), 128);
        !u.username.is_empty()
    });

    let mut inv = AccountsInventory {
        local_administrators: Observed::ok(Vec::new()),
        signed_in_users: Observed::ok(users),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    };
    inv.canonicalize();
    let mut sorted = inv.signed_in_users.value.unwrap_or_default();

    let total = sorted.len();
    let truncated = total > MAX_SIGNED_IN_USERS;
    if truncated {
        sorted.truncate(MAX_SIGNED_IN_USERS);
    }

    let mut notes = Vec::new();
    if let Some(note) = sanitize_opt_text(partial_note.as_deref(), 256) {
        notes.push(note);
    }
    if truncated {
        notes.push(format!("signed-in sessions capped at {MAX_SIGNED_IN_USERS} of {total} (IN-14)"));
    }

    if notes.is_empty() {
        Observed::ok(sorted)
    } else {
        Observed::partial(sorted, Some(sanitize_text(&notes.join("; "), 256)))
    }
}

/// Candidate last-signed-in user discovered from Windows LogonUI, active WTS sessions, or `ProfileList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastSignedInCandidate {
    /// Username (`1..=128` bytes).
    pub username: String,
    /// Domain or computer name (`<= 128` bytes).
    pub domain: Option<String>,
    /// Account SID (`<= 128` bytes).
    pub sid: Option<String>,
    /// Last logon timestamp in Unix milliseconds (`PR-15`), when known.
    pub last_logon_ms: Option<u64>,
}

/// Selects the deterministic [`LastSignedInRecord`] from primary LogonUI data, active sessions, or
/// `ProfileList` candidates.
///
/// Priority:
/// 1. Explicit `logon_ui` record (enriched with `last_logon_ms` from matching active sessions if absent).
/// 2. Most recently logged-on active/disconnected session in `signed_in_users`.
/// 3. Most recently loaded user profile in `profile_candidates`.
/// 4. `LastSignedInRecord { user: None }` (cleanly observed: no user has signed in).
#[must_use]
pub fn select_last_signed_in_user(
    logon_ui: Option<LastSignedInCandidate>,
    signed_in_users: &[SignedInUser],
    profile_candidates: &[LastSignedInCandidate],
) -> LastSignedInRecord {
    if let Some(mut primary) = logon_ui {
        primary.username = sanitize_text(&primary.username, 128);
        primary.domain = sanitize_opt_text(primary.domain.as_deref(), 128);
        primary.sid = sanitize_opt_text(primary.sid.as_deref(), 128);
        if !primary.username.is_empty() {
            let matching_session_ts = signed_in_users
                .iter()
                .filter(|s| {
                    if let (Some(a), Some(b)) = (&primary.sid, &s.sid) {
                        a.eq_ignore_ascii_case(b)
                    } else {
                        s.username.eq_ignore_ascii_case(&primary.username)
                            && match (&primary.domain, &s.domain) {
                                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                                (None, _) | (_, None) => true,
                            }
                    }
                })
                .filter_map(|s| s.logon_time_ms)
                .max();
            let last_logon_ms = match (primary.last_logon_ms, matching_session_ts) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            return LastSignedInRecord {
                user: Some(LastSignedInUser {
                    username: primary.username,
                    domain: primary.domain,
                    sid: primary.sid,
                    last_logon_ms,
                }),
            };
        }
    }

    if let Some(best_session) = signed_in_users.iter().max_by(|a, b| {
        (a.logon_time_ms.unwrap_or(0), a.sid.as_deref(), a.username.as_str(), a.domain.as_deref()).cmp(&(
            b.logon_time_ms.unwrap_or(0),
            b.sid.as_deref(),
            b.username.as_str(),
            b.domain.as_deref(),
        ))
    }) {
        let username = sanitize_text(&best_session.username, 128);
        if !username.is_empty() {
            return LastSignedInRecord {
                user: Some(LastSignedInUser {
                    username,
                    domain: sanitize_opt_text(best_session.domain.as_deref(), 128),
                    sid: sanitize_opt_text(best_session.sid.as_deref(), 128),
                    last_logon_ms: best_session.logon_time_ms,
                }),
            };
        }
    }

    let best_profile =
        profile_candidates.iter().filter(|c| !sanitize_text(&c.username, 128).is_empty()).max_by(|a, b| {
            (a.last_logon_ms.unwrap_or(0), a.sid.as_deref(), a.username.as_str(), a.domain.as_deref()).cmp(&(
                b.last_logon_ms.unwrap_or(0),
                b.sid.as_deref(),
                b.username.as_str(),
                b.domain.as_deref(),
            ))
        });

    if let Some(prof) = best_profile {
        return LastSignedInRecord {
            user: Some(LastSignedInUser {
                username: sanitize_text(&prof.username, 128),
                domain: sanitize_opt_text(prof.domain.as_deref(), 128),
                sid: sanitize_opt_text(prof.sid.as_deref(), 128),
                last_logon_ms: prof.last_logon_ms,
            }),
        };
    }

    LastSignedInRecord { user: None }
}

/// Validates and finalizes an `accounts` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation or canonical encoding fails.
pub fn finalize_accounts_section(accounts: AccountsInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Accounts(Box::new(accounts)))
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::inventory::ObservationStatus;

    use super::*;

    #[test]
    fn p1_6d_network_mac_guid_ip_dns_and_metered_helpers_normalize_and_filter_placeholders() {
        assert_eq!(format_mac_address(&[0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x0F]).as_deref(), Some("aa:bb:cc:01:02:0f"));
        assert_eq!(format_mac_address(&[0, 0, 0, 0, 0, 0]), None);
        assert_eq!(format_mac_address(&[1, 2, 3]), None);

        assert_eq!(
            normalize_adapter_guid_key("{AABBCCDD-1122-3344-5566-778899AABBCC}").as_deref(),
            Some("aabbccdd-1122-3344-5566-778899aabbcc")
        );
        assert_eq!(
            format_guid_key(0xaabb_ccdd, 0x1122, 0x3344, [0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc]),
            "aabbccdd-1122-3344-5566-778899aabbcc"
        );
        assert_eq!(normalize_adapter_guid_key("not a guid!"), None);

        // NLM connection cost flags.
        assert_eq!(classify_nlm_connection_cost(0), None);
        assert_eq!(classify_nlm_connection_cost(0x0001), Some(false)); // UNRESTRICTED
        assert_eq!(classify_nlm_connection_cost(0x0002), Some(true)); // FIXED
        assert_eq!(classify_nlm_connection_cost(0x0004), Some(true)); // VARIABLE
        assert_eq!(classify_nlm_connection_cost(0x0001 | 0x0004_0000), Some(true)); // ROAMING

        // IPv4 / IPv6 formatting and placeholder filtering.
        assert_eq!(format_ipv4_unicast([192, 168, 1, 10], 24).as_deref(), Some("192.168.1.10/24"));
        assert_eq!(format_ipv4_unicast([10, 0, 0, 5], 255).as_deref(), Some("10.0.0.5"));
        assert_eq!(format_ipv4_unicast([0, 0, 0, 0], 24), None);
        assert_eq!(format_ipv4_host([0, 0, 0, 0]), None);
        assert_eq!(format_ipv4_host([1, 1, 1, 1]).as_deref(), Some("1.1.1.1"));

        let fe80 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(format_ipv6_unicast(fe80, 64).as_deref(), Some("fe80::1/64"));
        assert_eq!(format_ipv6_unicast([0u8; 16], 64), None);
        assert_eq!(format_ipv6_gateway([0u8; 16]), None);
        assert_eq!(format_ipv6_gateway(fe80).as_deref(), Some("fe80::1"));

        // Microsoft's unconfigured IPv6 site-local DNS placeholders fec0:0:0:ffff::1..=3 must be skipped.
        for last in [1u8, 2, 3] {
            let stub = [0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, last];
            assert_eq!(format_ipv6_dns(stub), None);
        }
        let real_v6_dns = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];
        assert_eq!(format_ipv6_dns(real_v6_dns).as_deref(), Some("2606:4700:4700::1111"));
    }

    #[test]
    fn p1_6d_network_adapter_kind_and_status_classification_covers_physical_virtual_and_vpn() {
        assert_eq!(classify_adapter_kind(IF_TYPE_SOFTWARE_LOOPBACK, "Loopback", None), AdapterKind::Loopback);
        assert_eq!(classify_adapter_kind(IF_TYPE_IEEE80211, "Wi-Fi", Some("Intel Wi-Fi 6E")), AdapterKind::Wifi);
        assert_eq!(classify_adapter_kind(IF_TYPE_TUNNEL, "teredo", None), AdapterKind::Tunnel);
        assert_eq!(
            classify_adapter_kind(IF_TYPE_PROP_VIRTUAL, "Tailscale", Some("Wintun Userspace Tunnel")),
            AdapterKind::Tunnel
        );
        assert_eq!(
            classify_adapter_kind(
                IF_TYPE_ETHERNET_CSMACD,
                "vEthernet (Default Switch)",
                Some("Hyper-V Virtual Ethernet Adapter")
            ),
            AdapterKind::Virtual
        );
        assert_eq!(
            classify_adapter_kind(IF_TYPE_ETHERNET_CSMACD, "Ethernet", Some("Intel(R) I219-V")),
            AdapterKind::Ethernet
        );
        assert_eq!(classify_adapter_kind(999, "Custom", None), AdapterKind::Other);

        assert_eq!(classify_adapter_status(IF_OPER_STATUS_UP, None, None), AdapterStatus::Up);
        assert_eq!(classify_adapter_status(IF_OPER_STATUS_LOWER_LAYER_DOWN, None, None), AdapterStatus::Disconnected);
        assert_eq!(
            classify_adapter_status(
                IF_OPER_STATUS_DOWN,
                Some(NET_IF_ADMIN_STATUS_UP),
                Some(MEDIA_CONNECT_STATE_DISCONNECTED)
            ),
            AdapterStatus::Disconnected
        );
        assert_eq!(
            classify_adapter_status(
                IF_OPER_STATUS_DOWN,
                Some(NET_IF_ADMIN_STATUS_DOWN),
                Some(MEDIA_CONNECT_STATE_DISCONNECTED)
            ),
            AdapterStatus::Down
        );
        assert_eq!(classify_adapter_status(4, None, None), AdapterStatus::Unknown);
    }

    #[test]
    fn p1_6d_in_14_network_adapters_enforce_independent_caps_dedup_and_partial_status() {
        // 70 adapters + one adapter with > 32 IPv4 addresses and duplicate DNS servers.
        let mut adapters: Vec<NetworkAdapter> = (0..70u32)
            .map(|i| NetworkAdapter {
                name: format!("eth{i:02}"),
                description: Some(format!("Adapter {i}")),
                mac_address: Some(format!("00:11:22:33:44:{:02x}", i & 0xff)),
                kind: AdapterKind::Ethernet,
                status: AdapterStatus::Up,
                dhcp_enabled: Some(true),
                ipv4_addresses: vec![format!("10.0.0.{}/24", (i % 250) + 1)],
                ipv6_addresses: Vec::new(),
                gateways: vec!["10.0.0.1".to_owned(), "10.0.0.1".to_owned()],
                dns_servers: vec!["9.9.9.9".to_owned(), "1.1.1.1".to_owned(), "1.1.1.1".to_owned()],
                metered: Some(false),
            })
            .collect();
        adapters[0].ipv4_addresses = (1..=40u32).map(|n| format!("192.168.1.{n}/24")).collect();
        adapters[0].mac_address = Some("INVALID-MAC".to_owned());

        let capped = cap_and_finalize_adapters(adapters, None);
        assert_eq!(capped.status, ObservationStatus::Partial);
        let list = capped.value.as_ref().expect("partial adapters list");
        assert_eq!(list.len(), MAX_ADAPTERS);
        assert_eq!(list[0].name, "eth00");
        assert_eq!(list[0].mac_address, None, "invalid MAC must be dropped");
        assert_eq!(list[0].ipv4_addresses.len(), MAX_IP_ADDRESSES);
        assert_eq!(list[0].gateways, vec!["10.0.0.1"]);
        assert_eq!(list[0].dns_servers, vec!["1.1.1.1", "9.9.9.9"]);

        let finalized =
            finalize_network_section(NetworkInventory { adapters: capped }).expect("network finalizes cleanly");
        assert_eq!(finalized.chunk_count, 1);
    }

    #[test]
    fn p1_6d_accounts_filetime_sid_and_principal_classification_cover_local_ad_entra_and_well_known() {
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH_TICKS), Some(0));
        assert_eq!(
            filetime_to_unix_ms(FILETIME_UNIX_EPOCH_TICKS + 1_700_000_000_000 * 10_000),
            Some(1_700_000_000_000)
        );
        assert_eq!(filetime_i64_to_unix_ms(-5), None);
        assert_eq!(filetime_parts_to_unix_ms(0, 0), None);
        let ft = FILETIME_UNIX_EPOCH_TICKS + 1_700_000_000_000 * 10_000;
        assert_eq!(filetime_parts_to_unix_ms((ft >> 32) as u32, (ft & 0xffff_ffff) as u32), Some(1_700_000_000_000));
        assert_eq!(unix_secs_u32_to_ms(0), None);
        assert_eq!(unix_secs_u32_to_ms(1_700_000_000), Some(1_700_000_000_000));

        assert_eq!(
            split_domain_account(r".\Alice", Some("WORKSTATION01")),
            Some((Some("WORKSTATION01".to_owned()), "Alice".to_owned()))
        );
        assert_eq!(
            split_domain_account(r"CONTOSO\jdoe", Some("WORKSTATION01")),
            Some((Some("CONTOSO".to_owned()), "jdoe".to_owned()))
        );
        assert_eq!(
            split_domain_account("alice@contoso.example", None),
            Some((Some("contoso.example".to_owned()), "alice".to_owned()))
        );

        let local_dom = "S-1-5-21-100-200-300";
        assert_eq!(extract_domain_sid_prefix("S-1-5-21-100-200-300-500"), Some(local_dom));
        assert!(is_user_profile_sid("S-1-5-21-100-200-300-1001"));
        assert!(is_user_profile_sid("S-1-12-1-111-222-333-444"));
        assert!(!is_user_profile_sid("S-1-5-21-100-200-300-1001_Classes"));
        assert!(!is_user_profile_sid("S-1-5-21-100-200-300-1001.bak"));
        assert!(!is_user_profile_sid("S-1-12-1-111-222-333-444_Classes"));
        assert!(!is_user_profile_sid(".DEFAULT"));
        assert!(!is_user_profile_sid("S-1-5-18"));
        assert!(!is_user_profile_sid("S-1-5-19"));

        // Local SAM Administrator
        assert_eq!(
            classify_local_admin_principal(
                Some("S-1-5-21-100-200-300-500"),
                Some(r"PC01\Administrator"),
                SID_TYPE_USER,
                Some("PC01"),
                Some(local_dom),
            ),
            (PrincipalType::LocalUser, AccountSource::LocalSam)
        );
        // Active Directory Domain Admins group
        assert_eq!(
            classify_local_admin_principal(
                Some("S-1-5-21-999-888-777-512"),
                Some(r"CONTOSO\Domain Admins"),
                SID_TYPE_GROUP,
                Some("PC01"),
                Some(local_dom),
            ),
            (PrincipalType::Group, AccountSource::ActiveDirectory)
        );
        // Active Directory domain user
        assert_eq!(
            classify_local_admin_principal(
                Some("S-1-5-21-999-888-777-1105"),
                Some(r"CONTOSO\admin.bob"),
                SID_TYPE_USER,
                Some("PC01"),
                Some(local_dom),
            ),
            (PrincipalType::DomainUser, AccountSource::ActiveDirectory)
        );
        // Microsoft Entra ID user
        assert_eq!(
            classify_local_admin_principal(
                Some("S-1-12-1-111-222-333-444"),
                Some(r"AzureAD\AliceSmith"),
                SID_TYPE_USER,
                Some("PC01"),
                Some(local_dom),
            ),
            (PrincipalType::EntraUser, AccountSource::EntraId)
        );
        // Well-known principal
        assert_eq!(
            classify_local_admin_principal(
                Some("S-1-5-18"),
                Some(r"NT AUTHORITY\SYSTEM"),
                SID_TYPE_WELL_KNOWN_GROUP,
                Some("PC01"),
                Some(local_dom),
            ),
            (PrincipalType::WellKnown, AccountSource::Unknown)
        );
    }

    #[test]
    fn p1_6d_accounts_sessions_last_signed_in_and_independent_section_hashing() {
        assert_eq!(classify_session_kind(Some(WTS_PROTOCOL_TYPE_CONSOLE), Some("Console")), SessionKind::Console);
        assert_eq!(classify_session_kind(Some(WTS_PROTOCOL_TYPE_RDP), Some("RDP-Tcp#1")), SessionKind::Rdp);
        assert_eq!(classify_session_kind(Some(WTS_PROTOCOL_TYPE_CONSOLE), Some("RDP-Tcp#2")), SessionKind::Rdp);
        assert_eq!(classify_session_kind(Some(WTS_PROTOCOL_TYPE_ICA), None), SessionKind::Other);

        assert_eq!(classify_session_state(WTS_ACTIVE, Some(WTS_SESSIONSTATE_UNLOCK)), SessionState::Active);
        assert_eq!(classify_session_state(WTS_ACTIVE, Some(WTS_SESSIONSTATE_LOCK)), SessionState::Locked);
        assert_eq!(classify_session_state(WTS_DISCONNECTED, Some(WTS_SESSIONSTATE_LOCK)), SessionState::Disconnected);
        assert_eq!(classify_session_state(6, None), SessionState::Unknown);

        // Exceeding MAX_LOCAL_ADMINS (256) and MAX_SIGNED_IN_USERS (128) caps cleanly with Partial status.
        let many_admins: Vec<LocalAdmin> = (0..270u32)
            .map(|i| LocalAdmin {
                name: format!(r"PC01\admin{i:03}"),
                sid: Some(format!("S-1-5-21-100-200-300-{}", 1000 + i)),
                principal_type: PrincipalType::LocalUser,
                enabled: Some(true),
                source: AccountSource::LocalSam,
            })
            .collect();
        let capped_admins = cap_and_finalize_local_admins(many_admins, None);
        assert_eq!(capped_admins.status, ObservationStatus::Partial);
        assert_eq!(capped_admins.value.as_ref().expect("admins").len(), MAX_LOCAL_ADMINS);

        let many_sessions: Vec<SignedInUser> = (0..140u32)
            .map(|i| SignedInUser {
                username: format!("user{i:03}"),
                domain: Some("PC01".to_owned()),
                sid: Some(format!("S-1-5-21-100-200-300-{}", 2000 + i)),
                session_kind: SessionKind::Rdp,
                session_state: SessionState::Active,
                logon_time_ms: Some(1_700_000_000_000 + u64::from(i)),
            })
            .collect();
        let capped_sessions = cap_and_finalize_signed_in_users(many_sessions, None);
        assert_eq!(capped_sessions.status, ObservationStatus::Partial);
        assert_eq!(capped_sessions.value.as_ref().expect("sessions").len(), MAX_SIGNED_IN_USERS);

        // Last signed-in user: clean `None`, primary LogonUI enrichment from session, and fallback to ProfileList.
        assert_eq!(select_last_signed_in_user(None, &[], &[]), LastSignedInRecord { user: None });
        let session = SignedInUser {
            username: "alice".to_owned(),
            domain: Some("PC01".to_owned()),
            sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
            session_kind: SessionKind::Console,
            session_state: SessionState::Locked,
            logon_time_ms: Some(1_750_000_000_000),
        };
        let enriched = select_last_signed_in_user(
            Some(LastSignedInCandidate {
                username: "alice".to_owned(),
                domain: Some("PC01".to_owned()),
                sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
                last_logon_ms: None,
            }),
            std::slice::from_ref(&session),
            &[],
        );
        assert_eq!(enriched.user.as_ref().and_then(|u| u.last_logon_ms), Some(1_750_000_000_000));

        // Independent section finalization, explicit unavailable/access_denied handling, and distinct domain hashes.
        let net =
            NetworkInventory { adapters: Observed::access_denied(Some("adapter query access denied".to_owned())) };
        let acc = AccountsInventory {
            local_administrators: capped_admins,
            signed_in_users: Observed::unavailable(Some("TermService stopped".to_owned())),
            last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
        };
        let f_net_1 = finalize_network_section(net.clone()).expect("finalize network");
        let f_net_2 = finalize_network_section(net).expect("finalize network repeat");
        let f_acc_1 = finalize_accounts_section(acc.clone()).expect("finalize accounts");
        let f_acc_2 = finalize_accounts_section(acc).expect("finalize accounts repeat");

        assert_eq!(f_net_1.section_sha256, f_net_2.section_sha256);
        assert_eq!(f_acc_1.section_sha256, f_acc_2.section_sha256);
        assert_ne!(f_net_1.section_sha256, f_acc_1.section_sha256);

        // Nullable exception IN-5: `last_signed_in_user.value.user` serializes explicitly as `null`.
        let acc_json = String::from_utf8_lossy(&f_acc_1.canonical_bytes);
        assert!(acc_json.contains(r#""last_signed_in_user":{"status":"ok","value":{"user":null}}"#));
    }
}
