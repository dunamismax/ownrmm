//! Pure cross-platform Windows Event Log XPath query builder, `FILETIME` conversion, and Win32 error
//! classification helpers (`PR-178`, `AL-2`, `AL-12`).
//!
//! Kept portable under `crates/ownrmm-agent/src/os/` (zero `unsafe`) so every XPath
//! escaping edge case, `Level = 0` exclusion, and error mapping is tested on Linux, macOS, and Windows.

#![cfg_attr(not(windows), allow(dead_code))]

use ownrmm_proto::event_log::EventLogWatchSpec;
use ownrmm_proto::inventory::ObservationStatus;

/// Difference between the Windows `FILETIME` epoch (1601-01-01) and the Unix epoch (1970-01-01) in 100 ns ticks.
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Extra safety margin added to `timediff(@SystemTime)` in Windows `EvtQuery` XPath (`PR-178`: 60 s) so
/// clock-read jitter between the query call and `local_wall_now_ms` never drops records right on the exact
/// inclusive lower boundary; exact `[local_wall_now_ms - window_ms, local_wall_now_ms]` filtering runs in Rust.
pub const XPATH_TIMEDIFF_PADDING_MS: u64 = 60_000;

/// Win32 `ERROR_FILE_NOT_FOUND` (2).
pub const WIN32_ERROR_FILE_NOT_FOUND: u32 = 2;
/// Win32 `ERROR_ACCESS_DENIED` (5).
pub const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
/// Win32 `ERROR_SERVICE_NOT_ACTIVE` (1062).
pub const WIN32_ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
/// Win32 `RPC_S_SERVER_UNAVAILABLE` (1722).
pub const WIN32_RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
/// Win32 `ERROR_EVT_CHANNEL_NOT_FOUND` (15007).
pub const WIN32_ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
/// Win32 `ERROR_EVT_INVALID_CHANNEL_PATH` (15000).
pub const WIN32_ERROR_EVT_INVALID_CHANNEL_PATH: u32 = 15000;

/// Converts a raw Windows `FILETIME` (`u64` 100-ns ticks since 1601-01-01 UTC) into Unix milliseconds.
///
/// Returns `None` for timestamps prior to 1970-01-01 UTC.
#[must_use]
pub const fn filetime_to_unix_ms(filetime_ticks: u64) -> Option<u64> {
    match filetime_ticks.checked_sub(FILETIME_UNIX_EPOCH_TICKS) {
        Some(unix_ticks) => Some(unix_ticks / 10_000),
        None => None,
    }
}

/// Maps a Win32 error code from `EvtQuery` / `EvtNext` into a typed [`ObservationStatus`] (`PR-178`).
#[must_use]
pub const fn map_evt_win32_error(code: u32) -> ObservationStatus {
    match code {
        WIN32_ERROR_ACCESS_DENIED => ObservationStatus::AccessDenied,
        WIN32_ERROR_EVT_CHANNEL_NOT_FOUND | WIN32_ERROR_EVT_INVALID_CHANNEL_PATH | WIN32_ERROR_FILE_NOT_FOUND => {
            ObservationStatus::NotApplicable
        }
        WIN32_ERROR_SERVICE_NOT_ACTIVE | WIN32_RPC_S_SERVER_UNAVAILABLE => ObservationStatus::Unavailable,
        _ => ObservationStatus::Unavailable,
    }
}

/// Escapes an XML/XPath single-quoted attribute literal so untrusted provider strings cannot inject XPath syntax.
#[must_use]
pub fn escape_xpath_single_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            other if !other.is_control() => out.push(other),
            _ => {}
        }
    }
    out
}

/// Builds a bounded Windows Event Log XPath 1.0 filter for `EvtQuery` (`PR-178`).
///
/// Pushes exact `Level` sets (never using `Level<=N` for `Critical`/`Error`/`Warning` so `Level=0`
/// `LogAlways` cannot false-match), `EventID` predicates, optional `Provider/@Name` predicates, and a
/// `+60 s` padded `TimeCreated[timediff(@SystemTime) <= ...]` filter into the Event Log service.
#[must_use]
pub fn build_event_log_xpath(spec: &EventLogWatchSpec) -> String {
    let mut clauses: Vec<String> = Vec::with_capacity(4);

    clauses.push(spec.min_level.xpath_predicate().to_owned());

    if !spec.event_ids.is_empty() {
        if spec.event_ids.len() == 1 {
            clauses.push(format!("EventID={}", spec.event_ids[0]));
        } else {
            let joined = spec.event_ids.iter().map(|id| format!("EventID={id}")).collect::<Vec<_>>().join(" or ");
            clauses.push(format!("({joined})"));
        }
    }

    if !spec.providers.is_empty() {
        let escaped: Vec<String> =
            spec.providers.iter().map(|p| format!("@Name='{}'", escape_xpath_single_quoted(p.trim()))).collect();
        clauses.push(format!("Provider[{}]", escaped.join(" or ")));
    }

    let padded_window = spec.match_window_ms.saturating_add(XPATH_TIMEDIFF_PADDING_MS);
    clauses.push(format!("TimeCreated[timediff(@SystemTime) <= {padded_window}]"));

    format!("*[System[{}]]", clauses.join(" and "))
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::alert::AlertSeverity;
    use ownrmm_proto::event_log::{DEFAULT_EVENT_LOG_WATCH_SPECS, EventLogMinLevel};

    use super::*;

    #[test]
    fn pr_178_xpath_builder_avoids_level_zero_escapes_providers_and_pads_timediff() {
        let disk = DEFAULT_EVENT_LOG_WATCH_SPECS[0].to_owned_spec();
        let xpath = build_event_log_xpath(&disk);
        assert_eq!(
            xpath,
            "*[System[(Level=1 or Level=2) and (EventID=7 or EventID=55) and Provider[@Name='disk' or @Name='Ntfs' or @Name='Microsoft-Windows-Ntfs'] and TimeCreated[timediff(@SystemTime) <= 960000]]]"
        );

        let custom = EventLogWatchSpec {
            rule_key: "sec_audit".to_owned(),
            channel: "Security".to_owned(),
            event_ids: vec![1102],
            providers: vec!["O'Brien & <Co>".to_owned()],
            min_level: EventLogMinLevel::Information,
            match_window_ms: 60_000,
            quiet_recovery_ms: 60_000,
            min_matches: 1,
            severity: AlertSeverity::High,
        };
        let custom_xpath = build_event_log_xpath(&custom);
        assert!(custom_xpath.contains("Level=0"));
        assert!(custom_xpath.contains("EventID=1102"));
        assert!(custom_xpath.contains("@Name='O&apos;Brien &amp; &lt;Co&gt;'"));
        assert!(custom_xpath.contains("timediff(@SystemTime) <= 120000"));
    }

    #[test]
    fn pr_178_filetime_and_win32_error_mappings() {
        assert_eq!(filetime_to_unix_ms(0), None);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH_TICKS - 1), None);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH_TICKS), Some(0));
        assert_eq!(
            filetime_to_unix_ms(FILETIME_UNIX_EPOCH_TICKS + 1_760_000_000_000 * 10_000),
            Some(1_760_000_000_000)
        );

        assert_eq!(map_evt_win32_error(WIN32_ERROR_ACCESS_DENIED), ObservationStatus::AccessDenied);
        assert_eq!(map_evt_win32_error(WIN32_ERROR_EVT_CHANNEL_NOT_FOUND), ObservationStatus::NotApplicable);
        assert_eq!(map_evt_win32_error(WIN32_ERROR_EVT_INVALID_CHANNEL_PATH), ObservationStatus::NotApplicable);
        assert_eq!(map_evt_win32_error(WIN32_ERROR_SERVICE_NOT_ACTIVE), ObservationStatus::Unavailable);
        assert_eq!(map_evt_win32_error(WIN32_RPC_S_SERVER_UNAVAILABLE), ObservationStatus::Unavailable);
    }
}
