//! Bounded outbound alert delivery worker, rate limiter, versioned webhook payload builder/signer,
//! and synchronous test-send entry point (`P2.6d`; `docs/spec/alerting.md`, `AL-22` to `AL-30`;
//! `docs/spec/multi-tenancy.md`, `MT-23`, `MT-95`, `MT-135` to `MT-137`; `TM-34`, `TM-38`, `TM-56`).
//!
//! Runs in `ServerMode::Active` only (never started in `ServerMode::Candidate`, `TM-56`).
//! Separates database transactions from outbound network I/O completely (`MT-23`):
//! - Stage 1 (`app.x_due_alert_delivery`): sequential fan-out into `app.alert_deliveries` enforcing
//!   `delivery_queue_per_tenant` with visible `queue_overflow` permanent failures.
//! - Stage 2 (`app.x_due_alert_delivery_attempts`): bounded in-memory queue (`delivery_in_flight_queue_max`)
//!   with deduplicated in-flight IDs and fair per-tenant concurrency (`2` of `8` global slots) loading
//!   read-only snapshots and dropping the DB connection before any rate check or network I/O.
//! - Stage 3: guarded `MT-136.3` outcome commit updating `app.alert_deliveries`, `app.alert_routes`, and
//!   `app.alerts.delivery_permanent_failures` with zero double-counting on expired-lease duplicates.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use ownrmm_db::credentials::{Sealed, SealedPlace, SealingKeys};
use ownrmm_db::cross_tenant::{self, Claimed};
use ownrmm_db::{
    AlertDeliverySnapshot, AlertDeliveryTransition, AlertRouteTestTarget, CommitAlertDeliveryInput,
    CommitAlertDeliveryOutcome, Hold, TenantScope,
};
use ownrmm_proto::alert::{AlertChannel, AlertEventKind, AlertSeverity, AlertState, delivery_backoff_ms};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};
use sha2::Sha256;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

use crate::discord::{DiscordPrepareError, prepare_real_discord_request, prepare_test_discord_request};
use crate::entropy::Clock;
use crate::log::Value as Logged;
use crate::ntfy::{NtfyPrepareError, prepare_real_ntfy_request, prepare_test_ntfy_request};
#[cfg(test)]
use crate::outbound::OutboundErrorKind;
use crate::outbound::{OutboundClient, OutboundError, OutboundHeader, OutboundHttpRequest, OutboundMethod};
use crate::pushover::{
    PushoverPrepareError, prepare_real_pushover_request, prepare_test_pushover_request, verify_pushover_response,
};
use crate::ratelimit::Rule;
use crate::slack::{SlackPrepareError, prepare_real_slack_request, prepare_test_slack_request};
use crate::smtp::{
    PreparedSmtpMessage, SmtpPrepareError, prepare_real_smtp_message, prepare_test_smtp_message, send_smtp_message,
};
use crate::state::{AppState, Shared};

/// Default periodic sweep cadence for Stage 1 and Stage 2 delivery passes (`AL-29.2`).
pub const DEFAULT_DELIVERY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Default `app.x_due_alert_delivery` batch limit (`AL-29.2`).
pub const DEFAULT_DELIVERY_FANOUT_BATCH_LIMIT: u32 = 100;

/// Default max Stage 1 batches per pass before yielding (`AL-29.2`).
pub const DEFAULT_DELIVERY_FANOUT_MAX_BATCHES_PER_PASS: usize = 25;

/// Default durable pending/retrying delivery queue cap per tenant (`AL-29.2`).
pub const DEFAULT_DELIVERY_QUEUE_PER_TENANT: usize = 1_000;

/// Default `app.x_due_alert_delivery_attempts` claim limit (`AL-29.2`).
pub const DEFAULT_DELIVERY_DISPATCH_BATCH_LIMIT: u32 = 64;

/// Default bounded in-memory dispatch queue size (`AL-29.2`).
pub const DEFAULT_DELIVERY_IN_FLIGHT_QUEUE_MAX: usize = 256;

/// Default maximum global concurrent outbound sends (`AL-29.2`).
pub const DEFAULT_DELIVERY_MAX_CONCURRENCY: usize = 8;

/// Default maximum concurrent outbound sends per tenant (`AL-29.2`).
pub const DEFAULT_DELIVERY_MAX_CONCURRENCY_PER_TENANT: usize = 2;

/// Default global outbound send rate (`60` sends per `60 s`, `AL-29.3`).
pub const DEFAULT_DELIVERY_GLOBAL_RATE: Rule = Rule { limit: 60, window_ms: 60_000 };

/// Default per-tenant outbound send rate (`20` sends per `60 s`, `AL-29.3`).
pub const DEFAULT_DELIVERY_TENANT_RATE: Rule = Rule { limit: 20, window_ms: 60_000 };

/// Default maximum rate-limit deferrals before transitioning to `rate_limit_exhausted` (`AL-29.3`).
pub const DEFAULT_DELIVERY_MAX_RATE_DEFERRALS: u32 = 20;

/// Default maximum total attempts per delivery (`1` initial + `4` retries, `AL-29.4`).
pub const DEFAULT_DELIVERY_MAX_ATTEMPTS: u32 = 5;

/// Default initial retry backoff (`10 s`, `AL-29.4`).
pub const DEFAULT_DELIVERY_RETRY_BASE_BACKOFF: Duration = Duration::from_secs(10);

/// Default maximum retry backoff cap (`300 s`, `AL-29.4`).
pub const DEFAULT_DELIVERY_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Default per-tenant synchronous test-send rate (`10` per `60 s`, `AL-29.6`).
pub const DEFAULT_OUTBOUND_TEST_SEND_RATE: Rule = Rule { limit: 10, window_ms: 60_000 };

/// Default maximum global concurrent synchronous test-sends (`4`, `AL-29.6`).
pub const DEFAULT_OUTBOUND_TEST_SEND_CONCURRENCY: usize = 4;

/// Closed error codes emitted by delivery orchestration outside [`OutboundErrorKind`] (`AL-28`, `AL-29.4`).
const CODE_INVALID_ROUTE_CONFIG: &str = "invalid_route_config";
const SUMMARY_INVALID_ROUTE_CONFIG: &str = "alert route configuration is invalid";
const CODE_ROUTE_SECRET_UNREADABLE: &str = "route_secret_unreadable";
const SUMMARY_ROUTE_SECRET_UNREADABLE: &str = "alert route secret could not be decrypted";
const CODE_RATE_LIMIT_EXHAUSTED: &str = "rate_limit_exhausted";
const SUMMARY_RATE_LIMIT_EXHAUSTED: &str = "outbound delivery rate limit deferral budget exhausted";
const CODE_TEST_SEND_RATE_LIMITED: &str = "rate_limited";
const SUMMARY_TEST_SEND_RATE_LIMITED: &str = "outbound test-send rate limit exceeded";
const CODE_TEST_SEND_BUSY: &str = "test_send_busy";
const SUMMARY_TEST_SEND_BUSY: &str = "outbound test-send concurrency limit reached";

/// Zeroizing buffer holding a decrypted route secret in memory (`TM-34`, `AL-30.1`, `AL-37.2`, `AL-38.2`).
pub(crate) struct ZeroizingSecret(Vec<u8>);

impl ZeroizingSecret {
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Moves the secret buffer directly into a UTF-8 `String` without cloning (zeroizing on UTF-8 error).
    pub(crate) fn into_string(mut self) -> Result<String, ()> {
        let bytes = std::mem::take(&mut self.0);
        match String::from_utf8(bytes) {
            Ok(s) => Ok(s),
            Err(err) => {
                let mut bad = err.into_bytes();
                bad.fill(0);
                Err(())
            }
        }
    }
}

/// Recursively wipes both keys and string values inside a rejected [`JsonValue`] tree (`TM-34`, `AL-37.2`, `AL-38.2`).
pub(crate) fn wipe_json_strings(val: &mut JsonValue) {
    match val {
        JsonValue::Str(s) => {
            let mut bytes = std::mem::take(s).into_bytes();
            bytes.fill(0);
        }
        JsonValue::Array(items) => {
            for item in items {
                wipe_json_strings(item);
            }
        }
        JsonValue::Object(map) => {
            let entries = std::mem::take(map);
            for (k, mut v) in entries {
                let mut kb = k.into_bytes();
                kb.fill(0);
                wipe_json_strings(&mut v);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => {}
    }
}

/// Decrypts `alert_routes.secret_sealed` expecting a single-key JSON object `{ "<key>": "<non-empty>" }`
/// into a [`ZeroizingSecret`] (`AL-31.2`, `AL-31.3`, `AL-31.4`, `AL-37.2`, `AL-38.2`, `AL-39.2`, `TM-34`).
///
/// Fails closed (`Err(())` -> `route_secret_unreadable`) when decryption fails, JSON is invalid, object length
/// is not `1`, or `key` is missing/empty/non-string. Moves the extracted string directly into
/// [`ZeroizingSecret`] and wipes all intermediate plaintext buffers and rejected keys/values unconditionally.
pub(crate) fn open_sealed_json_string(
    sealing_keys: &SealingKeys,
    route_id: &Id,
    sealed: &Sealed,
    key: &str,
) -> Result<ZeroizingSecret, ()> {
    let mut plaintext = sealing_keys.open(SealedPlace::AlertRouteSecret, route_id, sealed).map_err(|_| ())?;
    let parsed = json::parse(&plaintext, 8 * 1024);
    plaintext.fill(0);
    plaintext.clear();
    let mut parsed = parsed.map_err(|_| ())?;
    let JsonValue::Object(ref mut map) = parsed else {
        wipe_json_strings(&mut parsed);
        return Err(());
    };
    if map.len() != 1 {
        wipe_json_strings(&mut parsed);
        return Err(());
    }
    match map.remove(key) {
        Some(JsonValue::Str(val)) if !val.is_empty() => Ok(ZeroizingSecret::from_bytes(val.into_bytes())),
        Some(mut other) => {
            wipe_json_strings(&mut other);
            Err(())
        }
        None => {
            wipe_json_strings(&mut parsed);
            Err(())
        }
    }
}

/// Decrypts `alert_routes.secret_sealed` expecting a strict two-key JSON object
/// `{ "<key1>": "<non-empty>", "<key2>": "<non-empty>" }` into two [`ZeroizingSecret`]s (`AL-31.5`, `AL-40.2`,
/// `TM-34`).
///
/// Fails closed (`Err(())` -> `route_secret_unreadable`) when decryption fails, JSON is invalid, object length
/// is not `2`, or either key is missing/empty/non-string. Wraps the first extracted secret in
/// [`ZeroizingSecret`] immediately before reading the second and unconditionally wipes any rejected value and
/// remaining `parsed` tree on every error path.
pub(crate) fn open_sealed_json_pair(
    sealing_keys: &SealingKeys,
    route_id: &Id,
    sealed: &Sealed,
    key1: &str,
    key2: &str,
) -> Result<(ZeroizingSecret, ZeroizingSecret), ()> {
    let mut plaintext = sealing_keys.open(SealedPlace::AlertRouteSecret, route_id, sealed).map_err(|_| ())?;
    let parsed = json::parse(&plaintext, 8 * 1024);
    plaintext.fill(0);
    plaintext.clear();
    let mut parsed = parsed.map_err(|_| ())?;
    let JsonValue::Object(ref mut map) = parsed else {
        wipe_json_strings(&mut parsed);
        return Err(());
    };
    if map.len() != 2 {
        wipe_json_strings(&mut parsed);
        return Err(());
    }
    let first = match map.remove(key1) {
        Some(JsonValue::Str(val)) if !val.is_empty() => ZeroizingSecret::from_bytes(val.into_bytes()),
        Some(mut other) => {
            wipe_json_strings(&mut other);
            wipe_json_strings(&mut parsed);
            return Err(());
        }
        None => {
            wipe_json_strings(&mut parsed);
            return Err(());
        }
    };
    let second = match map.remove(key2) {
        Some(JsonValue::Str(val)) if !val.is_empty() => ZeroizingSecret::from_bytes(val.into_bytes()),
        Some(mut other) => {
            wipe_json_strings(&mut other);
            wipe_json_strings(&mut parsed);
            return Err(());
        }
        None => {
            wipe_json_strings(&mut parsed);
            return Err(());
        }
    };
    Ok((first, second))
}

/// Decrypts mandatory `alert_routes.secret_sealed` (`{"webhook_url":"..."}`) into a [`ZeroizingSecret`]
/// (`AL-31.2`, `AL-31.3`, `AL-37.2`, `AL-38.2`, `TM-34`).
pub(crate) fn open_sealed_webhook_url(
    sealing_keys: &SealingKeys,
    route_id: &Id,
    sealed: &Sealed,
) -> Result<ZeroizingSecret, ()> {
    open_sealed_json_string(sealing_keys, route_id, sealed, "webhook_url")
}

/// Maximum millisecond timestamp encodable as 4-digit-year RFC 3339 (`9999-12-31T23:59:59.999Z`, `AL-37.4`, `AL-38.4`).
pub(crate) const MAX_RFC3339_MS: u64 = 253_402_300_799_999;

/// Shared bounded detail summary rendering constants (`AL-37.4`, `AL-38.4`).
pub(crate) const DETAIL_DESC_MAX_UNITS: usize = 1_500;
pub(crate) const DETAIL_DESC_MAX_BYTES: usize = 4_500;
const DETAIL_MAX_ENTRIES: usize = 24;
const DETAIL_KEY_MAX_UNITS: usize = 64;
const DETAIL_KEY_MAX_BYTES: usize = 192;
const DETAIL_VAL_MAX_UNITS: usize = 256;
const DETAIL_VAL_MAX_BYTES: usize = 768;
const DETAIL_MAX_DEPTH: usize = 4;
const DETAIL_MAX_NESTED_ITEMS: usize = 8;
const DETAIL_RAW_CAP_BYTES: usize = 1_024;

/// Returns `true` if `ch` is a Unicode bidirectional/directionality formatting control character (`AL-37.3`, `AL-38.3`).
#[must_use]
pub(crate) const fn is_unicode_bidi_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Stage 1 untrusted single-line sanitizer shared across chat channel adapters (`AL-2`, `AL-37.3`, `AL-38.3`).
///
/// Normalizes `\r\n`, `\r`, `\n`, `\t`, `U+0085`, `U+2028`, and `U+2029` to single ASCII spaces `' '`,
/// strips all remaining `char::is_control()` and Unicode bidi characters, and leaves callers to trim/escape.
#[must_use]
pub(crate) fn normalize_untrusted_single_line(input: &str, reserve_cap: usize) -> String {
    let mut stage1 = String::with_capacity(input.len().min(reserve_cap));
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            stage1.push(' ');
        } else if matches!(ch, '\n' | '\t' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
            stage1.push(' ');
        } else if ch.is_control() || is_unicode_bidi_char(ch) {
            continue;
        } else {
            stage1.push(ch);
        }
    }
    stage1
}

/// Checks whether `rest` starts with ASCII case-insensitive `"www."`.
#[must_use]
pub(crate) fn starts_with_www_dot(rest: &str) -> bool {
    rest.len() >= 4 && rest.as_bytes()[..4].eq_ignore_ascii_case(b"www.")
}

/// Two-stage defense-in-depth plain-text sanitizer shared by plain-text notification adapters (`AL-2`,
/// `AL-38.3`, `AL-39.3`, `TM-37`).
///
/// Omits HTML entities (`&amp;`/`&lt;`/`&gt;`, which plain-text surfaces display literally) while normalizing
/// line/tab separators, stripping control/bidi characters, and neutralizing `<` -> `<\u{200B}`, `@` -> `@\u{200B}`,
/// `://` -> `:\u{200B}//`, and ASCII case-insensitive `www.` -> `<orig_www>.\u{200B}` with atomic token-boundary
/// checkpoint truncation within `(max_units, max_bytes)`.
#[must_use]
pub(crate) fn sanitize_plain_text(input: &str, max_units: usize, max_bytes: usize) -> String {
    if max_units == 0 || max_bytes == 0 {
        return String::new();
    }

    let stage1 = normalize_untrusted_single_line(input, max_bytes);
    let cleaned = stage1.trim();
    if cleaned.is_empty() {
        return String::new();
    }

    let checkpoint_unit_limit = max_units.saturating_sub(3);
    let checkpoint_byte_limit = max_bytes.saturating_sub(3);
    let mut out = String::with_capacity(cleaned.len().min(max_bytes));
    let mut units: usize = 0;
    let mut bytes: usize = 0;
    let mut checkpoint_len: usize = 0;
    let mut www_buf = [0u8; 7];

    let mut idx: usize = 0;
    while idx < cleaned.len() {
        let rest = &cleaned[idx..];
        let (tok, advance): (&str, usize) = if rest.starts_with("://") {
            (":\u{200B}//", 3)
        } else if starts_with_www_dot(rest) {
            www_buf[..4].copy_from_slice(&rest.as_bytes()[..4]);
            www_buf[4..7].copy_from_slice("\u{200B}".as_bytes());
            let s = std::str::from_utf8(&www_buf).unwrap_or("www.\u{200B}");
            (s, 4)
        } else {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            let adv = ch.len_utf8();
            let escaped = match ch {
                '<' => "<\u{200B}",
                '@' => "@\u{200B}",
                _ => &rest[..adv],
            };
            (escaped, adv)
        };

        let tok_units = tok.encode_utf16().count();
        let tok_bytes = tok.len();
        if units.saturating_add(tok_units) > max_units || bytes.saturating_add(tok_bytes) > max_bytes {
            out.truncate(checkpoint_len);
            if max_units >= 3 && max_bytes >= 3 {
                out.push_str("...");
            }
            return out;
        }

        out.push_str(tok);
        units = units.saturating_add(tok_units);
        bytes = bytes.saturating_add(tok_bytes);
        if units <= checkpoint_unit_limit && bytes <= checkpoint_byte_limit {
            checkpoint_len = out.len();
        }
        idx += advance;
    }

    out
}

/// Returns `true` if `kind` is a safe ASCII monitor kind (`1..=64` bytes in `[a-z0-9_.-]`, `AL-37.4`, `AL-38.4`, `AL-39.3`).
#[must_use]
pub(crate) fn is_safe_alert_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 64
        && kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
}

/// Uppercase severity badge shared by notification headlines (`AL-37.4`, `AL-38.4`).
#[must_use]
pub(crate) const fn severity_upper(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "INFO",
        AlertSeverity::Warning => "WARNING",
        AlertSeverity::High => "HIGH",
        AlertSeverity::Critical => "CRITICAL",
    }
}

/// Uppercase state badge shared by notification headlines (`AL-37.4`, `AL-38.4`).
#[must_use]
pub(crate) const fn state_headline_label(state: AlertState, flapping: bool) -> &'static str {
    match (state, flapping) {
        (AlertState::Resolved, _) => "RESOLVED",
        (AlertState::Open, true) => "OPEN (FLAPPING)",
        (AlertState::Open, false) => "OPEN",
        (AlertState::Acknowledged, true) => "ACKNOWLEDGED (FLAPPING)",
        (AlertState::Acknowledged, false) => "ACKNOWLEDGED",
    }
}

/// Lowercase state field value suppressing `(flapping)` on resolved states (`AL-5`, `AL-37.4`, `AL-38.4`).
#[must_use]
pub(crate) fn state_field_value(state: AlertState, flapping: bool) -> String {
    if flapping && state != AlertState::Resolved {
        format!("{} (flapping)", state.as_str())
    } else {
        state.as_str().to_owned()
    }
}

/// Formats a Unix millisecond timestamp as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`) using pure integer
/// civil-calendar arithmetic (`AL-37.4`, `AL-38.4`, zero clock, clamped to `1970-01-01T00:00:00.000Z..=9999-12-31T23:59:59.999Z`).
#[must_use]
pub fn format_rfc3339_utc_ms(occurred_ms: u64) -> String {
    let clamped = occurred_ms.min(MAX_RFC3339_MS);
    let total_secs = clamped / 1_000;
    let millis = clamped % 1_000;
    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (exact integer arithmetic for days >= 0 since 1970-01-01).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + u64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Compactly formats a nested `detail` [`JsonValue`] into a bounded raw string before single-pass escaping.
fn append_compact_detail_raw(val: &JsonValue, depth: usize, buf: &mut String) {
    if buf.len() >= DETAIL_RAW_CAP_BYTES {
        return;
    }
    match val {
        JsonValue::Null => buf.push_str("null"),
        JsonValue::Bool(b) => buf.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(n) => {
            let _ = write!(buf, "{n}");
        }
        JsonValue::Str(s) => {
            for ch in s.chars() {
                if buf.len().saturating_add(ch.len_utf8()) > DETAIL_RAW_CAP_BYTES {
                    break;
                }
                buf.push(ch);
            }
        }
        JsonValue::Array(items) => {
            if items.is_empty() {
                buf.push_str("none");
                return;
            }
            if depth >= DETAIL_MAX_DEPTH {
                buf.push_str("...");
                return;
            }
            for (idx, item) in items.iter().take(DETAIL_MAX_NESTED_ITEMS).enumerate() {
                if idx > 0 {
                    buf.push_str(", ");
                }
                append_compact_detail_raw(item, depth + 1, buf);
                if buf.len() >= DETAIL_RAW_CAP_BYTES {
                    return;
                }
            }
            if items.len() > DETAIL_MAX_NESTED_ITEMS {
                let extra = items.len() - DETAIL_MAX_NESTED_ITEMS;
                let _ = write!(buf, ", +{extra} more");
            }
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                buf.push_str("none");
                return;
            }
            if depth >= DETAIL_MAX_DEPTH {
                buf.push_str("...");
                return;
            }
            for (idx, (k, v)) in map.iter().take(DETAIL_MAX_NESTED_ITEMS).enumerate() {
                if idx > 0 {
                    buf.push_str("; ");
                }
                append_compact_detail_raw(&JsonValue::Str(k.clone()), depth + 1, buf);
                buf.push('=');
                append_compact_detail_raw(v, depth + 1, buf);
                if buf.len() >= DETAIL_RAW_CAP_BYTES {
                    return;
                }
            }
            if map.len() > DETAIL_MAX_NESTED_ITEMS {
                let extra = map.len() - DETAIL_MAX_NESTED_ITEMS;
                let _ = write!(buf, "; +{extra} more");
            }
        }
    }
}

/// Renders sorted `detail` JSON into a bounded, channel-sanitized plain-text summary using explicit value and
/// total output caps (`AL-37.4`, `AL-38.4`, `AL-39.4`).
pub(crate) fn render_detail_summary_bounded<F>(
    detail: &BTreeMap<String, JsonValue>,
    escape_fn: F,
    val_max_bytes: usize,
    desc_max_units: usize,
    desc_max_bytes: usize,
) -> String
where
    F: Fn(&str, usize, usize) -> String,
{
    if detail.is_empty() {
        return "No additional details.".to_owned();
    }

    let mut lines: Vec<String> = Vec::with_capacity(detail.len().min(DETAIL_MAX_ENTRIES) + 1);
    for (k, v) in detail.iter().take(DETAIL_MAX_ENTRIES) {
        let ek = escape_fn(k, DETAIL_KEY_MAX_UNITS, DETAIL_KEY_MAX_BYTES);
        let key_display = if ek.is_empty() { "(key)" } else { ek.as_str() };
        let val_escaped = match v {
            JsonValue::Str(s) => escape_fn(s, DETAIL_VAL_MAX_UNITS, val_max_bytes),
            JsonValue::Null => "null".to_owned(),
            JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
            JsonValue::Int(n) => n.to_string(),
            JsonValue::Array(_) | JsonValue::Object(_) => {
                let mut raw = String::new();
                append_compact_detail_raw(v, 0, &mut raw);
                escape_fn(&raw, DETAIL_VAL_MAX_UNITS, val_max_bytes)
            }
        };
        let val_display = if val_escaped.is_empty() { "(empty)" } else { val_escaped.as_str() };
        lines.push(format!("{key_display}: {val_display}"));
    }
    let truncated_keys = detail.len() > DETAIL_MAX_ENTRIES;

    let mut out = String::new();
    let mut units: usize = 0;
    let mut bytes: usize = 0;
    let overflow_suffix = "\n...";
    let reserve_units = 4usize;
    let reserve_bytes = 4usize;
    let mut truncated = false;

    for (idx, line) in lines.iter().enumerate() {
        let sep_len = usize::from(idx > 0);
        let line_units = line.encode_utf16().count();
        let line_bytes = line.len();
        let more_after = truncated_keys || idx + 1 < lines.len();
        let limit_units = if more_after { desc_max_units.saturating_sub(reserve_units) } else { desc_max_units };
        let limit_bytes = if more_after { desc_max_bytes.saturating_sub(reserve_bytes) } else { desc_max_bytes };

        if units.saturating_add(sep_len).saturating_add(line_units) > limit_units
            || bytes.saturating_add(sep_len).saturating_add(line_bytes) > limit_bytes
        {
            truncated = true;
            break;
        }
        if idx > 0 {
            out.push('\n');
            units += 1;
            bytes += 1;
        }
        out.push_str(line);
        units += line_units;
        bytes += line_bytes;
    }

    if truncated || truncated_keys {
        if out.is_empty() {
            out.push_str("...");
        } else if units + reserve_units <= desc_max_units && bytes + reserve_bytes <= desc_max_bytes {
            out.push_str(overflow_suffix);
        }
    }

    if out.is_empty() { "No additional details.".to_owned() } else { out }
}

/// Renders sorted `detail` JSON into a bounded, channel-sanitized plain-text summary using default Discord/Slack
/// caps (`AL-37.4`, `AL-38.4`).
pub(crate) fn render_detail_summary_with<F>(detail: &BTreeMap<String, JsonValue>, escape_fn: F) -> String
where
    F: Fn(&str, usize, usize) -> String,
{
    render_detail_summary_bounded(detail, escape_fn, DETAIL_VAL_MAX_BYTES, DETAIL_DESC_MAX_UNITS, DETAIL_DESC_MAX_BYTES)
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted secret {} B>", self.0.len())
    }
}

/// Fixed-window monotonic counter used inside [`DeliveryRateLimiter`] (`AL-29.3`).
#[derive(Debug, Clone, Copy)]
struct WindowState {
    started_ms: u64,
    used: u32,
}

impl WindowState {
    fn new(now_ms: u64) -> Self {
        Self { started_ms: now_ms, used: 0 }
    }

    fn retry_after(&self, rule: Rule, now_ms: u64) -> Option<Duration> {
        let elapsed_ms = now_ms.saturating_sub(self.started_ms);
        if elapsed_ms >= rule.window_ms {
            return None;
        }
        if self.used >= rule.limit {
            let remaining_ms = rule.window_ms.saturating_sub(elapsed_ms).max(1_000);
            Some(Duration::from_millis(remaining_ms))
        } else {
            None
        }
    }

    fn consume(&mut self, rule: Rule, now_ms: u64) {
        if now_ms.saturating_sub(self.started_ms) >= rule.window_ms {
            self.started_ms = now_ms;
            self.used = 1;
        } else {
            self.used = self.used.saturating_add(1);
        }
    }
}

#[derive(Debug)]
struct AtomicRateTables {
    global: Option<WindowState>,
    tenants: HashMap<Id, WindowState>,
    overflow: Option<WindowState>,
}

/// Atomic global + per-tenant outbound send rate limiter (`AL-29.3`).
///
/// Both global and per-tenant windows are evaluated and incremented under one mutex: a send is admitted
/// iff both have room, so rejection by one limiter never burns a token in the other.
#[derive(Debug)]
pub struct DeliveryRateLimiter {
    global_rule: Rule,
    tenant_rule: Rule,
    max_tenants: usize,
    tables: Mutex<AtomicRateTables>,
}

impl DeliveryRateLimiter {
    /// Creates an atomic global + per-tenant outbound send limiter.
    #[must_use]
    pub fn new(global_rule: Rule, tenant_rule: Rule, max_tenants: usize) -> Self {
        Self {
            global_rule,
            tenant_rule,
            max_tenants: max_tenants.max(1),
            tables: Mutex::new(AtomicRateTables { global: None, tenants: HashMap::new(), overflow: None }),
        }
    }

    /// Atomically checks both global and per-tenant windows. Returns `Ok(())` when both admit (consuming one
    /// token in each), or `Err(retry_after)` (`>= 1 s`) without consuming either token.
    ///
    /// # Errors
    ///
    /// Retry delay `>= 1 s` when either the global or per-tenant send rate is exhausted.
    pub fn check_and_admit(&self, tenant_id: &Id, now_ms: u64) -> Result<(), Duration> {
        let mut tables = self.tables.lock().unwrap_or_else(PoisonError::into_inner);

        let global_wait = tables.global.and_then(|w| w.retry_after(self.global_rule, now_ms));

        // Evict expired tenant entries if full before checking overflow bucket.
        if !tables.tenants.contains_key(tenant_id) && tables.tenants.len() >= self.max_tenants {
            let window_ms = self.tenant_rule.window_ms;
            tables.tenants.retain(|_, state| now_ms.saturating_sub(state.started_ms) < window_ms);
        }

        let use_overflow = !tables.tenants.contains_key(tenant_id) && tables.tenants.len() >= self.max_tenants;
        let tenant_wait = if use_overflow {
            tables.overflow.and_then(|w| w.retry_after(self.tenant_rule, now_ms))
        } else {
            tables.tenants.get(tenant_id).and_then(|w| w.retry_after(self.tenant_rule, now_ms))
        };

        if global_wait.is_some() || tenant_wait.is_some() {
            let wait = match (global_wait, tenant_wait) {
                (Some(a), Some(b)) => a.max(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => Duration::from_secs(1),
            };
            return Err(wait.max(Duration::from_secs(1)));
        }

        // Both have room — consume atomically!
        match &mut tables.global {
            Some(w) => w.consume(self.global_rule, now_ms),
            None => {
                let mut w = WindowState::new(now_ms);
                w.consume(self.global_rule, now_ms);
                tables.global = Some(w);
            }
        }
        if use_overflow {
            match &mut tables.overflow {
                Some(w) => w.consume(self.tenant_rule, now_ms),
                None => {
                    let mut w = WindowState::new(now_ms);
                    w.consume(self.tenant_rule, now_ms);
                    tables.overflow = Some(w);
                }
            }
        } else {
            tables
                .tenants
                .entry(tenant_id.clone())
                .or_insert_with(|| WindowState::new(now_ms))
                .consume(self.tenant_rule, now_ms);
        }

        Ok(())
    }
}

/// Bounded per-tenant rate limiter for synchronous test-send calls (`AL-29.6`).
#[derive(Debug)]
struct TestSendRateLimiter {
    rule: Rule,
    max_tenants: usize,
    tenants: Mutex<(HashMap<Id, WindowState>, Option<WindowState>)>,
}

impl TestSendRateLimiter {
    fn new(rule: Rule, max_tenants: usize) -> Self {
        Self { rule, max_tenants: max_tenants.max(1), tenants: Mutex::new((HashMap::new(), None)) }
    }

    fn check(&self, tenant_id: &Id, now_ms: u64) -> Result<(), Duration> {
        let mut guard = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let (map, overflow) = &mut *guard;
        if !map.contains_key(tenant_id) && map.len() >= self.max_tenants {
            let window_ms = self.rule.window_ms;
            map.retain(|_, state| now_ms.saturating_sub(state.started_ms) < window_ms);
        }
        if !map.contains_key(tenant_id) && map.len() >= self.max_tenants {
            if let Some(wait) = overflow.and_then(|w| w.retry_after(self.rule, now_ms)) {
                return Err(wait);
            }
            match overflow {
                Some(w) => w.consume(self.rule, now_ms),
                None => {
                    let mut w = WindowState::new(now_ms);
                    w.consume(self.rule, now_ms);
                    *overflow = Some(w);
                }
            }
            return Ok(());
        }
        if let Some(wait) = map.get(tenant_id).and_then(|w| w.retry_after(self.rule, now_ms)) {
            return Err(wait);
        }
        map.entry(tenant_id.clone()).or_insert_with(|| WindowState::new(now_ms)).consume(self.rule, now_ms);
        Ok(())
    }
}

/// Redacted result of a synchronous test-send (`AL-28`, `AL-29.6`, `AL-41.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestSendOutcome {
    /// Receiver accepted the test notification (`200..=299` for HTTP channels, `DATA` `250` with `None` for SMTP).
    Delivered {
        /// HTTP status code returned by HTTP receivers (`None` for non-HTTP channels such as SMTP).
        http_status: Option<u16>,
    },
    /// Test-send failed or was refused by outbound security policy, rate limits, or receiver.
    Failed {
        /// Closed fixed error code (`AL-28`).
        error_code: &'static str,
        /// Static redacted diagnostic summary (`AL-28`).
        error_summary: &'static str,
        /// Optional HTTP status code returned by the receiver.
        http_status: Option<u16>,
    },
}

/// Admission and outcome of a synchronous test-send on `POST .../alert-routes/{route_id}/test` (`AL-34.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestSendAdmission {
    /// Global test-send concurrency slots are saturated (`503 unavailable`, zero rate tokens burned).
    Busy,
    /// Per-tenant test-send rate limit exceeded (`429 rate_limited` with `Retry-After`).
    RateLimited {
        /// Seconds until the tenant may retry (`>= 1`).
        retry_after_s: u64,
    },
    /// Test-send was admitted and completed with a redacted [`TestSendOutcome`].
    Allowed(TestSendOutcome),
}

fn retry_after_seconds(wait: Duration) -> u64 {
    let secs = wait.as_secs();
    let rounded = if wait.subsec_nanos() > 0 { secs.saturating_add(1) } else { secs };
    rounded.max(1)
}
/// Converts an [`OutboundError`] into a redacted [`TestSendOutcome`].
impl TestSendOutcome {
    #[must_use]
    pub const fn from_outbound_error(err: OutboundError) -> Self {
        Self::Failed { error_code: err.code(), error_summary: err.summary(), http_status: err.http_status }
    }
}

/// Summary of one Stage 1 + Stage 2 delivery sweep pass (useful for logs and deterministic tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeliverySweepReport {
    /// Alerts claimed in Stage 1 (`x_due_alert_delivery`).
    pub alerts_claimed: u64,
    /// Pending deliveries queued in Stage 1.
    pub deliveries_queued: u64,
    /// Queue-overflow permanent failures recorded in Stage 1.
    pub queue_overflows: u64,
    /// Delivery attempts claimed in Stage 2 (`x_due_alert_delivery_attempts`).
    pub attempts_claimed: u64,
    /// Deliveries completed cleanly (`delivered`).
    pub delivered: u64,
    /// Deliveries scheduled for retry after transient failure.
    pub retried: u64,
    /// Deliveries deferred due to send rate limit.
    pub rate_deferred: u64,
    /// Deliveries that transitioned to `permanent_failure` in Stage 3.
    pub permanent_failures: u64,
    /// Deliveries cancelled (disabled route).
    pub cancelled: u64,
}

#[derive(Debug, Default)]
struct DispatchBookkeeping {
    queued: VecDeque<Claimed>,
    queued_ids: HashSet<Id>,
    in_flight_ids: HashSet<Id>,
    tenant_active: HashMap<Id, usize>,
}

/// Process-wide coordinator for constrained outbound alert delivery and synchronous test-sends (`AL-22`, `AL-29`).
pub struct AlertDeliveryCoordinator {
    fanout_notify: Notify,
    dispatch_notify: Notify,
    outbound: Mutex<Arc<OutboundClient>>,
    rate_limiter: DeliveryRateLimiter,
    test_send_rate: TestSendRateLimiter,
    test_send_slots: Arc<Semaphore>,
    bookkeeping: Mutex<DispatchBookkeeping>,
    sweeps_completed: AtomicU64,
    #[cfg(test)]
    pause_worker: watch::Sender<bool>,
}

impl fmt::Debug for AlertDeliveryCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertDeliveryCoordinator")
            .field("sweeps_completed", &self.sweeps_completed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl AlertDeliveryCoordinator {
    /// Creates a new delivery coordinator sharing one [`OutboundClient`].
    #[must_use]
    pub fn new(
        outbound: Arc<OutboundClient>,
        global_rate: Rule,
        tenant_rate: Rule,
        limiter_keys: usize,
        test_send_rate: Rule,
        test_send_concurrency: usize,
    ) -> Arc<Self> {
        #[cfg(test)]
        let (pause_worker, _) = watch::channel(false);
        Arc::new(Self {
            fanout_notify: Notify::new(),
            dispatch_notify: Notify::new(),
            outbound: Mutex::new(outbound),
            rate_limiter: DeliveryRateLimiter::new(global_rate, tenant_rate, limiter_keys),
            test_send_rate: TestSendRateLimiter::new(test_send_rate, limiter_keys),
            test_send_slots: Arc::new(Semaphore::new(test_send_concurrency.max(1))),
            bookkeeping: Mutex::new(DispatchBookkeeping::default()),
            sweeps_completed: AtomicU64::new(0),
            #[cfg(test)]
            pause_worker,
        })
    }

    /// Returns the shared constrained [`OutboundClient`] used by both real delivery and test-send (`AL-22`).
    #[must_use]
    pub fn outbound(&self) -> Arc<OutboundClient> {
        Arc::clone(&self.outbound.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Wakes Stage 1 fan-out (`x_due_alert_delivery`) non-blockingly (`AL-29.2`).
    pub fn request_fanout(&self) {
        self.fanout_notify.notify_one();
    }

    /// Wakes Stage 2 dispatch (`x_due_alert_delivery_attempts`) non-blockingly (`AL-29.2`).
    pub fn request_dispatch(&self) {
        self.dispatch_notify.notify_one();
    }

    /// Number of completed background sweep iterations.
    #[must_use]
    pub fn sweeps_completed(&self) -> u64 {
        self.sweeps_completed.load(Ordering::Acquire)
    }

    /// Test-only helper to hold the background worker paused while staging fixtures.
    #[cfg(test)]
    pub(crate) fn set_paused(&self, paused: bool) {
        let _ = self.pause_worker.send_replace(paused);
    }

    /// Test-only helper to swap the shared [`OutboundClient`] (with stub resolver / test CA / spy dialer)
    /// so both real-delivery and test-send integration tests run through the exact same coordinator.
    #[cfg(test)]
    pub(crate) fn set_outbound(&self, client: Arc<OutboundClient>) {
        *self.outbound.lock().unwrap_or_else(PoisonError::into_inner) = client;
    }

    /// Synchronous test-send for an HTTPS JSON webhook destination (`AL-22`, `AL-29.6`, `AL-30`).
    ///
    /// Executes through the **exact same** [`OutboundClient`] as real delivery, enforces per-tenant
    /// test-send rate limits and global concurrency, writes zero retry rows, and returns strictly redacted
    /// diagnostics.
    pub async fn test_send_webhook(
        &self,
        tenant_id: &Id,
        url: &str,
        signing_secret: Option<&[u8]>,
        clock: &Clock,
        now_ms: u64,
    ) -> TestSendOutcome {
        let body = build_test_webhook_body(tenant_id, now_ms);
        let mut headers = vec![OutboundHeader::plain("Content-Type", "application/json")];
        if let Some(secret) = signing_secret
            && !secret.is_empty()
        {
            headers.push(OutboundHeader::secret("X-OwnRMM-Signature-256", sign_webhook_payload(secret, &body)));
        }
        let req = OutboundHttpRequest {
            method: OutboundMethod::Post,
            url: url.to_owned(),
            headers,
            body,
            max_response_body_bytes: None,
        };
        self.test_send_http(tenant_id, &req, clock).await
    }

    /// Synchronous test-send for a persisted [`AlertRouteTestTarget`] (`AL-22`, `AL-34.2`).
    ///
    /// Checks global concurrency (`outbound_test_send_concurrency`) BEFORE consuming a per-tenant rate token
    /// (`outbound_test_send_rate`) so `503` never burns rate budget, and applies both checks uniformly to
    /// unsupported channels so `audit_events` cannot be flooded.
    pub async fn test_send_route(
        &self,
        tenant_id: &Id,
        target: &AlertRouteTestTarget,
        sealing_keys: &SealingKeys,
        clock: &Clock,
        now_ms: u64,
    ) -> TestSendAdmission {
        let Ok(_permit) = self.test_send_slots.try_acquire() else {
            return TestSendAdmission::Busy;
        };
        if let Err(wait) = self.test_send_rate.check(tenant_id, clock.monotonic_ms()) {
            return TestSendAdmission::RateLimited { retry_after_s: retry_after_seconds(wait) };
        }
        let outcome = match target.channel {
            AlertChannel::Webhook => {
                let Ok(url) = parse_webhook_url_from_config(&target.config_json) else {
                    return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        http_status: None,
                    });
                };
                let signing_secret = match &target.secret_sealed {
                    Some(sealed) => match open_webhook_signing_secret(sealing_keys, &target.id, sealed) {
                        Ok(secret) => Some(secret),
                        Err(()) => {
                            return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                                error_code: CODE_ROUTE_SECRET_UNREADABLE,
                                error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                                http_status: None,
                            });
                        }
                    },
                    None => None,
                };
                let body = build_test_webhook_body(tenant_id, now_ms);
                let mut headers = vec![OutboundHeader::plain("Content-Type", "application/json")];
                if let Some(secret) = signing_secret {
                    headers.push(OutboundHeader::secret(
                        "X-OwnRMM-Signature-256",
                        sign_webhook_payload(secret.as_bytes(), &body),
                    ));
                }
                let req = OutboundHttpRequest {
                    method: OutboundMethod::Post,
                    url,
                    headers,
                    body,
                    max_response_body_bytes: None,
                };
                match self.outbound().send_http(&req).await {
                    Ok(resp) => TestSendOutcome::Delivered { http_status: Some(resp.status) },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Discord => {
                let req = match prepare_test_discord_request(tenant_id, target, sealing_keys, now_ms) {
                    Ok(req) => req,
                    Err(DiscordPrepareError::InvalidConfig) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            http_status: None,
                        });
                    }
                    Err(DiscordPrepareError::SecretUnreadable) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            http_status: None,
                        });
                    }
                    Err(DiscordPrepareError::Outbound(err)) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::from_outbound_error(err));
                    }
                };
                match self.outbound().send_http(&req).await {
                    Ok(resp) => TestSendOutcome::Delivered { http_status: Some(resp.status) },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Slack => {
                let req = match prepare_test_slack_request(tenant_id, target, sealing_keys, now_ms) {
                    Ok(req) => req,
                    Err(SlackPrepareError::InvalidConfig) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            http_status: None,
                        });
                    }
                    Err(SlackPrepareError::SecretUnreadable) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            http_status: None,
                        });
                    }
                    Err(SlackPrepareError::Outbound(err)) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::from_outbound_error(err));
                    }
                };
                match self.outbound().send_http(&req).await {
                    Ok(resp) => TestSendOutcome::Delivered { http_status: Some(resp.status) },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Ntfy => {
                let client = self.outbound();
                let req = match prepare_test_ntfy_request(
                    tenant_id,
                    target,
                    sealing_keys,
                    now_ms,
                    client.bounds().https_ports,
                ) {
                    Ok(req) => req,
                    Err(NtfyPrepareError::InvalidConfig) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            http_status: None,
                        });
                    }
                    Err(NtfyPrepareError::SecretUnreadable) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            http_status: None,
                        });
                    }
                    Err(NtfyPrepareError::Outbound(err)) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::from_outbound_error(err));
                    }
                };
                match client.send_http(&req).await {
                    Ok(resp) => TestSendOutcome::Delivered { http_status: Some(resp.status) },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Pushover => {
                let client = self.outbound();
                let req = match prepare_test_pushover_request(
                    tenant_id,
                    target,
                    sealing_keys,
                    now_ms,
                    client.bounds().https_ports,
                ) {
                    Ok(req) => req,
                    Err(PushoverPrepareError::InvalidConfig) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            http_status: None,
                        });
                    }
                    Err(PushoverPrepareError::SecretUnreadable) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            http_status: None,
                        });
                    }
                    Err(PushoverPrepareError::Outbound(err)) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::from_outbound_error(err));
                    }
                };
                let send_res = client.send_http(&req).await;
                drop(req);
                match send_res.and_then(verify_pushover_response) {
                    Ok(http_status) => TestSendOutcome::Delivered { http_status: Some(http_status) },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
            AlertChannel::Smtp => {
                let client = self.outbound();
                let msg = match prepare_test_smtp_message(
                    tenant_id,
                    target,
                    sealing_keys,
                    now_ms,
                    client.bounds().request_body_max,
                ) {
                    Ok(msg) => msg,
                    Err(SmtpPrepareError::InvalidConfig) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            http_status: None,
                        });
                    }
                    Err(SmtpPrepareError::SecretUnreadable) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::Failed {
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            http_status: None,
                        });
                    }
                    Err(SmtpPrepareError::Outbound(err)) => {
                        return TestSendAdmission::Allowed(TestSendOutcome::from_outbound_error(err));
                    }
                };
                match send_smtp_message(&client, msg).await {
                    Ok(()) => TestSendOutcome::Delivered { http_status: None },
                    Err(err) => TestSendOutcome::from_outbound_error(err),
                }
            }
        };
        TestSendAdmission::Allowed(outcome)
    }

    /// Synchronous test-send for any explicit [`OutboundHttpRequest`] (`AL-22`, `AL-29.6`).
    pub async fn test_send_http(&self, tenant_id: &Id, req: &OutboundHttpRequest, clock: &Clock) -> TestSendOutcome {
        let Ok(_permit) = self.test_send_slots.try_acquire() else {
            return TestSendOutcome::Failed {
                error_code: CODE_TEST_SEND_BUSY,
                error_summary: SUMMARY_TEST_SEND_BUSY,
                http_status: None,
            };
        };
        let now_ms = clock.monotonic_ms();
        if self.test_send_rate.check(tenant_id, now_ms).is_err() {
            return TestSendOutcome::Failed {
                error_code: CODE_TEST_SEND_RATE_LIMITED,
                error_summary: SUMMARY_TEST_SEND_RATE_LIMITED,
                http_status: None,
            };
        }
        let client = self.outbound();
        match client.send_http(req).await {
            Ok(resp) => TestSendOutcome::Delivered { http_status: Some(resp.status) },
            Err(err) => TestSendOutcome::from_outbound_error(err),
        }
    }
}

/// Parses `alert_routes.config` for `channel = 'webhook'` using `ownrmm_proto::json` (`AL-30.1`).
fn parse_webhook_url_from_config(config_json: &str) -> Result<String, ()> {
    let parsed = json::parse(config_json.as_bytes(), 16 * 1024).map_err(|_| ())?;
    let JsonValue::Object(map) = parsed else {
        return Err(());
    };
    let Some(JsonValue::Str(url)) = map.get("url") else {
        return Err(());
    };
    if url.is_empty() {
        return Err(());
    }
    Ok(url.clone())
}

/// Decrypts `alert_routes.secret_sealed` (`SealedPlace::AlertRouteSecret`) and extracts `"signing_secret"`
/// into a [`ZeroizingSecret`] (`AL-30.1`, `AL-31.1`, `TM-34`).
///
/// Fails closed (`Err(())` -> `route_secret_unreadable`) whenever `secret_sealed IS NOT NULL` and the
/// decrypted JSON is missing `"signing_secret"`, sets it to `null`, or holds an empty/non-string value —
/// never silently downgrading a signed webhook to unsigned.
fn open_webhook_signing_secret(
    sealing_keys: &SealingKeys,
    route_id: &Id,
    sealed: &Sealed,
) -> Result<ZeroizingSecret, ()> {
    let mut plaintext = sealing_keys.open(SealedPlace::AlertRouteSecret, route_id, sealed).map_err(|_| ())?;
    let parsed = json::parse(&plaintext, 8 * 1024);
    plaintext.fill(0);
    let mut parsed = parsed.map_err(|_| ())?;
    let JsonValue::Object(ref mut map) = parsed else {
        wipe_json_strings(&mut parsed);
        return Err(());
    };
    match map.remove("signing_secret") {
        Some(JsonValue::Str(secret)) if !secret.is_empty() => Ok(ZeroizingSecret::from_bytes(secret.into_bytes())),
        Some(mut other) => {
            wipe_json_strings(&mut other);
            wipe_json_strings(&mut parsed);
            Err(())
        }
        None => {
            wipe_json_strings(&mut parsed);
            Err(())
        }
    }
}

/// Computes `sha256=<64 lowercase hex>` HMAC-SHA256 signature over exact UTF-8 webhook body bytes (`AL-30.2`).
#[must_use]
pub fn sign_webhook_payload(secret: &[u8], body: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    #[expect(clippy::expect_used, reason = "HMAC-SHA256 accepts keys of any length")]
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256=");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_stored_detail_object(raw: &str) -> BTreeMap<String, JsonValue> {
    match json::parse(raw.as_bytes(), 64 * 1024) {
        Ok(JsonValue::Object(map)) => map,
        _ => BTreeMap::new(),
    }
}

/// Effective severity and detail map selected from [`AlertDeliverySnapshot`] under `AL-30.2` / `AL-17.2`.
pub(crate) struct ResolvedSnapshotView {
    pub(crate) severity: AlertSeverity,
    pub(crate) detail: BTreeMap<String, JsonValue>,
}

/// Resolves snapshot-vs-coalescing `severity` and `detail` once for all channel adapters (`AL-30.2`, `AL-17.2`).
pub(crate) fn resolve_snapshot_view(snap: &AlertDeliverySnapshot) -> ResolvedSnapshotView {
    let use_live_site_coalesced = snap.alert_kind == "device_offline"
        && matches!(snap.event_kind, AlertEventKind::Opened | AlertEventKind::Reopened);
    let severity = if use_live_site_coalesced { snap.alert_severity } else { snap.event_severity };
    let detail = if use_live_site_coalesced {
        parse_stored_detail_object(&snap.alert_detail_json)
    } else {
        let ev = parse_stored_detail_object(&snap.event_detail_json);
        if ev.is_empty() { parse_stored_detail_object(&snap.alert_detail_json) } else { ev }
    };
    ResolvedSnapshotView { severity, detail }
}

/// Builds the deterministic versioned `v: 1` webhook JSON payload for a real alert event (`AL-30.2`).
///
/// Obeys `AL-4.3` (retried events preserve their immutable `event_id`, `event_seq`, `event_kind`, `state`,
/// `flapping`, and `occurred_ms`) and `AL-17.2` (coalesced `device_offline` `opened`/`reopened` sends live
/// `title`, `severity`, and `detail` from `app.alerts`).
#[must_use]
pub fn build_real_webhook_body(snap: &AlertDeliverySnapshot) -> Vec<u8> {
    let view = resolve_snapshot_view(snap);

    let mut obj = BTreeMap::new();
    obj.insert("detail".to_owned(), JsonValue::Object(view.detail));
    obj.insert("event_id".to_owned(), JsonValue::Str(snap.alert_event_id.as_str().to_owned()));
    obj.insert("event_kind".to_owned(), JsonValue::Str(snap.event_kind.as_str().to_owned()));
    obj.insert("event_seq".to_owned(), JsonValue::Int(i64::try_from(snap.event_seq).unwrap_or(i64::MAX)));
    obj.insert("flapping".to_owned(), JsonValue::Bool(snap.event_flapping));
    obj.insert("incident_id".to_owned(), JsonValue::Str(snap.alert_id.as_str().to_owned()));
    obj.insert("kind".to_owned(), JsonValue::Str(snap.alert_kind.clone()));
    obj.insert("occurred_ms".to_owned(), JsonValue::Int(i64::try_from(snap.event_occurred_ms).unwrap_or(i64::MAX)));
    obj.insert("severity".to_owned(), JsonValue::Str(view.severity.as_str().to_owned()));
    obj.insert("state".to_owned(), JsonValue::Str(snap.event_state_after.as_str().to_owned()));
    obj.insert("tenant_id".to_owned(), JsonValue::Str(snap.tenant_id.as_str().to_owned()));
    obj.insert("test".to_owned(), JsonValue::Bool(false));
    obj.insert("title".to_owned(), JsonValue::Str(snap.alert_title.clone()));
    obj.insert("v".to_owned(), JsonValue::Int(1));

    json::to_canonical(&JsonValue::Object(obj))
}

/// Builds the deterministic versioned `v: 1` webhook JSON payload for synchronous test-send (`AL-30.2`).
#[must_use]
pub fn build_test_webhook_body(tenant_id: &Id, now_ms: u64) -> Vec<u8> {
    let zero_id = Id::from_bytes([0u8; 16]);
    let mut obj = BTreeMap::new();
    obj.insert("detail".to_owned(), JsonValue::Object(BTreeMap::new()));
    obj.insert("event_id".to_owned(), JsonValue::Str(zero_id.as_str().to_owned()));
    obj.insert("event_kind".to_owned(), JsonValue::Str("test".to_owned()));
    obj.insert("event_seq".to_owned(), JsonValue::Int(0));
    obj.insert("flapping".to_owned(), JsonValue::Bool(false));
    obj.insert("incident_id".to_owned(), JsonValue::Str(zero_id.as_str().to_owned()));
    obj.insert("kind".to_owned(), JsonValue::Str("test".to_owned()));
    obj.insert("occurred_ms".to_owned(), JsonValue::Int(i64::try_from(now_ms).unwrap_or(i64::MAX)));
    obj.insert("severity".to_owned(), JsonValue::Str(AlertSeverity::Info.as_str().to_owned()));
    obj.insert("state".to_owned(), JsonValue::Str("open".to_owned()));
    obj.insert("tenant_id".to_owned(), JsonValue::Str(tenant_id.as_str().to_owned()));
    obj.insert("test".to_owned(), JsonValue::Bool(true));
    obj.insert("title".to_owned(), JsonValue::Str("OwnRMM test notification".to_owned()));
    obj.insert("v".to_owned(), JsonValue::Int(1));

    json::to_canonical(&JsonValue::Object(obj))
}

struct PermanentFailureLog<'a> {
    tenant_id: &'a Id,
    alert_id: &'a Id,
    route_id: &'a Id,
    delivery_id: &'a Id,
    error_code: &'a str,
    attempts: u32,
    http_status: Option<u16>,
}

fn log_permanent_failure(state: &Shared, entry: PermanentFailureLog<'_>) {
    // AL-28 / AL-29.5: strictly non-secret fixed fields & UUIDs only — zero URLs, hosts, IPs, secrets, or endpoint text.
    match entry.http_status {
        Some(status) => state.log.warn(
            "alert_delivery_permanent_failure",
            &[
                ("tenant_id", Logged::Text(entry.tenant_id.as_str())),
                ("alert_id", Logged::Text(entry.alert_id.as_str())),
                ("route_id", Logged::Text(entry.route_id.as_str())),
                ("delivery_id", Logged::Text(entry.delivery_id.as_str())),
                ("error_code", Logged::Text(entry.error_code)),
                ("attempts", Logged::Number(u64::from(entry.attempts))),
                ("http_status", Logged::Number(u64::from(status))),
            ],
        ),
        None => state.log.warn(
            "alert_delivery_permanent_failure",
            &[
                ("tenant_id", Logged::Text(entry.tenant_id.as_str())),
                ("alert_id", Logged::Text(entry.alert_id.as_str())),
                ("route_id", Logged::Text(entry.route_id.as_str())),
                ("delivery_id", Logged::Text(entry.delivery_id.as_str())),
                ("error_code", Logged::Text(entry.error_code)),
                ("attempts", Logged::Number(u64::from(entry.attempts))),
            ],
        ),
    }
}

/// Runs Stage 1 fan-out (`app.x_due_alert_delivery`) sequentially up to `delivery_fanout_max_batches_per_pass`
/// (`AL-29.2`, `MT-136.3`).
pub(crate) async fn run_fanout_pass(state: &Shared, stop: &watch::Receiver<bool>) -> (u64, u64, u64) {
    let mut alerts_claimed: u64 = 0;
    let mut deliveries_queued: u64 = 0;
    let mut queue_overflows: u64 = 0;
    let batch_limit = state.bounds.delivery_fanout_batch_limit.clamp(1, 500);
    let max_batches = state.bounds.delivery_fanout_max_batches_per_pass.max(1);

    let mut stop_rx = stop.clone();
    for _ in 0..max_batches {
        if *stop_rx.borrow() {
            break;
        }
        let claimed = tokio::select! {
            biased;
            _ = stop_rx.wait_for(|stopped| *stopped) => break,
            res = cross_tenant::due_alert_delivery(&state.db, batch_limit) => match res {
                Ok(rows) => rows,
                Err(err) => {
                    state.log.warn("alert_delivery_fanout_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                    break;
                }
            },
        };
        if claimed.is_empty() {
            break;
        }
        let batch_len = claimed.len();
        alerts_claimed = alerts_claimed.saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));
        let mut any_more_events = false;

        for item in &claimed {
            if *stop.borrow() {
                break;
            }
            let Ok(scope) = TenantScope::for_claimed(item) else {
                continue;
            };
            let Ok(mut tx) = scope.begin(&state.db).await else {
                state.log.warn("alert_delivery_fanout_failed", &[("stage", Logged::Text("begin"))]);
                continue;
            };
            match tx.lock_tenant(Hold::Shared).await {
                Ok(Some(false)) => {}
                Ok(Some(true) | None) => {
                    let _ = tx.rollback().await;
                    continue;
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("alert_delivery_fanout_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                    continue;
                }
            }
            let now_ms = state.wall.now_ms();
            let res = tx
                .fanout_alert_deliveries(
                    &item.id,
                    now_ms,
                    state.bounds.delivery_max_attempts,
                    state.bounds.delivery_queue_per_tenant,
                )
                .await;
            match res {
                Ok(out) => {
                    if let Err(err) = tx.commit().await {
                        state.log.warn(
                            "alert_delivery_fanout_failed",
                            &[("kind", Logged::Text(&format!("{:?}", err.kind())))],
                        );
                        continue;
                    }
                    deliveries_queued = deliveries_queued.saturating_add(u64::from(out.queued));
                    queue_overflows =
                        queue_overflows.saturating_add(u64::try_from(out.overflow_failures.len()).unwrap_or(u64::MAX));
                    any_more_events |= out.has_more_events;
                    for (alert_id, route_id, delivery_id) in &out.overflow_failures {
                        log_permanent_failure(
                            state,
                            PermanentFailureLog {
                                tenant_id: &item.tenant,
                                alert_id,
                                route_id,
                                delivery_id,
                                error_code: ownrmm_db::QUEUE_OVERFLOW_ERROR_CODE,
                                attempts: 0,
                                http_status: None,
                            },
                        );
                    }
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("alert_delivery_fanout_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                }
            }
        }

        if deliveries_queued > 0 {
            state.delivery.request_dispatch();
        }
        if !any_more_events && batch_len < usize::try_from(batch_limit).unwrap_or(usize::MAX) {
            break;
        }
    }

    (alerts_claimed, deliveries_queued, queue_overflows)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerOutcome {
    Delivered,
    DeliveredWithRecovery { overflow: bool },
    Retried,
    RateDeferred,
    PermanentFailure,
    Cancelled,
    Skipped,
}

async fn process_one_delivery(state: AppState, claimed: Claimed, mut stop: watch::Receiver<bool>) -> WorkerOutcome {
    if *stop.borrow() {
        return WorkerOutcome::Skipped;
    }
    // Stage 2: short read-only snapshot transaction — release DB connection BEFORE any rate check or network I/O!
    let snapshot = {
        let Ok(scope) = TenantScope::for_claimed(&claimed) else {
            return WorkerOutcome::Skipped;
        };
        let Ok(mut tx) = scope.begin_read(&state.0.db).await else {
            state.0.log.warn("alert_delivery_load_failed", &[("stage", Logged::Text("begin_read"))]);
            return WorkerOutcome::Skipped;
        };
        let loaded = tx.load_alert_delivery_snapshot(&claimed.id).await;
        let _ = tx.commit().await;
        match loaded {
            Ok(Some(snap)) => snap,
            Ok(None) => return WorkerOutcome::Skipped,
            Err(err) => {
                state.0.log.warn("alert_delivery_load_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return WorkerOutcome::Skipped;
            }
        }
    };

    // AL-29.2: an exceptional recovery must never follow an edit, even on retry.
    if !snapshot.route_enabled || snapshot.required_route_revision.is_some_and(|v| v != snapshot.route_revision) {
        return commit_transition(&state.0, &snapshot, AlertDeliveryTransition::Cancelled).await;
    }

    // Channel dispatch preparation (`AL-30`, `AL-41`).
    enum PreparedDelivery {
        Http(OutboundHttpRequest),
        Smtp(PreparedSmtpMessage),
    }

    let client = state.0.delivery.outbound();
    let prepared = match snapshot.route_channel {
        AlertChannel::Webhook => {
            let Ok(url) = parse_webhook_url_from_config(&snapshot.route_config_json) else {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            };
            let signing_secret = match &snapshot.route_secret_sealed {
                Some(sealed) => {
                    match open_webhook_signing_secret(&state.0.sealing_keys, &snapshot.alert_route_id, sealed) {
                        Ok(secret) => Some(secret),
                        Err(()) => {
                            return commit_transition(
                                &state.0,
                                &snapshot,
                                AlertDeliveryTransition::PermanentFailure {
                                    http_status: None,
                                    error_code: CODE_ROUTE_SECRET_UNREADABLE,
                                    error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                                    consume_attempt: true,
                                    increment_rate_deferral: false,
                                },
                            )
                            .await;
                        }
                    }
                }
                None => None,
            };
            let body = build_real_webhook_body(&snapshot);
            let mut headers = vec![OutboundHeader::plain("Content-Type", "application/json")];
            if let Some(secret) = signing_secret {
                headers.push(OutboundHeader::secret(
                    "X-OwnRMM-Signature-256",
                    sign_webhook_payload(secret.as_bytes(), &body),
                ));
            }
            PreparedDelivery::Http(OutboundHttpRequest {
                method: OutboundMethod::Post,
                url,
                headers,
                body,
                max_response_body_bytes: None,
            })
        }
        AlertChannel::Discord => match prepare_real_discord_request(&snapshot, &state.0.sealing_keys) {
            Ok(req) => PreparedDelivery::Http(req),
            Err(DiscordPrepareError::InvalidConfig) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
            Err(DiscordPrepareError::SecretUnreadable) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_ROUTE_SECRET_UNREADABLE,
                        error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
            Err(DiscordPrepareError::Outbound(err)) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: err.http_status,
                        error_code: err.code(),
                        error_summary: err.summary(),
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
        },
        AlertChannel::Slack => match prepare_real_slack_request(&snapshot, &state.0.sealing_keys) {
            Ok(req) => PreparedDelivery::Http(req),
            Err(SlackPrepareError::InvalidConfig) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_INVALID_ROUTE_CONFIG,
                        error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
            Err(SlackPrepareError::SecretUnreadable) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: None,
                        error_code: CODE_ROUTE_SECRET_UNREADABLE,
                        error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
            Err(SlackPrepareError::Outbound(err)) => {
                return commit_transition(
                    &state.0,
                    &snapshot,
                    AlertDeliveryTransition::PermanentFailure {
                        http_status: err.http_status,
                        error_code: err.code(),
                        error_summary: err.summary(),
                        consume_attempt: true,
                        increment_rate_deferral: false,
                    },
                )
                .await;
            }
        },
        AlertChannel::Ntfy => {
            match prepare_real_ntfy_request(&snapshot, &state.0.sealing_keys, client.bounds().https_ports) {
                Ok(req) => PreparedDelivery::Http(req),
                Err(NtfyPrepareError::InvalidConfig) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: None,
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
                Err(NtfyPrepareError::SecretUnreadable) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: None,
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
                Err(NtfyPrepareError::Outbound(err)) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: err.http_status,
                            error_code: err.code(),
                            error_summary: err.summary(),
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
            }
        }
        AlertChannel::Pushover => {
            match prepare_real_pushover_request(&snapshot, &state.0.sealing_keys, client.bounds().https_ports) {
                Ok(req) => PreparedDelivery::Http(req),
                Err(PushoverPrepareError::InvalidConfig) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: None,
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
                Err(PushoverPrepareError::SecretUnreadable) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: None,
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
                Err(PushoverPrepareError::Outbound(err)) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: err.http_status,
                            error_code: err.code(),
                            error_summary: err.summary(),
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
            }
        }
        AlertChannel::Smtp => {
            match prepare_real_smtp_message(&snapshot, &state.0.sealing_keys, client.bounds().request_body_max) {
                Ok(msg) => PreparedDelivery::Smtp(msg),
                Err(SmtpPrepareError::InvalidConfig) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: None,
                            error_code: CODE_INVALID_ROUTE_CONFIG,
                            error_summary: SUMMARY_INVALID_ROUTE_CONFIG,
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
                Err(SmtpPrepareError::SecretUnreadable) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: None,
                            error_code: CODE_ROUTE_SECRET_UNREADABLE,
                            error_summary: SUMMARY_ROUTE_SECRET_UNREADABLE,
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
                Err(SmtpPrepareError::Outbound(err)) => {
                    return commit_transition(
                        &state.0,
                        &snapshot,
                        AlertDeliveryTransition::PermanentFailure {
                            http_status: err.http_status,
                            error_code: err.code(),
                            error_summary: err.summary(),
                            consume_attempt: true,
                            increment_rate_deferral: false,
                        },
                    )
                    .await;
                }
            }
        }
    };

    // Atomic global + per-tenant rate check BEFORE network I/O (`AL-29.3`).
    if let Err(retry_after) =
        state.0.delivery.rate_limiter.check_and_admit(&snapshot.tenant_id, state.0.clock.monotonic_ms())
    {
        drop(prepared);
        let next_deferrals = snapshot.rate_limit_deferrals.saturating_add(1);
        let transition = if next_deferrals >= state.0.bounds.delivery_max_rate_deferrals.max(1) {
            AlertDeliveryTransition::PermanentFailure {
                http_status: None,
                error_code: CODE_RATE_LIMIT_EXHAUSTED,
                error_summary: SUMMARY_RATE_LIMIT_EXHAUSTED,
                consume_attempt: false,
                increment_rate_deferral: true,
            }
        } else {
            let delay_ms = u64::try_from(retry_after.as_millis()).unwrap_or(60_000).max(1_000);
            AlertDeliveryTransition::RateLimitedDeferral { delay_ms }
        };
        return commit_transition(&state.0, &snapshot, transition).await;
    }

    // Execute constrained outbound HTTP/TLS or SMTP/TLS request with ZERO DB connections held (`MT-23`),
    // cancelled promptly on shutdown (`AL-29.1`). Drop credentials/requests immediately after I/O before
    // Stage 3 DB commits (`AL-40.2`, `AL-41.3`, `TM-34`).
    if *stop.borrow() {
        drop(prepared);
        return WorkerOutcome::Skipped;
    }
    let verified_result: Result<Option<u16>, OutboundError> = match prepared {
        PreparedDelivery::Http(request) => {
            let send_result = tokio::select! {
                biased;
                _ = stop.wait_for(|stopped| *stopped) => {
                    drop(request);
                    return WorkerOutcome::Skipped;
                }
                res = client.send_http(&request) => res,
            };
            drop(request);
            match send_result {
                Ok(resp) => match snapshot.route_channel {
                    AlertChannel::Pushover => verify_pushover_response(resp).map(Some),
                    _ => Ok(Some(resp.status)),
                },
                Err(err) => Err(err),
            }
        }
        PreparedDelivery::Smtp(msg) => {
            let send_fut = send_smtp_message(&client, msg);
            tokio::pin!(send_fut);
            let send_result = tokio::select! {
                biased;
                _ = stop.wait_for(|stopped| *stopped) => {
                    return WorkerOutcome::Skipped;
                }
                res = &mut send_fut => res,
            };
            send_result.map(|()| None)
        }
    };

    let transition = match verified_result {
        Ok(http_status) => AlertDeliveryTransition::Delivered {
            http_status,
            opening: (snapshot.alert_kind == "device_offline"
                && matches!(snapshot.event_kind, AlertEventKind::Opened | AlertEventKind::Reopened))
            .then(|| ownrmm_db::GroupedOpening {
                event_id: snapshot.alert_event_id.clone(),
                route_revision: snapshot.route_revision,
                max_attempts: state.0.bounds.delivery_max_attempts,
                queue_limit: state.0.bounds.delivery_queue_per_tenant,
            }),
        },
        Err(err) => classify_delivery_failure(&state.0, &snapshot, err),
    };

    commit_transition(&state.0, &snapshot, transition).await
}

fn classify_delivery_failure(
    state: &Shared,
    snapshot: &AlertDeliverySnapshot,
    err: OutboundError,
) -> AlertDeliveryTransition {
    let next_attempt = snapshot.attempt_count.saturating_add(1);
    if err.is_retryable() && next_attempt < snapshot.max_attempts {
        let base_ms = u64::try_from(state.bounds.delivery_retry_base_backoff.as_millis()).unwrap_or(10_000).max(1);
        let max_ms = u64::try_from(state.bounds.delivery_retry_max_backoff.as_millis()).unwrap_or(300_000).max(base_ms);
        let delay_ms = delivery_backoff_ms(&snapshot.delivery_id, next_attempt, base_ms, max_ms, err.retry_after_ms);
        AlertDeliveryTransition::RetryAfterFailure {
            http_status: err.http_status,
            error_code: err.code(),
            error_summary: err.summary(),
            delay_ms,
        }
    } else {
        AlertDeliveryTransition::PermanentFailure {
            http_status: err.http_status,
            error_code: err.code(),
            error_summary: err.summary(),
            consume_attempt: true,
            increment_rate_deferral: false,
        }
    }
}

async fn commit_transition(
    state: &Shared,
    snapshot: &AlertDeliverySnapshot,
    transition: AlertDeliveryTransition,
) -> WorkerOutcome {
    let claimed = Claimed { tenant: snapshot.tenant_id.clone(), id: snapshot.delivery_id.clone() };
    let Ok(scope) = TenantScope::for_claimed(&claimed) else {
        return WorkerOutcome::Skipped;
    };
    let Ok(mut tx) = scope.begin(&state.db).await else {
        state.log.warn("alert_delivery_commit_failed", &[("stage", Logged::Text("begin"))]);
        return WorkerOutcome::Skipped;
    };
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return WorkerOutcome::Skipped;
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            return WorkerOutcome::Skipped;
        }
    }

    let now_ms = state.wall.now_ms();
    let perm_log_meta = match &transition {
        AlertDeliveryTransition::PermanentFailure { http_status, error_code, .. } => Some((*error_code, *http_status)),
        _ => None,
    };
    let expected_outcome = match &transition {
        AlertDeliveryTransition::Delivered { .. } => WorkerOutcome::Delivered,
        AlertDeliveryTransition::RetryAfterFailure { .. } => WorkerOutcome::Retried,
        AlertDeliveryTransition::RateLimitedDeferral { .. } => WorkerOutcome::RateDeferred,
        AlertDeliveryTransition::PermanentFailure { .. } => WorkerOutcome::PermanentFailure,
        AlertDeliveryTransition::Cancelled => WorkerOutcome::Cancelled,
    };

    let input = CommitAlertDeliveryInput {
        delivery_id: snapshot.delivery_id.clone(),
        alert_id: snapshot.alert_id.clone(),
        alert_route_id: snapshot.alert_route_id.clone(),
        expected_attempt_count: snapshot.attempt_count,
        expected_rate_limit_deferrals: snapshot.rate_limit_deferrals,
        now_ms,
        transition,
    };

    match tx.commit_alert_delivery_outcome(&input).await {
        Ok(CommitAlertDeliveryOutcome::Applied { attempt_count }) => {
            if let Err(err) = tx.commit().await {
                state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return WorkerOutcome::Skipped;
            }
            if let Some((error_code, http_status)) = perm_log_meta {
                log_permanent_failure(
                    state,
                    PermanentFailureLog {
                        tenant_id: &snapshot.tenant_id,
                        alert_id: &snapshot.alert_id,
                        route_id: &snapshot.alert_route_id,
                        delivery_id: &snapshot.delivery_id,
                        error_code,
                        attempts: attempt_count,
                        http_status,
                    },
                );
            }
            expected_outcome
        }
        Ok(CommitAlertDeliveryOutcome::AppliedWithRecovery { delivery_id, overflow }) => {
            if let Err(err) = tx.commit().await {
                state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                return WorkerOutcome::Skipped;
            }
            if overflow {
                log_permanent_failure(
                    state,
                    PermanentFailureLog {
                        tenant_id: &snapshot.tenant_id,
                        alert_id: &snapshot.alert_id,
                        route_id: &snapshot.alert_route_id,
                        delivery_id: &delivery_id,
                        error_code: ownrmm_db::QUEUE_OVERFLOW_ERROR_CODE,
                        attempts: 0,
                        http_status: None,
                    },
                );
            } else {
                state.delivery.request_dispatch();
            }
            WorkerOutcome::DeliveredWithRecovery { overflow }
        }
        Ok(CommitAlertDeliveryOutcome::StaleOrInactive) => {
            let _ = tx.rollback().await;
            WorkerOutcome::Skipped
        }
        Err(err) => {
            let _ = tx.rollback().await;
            state.log.warn("alert_delivery_commit_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            WorkerOutcome::Skipped
        }
    }
}

/// Runs one complete Stage 1 + Stage 2 + Stage 3 delivery sweep pass (`AL-29`).
///
/// Claims at most `min(delivery_dispatch_batch_limit, free_queue_slots)` due delivery attempts, dispatches
/// them concurrently with fair per-tenant concurrency (`delivery_max_concurrency_per_tenant` out of
/// `delivery_max_concurrency` global slots), and waits for the batch's in-flight sends to finish.
pub(crate) async fn run_delivery_sweep_once(state: &AppState, stop: &watch::Receiver<bool>) -> DeliverySweepReport {
    let mut report = DeliverySweepReport::default();
    if *stop.borrow() {
        return report;
    }

    let (alerts_claimed, deliveries_queued, queue_overflows) = run_fanout_pass(&state.0, stop).await;
    report.alerts_claimed = alerts_claimed;
    report.deliveries_queued = deliveries_queued;
    report.queue_overflows = queue_overflows;

    if *stop.borrow() {
        return report;
    }

    let queue_cap = state.0.bounds.delivery_in_flight_queue_max.max(1);
    let max_global = state.0.bounds.delivery_max_concurrency.max(1);
    let max_per_tenant = state.0.bounds.delivery_max_concurrency_per_tenant.clamp(1, max_global);
    let claim_cap = state.0.bounds.delivery_dispatch_batch_limit.clamp(1, 500);

    // Claim only as many due attempts as fit in the bounded in-memory dispatch queue (`AL-29.2`).
    let free_slots = {
        let bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
        queue_cap.saturating_sub(bk.queued.len().saturating_add(bk.in_flight_ids.len()))
    };
    if free_slots > 0 && !*stop.borrow() {
        let want = u32::try_from(free_slots.min(usize::try_from(claim_cap).unwrap_or(usize::MAX))).unwrap_or(claim_cap);
        let mut stop_rx = stop.clone();
        let claimed_res = tokio::select! {
            biased;
            _ = stop_rx.wait_for(|stopped| *stopped) => None,
            res = cross_tenant::due_alert_delivery_attempts(&state.0.db, want) => Some(res),
        };
        if let Some(res) = claimed_res {
            match res {
                Ok(claimed) => {
                    report.attempts_claimed = u64::try_from(claimed.len()).unwrap_or(u64::MAX);
                    let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
                    for item in claimed {
                        if bk.in_flight_ids.contains(&item.id) || bk.queued_ids.contains(&item.id) {
                            continue;
                        }
                        bk.queued_ids.insert(item.id.clone());
                        bk.queued.push_back(item);
                    }
                }
                Err(err) => {
                    state
                        .0
                        .log
                        .warn("alert_delivery_claim_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                }
            }
        }
    }

    // Drain queued deliveries with fair per-tenant concurrency (non-blocking scan over queued items so one
    // slow tenant can hold at most `max_per_tenant` of `max_global` slots, `AL-29.2`).
    let mut workers: JoinSet<(Claimed, WorkerOutcome)> = JoinSet::new();

    loop {
        while workers.len() < max_global && !*stop.borrow() {
            let next_item = {
                let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
                let mut chosen_idx = None;
                for (idx, item) in bk.queued.iter().enumerate() {
                    let active = bk.tenant_active.get(&item.tenant).copied().unwrap_or(0);
                    if active < max_per_tenant {
                        chosen_idx = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = chosen_idx {
                    if let Some(item) = bk.queued.remove(idx) {
                        bk.queued_ids.remove(&item.id);
                        bk.in_flight_ids.insert(item.id.clone());
                        *bk.tenant_active.entry(item.tenant.clone()).or_insert(0) += 1;
                        Some(item)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            let Some(item) = next_item else {
                break;
            };
            let st = state.clone();
            let stop_rx = stop.clone();
            workers.spawn(async move {
                let out = process_one_delivery(st, item.clone(), stop_rx).await;
                (item, out)
            });
        }

        let Some(joined) = workers.join_next().await else {
            break;
        };
        if let Ok((item, outcome)) = joined {
            let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
            bk.in_flight_ids.remove(&item.id);
            if let Some(count) = bk.tenant_active.get_mut(&item.tenant) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    bk.tenant_active.remove(&item.tenant);
                }
            }
            match outcome {
                WorkerOutcome::Delivered => report.delivered = report.delivered.saturating_add(1),
                WorkerOutcome::DeliveredWithRecovery { overflow } => {
                    report.delivered = report.delivered.saturating_add(1);
                    if overflow {
                        report.queue_overflows = report.queue_overflows.saturating_add(1);
                    } else {
                        report.deliveries_queued = report.deliveries_queued.saturating_add(1);
                    }
                }
                WorkerOutcome::Retried => report.retried = report.retried.saturating_add(1),
                WorkerOutcome::RateDeferred => report.rate_deferred = report.rate_deferred.saturating_add(1),
                WorkerOutcome::PermanentFailure => {
                    report.permanent_failures = report.permanent_failures.saturating_add(1)
                }
                WorkerOutcome::Cancelled => report.cancelled = report.cancelled.saturating_add(1),
                WorkerOutcome::Skipped => {}
            }
        }
    }

    // On shutdown, drop any unstarted queued items so their leases can recover cleanly on next start.
    if *stop.borrow() {
        let mut bk = state.0.delivery.bookkeeping.lock().unwrap_or_else(PoisonError::into_inner);
        bk.queued.clear();
        bk.queued_ids.clear();
    }

    state.0.delivery.sweeps_completed.fetch_add(1, Ordering::Release);
    report
}

/// Active-mode periodic background delivery loop (`AL-29.1`, `TM-56`).
pub(crate) async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let interval = state.0.bounds.delivery_sweep_interval;
    #[cfg(test)]
    let mut pause_rx = state.0.delivery.pause_worker.subscribe();

    loop {
        if *stop.borrow() {
            return;
        }
        #[cfg(test)]
        while *pause_rx.borrow() {
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
                res = pause_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
        if *stop.borrow() {
            return;
        }

        // Wait for the periodic cadence or an explicit wakeup before hitting the DB pool
        // (preserves `docs/security.md` §6 "The pool opens no connection when the server starts"
        // and keeps shutdown fast when PostgreSQL is unavailable).
        let sleep = tokio::time::sleep(interval);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            () = state.0.delivery.fanout_notify.notified() => {}
            () = state.0.delivery.dispatch_notify.notified() => {}
            () = &mut sleep => {}
        }

        if *stop.borrow() {
            return;
        }
        #[cfg(test)]
        if *pause_rx.borrow() {
            continue;
        }

        // AL-29.1, TM-56: do not abort `run_delivery_sweep_once` on stop — let Stage 1/2 skip new work and
        // cancel outbound I/O promptly while already-completed Stage 3 DB commits drain cleanly inside
        // `serve.rs`'s 5-second stop budget.
        let stop_for_pass = stop.clone();
        let _report = run_delivery_sweep_once(&state, &stop_for_pass).await;
        if *stop.borrow() {
            return;
        }
    }
}

/// Helper re-exported for tests validating error-code vocabulary coverage (`AL-28`).
#[cfg(test)]
pub(crate) fn is_valid_error_code_syntax(code: &str) -> bool {
    let bytes = code.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Helper for tests asserting every [`OutboundErrorKind`] code satisfies the DB regex (`MT-135`).
#[cfg(test)]
pub(crate) const ALL_OUTBOUND_ERROR_KINDS: [OutboundErrorKind; 25] = [
    OutboundErrorKind::InvalidDestination,
    OutboundErrorKind::CredentialsInUrl,
    OutboundErrorKind::DestinationBlocked,
    OutboundErrorKind::DnsFailed,
    OutboundErrorKind::ConnectFailed,
    OutboundErrorKind::ConnectTimeout,
    OutboundErrorKind::TlsCertificateInvalid,
    OutboundErrorKind::TlsHandshakeFailed,
    OutboundErrorKind::RequestPayloadTooLarge,
    OutboundErrorKind::RequestWriteFailed,
    OutboundErrorKind::ReadTimeout,
    OutboundErrorKind::TotalTimeout,
    OutboundErrorKind::RedirectRefused,
    OutboundErrorKind::ResponseHeadersTooLarge,
    OutboundErrorKind::ResponsePayloadTooLarge,
    OutboundErrorKind::HttpProtocolError,
    OutboundErrorKind::HttpTimeout,
    OutboundErrorKind::HttpRateLimited,
    OutboundErrorKind::HttpClientError,
    OutboundErrorKind::HttpServerError,
    OutboundErrorKind::SmtpStarttlsUnavailable,
    OutboundErrorKind::SmtpAuthFailed,
    OutboundErrorKind::SmtpTransientError,
    OutboundErrorKind::SmtpPermanentError,
    OutboundErrorKind::SmtpProtocolError,
];
