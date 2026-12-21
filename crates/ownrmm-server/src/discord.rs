//! Discord webhook channel adapter (`P2.6e` Session 2; `docs/spec/alerting.md`, `AL-2`, `AL-4`,
//! `AL-22` to `AL-28`, `AL-31.2`, `AL-34`, `AL-37`; `docs/spec/threat-model.md`, `TM-34`, `TM-37`, `TM-38`).
//!
//! Built clean-room (`D-1`) from primary Discord Developer Documentation (Execute Webhook
//! `POST /api/webhooks/{webhook.id}/{webhook.token}`, Embed Limits, Message Formatting & Allowed Mentions,
//! and Rate Limits).
//!
//! Security guarantees:
//! - Re-validates stored `config` (`AL-31.2`) and unseals mandatory `secret_sealed` (`{"webhook_url":"..."}`)
//!   into a [`ZeroizingSecret`] (failing closed as `route_secret_unreadable` when missing, empty, corrupt, or
//!   carrying unexpected keys).
//! - Re-validates the unsealed destination strictly against `AL-31.2` + `AL-23` + `AL-24` (`https://` on port
//!   `443` only, lowercased host `discord.com` or `discordapp.com`, path `/api/webhooks/<digits>/<token>`,
//!   zero query string) before dialing through the shared [`crate::outbound::OutboundClient`].
//! - Unconditionally sets `"allowed_mentions": { "parse": [] }` AND applies two-stage plain-text escaping
//!   (`escape_discord_text`) to every untrusted endpoint-derived string (`title` and rendered `detail`),
//!   preventing `@everyone`/`@here`/`<@...>`/`<@&...>` mentions, markdown/link spoofing, bidi/control
//!   smuggling, and Discord payload cap violations (`400 Bad Request`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ownrmm_db::credentials::{Sealed, SealedPlace, SealingKeys};
use ownrmm_db::{AlertDeliverySnapshot, AlertRouteTestTarget};
use ownrmm_proto::alert::{AlertChannel, AlertSeverity, AlertState};
use ownrmm_proto::api::AlertRouteConfig;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};

use crate::delivery::{ZeroizingSecret, resolve_snapshot_view};
use crate::outbound::{
    OutboundError, OutboundErrorKind, OutboundHeader, OutboundHttpRequest, OutboundMethod, ValidatedHost,
    ValidatedHttpsUrl, parse_https_url,
};

/// Maximum UTF-8 bytes allowed for a Discord display username override (`AL-31.2`).
pub const DISCORD_USERNAME_MAX_BYTES: usize = 80;

/// Maximum UTF-16 code units for the top-level Discord `content` headline (`AL-37.4`; Discord cap is `2,000`).
const DISCORD_CONTENT_MAX_UNITS: usize = 512;
/// Maximum UTF-8 bytes for the top-level Discord `content` headline (`AL-37.4`).
const DISCORD_CONTENT_MAX_BYTES: usize = 1_536;

/// Maximum UTF-16 code units for `embed.title` (`AL-37.4`; Discord cap is `256`).
const DISCORD_EMBED_TITLE_MAX_UNITS: usize = 256;
/// Maximum UTF-8 bytes for `embed.title` (`AL-37.4`).
const DISCORD_EMBED_TITLE_MAX_BYTES: usize = 768;

/// Maximum UTF-16 code units for `embed.description` (`AL-37.4`; Discord cap is `4,096`).
const DISCORD_EMBED_DESC_MAX_UNITS: usize = 1_500;
/// Maximum UTF-8 bytes for `embed.description` (`AL-37.4`).
const DISCORD_EMBED_DESC_MAX_BYTES: usize = 4_500;

/// Maximum top-level keys rendered from `detail` JSON into `embed.description` (`AL-37.4`).
const DISCORD_DETAIL_MAX_ENTRIES: usize = 24;
/// Per-key caps for `detail` rendering (`AL-37.4`).
const DISCORD_DETAIL_KEY_MAX_UNITS: usize = 64;
const DISCORD_DETAIL_KEY_MAX_BYTES: usize = 192;
/// Per-value caps for `detail` rendering (`AL-37.4`).
const DISCORD_DETAIL_VAL_MAX_UNITS: usize = 256;
const DISCORD_DETAIL_VAL_MAX_BYTES: usize = 768;
/// Maximum nested container depth and items per array/object when rendering `detail` (`AL-37.4`).
const DISCORD_DETAIL_MAX_DEPTH: usize = 4;
const DISCORD_DETAIL_MAX_NESTED_ITEMS: usize = 8;
/// Raw pre-escape buffer cap for nested `detail` values so huge JSON trees never over-allocate.
const DISCORD_DETAIL_RAW_CAP_BYTES: usize = 1_024;

/// Maximum millisecond timestamp encodable as 4-digit-year RFC 3339 (`9999-12-31T23:59:59.999Z`, `AL-37.4`).
const MAX_RFC3339_MS: u64 = 253_402_300_799_999;

/// Deterministic Discord embed RGB colors (`AL-37.4`).
const COLOR_RESOLVED_GREEN: i64 = 0x16_A3_4A;
const COLOR_CRITICAL_RED: i64 = 0xDC_26_26;
const COLOR_HIGH_ORANGE: i64 = 0xEA_58_0C;
const COLOR_WARNING_AMBER: i64 = 0xD9_77_06;
const COLOR_INFO_BLUE: i64 = 0x25_63_EB;

/// Failure produced while preparing a Discord outbound HTTP request before dialing (`AL-37.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscordPrepareError {
    /// Stored `alert_routes.config` failed `AL-31.2` / `AL-37.2` validation.
    InvalidConfig,
    /// Mandatory `alert_routes.secret_sealed` was missing, unreadable, or malformed (`route_secret_unreadable`).
    SecretUnreadable,
    /// Unsealed Discord webhook URL failed `AL-31.2` / `AL-23` / `AL-24` destination validation.
    Outbound(OutboundError),
}

/// Returns `true` if `ch` is a Unicode bidirectional/directionality formatting control character (`AL-37.3`).
#[must_use]
pub(crate) const fn is_unicode_bidi_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validates an optional Discord display `username` against `AL-31.2` and Discord Execute Webhook constraints
/// (`1..=80` UTF-8 bytes, trimmed, zero control/bidi characters, no triple backticks, no case-insensitive
/// `"discord"`/`"clyde"` substrings, not exact `"everyone"`/`"here"`).
#[must_use]
pub(crate) fn validate_discord_username(username: &str) -> bool {
    if username.is_empty() || username.len() > DISCORD_USERNAME_MAX_BYTES || username.trim() != username {
        return false;
    }
    if username.chars().any(|ch| ch.is_control() || is_unicode_bidi_char(ch)) {
        return false;
    }
    if username.contains("```") {
        return false;
    }
    let lower = username.to_ascii_lowercase();
    if lower == "everyone" || lower == "here" || lower.contains("discord") || lower.contains("clyde") {
        return false;
    }
    true
}

/// Single shared Discord webhook URL validator (`AL-31.2`, `AL-23`, `AL-24`, `AL-37.2`).
///
/// Enforces:
/// - `https://` on port `443` only (`parse_https_url(raw, &[443])`), zero `@` userinfo, `<= 2,048` B.
/// - Lowercased DNS host strictly `discord.com` or `discordapp.com` (`DestinationBlocked` otherwise).
/// - Zero query string and path strictly `/api/webhooks/<id>/<token>` where `<id>` is `1..=32` ASCII digits
///   and `<token>` is `1..=256` chars in `[A-Za-z0-9._-]` excluding `"."` and `".."` (`InvalidDestination` otherwise).
///
/// # Errors
///
/// Redacted [`OutboundError`] (`InvalidDestination`, `CredentialsInUrl`, or `DestinationBlocked`).
pub(crate) fn validate_discord_webhook_url(raw: &str) -> Result<ValidatedHttpsUrl, OutboundError> {
    let parsed = parse_https_url(raw, &[443])?;
    let ValidatedHost::Dns(ref host) = parsed.host else {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    };
    if host != "discord.com" && host != "discordapp.com" {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    }
    if parsed.path_and_query.contains('?') {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    let Some(rest) = parsed.path_and_query.strip_prefix("/api/webhooks/") else {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    };
    let Some((id_part, token_part)) = rest.split_once('/') else {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    };
    if token_part.contains('/') {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    if id_part.is_empty() || id_part.len() > 32 || !id_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    if token_part.is_empty()
        || token_part.len() > 256
        || token_part == "."
        || token_part == ".."
        || !token_part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    Ok(parsed)
}

/// Parses and validates stored `alert_routes.config` for `channel = "discord"` (`AL-31.2`, `AL-37.2`).
fn parse_discord_config(config_json: &str) -> Result<Option<String>, ()> {
    let config = AlertRouteConfig::from_stored_json(AlertChannel::Discord, config_json).map_err(|_| ())?;
    let AlertRouteConfig::Discord { username } = config else {
        return Err(());
    };
    if let Some(ref u) = username
        && !validate_discord_username(u)
    {
        return Err(());
    }
    Ok(username)
}

/// Recursively wipes any heap string buffers inside a rejected [`JsonValue`] tree (`TM-34`).
fn wipe_json_strings(val: &mut JsonValue) {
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
            for v in map.values_mut() {
                wipe_json_strings(v);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => {}
    }
}

/// Decrypts mandatory `alert_routes.secret_sealed` (`{"webhook_url":"..."}`) into a [`ZeroizingSecret`]
/// (`AL-31.2`, `AL-37.2`, `TM-34`).
///
/// Fails closed (`Err(())` -> `route_secret_unreadable`) when decryption fails, JSON is invalid, object length
/// is not `1`, or `"webhook_url"` is missing/empty/non-string. Moves the extracted string directly into
/// [`ZeroizingSecret`] and wipes all intermediate plaintext buffers unconditionally.
fn open_discord_webhook_url(sealing_keys: &SealingKeys, route_id: &Id, sealed: &Sealed) -> Result<ZeroizingSecret, ()> {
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
    match map.remove("webhook_url") {
        Some(JsonValue::Str(url)) if !url.is_empty() => Ok(ZeroizingSecret::from_bytes(url.into_bytes())),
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

/// Two-stage defense-in-depth plain-text sanitizer and Discord markdown/mention/URL neutralizer (`AL-37.3`,
/// `AL-2`, `TM-37`).
///
/// - **Stage 1:** Normalizes `\r\n`, `\r`, `\n`, `\t`, `U+0085`, `U+2028`, and `U+2029` to single ASCII
///   spaces `' '`, drops all remaining `char::is_control()` and Unicode bidi characters, and trims Unicode
///   whitespace (`str::trim()`). Running Stage 1 strictly before Stage 2 ensures embedded control/bidi chars
///   cannot smuggle a split `://` sequence that re-assembles into a clickable link.
/// - **Stage 2:** Single-pass escaping of Discord markdown metacharacters, `@` -> `@\u{200B}`, and
///   `://` -> `:\u{200B}//`, with atomic token-boundary checkpoint truncation to stay strictly within both
///   `max_units` (UTF-16 code units, which bounds both Unicode scalar count and UTF-16 length) and `max_bytes`
///   UTF-8 bytes without ever leaving an unescaped dangling `\` or bare `@`.
#[must_use]
pub fn escape_discord_text(input: &str, max_units: usize, max_bytes: usize) -> String {
    if max_units == 0 || max_bytes == 0 {
        return String::new();
    }

    // Stage 1: normalize line/tab separators, strip remaining controls + bidi chars, trim Unicode whitespace.
    let mut stage1 = String::with_capacity(input.len().min(max_bytes));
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
    let cleaned = stage1.trim();
    if cleaned.is_empty() {
        return String::new();
    }

    // Stage 2: single-pass markdown/mention/auto-link escaping + atomic token-boundary checkpoint truncation.
    let checkpoint_unit_limit = max_units.saturating_sub(3);
    let checkpoint_byte_limit = max_bytes.saturating_sub(3);
    let mut out = String::with_capacity(cleaned.len().min(max_bytes));
    let mut units: usize = 0;
    let mut bytes: usize = 0;
    let mut checkpoint_len: usize = 0;

    let mut idx: usize = 0;
    while idx < cleaned.len() {
        let rest = &cleaned[idx..];
        let (tok, advance): (&str, usize) = if rest.starts_with("://") {
            (":\u{200B}//", 3)
        } else {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            let adv = ch.len_utf8();
            let escaped = match ch {
                '\\' => "\\\\",
                '*' => "\\*",
                '_' => "\\_",
                '~' => "\\~",
                '`' => "\\`",
                '|' => "\\|",
                '[' => "\\[",
                ']' => "\\]",
                '(' => "\\(",
                ')' => "\\)",
                '<' => "\\<\u{200B}",
                '>' => "\\>",
                '#' => "\\#",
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

/// Formats a monitor `kind` consistently for both `content` and `fields[5]` (`AL-37.4`).
///
/// Wraps safe ASCII monitor kinds (`1..=64` bytes in `[a-z0-9_.-]`) in inline code ticks so underscores
/// (e.g., `defender_signature_age`) are not italicized by Discord Markdown; falls back to
/// [`escape_discord_text`] with `"unknown"` fallback otherwise.
#[must_use]
pub fn format_discord_kind(kind: &str) -> String {
    if !kind.is_empty()
        && kind.len() <= 64
        && kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
    {
        format!("`{kind}`")
    } else {
        let escaped = escape_discord_text(kind, 64, 192);
        if escaped.is_empty() { "unknown".to_owned() } else { escaped }
    }
}

/// Formats a Unix millisecond timestamp as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.sssZ`) using pure integer
/// civil-calendar arithmetic (`AL-37.4`, zero clock, clamped to `1970-01-01T00:00:00.000Z..=9999-12-31T23:59:59.999Z`).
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
    if buf.len() >= DISCORD_DETAIL_RAW_CAP_BYTES {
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
                if buf.len().saturating_add(ch.len_utf8()) > DISCORD_DETAIL_RAW_CAP_BYTES {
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
            if depth >= DISCORD_DETAIL_MAX_DEPTH {
                buf.push_str("...");
                return;
            }
            for (idx, item) in items.iter().take(DISCORD_DETAIL_MAX_NESTED_ITEMS).enumerate() {
                if idx > 0 {
                    buf.push_str(", ");
                }
                append_compact_detail_raw(item, depth + 1, buf);
                if buf.len() >= DISCORD_DETAIL_RAW_CAP_BYTES {
                    return;
                }
            }
            if items.len() > DISCORD_DETAIL_MAX_NESTED_ITEMS {
                let extra = items.len() - DISCORD_DETAIL_MAX_NESTED_ITEMS;
                let _ = write!(buf, ", +{extra} more");
            }
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                buf.push_str("none");
                return;
            }
            if depth >= DISCORD_DETAIL_MAX_DEPTH {
                buf.push_str("...");
                return;
            }
            for (idx, (k, v)) in map.iter().take(DISCORD_DETAIL_MAX_NESTED_ITEMS).enumerate() {
                if idx > 0 {
                    buf.push_str("; ");
                }
                append_compact_detail_raw(&JsonValue::Str(k.clone()), depth + 1, buf);
                buf.push('=');
                append_compact_detail_raw(v, depth + 1, buf);
                if buf.len() >= DISCORD_DETAIL_RAW_CAP_BYTES {
                    return;
                }
            }
            if map.len() > DISCORD_DETAIL_MAX_NESTED_ITEMS {
                let extra = map.len() - DISCORD_DETAIL_MAX_NESTED_ITEMS;
                let _ = write!(buf, "; +{extra} more");
            }
        }
    }
}

fn format_detail_value_escaped(val: &JsonValue) -> String {
    let escaped = match val {
        JsonValue::Str(s) => escape_discord_text(s, DISCORD_DETAIL_VAL_MAX_UNITS, DISCORD_DETAIL_VAL_MAX_BYTES),
        JsonValue::Null => "null".to_owned(),
        JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        JsonValue::Int(n) => n.to_string(),
        JsonValue::Array(_) | JsonValue::Object(_) => {
            let mut raw = String::new();
            append_compact_detail_raw(val, 0, &mut raw);
            escape_discord_text(&raw, DISCORD_DETAIL_VAL_MAX_UNITS, DISCORD_DETAIL_VAL_MAX_BYTES)
        }
    };
    if escaped.is_empty() { "(empty)".to_owned() } else { escaped }
}

/// Renders sorted `detail` JSON into a bounded, escaped plain-text summary for `embed.description` (`AL-37.4`).
#[must_use]
pub fn render_discord_detail_summary(detail: &BTreeMap<String, JsonValue>) -> String {
    if detail.is_empty() {
        return "No additional details.".to_owned();
    }

    let mut lines: Vec<String> = Vec::with_capacity(detail.len().min(DISCORD_DETAIL_MAX_ENTRIES) + 1);
    for (k, v) in detail.iter().take(DISCORD_DETAIL_MAX_ENTRIES) {
        let ek = escape_discord_text(k, DISCORD_DETAIL_KEY_MAX_UNITS, DISCORD_DETAIL_KEY_MAX_BYTES);
        let key_display = if ek.is_empty() { "(key)" } else { ek.as_str() };
        let val_display = format_detail_value_escaped(v);
        lines.push(format!("{key_display}: {val_display}"));
    }
    let truncated_keys = detail.len() > DISCORD_DETAIL_MAX_ENTRIES;

    let mut out = String::new();
    let mut units: usize = 0;
    let mut bytes: usize = 0;
    // Reserve room for "\n..." (4 units / 4 bytes) when appending lines so overflow indicator never exceeds caps.
    let overflow_suffix = "\n...";
    let reserve_units = 4usize;
    let reserve_bytes = 4usize;
    let mut truncated = false;

    for (idx, line) in lines.iter().enumerate() {
        let sep_len = usize::from(idx > 0);
        let line_units = line.encode_utf16().count();
        let line_bytes = line.len();
        let more_after = truncated_keys || idx + 1 < lines.len();
        let limit_units =
            if more_after { DISCORD_EMBED_DESC_MAX_UNITS - reserve_units } else { DISCORD_EMBED_DESC_MAX_UNITS };
        let limit_bytes =
            if more_after { DISCORD_EMBED_DESC_MAX_BYTES - reserve_bytes } else { DISCORD_EMBED_DESC_MAX_BYTES };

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
        } else if units + reserve_units <= DISCORD_EMBED_DESC_MAX_UNITS
            && bytes + reserve_bytes <= DISCORD_EMBED_DESC_MAX_BYTES
        {
            out.push_str(overflow_suffix);
        }
    }

    if out.is_empty() { "No additional details.".to_owned() } else { out }
}

fn embed_field(name: &str, value: String) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("inline".to_owned(), JsonValue::Bool(true));
    map.insert("name".to_owned(), JsonValue::Str(name.to_owned()));
    map.insert("value".to_owned(), JsonValue::Str(value));
    JsonValue::Object(map)
}

fn embed_color(state: AlertState, severity: AlertSeverity) -> i64 {
    if state == AlertState::Resolved {
        return COLOR_RESOLVED_GREEN;
    }
    match severity {
        AlertSeverity::Critical => COLOR_CRITICAL_RED,
        AlertSeverity::High => COLOR_HIGH_ORANGE,
        AlertSeverity::Warning => COLOR_WARNING_AMBER,
        AlertSeverity::Info => COLOR_INFO_BLUE,
    }
}

fn severity_upper(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "INFO",
        AlertSeverity::Warning => "WARNING",
        AlertSeverity::High => "HIGH",
        AlertSeverity::Critical => "CRITICAL",
    }
}

fn state_headline_label(state: AlertState, flapping: bool) -> &'static str {
    match (state, flapping) {
        (AlertState::Resolved, _) => "RESOLVED",
        (AlertState::Open, true) => "OPEN (FLAPPING)",
        (AlertState::Open, false) => "OPEN",
        (AlertState::Acknowledged, true) => "ACKNOWLEDGED (FLAPPING)",
        (AlertState::Acknowledged, false) => "ACKNOWLEDGED",
    }
}

fn state_field_value(state: AlertState, flapping: bool) -> String {
    if flapping && state != AlertState::Resolved {
        format!("{} (flapping)", state.as_str())
    } else {
        state.as_str().to_owned()
    }
}

fn allowed_mentions_none() -> JsonValue {
    JsonValue::Object(BTreeMap::from([("parse".to_owned(), JsonValue::Array(Vec::new()))]))
}

/// Builds the deterministic Discord webhook JSON payload for a real alert event (`AL-37.3`, `AL-37.4`).
#[must_use]
pub fn build_real_discord_body(snap: &AlertDeliverySnapshot, username: Option<&str>) -> Vec<u8> {
    let view = resolve_snapshot_view(snap);
    let formatted_kind = format_discord_kind(&snap.alert_kind);
    let prefix = format!(
        "[{}] [{}] {formatted_kind}: ",
        severity_upper(view.severity),
        state_headline_label(snap.event_state_after, snap.event_flapping),
    );
    let prefix_units = prefix.encode_utf16().count();
    let prefix_bytes = prefix.len();
    let title_units_budget = DISCORD_CONTENT_MAX_UNITS.saturating_sub(prefix_units);
    let title_bytes_budget = DISCORD_CONTENT_MAX_BYTES.saturating_sub(prefix_bytes);
    let escaped_content_title = escape_discord_text(&snap.alert_title, title_units_budget, title_bytes_budget);
    let content_title =
        if escaped_content_title.is_empty() { "(untitled alert)" } else { escaped_content_title.as_str() };
    let content = format!("{prefix}{content_title}");

    let escaped_embed_title =
        escape_discord_text(&snap.alert_title, DISCORD_EMBED_TITLE_MAX_UNITS, DISCORD_EMBED_TITLE_MAX_BYTES);
    let embed_title = if escaped_embed_title.is_empty() { "(untitled alert)".to_owned() } else { escaped_embed_title };

    let description = render_discord_detail_summary(&view.detail);
    let color = embed_color(snap.event_state_after, view.severity);
    let timestamp = format_rfc3339_utc_ms(snap.event_occurred_ms);

    let fields = vec![
        embed_field("Tenant", snap.tenant_id.as_str().to_owned()),
        embed_field("Incident", snap.alert_id.as_str().to_owned()),
        embed_field("Event", snap.alert_event_id.as_str().to_owned()),
        embed_field("Sequence / Kind", format!("#{} ({})", snap.event_seq, snap.event_kind.as_str())),
        embed_field("State", state_field_value(snap.event_state_after, snap.event_flapping)),
        embed_field("Severity / Monitor", format!("{} / {formatted_kind}", view.severity.as_str())),
    ];

    let footer = JsonValue::Object(BTreeMap::from([(
        "text".to_owned(),
        JsonValue::Str(format!("OwnRMM · {} · seq {}", snap.event_kind.as_str(), snap.event_seq)),
    )]));

    let mut embed = BTreeMap::new();
    embed.insert("color".to_owned(), JsonValue::Int(color));
    embed.insert("description".to_owned(), JsonValue::Str(description));
    embed.insert("fields".to_owned(), JsonValue::Array(fields));
    embed.insert("footer".to_owned(), footer);
    embed.insert("timestamp".to_owned(), JsonValue::Str(timestamp));
    embed.insert("title".to_owned(), JsonValue::Str(embed_title));

    let mut body = BTreeMap::new();
    body.insert("allowed_mentions".to_owned(), allowed_mentions_none());
    body.insert("content".to_owned(), JsonValue::Str(content));
    body.insert("embeds".to_owned(), JsonValue::Array(vec![JsonValue::Object(embed)]));
    if let Some(name) = username {
        body.insert("username".to_owned(), JsonValue::Str(name.to_owned()));
    }

    json::to_canonical(&JsonValue::Object(body))
}

/// Builds the deterministic Discord webhook JSON payload for synchronous test-send (`AL-34.2`, `AL-37.4`).
#[must_use]
pub fn build_test_discord_body(tenant_id: &Id, now_ms: u64, username: Option<&str>) -> Vec<u8> {
    let zero_id = Id::from_bytes([0u8; 16]);
    let timestamp = format_rfc3339_utc_ms(now_ms);
    let fields = vec![
        embed_field("Tenant", tenant_id.as_str().to_owned()),
        embed_field("Incident", zero_id.as_str().to_owned()),
        embed_field("Event", zero_id.as_str().to_owned()),
        embed_field("Sequence / Kind", "#0 (test)".to_owned()),
        embed_field("State", "open".to_owned()),
        embed_field("Severity / Monitor", "info / `test`".to_owned()),
    ];
    let footer =
        JsonValue::Object(BTreeMap::from([("text".to_owned(), JsonValue::Str("OwnRMM · test · seq 0".to_owned()))]));

    let mut embed = BTreeMap::new();
    embed.insert("color".to_owned(), JsonValue::Int(COLOR_INFO_BLUE));
    embed.insert("description".to_owned(), JsonValue::Str("Connectivity test from OwnRMM.".to_owned()));
    embed.insert("fields".to_owned(), JsonValue::Array(fields));
    embed.insert("footer".to_owned(), footer);
    embed.insert("timestamp".to_owned(), JsonValue::Str(timestamp));
    embed.insert("title".to_owned(), JsonValue::Str("OwnRMM test notification".to_owned()));

    let mut body = BTreeMap::new();
    body.insert("allowed_mentions".to_owned(), allowed_mentions_none());
    body.insert("content".to_owned(), JsonValue::Str("[INFO] [TEST] OwnRMM test notification".to_owned()));
    body.insert("embeds".to_owned(), JsonValue::Array(vec![JsonValue::Object(embed)]));
    if let Some(name) = username {
        body.insert("username".to_owned(), JsonValue::Str(name.to_owned()));
    }

    json::to_canonical(&JsonValue::Object(body))
}

/// Validates stored Discord config and unseals/re-validates the mandatory webhook URL into a [`ZeroizingSecret`]
/// before preparing an [`OutboundHttpRequest`] (`AL-37.2`).
fn prepare_discord_target(
    route_id: &Id,
    config_json: &str,
    secret_sealed: Option<&Sealed>,
    sealing_keys: &SealingKeys,
) -> Result<(Option<String>, ZeroizingSecret), DiscordPrepareError> {
    let username = parse_discord_config(config_json).map_err(|()| DiscordPrepareError::InvalidConfig)?;
    let sealed = secret_sealed.ok_or(DiscordPrepareError::SecretUnreadable)?;
    let url_secret =
        open_discord_webhook_url(sealing_keys, route_id, sealed).map_err(|()| DiscordPrepareError::SecretUnreadable)?;
    let url_str = std::str::from_utf8(url_secret.as_bytes()).map_err(|_| DiscordPrepareError::SecretUnreadable)?;
    let _validated = validate_discord_webhook_url(url_str).map_err(DiscordPrepareError::Outbound)?;
    Ok((username, url_secret))
}

/// Prepares a validated outbound HTTP request for a background Discord alert delivery (`AL-37`).
///
/// # Errors
///
/// [`DiscordPrepareError`] if stored config, sealed secret, or destination URL fails validation (zero dials).
pub(crate) fn prepare_real_discord_request(
    snap: &AlertDeliverySnapshot,
    sealing_keys: &SealingKeys,
) -> Result<OutboundHttpRequest, DiscordPrepareError> {
    let (username, url_secret) = prepare_discord_target(
        &snap.alert_route_id,
        &snap.route_config_json,
        snap.route_secret_sealed.as_ref(),
        sealing_keys,
    )?;
    let body = build_real_discord_body(snap, username.as_deref());
    let url = String::from_utf8(url_secret.as_bytes().to_vec()).map_err(|_| DiscordPrepareError::SecretUnreadable)?;
    drop(url_secret);
    Ok(OutboundHttpRequest {
        method: OutboundMethod::Post,
        url,
        headers: vec![OutboundHeader::plain("Content-Type", "application/json")],
        body,
        max_response_body_bytes: None,
    })
}

/// Prepares a validated outbound HTTP request for synchronous Discord test-send (`AL-34.2`, `AL-37`).
///
/// # Errors
///
/// [`DiscordPrepareError`] if stored config, sealed secret, or destination URL fails validation (zero dials).
pub(crate) fn prepare_test_discord_request(
    tenant_id: &Id,
    target: &AlertRouteTestTarget,
    sealing_keys: &SealingKeys,
    now_ms: u64,
) -> Result<OutboundHttpRequest, DiscordPrepareError> {
    let (username, url_secret) =
        prepare_discord_target(&target.id, &target.config_json, target.secret_sealed.as_ref(), sealing_keys)?;
    let body = build_test_discord_body(tenant_id, now_ms, username.as_deref());
    let url = String::from_utf8(url_secret.as_bytes().to_vec()).map_err(|_| DiscordPrepareError::SecretUnreadable)?;
    drop(url_secret);
    Ok(OutboundHttpRequest {
        method: OutboundMethod::Post,
        url,
        headers: vec![OutboundHeader::plain("Content-Type", "application/json")],
        body,
        max_response_body_bytes: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_proto::alert::{AlertDeliveryStatus, AlertEventKind};

    fn sample_snapshot() -> AlertDeliverySnapshot {
        AlertDeliverySnapshot {
            delivery_id: Id::parse("00000001-0000-4000-8000-000000000001").expect("id"),
            tenant_id: Id::parse("00000001-0000-4000-8000-000000000002").expect("id"),
            alert_id: Id::parse("00000001-0000-4000-8000-000000000003").expect("id"),
            alert_event_id: Id::parse("00000001-0000-4000-8000-000000000004").expect("id"),
            alert_route_id: Id::parse("00000001-0000-4000-8000-000000000005").expect("id"),
            status: AlertDeliveryStatus::Pending,
            attempt_count: 0,
            max_attempts: 5,
            rate_limit_deferrals: 0,
            next_attempt_at_ms: None,
            event_seq: 1,
            event_kind: AlertEventKind::Opened,
            event_state_after: AlertState::Open,
            event_severity: AlertSeverity::High,
            event_flapping: false,
            event_detail_json: r#"{"free_kib":1024,"mount":"C:\\"}"#.to_owned(),
            event_occurred_ms: 1_797_811_200_123,
            alert_kind: "defender_signature_age".to_owned(),
            alert_title: "Disk low on ws-01".to_owned(),
            alert_severity: AlertSeverity::High,
            alert_detail_json: r#"{"free_kib":1024,"mount":"C:\\"}"#.to_owned(),
            route_channel: AlertChannel::Discord,
            route_enabled: true,
            route_config_json: "{}".to_owned(),
            route_secret_sealed: None,
        }
    }

    #[test]
    fn al_31_al_37_validate_discord_username_and_webhook_url() {
        assert!(validate_discord_username("OwnRMM Alerts"));
        assert!(validate_discord_username("Clinic Ops Bot"));
        assert!(validate_discord_username(&"a".repeat(80)));

        for bad_user in [
            "",
            "   ",
            " leading",
            "trailing ",
            &"a".repeat(81),
            "bad\nline",
            "bad\u{202E}bidi",
            "My Discord Bot",
            "cLyDe helper",
            "everyone",
            "HERE",
            "code ``` block",
        ] {
            assert!(!validate_discord_username(bad_user), "must reject username {bad_user:?}");
        }

        let prefix = "api/webhooks";
        assert!(validate_discord_webhook_url(&format!("https://discord.com/{prefix}/123456789/abc_DEF-1.2")).is_ok());
        assert!(
            validate_discord_webhook_url(&format!("https://DISCORDAPP.COM:443/{prefix}/123456789/abc_DEF-1.2")).is_ok()
        );

        assert_eq!(
            validate_discord_webhook_url(&format!("https://evil.example.com/{prefix}/123456/tok")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_discord_webhook_url(&format!("https://93.184.216.34/{prefix}/123456/tok")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_discord_webhook_url(&format!("https://127.0.0.1/{prefix}/123456/tok")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_discord_webhook_url(&format!("https://discord.com:8443/{prefix}/123456/tok")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_discord_webhook_url(&format!("https://user:pass@discord.com/{prefix}/123456/tok"))
                .unwrap_err()
                .kind,
            OutboundErrorKind::CredentialsInUrl
        );
        for bad_path in [
            format!("http://discord.com/{prefix}/123456/tok"),
            format!("https://discord.com/{prefix}/123456/tok?wait=true"),
            format!("https://discord.com/{prefix}/123456/."),
            format!("https://discord.com/{prefix}/123456/.."),
            format!("https://discord.com/{prefix}/notdigits/tok"),
            format!("https://discord.com/{prefix}/123456/tok/extra"),
            "https://discord.com/api/v10/channels/1".to_owned(),
        ] {
            assert_eq!(
                validate_discord_webhook_url(&bad_path).unwrap_err().kind,
                OutboundErrorKind::InvalidDestination,
                "must reject {bad_path}"
            );
        }
    }

    #[test]
    fn al_37_two_stage_escape_neutralizes_mentions_markdown_bidi_and_smuggled_urls() {
        let hostile = "@everyone @here <@123456> <@!789> <@&987654> <#555> **bold** __u__ ~~s~~ `code` ||sp|| [a](https://evil.test) # hdr > q \\path";
        let escaped = escape_discord_text(hostile, 512, 1_536);
        assert!(!escaped.contains("@everyone"));
        assert!(!escaped.contains("@here"));
        assert!(!escaped.contains("<@"));
        assert!(!escaped.contains("<@&"));
        assert!(!escaped.contains("https://"));
        assert!(escaped.contains("@\u{200B}everyone"));
        assert!(escaped.contains("@\u{200B}here"));
        assert!(escaped.contains("\\<\u{200B}@\u{200B}123456\\>"));
        assert!(escaped.contains("\\<\u{200B}@\u{200B}&987654\\>"));
        assert!(!escaped.contains("<#"));
        assert!(escaped.contains(":\u{200B}//evil.test"));
        assert!(escaped.contains("\\\\path"));

        // Q-87 finding #3: control or bidi characters splitting `://` or `@everyone` must NEVER re-assemble!
        let smuggled_ctrl = escape_discord_text("https:\x07//evil.com/phish", 128, 256);
        assert!(
            !smuggled_ctrl.contains("https://"),
            "control char must not bypass :// neutralization: {smuggled_ctrl}"
        );
        assert!(smuggled_ctrl.contains("https:\u{200B}//evil.com/phish"));

        let smuggled_bidi = escape_discord_text("https:\u{200E}//evil.com/phish", 128, 256);
        assert!(!smuggled_bidi.contains("https://"), "bidi char must not bypass :// neutralization: {smuggled_bidi}");
        assert!(smuggled_bidi.contains("https:\u{200B}//evil.com/phish"));

        let smuggled_mention = escape_discord_text("@\u{202E}everyone", 128, 256);
        assert!(!smuggled_mention.contains("@everyone"));
        assert!(!smuggled_mention.contains('\u{202E}'));
        assert_eq!(smuggled_mention, "@\u{200B}everyone");

        // Line & paragraph separators normalize to spaces rather than concatenating words.
        assert_eq!(escape_discord_text("a\r\nb\nc\td\u{0085}e\u{2028}f\u{2029}g", 64, 128), "a b c d e f g");

        // Exact-fit does not truncate; overflow truncates atomically without dangling `\` or bare `@`.
        assert_eq!(escape_discord_text("abcde", 5, 5), "abcde");
        assert_eq!(escape_discord_text("abcdef", 5, 5), "ab...");
        let star_trunc = escape_discord_text("a*bcdef", 5, 5);
        assert_eq!(star_trunc, "a...");
        assert!(!star_trunc.ends_with('\\'));
        let at_trunc = escape_discord_text("@everyone", 5, 5);
        assert_eq!(at_trunc, "...");
        assert!(!at_trunc.contains('@'));

        // Supplementary-plane emoji count as 2 UTF-16 units and 4 UTF-8 bytes.
        let emoji = "🚨🚨🚨🚨";
        let emoji_trunc = escape_discord_text(emoji, 6, 24);
        assert!(emoji_trunc.encode_utf16().count() <= 6, "utf16={}", emoji_trunc.encode_utf16().count());
        assert_eq!(emoji_trunc, "🚨...");
    }

    #[test]
    fn al_37_rfc3339_timestamp_and_payload_limits_hold_on_adversarial_inputs() {
        assert_eq!(format_rfc3339_utc_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_rfc3339_utc_ms(1_709_164_800_000), "2024-02-29T00:00:00.000Z");
        assert_eq!(format_rfc3339_utc_ms(1_700_000_000_456), "2023-11-14T22:13:20.456Z");
        assert_eq!(format_rfc3339_utc_ms(MAX_RFC3339_MS), "9999-12-31T23:59:59.999Z");
        assert_eq!(format_rfc3339_utc_ms(u64::MAX), "9999-12-31T23:59:59.999Z");

        assert_eq!(format_discord_kind("defender_signature_age"), "`defender_signature_age`");
        assert_eq!(format_discord_kind(""), "unknown");
        assert_eq!(format_discord_kind("bad`kind"), "bad\\`kind");

        // Build adversarial huge detail (> 30 keys, huge strings, deep nesting, control-only title).
        let mut big_detail = BTreeMap::new();
        for i in 0..32 {
            let arr: Vec<JsonValue> =
                (0..20).map(|j| JsonValue::Str(format!("@everyone item-{i}-{j} {}", "*".repeat(40)))).collect();
            big_detail.insert(format!("key_{i:02}_{}", "_".repeat(80)), JsonValue::Array(arr));
        }
        let mut snap = sample_snapshot();
        snap.alert_title = " \x07\u{202E}\n\t ".to_owned();
        snap.event_detail_json = String::from_utf8(json::to_canonical(&JsonValue::Object(big_detail))).expect("utf8");

        let body = build_real_discord_body(&snap, Some("OwnRMM Alerts"));
        assert!(body.len() <= 16 * 1024, "body must stay <= 16 KiB (was {} B)", body.len());

        let parsed = json::parse(&body, 64 * 1024).expect("valid canonical JSON");
        let JsonValue::Object(root) = parsed else { panic!("object") };
        assert_eq!(root.get("username"), Some(&JsonValue::Str("OwnRMM Alerts".to_owned())));
        assert_eq!(
            root.get("allowed_mentions"),
            Some(&JsonValue::Object(BTreeMap::from([("parse".to_owned(), JsonValue::Array(vec![]))])))
        );
        let Some(JsonValue::Str(content)) = root.get("content") else { panic!("content") };
        assert!(content.encode_utf16().count() <= DISCORD_CONTENT_MAX_UNITS);
        assert!(content.ends_with("(untitled alert)"), "empty title fallback in content: {content}");

        let Some(JsonValue::Array(embeds)) = root.get("embeds") else { panic!("embeds") };
        assert_eq!(embeds.len(), 1);
        let JsonValue::Object(embed) = &embeds[0] else { panic!("embed obj") };
        let Some(JsonValue::Str(title)) = embed.get("title") else { panic!("title") };
        assert_eq!(title, "(untitled alert)");
        let Some(JsonValue::Str(desc)) = embed.get("description") else { panic!("desc") };
        assert!(desc.encode_utf16().count() <= DISCORD_EMBED_DESC_MAX_UNITS);
        assert!(desc.len() <= DISCORD_EMBED_DESC_MAX_BYTES);
        assert!(!desc.contains("@everyone"));
        let Some(JsonValue::Array(fields)) = embed.get("fields") else { panic!("fields") };
        assert_eq!(fields.len(), 6);
        let Some(JsonValue::Object(footer)) = embed.get("footer") else { panic!("footer") };
        let Some(JsonValue::Str(footer_text)) = footer.get("text") else { panic!("footer text") };

        let mut total_embed_units =
            title.encode_utf16().count() + desc.encode_utf16().count() + footer_text.encode_utf16().count();
        for f in fields {
            let JsonValue::Object(fm) = f else { panic!("field obj") };
            let Some(JsonValue::Str(n)) = fm.get("name") else { panic!("name") };
            let Some(JsonValue::Str(v)) = fm.get("value") else { panic!("value") };
            assert!(!n.is_empty() && n.encode_utf16().count() <= 256);
            assert!(!v.is_empty() && v.encode_utf16().count() <= 1_024);
            total_embed_units += n.encode_utf16().count() + v.encode_utf16().count();
        }
        assert!(total_embed_units <= 3_000, "combined embed units {total_embed_units} must be well below 6,000");

        // Resolved state uses green and suppresses `(flapping)` label even if `event_flapping` were true.
        let mut resolved = sample_snapshot();
        resolved.event_state_after = AlertState::Resolved;
        resolved.event_kind = AlertEventKind::Recovered;
        resolved.event_flapping = true;
        let res_body = build_real_discord_body(&resolved, None);
        let JsonValue::Object(res_root) = json::parse(&res_body, 64 * 1024).expect("json") else { panic!("obj") };
        assert!(!res_root.contains_key("username"));
        let JsonValue::Array(res_embeds) = res_root.get("embeds").expect("embeds") else { panic!("arr") };
        let JsonValue::Object(res_embed) = &res_embeds[0] else { panic!("obj") };
        assert_eq!(res_embed.get("color"), Some(&JsonValue::Int(COLOR_RESOLVED_GREEN)));
        let JsonValue::Array(res_fields) = res_embed.get("fields").expect("fields") else { panic!("fields") };
        let JsonValue::Object(state_field) = &res_fields[4] else { panic!("state field") };
        assert_eq!(state_field.get("value"), Some(&JsonValue::Str("resolved".to_owned())));
    }
}
