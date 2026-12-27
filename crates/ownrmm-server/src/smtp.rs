//! SMTP email notification channel adapter (`P2.6e` Session 6; `docs/spec/alerting.md`, `AL-2`, `AL-4`,
//! `AL-22` to `AL-28`, `AL-31.6`, `AL-34`, `AL-41`; `docs/spec/threat-model.md`, `TM-34`, `TM-37`, `TM-38`).
//!
//! Built clean-room (`D-1`) from primary IETF specifications:
//! - RFC 5321 (SMTP commands, reply codes & multiline framing, §4.5.2 dot-stuffing, §4.5.3.1 limits)
//! - RFC 5322 (Internet Message Format: §2.1.1 line lengths, §3.3 Date, §3.6.4 Message-ID/References/In-Reply-To)
//! - RFC 3207 (STARTTLS §4 upgrade & §4.2 mandatory pre-TLS capability discard)
//! - RFC 8314 (§3.3 Implicit TLS on port `465`)
//! - RFC 4954 / RFC 4616 (SMTP `AUTH PLAIN` / `AUTH LOGIN` over TLS only)
//! - RFC 2045 / RFC 2046 (`MIME-Version: 1.0`, `text/plain; charset=utf-8`, `quoted-printable`)
//! - RFC 2047 (MIME `=?UTF-8?B?...?=` Subject encoded-words)
//! - RFC 3834 (§5 `Auto-Submitted: auto-generated`)
//! - RFC 4648 (§4 standard padded Base64)
//!
//! Security guarantees:
//! - Re-validates stored `config` (`(port, tls_mode)`, `from_address`, `to_addresses`, `username`, and `host`
//!   against `AL-23.4` + `AL-24`) strictly before unsealing secrets, consuming send rate tokens, or dialing.
//! - Enforces mandatory TLS: Implicit TLS on port `465` or mandatory `STARTTLS` on port `587` with CVE-2011-0411
//!   trailing-byte rejection, fresh empty post-TLS read buffer, and RFC 3207 §4.2 pre-TLS capability discard;
//!   never falls back to plaintext or `HELO`.
//! - Runs `AUTH PLAIN` (two-step) or `AUTH LOGIN` strictly over verified TLS (`webpki-roots`, TLS 1.2/1.3,
//!   `Wall` clock, strict SNI/IP SAN), pre-allocating and zeroizing every credential buffer without `unsafe`,
//!   dropping credentials immediately after `AUTH` completes, and never downgrading an authenticated route.
//! - Emits strictly plain-text RFC 5322 emails (`text/plain; charset=utf-8`, `quoted-printable`, never HTML or
//!   attachments), sanitizes all untrusted endpoint text via two-stage [`sanitize_plain_text`], defends against
//!   CRLF header injection and RFC 2047 smuggling, and leaks zero credentials, mailboxes, hostnames, IPs, email
//!   contents, or remote SMTP reply text in errors, DB columns, API responses, audit entries, or logs (`AL-28`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::time::Duration;

use ownrmm_db::credentials::{Sealed, SealingKeys};
use ownrmm_db::{AlertDeliverySnapshot, AlertRouteTestTarget};
use ownrmm_proto::alert::{AlertChannel, AlertSeverity};
use ownrmm_proto::api::{AlertRouteConfig, SmtpTlsMode};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value as JsonValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::delivery::{
    MAX_RFC3339_MS, ZeroizingSecret, format_rfc3339_utc_ms, is_safe_alert_kind, open_sealed_json_string,
    render_detail_summary_bounded, resolve_snapshot_view, sanitize_plain_text, severity_upper, state_field_value,
    state_headline_label,
};
use crate::outbound::{
    OutboundClient, OutboundError, OutboundErrorKind, TlsChannel, ValidatedHost, remaining_budget, validate_target_host,
};

/// Explicit SMTP Implicit TLS port (`RFC 8314 §3.3`, `AL-31.6`).
pub const SMTP_PORT_IMPLICIT_TLS: u16 = 465;

/// Explicit SMTP Submission STARTTLS port (`RFC 3207`, `RFC 6409`, `AL-31.6`).
pub const SMTP_PORT_STARTTLS: u16 = 587;

/// Maximum recipient mailboxes on an SMTP route (`AL-31.6`).
pub const SMTP_MAX_RECIPIENTS: usize = 20;

/// Maximum UTF-8 bytes allowed for an SMTP AUTH username (`AL-31.6`).
pub const SMTP_USERNAME_MAX_BYTES: usize = 256;

/// Maximum UTF-8 bytes allowed for an SMTP AUTH password (`AL-31.6`).
pub const SMTP_PASSWORD_MAX_BYTES: usize = 512;

/// Maximum single SMTP reply line length in bytes including `\r\n` (`AL-41.3`).
const SMTP_MAX_REPLY_LINE_BYTES: usize = 2_048;

/// Maximum number of lines accepted in one multiline SMTP reply (`AL-41.3`).
const SMTP_MAX_REPLY_LINES: usize = 64;

/// Maximum total bytes accepted across all lines of one SMTP reply (`16 KiB`, `AL-41.3`).
const SMTP_MAX_REPLY_TOTAL_BYTES: usize = 16 * 1024;

/// Bounded timeout for best-effort `QUIT` after `DATA` completion or early abort (`AL-41.3`).
const SMTP_QUIT_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum UTF-16 units for the raw SMTP Subject headline (`AL-41.4`).
const SMTP_SUBJECT_MAX_UNITS: usize = 200;

/// Maximum UTF-8 bytes for the raw SMTP Subject headline (`AL-41.4`).
const SMTP_SUBJECT_MAX_BYTES: usize = 400;

/// Maximum UTF-8 bytes per RFC 2047 `=?UTF-8?B?...?=` chunk (`39` B -> `52` Base64 chars -> `64`-char word ->
/// line 1 `9 + 64 = 73 <= 76` RFC 2047 §2 line ceiling, `AL-41.4`).
const RFC2047_MAX_CHUNK_BYTES: usize = 39;

/// Maximum UTF-16 units for the sanitized alert title inside the SMTP body (`AL-41.4`).
const SMTP_BODY_TITLE_MAX_UNITS: usize = 256;

/// Maximum UTF-8 bytes for the sanitized alert title inside the SMTP body (`AL-41.4`).
const SMTP_BODY_TITLE_MAX_BYTES: usize = 768;

/// Maximum UTF-8 bytes per rendered detail value inside the SMTP body (`AL-41.4`).
const SMTP_DETAIL_VAL_MAX_BYTES: usize = 768;

/// Maximum UTF-16 units for the rendered detail summary inside the SMTP body (`AL-41.4`).
const SMTP_DETAIL_MAX_UNITS: usize = 1_500;

/// Maximum UTF-8 bytes for the rendered detail summary inside the SMTP body (`AL-41.4`).
const SMTP_DETAIL_MAX_BYTES: usize = 4_500;

/// Guaranteed upper bound for serialized RFC 5322 message size before wire dot-stuffing (`32 KiB < 64 KiB`, `AL-41.4`).
pub const SMTP_MESSAGE_GUARANTEED_MAX_BYTES: usize = 32 * 1024;

/// Standard RFC 4648 §4 Base64 alphabet (with `=` padding — NEVER base64url, `AL-41.3`).
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Failure produced while preparing an SMTP delivery before dialing (`AL-41.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmtpPrepareError {
    /// Stored `alert_routes.config` failed `AL-31.6` / `AL-41.2` validation (or unauthenticated route carried a secret).
    InvalidConfig,
    /// Authenticated route's `secret_sealed` was missing, unreadable, malformed, extra-keyed, empty, or contained
    /// control characters (`route_secret_unreadable`).
    SecretUnreadable,
    /// Destination host or payload size failed `AL-23.4` / `AL-24` / `AL-27.3` validation.
    Outbound(OutboundError),
}

/// Zeroizing byte buffer for transient SMTP AUTH wire payloads (`TM-34`, `AL-41.3`, zero `unsafe`).
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }
}

/// Encodes `bytes` using standard RFC 4648 §4 Base64 (`+`/`/` with `=` padding) pre-allocated to exact capacity.
#[must_use]
pub fn encode_base64_standard(bytes: &[u8]) -> String {
    let encoded_len = bytes.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(encoded_len);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(B64_STD[usize::from(b0 >> 2)]));
        out.push(char::from(B64_STD[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]));
        if chunk.len() > 1 {
            out.push(char::from(B64_STD[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(B64_STD[usize::from(b2 & 0x3f)]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Encodes secret `bytes` into a zeroizing standard RFC 4648 §4 Base64 SMTP line (`<b64>\r\n`) pre-allocated to
/// exact capacity (`TM-34`, `AL-41.3`).
fn encode_base64_line_zeroizing(bytes: &[u8]) -> ZeroizingBytes {
    let encoded_len = bytes.len().div_ceil(3) * 4;
    let mut out = Vec::with_capacity(encoded_len + 2);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(B64_STD[usize::from(b0 >> 2)]);
        out.push(B64_STD[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
        if chunk.len() > 1 {
            out.push(B64_STD[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))]);
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(B64_STD[usize::from(b2 & 0x3f)]);
        } else {
            out.push(b'=');
        }
    }
    out.extend_from_slice(b"\r\n");
    ZeroizingBytes(out)
}

/// Validates a strict ASCII RFC 5321 mailbox (`local@domain`, `3..=254` B, zero CR/LF/whitespace/control chars,
/// `AL-31.6`, `AL-41.2`). Shared with `alert_routes.rs`.
#[must_use]
pub(crate) fn validate_smtp_mailbox(raw: &str) -> bool {
    if raw.len() < 3 || raw.len() > 254 || !raw.is_ascii() {
        return false;
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    if domain.contains('@') {
        return false;
    }
    if local.is_empty() || local.len() > 64 || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    let local_ok = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    });
    if !local_ok {
        return false;
    }
    // Domain must be a valid multi-label RFC 1123 ASCII hostname (`<= 253` B, non-digit TLD).
    if domain.is_empty() || domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    !tld.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

/// Validates an SMTP AUTH username (`1..=256` valid UTF-8 bytes, zero `char::is_control()`, `AL-31.6`).
#[must_use]
pub(crate) fn validate_smtp_username(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= SMTP_USERNAME_MAX_BYTES && !raw.chars().any(char::is_control)
}

/// Validates an SMTP AUTH password (`1..=512` valid UTF-8 bytes, zero `char::is_control()`, `AL-31.6`).
#[must_use]
pub(crate) fn validate_smtp_password(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= SMTP_PASSWORD_MAX_BYTES && !raw.chars().any(char::is_control)
}

/// Validates `(port, tls_mode)` strictly as `(465, ImplicitTls)` or `(587, Starttls)` (`AL-31.6`).
#[must_use]
pub(crate) const fn validate_smtp_port_mode(port: u16, tls_mode: SmtpTlsMode) -> bool {
    matches!(
        (port, tls_mode),
        (SMTP_PORT_IMPLICIT_TLS, SmtpTlsMode::ImplicitTls) | (SMTP_PORT_STARTTLS, SmtpTlsMode::Starttls)
    )
}

/// Validates all non-host fields of an SMTP route configuration (`AL-31.6`, `AL-41.2`). Shared with `alert_routes.rs`.
pub(crate) fn validate_smtp_config_fields(
    port: u16,
    tls_mode: SmtpTlsMode,
    from_address: &str,
    to_addresses: &[String],
    username: Option<&str>,
) -> Result<(), ()> {
    if !validate_smtp_port_mode(port, tls_mode) {
        return Err(());
    }
    if !validate_smtp_mailbox(from_address) {
        return Err(());
    }
    if to_addresses.is_empty() || to_addresses.len() > SMTP_MAX_RECIPIENTS {
        return Err(());
    }
    let mut seen = BTreeSet::new();
    for addr in to_addresses {
        if !validate_smtp_mailbox(addr) {
            return Err(());
        }
        if !seen.insert(addr.to_ascii_lowercase()) {
            return Err(());
        }
    }
    if let Some(u) = username
        && !validate_smtp_username(u)
    {
        return Err(());
    }
    Ok(())
}

/// Extracts the lowercased ASCII domain portion of an already-validated SMTP mailbox (`AL-41.3`).
fn mailbox_domain_lower(mailbox: &str) -> Result<String, SmtpPrepareError> {
    let Some((_, domain)) = mailbox.split_once('@') else {
        return Err(SmtpPrepareError::InvalidConfig);
    };
    Ok(domain.to_ascii_lowercase())
}

/// Validated non-secret SMTP route configuration ready for delivery (`AL-41.2`).
struct ValidatedSmtpConfig {
    host: ValidatedHost,
    port: u16,
    tls_mode: SmtpTlsMode,
    from_address: String,
    from_domain: String,
    to_addresses: Vec<String>,
    username: Option<String>,
}

/// Parses and validates stored `alert_routes.config` for `channel = "smtp"` strictly BEFORE unsealing secrets
/// (`AL-31.6`, `AL-41.2`).
fn parse_and_validate_smtp_config(config_json: &str) -> Result<ValidatedSmtpConfig, SmtpPrepareError> {
    let config = AlertRouteConfig::from_stored_json(AlertChannel::Smtp, config_json)
        .map_err(|_| SmtpPrepareError::InvalidConfig)?;
    let AlertRouteConfig::Smtp { host, port, tls_mode, from_address, to_addresses, username } = config else {
        return Err(SmtpPrepareError::InvalidConfig);
    };
    validate_smtp_config_fields(port, tls_mode, &from_address, &to_addresses, username.as_deref())
        .map_err(|()| SmtpPrepareError::InvalidConfig)?;
    let validated_host = validate_target_host(&host).map_err(SmtpPrepareError::Outbound)?;
    let from_domain = mailbox_domain_lower(&from_address)?;
    Ok(ValidatedSmtpConfig { host: validated_host, port, tls_mode, from_address, from_domain, to_addresses, username })
}

/// Enforces `username.is_some() == secret_sealed.is_some()` and unseals `{"password":"..."}` when authenticated
/// (`AL-31.6`, `AL-41.2`, `TM-34`).
fn open_smtp_password(
    route_id: &Id,
    username_present: bool,
    secret_sealed: Option<&Sealed>,
    sealing_keys: &SealingKeys,
) -> Result<Option<ZeroizingSecret>, SmtpPrepareError> {
    match (username_present, secret_sealed) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(SmtpPrepareError::InvalidConfig),
        (true, None) => Err(SmtpPrepareError::SecretUnreadable),
        (true, Some(sealed)) => {
            let secret = open_sealed_json_string(sealing_keys, route_id, sealed, "password")
                .map_err(|()| SmtpPrepareError::SecretUnreadable)?;
            let valid = std::str::from_utf8(secret.as_bytes()).is_ok_and(validate_smtp_password);
            if !valid {
                return Err(SmtpPrepareError::SecretUnreadable);
            }
            Ok(Some(secret))
        }
    }
}

/// Two-stage defense-in-depth plain-text sanitizer for SMTP Subject and body strings (`AL-41.4`, `AL-2`).
#[must_use]
pub fn sanitize_smtp_plain_text(input: &str, max_units: usize, max_bytes: usize) -> String {
    sanitize_plain_text(input, max_units, max_bytes)
}

/// Formats monitor `kind` for SMTP Subject and body (`AL-41.4`).
#[must_use]
pub fn format_smtp_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) {
        kind.to_owned()
    } else {
        let sanitized = sanitize_smtp_plain_text(kind, 64, 192);
        if sanitized.is_empty() { "unknown".to_owned() } else { sanitized }
    }
}

/// Formats a Unix millisecond timestamp as RFC 5322 §3.3 UTC date (`Day, DD Mon YYYY HH:MM:SS +0000`) using
/// pure integer civil-calendar arithmetic (zero system clock, clamped to `1970-01-01..=9999-12-31`, `AL-41.4`).
#[must_use]
pub fn format_rfc5322_utc_date(occurred_ms: u64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

    let clamped = occurred_ms.min(MAX_RFC3339_MS);
    let total_secs = clamped / 1_000;
    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // 1970-01-01 was Thursday (index 4).
    let dow_idx = usize::try_from((days + 4) % 7).unwrap_or(0);
    let dow = DAYS[dow_idx];

    // Howard Hinnant's civil-from-days algorithm (exact integer arithmetic for days >= 0).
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

    let mon_idx = usize::try_from(month.saturating_sub(1)).unwrap_or(0).min(11);
    let mon = MONTHS[mon_idx];
    format!("{dow}, {day:02} {mon} {year:04} {hour:02}:{minute:02}:{second:02} +0000")
}

/// Encodes a sanitized single-line `Subject` header value (`AL-41.4`):
/// - Plain folded ASCII (`<= 78` chars/line) iff strictly printable ASCII (`0x20..=0x7E`), contains no `"=?"`,
///   contains no consecutive spaces (when folding is needed), and every space-separated token fits `<= 69` bytes.
/// - Otherwise RFC 2047 §2 UTF-8 Base64 encoded-words `=?UTF-8?B?...?=` split strictly on UTF-8 char boundaries
///   to `<= 39` UTF-8 bytes (`52` Base64 chars -> `64`-char word -> line 1 `<= 73 <= 76`, continuation `<= 65 <= 76`),
///   folded with `\r\n `.
#[must_use]
pub fn encode_rfc2047_subject(raw: &str) -> String {
    let is_printable_ascii = raw.bytes().all(|b| (0x20..=0x7e).contains(&b));
    let has_encoded_word_marker = raw.contains("=?");

    if is_printable_ascii && !has_encoded_word_marker {
        if raw.len() <= 69 {
            return raw.to_owned();
        }
        if !raw.contains("  ") && raw.split(' ').all(|tok| !tok.is_empty() && tok.len() <= 69) {
            let mut out = String::with_capacity(raw.len() + 16);
            // Line 1 already has `"Subject: "` (9 bytes), so payload ceiling is 69 (9 + 69 = 78).
            let mut line_limit: usize = 69;
            let mut col: usize = 0;
            for word in raw.split(' ') {
                if col == 0 {
                    out.push_str(word);
                    col = word.len();
                } else if col + 1 + word.len() <= line_limit {
                    out.push(' ');
                    out.push_str(word);
                    col += 1 + word.len();
                } else {
                    out.push_str("\r\n ");
                    out.push_str(word);
                    col = word.len();
                    // Continuation lines start with `" "` (1 byte), so payload ceiling is 77 (1 + 77 = 78).
                    line_limit = 77;
                }
            }
            return out;
        }
    }

    // RFC 2047 §2 UTF-8 Base64 encoded-words (`<= 39` UTF-8 bytes per chunk on char boundaries).
    let mut out = String::with_capacity(raw.len().saturating_mul(2) + 32);
    let mut idx = 0;
    let mut first = true;
    while idx < raw.len() {
        let mut end = idx;
        for ch in raw[idx..].chars() {
            let next = end + ch.len_utf8();
            if next - idx > RFC2047_MAX_CHUNK_BYTES {
                break;
            }
            end = next;
        }
        if end == idx {
            // Defensive: single UTF-8 scalar is at most 4 bytes <= 39, so this is unreachable,
            // but advance by one scalar to guarantee termination without panic.
            if let Some(ch) = raw[idx..].chars().next() {
                end = idx + ch.len_utf8();
            } else {
                break;
            }
        }
        if !first {
            out.push_str("\r\n ");
        }
        first = false;
        out.push_str("=?UTF-8?B?");
        out.push_str(&encode_base64_standard(&raw.as_bytes()[idx..end]));
        out.push_str("?=");
        idx = end;
    }
    out
}

/// Encodes a UTF-8 plain-text email body using RFC 2045 §6.7 `quoted-printable` (`AL-41.4`):
/// - Encodes `.` as `=2E` at column 0 of **any** physical line (logical starts AND soft-wrapped continuations).
/// - Encodes `=` as `=3D`, trailing spaces/tabs on logical lines as `=20`/`=09`, and all non-printable/non-ASCII
///   bytes as uppercase `=XX`.
/// - Wraps with soft line breaks (`=\r\n`) keeping every physical line strictly `<= 76` ASCII bytes, terminated
///   with `\r\n`.
#[must_use]
pub fn encode_quoted_printable(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 4 + 32);
    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut col: usize = 0;

        for (i, &b) in bytes.iter().enumerate() {
            let is_last = i + 1 == len;
            let must_encode =
                b == b'=' || (b < 0x20 && b != b'\t') || b > 0x7e || ((b == b' ' || b == b'\t') && is_last);

            let mut encode_here = must_encode || (col == 0 && b == b'.');
            let mut tok_len = if encode_here { 3 } else { 1 };
            let max_col = if is_last { 76 } else { 75 };

            if col + tok_len > max_col {
                out.push_str("=\r\n");
                col = 0;
                // Re-evaluate column-0 dot rule after soft wrap (`AL-41.4`).
                encode_here = must_encode || b == b'.';
                tok_len = if encode_here { 3 } else { 1 };
            }

            if encode_here {
                let _ = write!(out, "={b:02X}");
            } else {
                out.push(char::from(b));
            }
            col += tok_len;
        }

        out.push_str("\r\n");
    }
    out
}

/// Applies unconditional RFC 5321 §4.5.2 wire dot-stuffing and appends `.\r\n` (`<CRLF>.<CRLF>` without
/// injecting an unintended trailing blank line when `message` already ends with `\r\n`, `AL-41.3`).
#[must_use]
pub fn dot_stuff_smtp_data(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 16);
    let mut at_line_start = true;
    for &b in message {
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = b == b'\n';
    }
    if !message.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Renders sorted `detail` JSON into a bounded plain-text summary for SMTP email bodies (`AL-41.4`).
#[must_use]
pub fn render_smtp_detail_summary(detail: &BTreeMap<String, JsonValue>) -> String {
    render_detail_summary_bounded(
        detail,
        sanitize_smtp_plain_text,
        SMTP_DETAIL_VAL_MAX_BYTES,
        SMTP_DETAIL_MAX_UNITS,
        SMTP_DETAIL_MAX_BYTES,
    )
}

/// Builds the deterministic sanitized SMTP Subject headline for a real alert event (`AL-41.4`).
#[must_use]
pub fn build_real_smtp_subject(snap: &AlertDeliverySnapshot, severity: AlertSeverity) -> String {
    let prefix = format!(
        "[{}] [{}] {}: ",
        severity_upper(severity),
        state_headline_label(snap.event_state_after, snap.event_flapping),
        format_smtp_kind(&snap.alert_kind),
    );
    let prefix_units = prefix.encode_utf16().count();
    let prefix_bytes = prefix.len();
    let rem_units = SMTP_SUBJECT_MAX_UNITS.saturating_sub(prefix_units);
    let rem_bytes = SMTP_SUBJECT_MAX_BYTES.saturating_sub(prefix_bytes);
    let sanitized_title = sanitize_smtp_plain_text(&snap.alert_title, rem_units, rem_bytes);
    let display_title = if sanitized_title.is_empty() { "(untitled alert)" } else { sanitized_title.as_str() };
    format!("{prefix}{display_title}")
}

/// Formats the folded `To:` header value for `1..=20` validated mailboxes (`AL-41.4`).
fn format_to_header(to_addresses: &[String]) -> String {
    let mut out = String::with_capacity(to_addresses.len() * 48);
    for (idx, addr) in to_addresses.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\r\n ");
        }
        out.push('<');
        out.push_str(addr);
        out.push('>');
    }
    out
}

struct EmailEnvelopeMeta<'a> {
    from_address: &'a str,
    from_domain: &'a str,
    to_addresses: &'a [String],
    occurred_ms: u64,
    subject_raw: &'a str,
    message_id: String,
    references: Option<String>,
    in_reply_to: Option<String>,
    tenant_id: &'a Id,
    incident_id: &'a Id,
    event_id: &'a Id,
    event_seq: u64,
    event_kind: &'a str,
    severity: &'a str,
    plain_body: &'a str,
}

fn assemble_rfc5322_message(meta: &EmailEnvelopeMeta<'_>) -> Vec<u8> {
    let date = format_rfc5322_utc_date(meta.occurred_ms);
    let to_header = format_to_header(meta.to_addresses);
    let subject_encoded = encode_rfc2047_subject(meta.subject_raw);
    let body_qp = encode_quoted_printable(meta.plain_body);

    let mut msg = String::with_capacity(1024 + to_header.len() + subject_encoded.len() + body_qp.len());
    let _ = write!(msg, "Date: {date}\r\n");
    let _ = write!(msg, "From: <{}>\r\n", meta.from_address);
    let _ = write!(msg, "To: {to_header}\r\n");
    let _ = write!(msg, "Subject: {subject_encoded}\r\n");
    let _ = write!(msg, "Message-ID: {}\r\n", meta.message_id);
    if let Some(ref refs) = meta.references {
        let _ = write!(msg, "References: {refs}\r\n");
    }
    if let Some(ref irt) = meta.in_reply_to {
        let _ = write!(msg, "In-Reply-To: {irt}\r\n");
    }
    let _ = meta.from_domain;
    msg.push_str("Auto-Submitted: auto-generated\r\n");
    msg.push_str("MIME-Version: 1.0\r\n");
    msg.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    msg.push_str("Content-Transfer-Encoding: quoted-printable\r\n");
    let _ = write!(msg, "X-OwnRMM-Tenant-Id: {}\r\n", meta.tenant_id.as_str());
    let _ = write!(msg, "X-OwnRMM-Incident-Id: {}\r\n", meta.incident_id.as_str());
    let _ = write!(msg, "X-OwnRMM-Event-Id: {}\r\n", meta.event_id.as_str());
    let _ = write!(msg, "X-OwnRMM-Event-Seq: {}\r\n", meta.event_seq);
    let _ = write!(msg, "X-OwnRMM-Event-Kind: {}\r\n", meta.event_kind);
    let _ = write!(msg, "X-OwnRMM-Severity: {}\r\n", meta.severity);
    msg.push_str("\r\n");
    msg.push_str(&body_qp);
    msg.into_bytes()
}

/// Builds the complete deterministic RFC 5322 plain-text email for a real alert event (`AL-41.4`).
#[must_use]
pub fn build_real_smtp_message(
    snap: &AlertDeliverySnapshot,
    from_address: &str,
    from_domain: &str,
    to_addresses: &[String],
) -> Vec<u8> {
    let view = resolve_snapshot_view(snap);
    let subject_raw = build_real_smtp_subject(snap, view.severity);
    let sanitized_title =
        sanitize_smtp_plain_text(&snap.alert_title, SMTP_BODY_TITLE_MAX_UNITS, SMTP_BODY_TITLE_MAX_BYTES);
    let display_title = if sanitized_title.is_empty() { "(untitled alert)" } else { sanitized_title.as_str() };
    let plain_kind = format_smtp_kind(&snap.alert_kind);
    let state_val = state_field_value(snap.event_state_after, snap.event_flapping);
    let timestamp = format_rfc3339_utc_ms(snap.event_occurred_ms);
    let detail_summary = render_smtp_detail_summary(&view.detail);

    let plain_body = format!(
        "Alert: {display_title}\n\n\
         Tenant: {}\n\
         Incident: {}\n\
         Event: {}\n\
         Sequence / Kind: #{} ({})\n\
         State: {state_val}\n\
         Severity / Monitor: {} / {plain_kind}\n\
         Occurred: {timestamp}\n\n\
         Details:\n\
         {detail_summary}",
        snap.tenant_id.as_str(),
        snap.alert_id.as_str(),
        snap.alert_event_id.as_str(),
        snap.event_seq,
        snap.event_kind.as_str(),
        view.severity.as_str(),
    );

    let message_id = format!("<ownrmm.event.{}@{from_domain}>", snap.alert_event_id.as_str());
    let incident_ref = format!("<ownrmm.incident.{}@{from_domain}>", snap.alert_id.as_str());
    let in_reply_to = if snap.event_seq > 1 { Some(incident_ref.clone()) } else { None };

    assemble_rfc5322_message(&EmailEnvelopeMeta {
        from_address,
        from_domain,
        to_addresses,
        occurred_ms: snap.event_occurred_ms,
        subject_raw: &subject_raw,
        message_id,
        references: Some(incident_ref),
        in_reply_to,
        tenant_id: &snap.tenant_id,
        incident_id: &snap.alert_id,
        event_id: &snap.alert_event_id,
        event_seq: snap.event_seq,
        event_kind: snap.event_kind.as_str(),
        severity: view.severity.as_str(),
        plain_body: &plain_body,
    })
}

/// Builds the complete deterministic RFC 5322 plain-text email for synchronous test-send (`AL-34.2`, `AL-41.4`).
#[must_use]
pub fn build_test_smtp_message(
    tenant_id: &Id,
    now_ms: u64,
    from_address: &str,
    from_domain: &str,
    to_addresses: &[String],
) -> Vec<u8> {
    let zero_id = Id::from_bytes([0u8; 16]);
    let timestamp = format_rfc3339_utc_ms(now_ms);
    let plain_body = format!(
        "Alert: OwnRMM test notification\n\n\
         Tenant: {}\n\
         Incident: {}\n\
         Event: {}\n\
         Sequence / Kind: #0 (test)\n\
         State: open\n\
         Severity / Monitor: info / test\n\
         Occurred: {timestamp}\n\n\
         Details:\n\
         Connectivity test from OwnRMM.",
        tenant_id.as_str(),
        zero_id.as_str(),
        zero_id.as_str(),
    );

    let message_id = format!("<ownrmm.test.{}.{now_ms}@{from_domain}>", tenant_id.as_str());

    assemble_rfc5322_message(&EmailEnvelopeMeta {
        from_address,
        from_domain,
        to_addresses,
        occurred_ms: now_ms,
        subject_raw: "[INFO] [TEST] OwnRMM test notification",
        message_id,
        references: None,
        in_reply_to: None,
        tenant_id,
        incident_id: &zero_id,
        event_id: &zero_id,
        event_seq: 0,
        event_kind: "test",
        severity: AlertSeverity::Info.as_str(),
        plain_body: &plain_body,
    })
}

/// Fully validated SMTP delivery payload ready for transport execution (`AL-41`).
///
/// Redacts all hosts, addresses, credentials, and message bytes in `Debug` (`AL-28`, `TM-34`).
pub(crate) struct PreparedSmtpMessage {
    host: ValidatedHost,
    port: u16,
    tls_mode: SmtpTlsMode,
    from_address: String,
    from_domain: String,
    to_addresses: Vec<String>,
    username: Option<String>,
    password: Option<ZeroizingSecret>,
    wire_data: Vec<u8>,
}

impl fmt::Debug for PreparedSmtpMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedSmtpMessage")
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("recipient_count", &self.to_addresses.len())
            .field("authenticated", &self.username.is_some())
            .field("wire_data_bytes", &self.wire_data.len())
            .finish_non_exhaustive()
    }
}

/// Prepares and validates a real background SMTP alert delivery before rate checks or network I/O (`AL-41`).
///
/// # Errors
///
/// [`SmtpPrepareError`] on invalid stored config, blocked host, unreadable/mismatched secret, or oversized payload.
pub(crate) fn prepare_real_smtp_message(
    snap: &AlertDeliverySnapshot,
    sealing_keys: &SealingKeys,
    request_body_max: usize,
) -> Result<PreparedSmtpMessage, SmtpPrepareError> {
    let cfg = parse_and_validate_smtp_config(&snap.route_config_json)?;
    let password = open_smtp_password(
        &snap.alert_route_id,
        cfg.username.is_some(),
        snap.route_secret_sealed.as_ref(),
        sealing_keys,
    )?;
    let rfc5322 = build_real_smtp_message(snap, &cfg.from_address, &cfg.from_domain, &cfg.to_addresses);
    let wire_data = dot_stuff_smtp_data(&rfc5322);
    if wire_data.len() > request_body_max {
        return Err(SmtpPrepareError::Outbound(OutboundError::of(OutboundErrorKind::RequestPayloadTooLarge)));
    }
    Ok(PreparedSmtpMessage {
        host: cfg.host,
        port: cfg.port,
        tls_mode: cfg.tls_mode,
        from_address: cfg.from_address,
        from_domain: cfg.from_domain,
        to_addresses: cfg.to_addresses,
        username: cfg.username,
        password,
        wire_data,
    })
}

/// Prepares and validates a synchronous SMTP test-send before network I/O (`AL-34.2`, `AL-41`).
///
/// # Errors
///
/// [`SmtpPrepareError`] on invalid stored config, blocked host, unreadable/mismatched secret, or oversized payload.
pub(crate) fn prepare_test_smtp_message(
    tenant_id: &Id,
    target: &AlertRouteTestTarget,
    sealing_keys: &SealingKeys,
    now_ms: u64,
    request_body_max: usize,
) -> Result<PreparedSmtpMessage, SmtpPrepareError> {
    let cfg = parse_and_validate_smtp_config(&target.config_json)?;
    let password = open_smtp_password(&target.id, cfg.username.is_some(), target.secret_sealed.as_ref(), sealing_keys)?;
    let rfc5322 = build_test_smtp_message(tenant_id, now_ms, &cfg.from_address, &cfg.from_domain, &cfg.to_addresses);
    let wire_data = dot_stuff_smtp_data(&rfc5322);
    if wire_data.len() > request_body_max {
        return Err(SmtpPrepareError::Outbound(OutboundError::of(OutboundErrorKind::RequestPayloadTooLarge)));
    }
    Ok(PreparedSmtpMessage {
        host: cfg.host,
        port: cfg.port,
        tls_mode: cfg.tls_mode,
        from_address: cfg.from_address,
        from_domain: cfg.from_domain,
        to_addresses: cfg.to_addresses,
        username: cfg.username,
        password,
        wire_data,
    })
}

/// Parsed bounded RFC 5321 SMTP reply (`AL-41.3`). Never logged or persisted (`AL-28`).
#[derive(Clone, PartialEq, Eq)]
struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

impl fmt::Debug for SmtpReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpReply")
            .field("code", &self.code)
            .field("line_count", &self.lines.len())
            .finish_non_exhaustive()
    }
}

/// Parsed SMTP `EHLO` extension capabilities (`lines[1..]`, `AL-41.3`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct EhloCapabilities {
    starttls: bool,
    auth_plain: bool,
    auth_login: bool,
}

/// Parses SMTP `EHLO` `250` reply extension lines strictly skipping `lines[0]` (`AL-41.3`).
fn parse_ehlo_capabilities(reply: &SmtpReply) -> EhloCapabilities {
    let mut caps = EhloCapabilities::default();
    for line in reply.lines.iter().skip(1) {
        let mut tokens = line.split_ascii_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first.eq_ignore_ascii_case("STARTTLS") {
            caps.starttls = true;
            continue;
        }
        // Handle the historical AUTH=PLAIN LOGIN form alongside AUTH PLAIN LOGIN (AL-41.3).
        let legacy = match first.split_once('=') {
            Some((name, mech)) if name.eq_ignore_ascii_case("AUTH") && !mech.is_empty() => Some(mech),
            None if first.eq_ignore_ascii_case("AUTH") => None,
            _ => continue,
        };
        for mech in legacy.into_iter().chain(tokens) {
            if mech.eq_ignore_ascii_case("PLAIN") {
                caps.auth_plain = true;
            } else if mech.eq_ignore_ascii_case("LOGIN") {
                caps.auth_login = true;
            }
        }
    }
    caps
}

/// Parses one strict RFC 5321 §4.2.1 reply line (without trailing `\r\n`).
/// Returns `(code, is_continuation, text)`.
fn parse_smtp_reply_line(line: &[u8]) -> Result<(u16, bool, String), OutboundError> {
    if line.len() < 3 || line.contains(&0) || line.contains(&b'\r') || line.contains(&b'\n') {
        return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
    }
    if !line[..3].iter().all(u8::is_ascii_digit) {
        return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
    }
    let code_str =
        std::str::from_utf8(&line[..3]).map_err(|_| OutboundError::of(OutboundErrorKind::SmtpProtocolError))?;
    let code: u16 = code_str.parse().map_err(|_| OutboundError::of(OutboundErrorKind::SmtpProtocolError))?;
    if !(200..=599).contains(&code) {
        return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
    }
    let (is_continuation, text_bytes) = if line.len() == 3 {
        (false, &[][..])
    } else {
        match line[3] {
            b'-' => (true, &line[4..]),
            b' ' => (false, &line[4..]),
            _ => return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError)),
        }
    };
    let text = String::from_utf8_lossy(text_bytes).into_owned();
    Ok((code, is_continuation, text))
}

/// Finds the next `\r\n` terminator in `buf`, rejecting bare `\n`, embedded `\r`, or NUL bytes (`AL-41.3`).
fn find_strict_crlf(buf: &[u8]) -> Result<Option<usize>, OutboundError> {
    for (idx, &b) in buf.iter().enumerate() {
        if b == 0 {
            return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
        }
        if b == b'\n' {
            // Bare LF without preceding CR is a protocol error (`AL-41.3`).
            return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
        }
        if b == b'\r' {
            if idx + 1 >= buf.len() {
                // Need at least one more byte to confirm `\n`.
                return Ok(None);
            }
            if buf[idx + 1] == b'\n' {
                return Ok(Some(idx));
            }
            // Embedded CR not followed by LF is a protocol error.
            return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
        }
    }
    Ok(None)
}

/// Bounded pre-TLS plaintext connection wrapper (`port = 587` before `STARTTLS` upgrade).
///
/// Rejects trailing pipelined plaintext bytes after lockstep replies (CVE-2011-0411) and is dropped on upgrade
/// so the post-TLS reader always begins with a fresh empty buffer (`AL-41.3`).
struct PlaintextSmtpConn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl PlaintextSmtpConn {
    fn new(stream: TcpStream) -> Self {
        Self { stream, buf: Vec::with_capacity(1024) }
    }

    async fn write_all(&mut self, data: &[u8], total_deadline: Instant) -> Result<(), OutboundError> {
        let wait = total_deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return Err(OutboundError::of(OutboundErrorKind::TotalTimeout));
        }
        match tokio::time::timeout(wait, self.stream.write_all(data)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(OutboundError::of(OutboundErrorKind::RequestWriteFailed)),
            Err(_) => Err(OutboundError::of(OutboundErrorKind::TotalTimeout)),
        }
    }

    async fn read_reply(
        &mut self,
        read_timeout: Duration,
        total_deadline: Instant,
    ) -> Result<SmtpReply, OutboundError> {
        let mut expected_code: Option<u16> = None;
        let mut lines: Vec<String> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut tmp = [0u8; 2_048];

        loop {
            if let Some(crlf_pos) = find_strict_crlf(&self.buf)? {
                let wire_line_len = crlf_pos + 2;
                if wire_line_len > SMTP_MAX_REPLY_LINE_BYTES {
                    return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                }
                total_bytes = total_bytes.saturating_add(wire_line_len);
                if total_bytes > SMTP_MAX_REPLY_TOTAL_BYTES || lines.len() >= SMTP_MAX_REPLY_LINES {
                    return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                }
                let (code, is_cont, text) = parse_smtp_reply_line(&self.buf[..crlf_pos])?;
                self.buf.drain(..wire_line_len);
                match expected_code {
                    Some(prev) if prev != code => {
                        return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                    }
                    None => expected_code = Some(code),
                    Some(_) => {}
                }
                lines.push(text);
                if !is_cont {
                    // OwnRMM never negotiates PIPELINING: reject trailing pipelined plaintext bytes
                    // after any lockstep pre-TLS reply (CVE-2011-0411, `AL-41.3`).
                    if !self.buf.is_empty() {
                        return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                    }
                    return Ok(SmtpReply { code, lines });
                }
                continue;
            }

            if self.buf.len() >= SMTP_MAX_REPLY_LINE_BYTES
                || total_bytes.saturating_add(self.buf.len()) >= SMTP_MAX_REPLY_TOTAL_BYTES
            {
                return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
            }

            let (wait, timeout_kind) = remaining_budget(total_deadline, read_timeout, OutboundErrorKind::ReadTimeout)?;
            let n = match tokio::time::timeout(wait, self.stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError)),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError)),
                Err(_) => return Err(OutboundError::of(timeout_kind)),
            };
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn best_effort_quit(mut self, total_deadline: Instant) {
        let quit_deadline = (Instant::now() + SMTP_QUIT_TIMEOUT).min(total_deadline);
        if self.write_all(b"QUIT\r\n", quit_deadline).await.is_ok() {
            let _ = self.read_reply(SMTP_QUIT_TIMEOUT, quit_deadline).await;
        }
        let _ = tokio::time::timeout(Duration::from_millis(100), self.stream.shutdown()).await;
    }

    /// Extracts the raw [`TcpStream`] after verifying zero buffered trailing plaintext bytes (CVE-2011-0411).
    fn into_stream_checked(self) -> Result<TcpStream, OutboundError> {
        if !self.buf.is_empty() {
            return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
        }
        Ok(self.stream)
    }
}

/// Bounded post-TLS SMTP connection wrapper (always constructed with a fresh empty read buffer, `AL-41.3`).
struct TlsSmtpConn {
    tls: TlsChannel<TcpStream>,
    buf: Vec<u8>,
}

impl TlsSmtpConn {
    fn new(tls: TlsChannel<TcpStream>) -> Self {
        Self { tls, buf: Vec::with_capacity(1024) }
    }

    async fn write_all(&mut self, data: &[u8], total_deadline: Instant) -> Result<(), OutboundError> {
        self.tls.write_all_plaintext(data, total_deadline).await
    }

    async fn read_reply(
        &mut self,
        read_timeout: Duration,
        total_deadline: Instant,
    ) -> Result<SmtpReply, OutboundError> {
        let mut expected_code: Option<u16> = None;
        let mut lines: Vec<String> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut tmp = [0u8; 2_048];

        loop {
            if let Some(crlf_pos) = find_strict_crlf(&self.buf)? {
                let wire_line_len = crlf_pos + 2;
                if wire_line_len > SMTP_MAX_REPLY_LINE_BYTES {
                    return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                }
                total_bytes = total_bytes.saturating_add(wire_line_len);
                if total_bytes > SMTP_MAX_REPLY_TOTAL_BYTES || lines.len() >= SMTP_MAX_REPLY_LINES {
                    return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                }
                let (code, is_cont, text) = parse_smtp_reply_line(&self.buf[..crlf_pos])?;
                self.buf.drain(..wire_line_len);
                match expected_code {
                    Some(prev) if prev != code => {
                        return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
                    }
                    None => expected_code = Some(code),
                    Some(_) => {}
                }
                lines.push(text);
                if !is_cont {
                    return Ok(SmtpReply { code, lines });
                }
                continue;
            }

            if self.buf.len() >= SMTP_MAX_REPLY_LINE_BYTES
                || total_bytes.saturating_add(self.buf.len()) >= SMTP_MAX_REPLY_TOTAL_BYTES
            {
                return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
            }

            let n = self
                .tls
                .read_plaintext_with_error(&mut tmp, read_timeout, total_deadline, OutboundErrorKind::SmtpProtocolError)
                .await?;
            if n == 0 {
                return Err(OutboundError::of(OutboundErrorKind::SmtpProtocolError));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn best_effort_quit_and_close(mut self, total_deadline: Instant) {
        let quit_deadline = (Instant::now() + SMTP_QUIT_TIMEOUT).min(total_deadline);
        if self.write_all(b"QUIT\r\n", quit_deadline).await.is_ok() {
            let _ = self.read_reply(SMTP_QUIT_TIMEOUT, quit_deadline).await;
        }
        self.tls.close_gracefully().await;
    }
}

/// Classifies an unexpected SMTP reply code at a non-AUTH/non-STARTTLS stage (`AL-41.5`).
fn classify_general_smtp_reply(code: u16, map_530_to_auth: bool) -> OutboundError {
    if (400..=499).contains(&code) {
        OutboundError::of(OutboundErrorKind::SmtpTransientError)
    } else if map_530_to_auth && code == 530 {
        OutboundError::of(OutboundErrorKind::SmtpAuthFailed)
    } else if (500..=599).contains(&code) {
        OutboundError::of(OutboundErrorKind::SmtpPermanentError)
    } else {
        OutboundError::of(OutboundErrorKind::SmtpProtocolError)
    }
}

/// Only a final 250 accepts the message after DATA (AL-41.5).
fn final_data_result(code: u16) -> Result<(), OutboundError> {
    if code == 250 { Ok(()) } else { Err(classify_general_smtp_reply(code, true)) }
}

/// Classifies an unexpected SMTP reply code during `AUTH` (`AL-41.5`).
fn classify_auth_smtp_reply(code: u16) -> OutboundError {
    if (400..=499).contains(&code) {
        OutboundError::of(OutboundErrorKind::SmtpTransientError)
    } else if (500..=599).contains(&code) {
        OutboundError::of(OutboundErrorKind::SmtpAuthFailed)
    } else {
        OutboundError::of(OutboundErrorKind::SmtpProtocolError)
    }
}

/// Classifies an unexpected SMTP reply code to `STARTTLS` (`AL-41.3`, `AL-41.5`).
fn classify_starttls_smtp_reply(code: u16) -> OutboundError {
    if (400..=499).contains(&code) {
        OutboundError::of(OutboundErrorKind::SmtpTransientError)
    } else if (500..=599).contains(&code) {
        OutboundError::of(OutboundErrorKind::SmtpStarttlsUnavailable)
    } else {
        OutboundError::of(OutboundErrorKind::SmtpProtocolError)
    }
}

/// Executes one constrained SMTP email delivery through [`OutboundClient`]'s validated dialer (`AL-41.3`, `AL-41.5`).
///
/// Consumes `msg` so optional credentials are dropped and zeroized immediately after `AUTH` completes (before
/// `MAIL FROM`/`RCPT TO`/`DATA` and before Stage 3 DB commits).
///
/// # Errors
///
/// Strictly redacted [`OutboundError`] (`http_status == None`, zero leaked hosts/mailboxes/credentials/reply text).
pub(crate) async fn send_smtp_message(client: &OutboundClient, msg: PreparedSmtpMessage) -> Result<(), OutboundError> {
    let PreparedSmtpMessage {
        host,
        port,
        tls_mode,
        from_address,
        from_domain,
        to_addresses,
        username,
        mut password,
        wire_data,
    } = msg;

    let bounds = client.bounds();
    if wire_data.len() > bounds.request_body_max {
        return Err(OutboundError::of(OutboundErrorKind::RequestPayloadTooLarge));
    }

    let total_deadline = Instant::now() + bounds.total_timeout;
    let read_timeout = bounds.read_timeout;
    let ehlo_cmd = format!("EHLO {from_domain}\r\n");

    // 1. Establish verified TLS session (port 465 Implicit TLS or port 587 mandatory STARTTLS, `AL-41.3`).
    let (mut conn, post_tls_caps) = match tls_mode {
        SmtpTlsMode::ImplicitTls => {
            if port != SMTP_PORT_IMPLICIT_TLS {
                return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
            }
            let (tls, _addr) = client.dial_checked_tls(&host, port, &[SMTP_PORT_IMPLICIT_TLS], total_deadline).await?;
            let mut conn = TlsSmtpConn::new(tls);

            let greeting = conn.read_reply(read_timeout, total_deadline).await?;
            if greeting.code != 220 {
                let err = classify_general_smtp_reply(greeting.code, false);
                conn.best_effort_quit_and_close(total_deadline).await;
                return Err(err);
            }

            conn.write_all(ehlo_cmd.as_bytes(), total_deadline).await?;
            let ehlo = conn.read_reply(read_timeout, total_deadline).await?;
            if ehlo.code != 250 {
                let err = classify_general_smtp_reply(ehlo.code, false);
                conn.best_effort_quit_and_close(total_deadline).await;
                return Err(err);
            }
            let caps = parse_ehlo_capabilities(&ehlo);
            (conn, caps)
        }
        SmtpTlsMode::Starttls => {
            if port != SMTP_PORT_STARTTLS {
                return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
            }
            let (stream, _addr) = client.dial_checked_tcp(&host, port, &[SMTP_PORT_STARTTLS], total_deadline).await?;
            let mut plain = PlaintextSmtpConn::new(stream);

            let greeting = plain.read_reply(read_timeout, total_deadline).await?;
            if greeting.code != 220 {
                let err = classify_general_smtp_reply(greeting.code, false);
                plain.best_effort_quit(total_deadline).await;
                return Err(err);
            }

            plain.write_all(ehlo_cmd.as_bytes(), total_deadline).await?;
            let pre_ehlo = plain.read_reply(read_timeout, total_deadline).await?;
            if pre_ehlo.code != 250 {
                let err = classify_general_smtp_reply(pre_ehlo.code, false);
                plain.best_effort_quit(total_deadline).await;
                return Err(err);
            }
            let pre_caps = parse_ehlo_capabilities(&pre_ehlo);
            if !pre_caps.starttls {
                plain.best_effort_quit(total_deadline).await;
                return Err(OutboundError::of(OutboundErrorKind::SmtpStarttlsUnavailable));
            }

            plain.write_all(b"STARTTLS\r\n", total_deadline).await?;
            let starttls_reply = plain.read_reply(read_timeout, total_deadline).await?;
            if starttls_reply.code != 220 {
                let err = classify_starttls_smtp_reply(starttls_reply.code);
                plain.best_effort_quit(total_deadline).await;
                return Err(err);
            }

            // CVE-2011-0411: verify zero trailing plaintext bytes, upgrade raw stream, discard pre-TLS caps,
            // and construct TlsSmtpConn with a fresh empty read buffer (`AL-41.3`).
            let raw_stream = plain.into_stream_checked()?;
            let tls = client.upgrade_checked_tls(raw_stream, &host, total_deadline).await?;
            let mut conn = TlsSmtpConn::new(tls);

            // RFC 3207 §4.2: mandatory fresh EHLO over TLS; pre-TLS capabilities are discarded.
            conn.write_all(ehlo_cmd.as_bytes(), total_deadline).await?;
            let post_ehlo = conn.read_reply(read_timeout, total_deadline).await?;
            if post_ehlo.code != 250 {
                let err = classify_general_smtp_reply(post_ehlo.code, false);
                conn.best_effort_quit_and_close(total_deadline).await;
                return Err(err);
            }
            let caps = parse_ehlo_capabilities(&post_ehlo);
            (conn, caps)
        }
    };

    // 2. Authenticate strictly over verified TLS when configured (`AL-41.3`, RFC 4954, RFC 4616).
    if let Some(ref user) = username {
        let Some(pass) = password.take() else {
            conn.best_effort_quit_and_close(total_deadline).await;
            return Err(OutboundError::of(OutboundErrorKind::SmtpAuthFailed));
        };
        let auth_result =
            authenticate_over_tls(&mut conn, post_tls_caps, user, &pass, read_timeout, total_deadline).await;
        // Zeroize and drop password immediately after AUTH completes (`TM-34`, `AL-41.3`).
        drop(pass);
        if let Err(err) = auth_result {
            conn.best_effort_quit_and_close(total_deadline).await;
            return Err(err);
        }
    } else {
        drop(password);
    }

    // 3. Envelope: MAIL FROM and atomic RCPT TO for every recipient (`AL-41.3`).
    let mail_from = format!("MAIL FROM:<{from_address}>\r\n");
    conn.write_all(mail_from.as_bytes(), total_deadline).await?;
    let mail_reply = conn.read_reply(read_timeout, total_deadline).await?;
    if mail_reply.code != 250 {
        let err = classify_general_smtp_reply(mail_reply.code, true);
        conn.best_effort_quit_and_close(total_deadline).await;
        return Err(err);
    }

    for rcpt in &to_addresses {
        let rcpt_cmd = format!("RCPT TO:<{rcpt}>\r\n");
        conn.write_all(rcpt_cmd.as_bytes(), total_deadline).await?;
        let rcpt_reply = conn.read_reply(read_timeout, total_deadline).await?;
        if rcpt_reply.code != 250 && rcpt_reply.code != 251 {
            let err = classify_general_smtp_reply(rcpt_reply.code, true);
            conn.best_effort_quit_and_close(total_deadline).await;
            return Err(err);
        }
    }

    // 4. DATA + dot-stuffed RFC 5322 message (`AL-41.3`).
    conn.write_all(b"DATA\r\n", total_deadline).await?;
    let data_reply = conn.read_reply(read_timeout, total_deadline).await?;
    if data_reply.code != 354 {
        let err = classify_general_smtp_reply(data_reply.code, true);
        conn.best_effort_quit_and_close(total_deadline).await;
        return Err(err);
    }

    conn.write_all(&wire_data, total_deadline).await?;
    let final_reply = conn.read_reply(read_timeout, total_deadline).await?;
    let result = final_data_result(final_reply.code);

    // 5. Best-effort QUIT + graceful TLS close (errors ignored once DATA returned 250, `AL-41.3`).
    conn.best_effort_quit_and_close(total_deadline).await;
    result
}

async fn authenticate_over_tls(
    conn: &mut TlsSmtpConn,
    caps: EhloCapabilities,
    username: &str,
    password: &ZeroizingSecret,
    read_timeout: Duration,
    total_deadline: Instant,
) -> Result<(), OutboundError> {
    if caps.auth_plain {
        // Two-step AUTH PLAIN (`RFC 4954 §4`, `RFC 4616 §2`, `AL-41.3`):
        // avoids 512 B command-line ceiling on long usernames/passwords.
        conn.write_all(b"AUTH PLAIN\r\n", total_deadline).await?;
        let challenge = conn.read_reply(read_timeout, total_deadline).await?;
        if challenge.code != 334 {
            return Err(classify_auth_smtp_reply(challenge.code));
        }

        let user_bytes = username.as_bytes();
        let pass_bytes = password.as_bytes();
        let mut raw_buf = Vec::with_capacity(2 + user_bytes.len() + pass_bytes.len());
        raw_buf.push(0);
        raw_buf.extend_from_slice(user_bytes);
        raw_buf.push(0);
        raw_buf.extend_from_slice(pass_bytes);
        let raw_secret = ZeroizingBytes(raw_buf);
        let auth_line = encode_base64_line_zeroizing(raw_secret.as_slice());
        drop(raw_secret);

        let write_res = conn.write_all(auth_line.as_slice(), total_deadline).await;
        drop(auth_line);
        write_res?;

        let reply = conn.read_reply(read_timeout, total_deadline).await?;
        if reply.code != 235 {
            return Err(classify_auth_smtp_reply(reply.code));
        }
        Ok(())
    } else if caps.auth_login {
        conn.write_all(b"AUTH LOGIN\r\n", total_deadline).await?;
        let user_prompt = conn.read_reply(read_timeout, total_deadline).await?;
        if user_prompt.code != 334 {
            return Err(classify_auth_smtp_reply(user_prompt.code));
        }

        let user_line = encode_base64_line_zeroizing(username.as_bytes());
        let user_write = conn.write_all(user_line.as_slice(), total_deadline).await;
        drop(user_line);
        user_write?;

        let pass_prompt = conn.read_reply(read_timeout, total_deadline).await?;
        if pass_prompt.code != 334 {
            return Err(classify_auth_smtp_reply(pass_prompt.code));
        }

        let pass_line = encode_base64_line_zeroizing(password.as_bytes());
        let pass_write = conn.write_all(pass_line.as_slice(), total_deadline).await;
        drop(pass_line);
        pass_write?;

        let reply = conn.read_reply(read_timeout, total_deadline).await?;
        if reply.code != 235 {
            return Err(classify_auth_smtp_reply(reply.code));
        }
        Ok(())
    } else {
        // Authenticated route MUST NOT silently downgrade to unauthenticated (`AL-41.3`).
        Err(OutboundError::of(OutboundErrorKind::SmtpAuthFailed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_db::credentials::SealedPlace;
    use ownrmm_proto::alert::{AlertDeliveryStatus, AlertEventKind, AlertState};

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
            event_occurred_ms: 1_700_000_000_000,
            alert_kind: "disk_space".to_owned(),
            alert_severity: AlertSeverity::High,
            alert_title: "Low disk space on C:".to_owned(),
            alert_detail_json: r#"{"free_kib":1024,"mount":"C:\\"}"#.to_owned(),
            route_channel: AlertChannel::Smtp,
            route_enabled: true,
            route_revision: 1,
            required_route_revision: None,
            route_config_json: r#"{"from_address":"alerts@example.com","host":"mail.example.com","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"]}"#.to_owned(),
            route_secret_sealed: None,
        }
    }

    #[test]
    fn al_41_base64_date_subject_qp_and_dot_stuffing_rfc_compliance() {
        // RFC 4648 §10 test vectors (standard padded Base64, never base64url).
        assert_eq!(encode_base64_standard(b""), "");
        assert_eq!(encode_base64_standard(b"f"), "Zg==");
        assert_eq!(encode_base64_standard(b"fo"), "Zm8=");
        assert_eq!(encode_base64_standard(b"foo"), "Zm9v");
        assert_eq!(encode_base64_standard(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64_standard(&[0xfb, 0xff, 0xfe]), "+//+");
        assert_eq!(encode_base64_standard(b"\0user\0pass"), "AHVzZXIAcGFzcw==");

        // RFC 5322 §3.3 UTC Date (pure integer civil-calendar + weekday).
        assert_eq!(format_rfc5322_utc_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(format_rfc5322_utc_date(1_700_000_000_000), "Tue, 14 Nov 2023 22:13:20 +0000");
        assert_eq!(format_rfc5322_utc_date(u64::MAX), "Fri, 31 Dec 9999 23:59:59 +0000");

        // RFC 2047 Subject encoding: plain ASCII short, folded ASCII, RFC 2047 smuggling (`=?`), and UTF-8.
        assert_eq!(
            encode_rfc2047_subject("[INFO] [TEST] OwnRMM test notification"),
            "[INFO] [TEST] OwnRMM test notification"
        );
        let smuggle = encode_rfc2047_subject("[HIGH] [OPEN] disk_space: =?UTF-8?B?aW5qZWN0?=");
        assert!(smuggle.starts_with("=?UTF-8?B?"));
        for (i, line) in smuggle.split("\r\n").enumerate() {
            let full_len = if i == 0 { 9 + line.len() } else { line.len() };
            assert!(full_len <= 76, "RFC 2047 line {i} exceeded 76 chars ({full_len}): {line}");
        }
        let unicode_subj = encode_rfc2047_subject(&format!("[CRITICAL] [OPEN] disk_space: {}", "警告🚨".repeat(25)));
        assert!(unicode_subj.starts_with("=?UTF-8?B?"));
        for (i, line) in unicode_subj.split("\r\n").enumerate() {
            let full_len = if i == 0 { 9 + line.len() } else { line.len() };
            assert!(full_len <= 76, "RFC 2047 Unicode line {i} exceeded 76 chars ({full_len}): {line}");
            let word = line.trim_start();
            assert!(word.len() <= 75 && word.starts_with("=?UTF-8?B?") && word.ends_with("?="));
        }

        // Quoted-printable: column-0 dot on logical AND soft-wrapped lines, trailing SP/TAB, `=3D`, <= 76 octets.
        let tricky = format!(
            ".leading dot\n{}..dot-at-wrap\ntrailing space \ntrailing tab\t\neq=val\nUTF-8: café 日本語",
            "a".repeat(75)
        );
        let qp = encode_quoted_printable(&tricky);
        assert!(qp.ends_with("\r\n"));
        for line in qp.split("\r\n").filter(|l| !l.is_empty()) {
            assert!(line.len() <= 76, "QP physical line exceeded 76 bytes ({}): {line}", line.len());
            assert!(!line.starts_with('.'), "QP physical line started with raw dot: {line}");
            assert!(!line.ends_with(' ') && !line.ends_with('\t'), "QP line had trailing whitespace: {line:?}");
            assert!(line.bytes().all(|b| (0x20..=0x7e).contains(&b) || b == b'\t'));
        }
        assert!(qp.contains("=2Eleading dot\r\n"));
        assert!(qp.contains("=\r\n=2E.dot-at-wrap\r\n"), "soft-wrapped dot must be =2E: {qp}");
        assert!(qp.contains("trailing space=20\r\n"));
        assert!(qp.contains("trailing tab=09\r\n"));
        assert!(qp.contains("eq=3Dval\r\n"));

        // Wire dot-stuffing + `<CRLF>.<CRLF>` without spurious blank line.
        let stuffed = dot_stuff_smtp_data(b"Header: ok\r\n\r\n.dot\r\n..\r\nplain\r\n");
        assert_eq!(stuffed, b"Header: ok\r\n\r\n..dot\r\n...\r\nplain\r\n.\r\n");
        let no_crlf = dot_stuff_smtp_data(b"line without crlf");
        assert_eq!(no_crlf, b"line without crlf\r\n.\r\n");
    }

    #[test]
    fn al_41_ehlo_capability_and_reply_line_parsers_are_strict() {
        // Line 0 greeting MUST be skipped even if it mentions STARTTLS or AUTH PLAIN!
        let fake_greeting_only = SmtpReply { code: 250, lines: vec!["STARTTLS AUTH PLAIN LOGIN".to_owned()] };
        assert_eq!(parse_ehlo_capabilities(&fake_greeting_only), EhloCapabilities::default());

        let normal = SmtpReply {
            code: 250,
            lines: vec![
                "mail.example.com Hello".to_owned(),
                "SIZE 52428800".to_owned(),
                "starttls".to_owned(),
                "AUTHENTICATE PLAIN".to_owned(), // must NOT match AUTH!
                "AUTH XOAUTH2 login".to_owned(),
            ],
        };
        assert_eq!(
            parse_ehlo_capabilities(&normal),
            EhloCapabilities { starttls: true, auth_plain: false, auth_login: true }
        );

        let legacy_auth_eq =
            SmtpReply { code: 250, lines: vec!["mail.example.com".to_owned(), "AUTH=PLAIN LOGIN".to_owned()] };
        assert_eq!(
            parse_ehlo_capabilities(&legacy_auth_eq),
            EhloCapabilities { starttls: false, auth_plain: true, auth_login: true }
        );

        // Strict reply line parsing.
        assert_eq!(parse_smtp_reply_line(b"250-Hello").expect("cont"), (250, true, "Hello".to_owned()));
        assert_eq!(parse_smtp_reply_line(b"250 OK").expect("final"), (250, false, "OK".to_owned()));
        assert_eq!(parse_smtp_reply_line(b"334").expect("bare"), (334, false, String::new()));
        assert!(parse_smtp_reply_line(b"250Xbad").is_err());
        assert!(parse_smtp_reply_line(b"999 bad").is_err());
        assert!(parse_smtp_reply_line(b"199 bad").is_err());
        assert!(parse_smtp_reply_line(b"25").is_err());
        assert!(parse_smtp_reply_line(b"250 \0nul").is_err());

        // Strict CRLF detection rejects bare LF and embedded CR.
        assert_eq!(find_strict_crlf(b"250 OK\r\n").expect("ok"), Some(6));
        assert!(find_strict_crlf(b"250 OK\n").is_err());
        assert!(find_strict_crlf(b"250 \rOK\r\n").is_err());
        assert!(find_strict_crlf(b"250 \0\r\n").is_err());
    }

    #[test]
    fn al_41_ehlo_ignores_non_ascii_extensions_and_keeps_following_capabilities() {
        let (_, _, extension) = parse_smtp_reply_line("250-X-IDÉE LOGIN".as_bytes()).expect("extension");
        let reply = SmtpReply {
            code: 250,
            lines: vec!["mail.example.test".to_owned(), extension, "AuTh=PLAIN".to_owned(), "STARTTLS".to_owned()],
        };
        assert_eq!(
            parse_ehlo_capabilities(&reply),
            EhloCapabilities { starttls: true, auth_plain: true, auth_login: false }
        );
    }

    #[test]
    fn al_41_reply_debug_omits_remote_text() {
        let reply = SmtpReply { code: 250, lines: vec!["example greeting".to_owned(), "SIZE 1234".to_owned()] };
        for description in [format!("{reply:?}"), format!("{reply:#?}")] {
            assert!(description.contains("250"));
            assert!(!description.contains("example greeting"));
            assert!(!description.contains("SIZE 1234"));
        }
    }

    #[test]
    fn al_41_final_data_reply_classifies_auth_required_and_accepts_only_250() {
        assert_eq!(final_data_result(250), Ok(()));
        for (code, kind) in [
            (251, OutboundErrorKind::SmtpProtocolError),
            (354, OutboundErrorKind::SmtpProtocolError),
            (451, OutboundErrorKind::SmtpTransientError),
            (550, OutboundErrorKind::SmtpPermanentError),
            (530, OutboundErrorKind::SmtpAuthFailed),
        ] {
            assert_eq!(final_data_result(code), Err(OutboundError::of(kind)), "final DATA reply {code}");
        }
    }

    #[test]
    fn al_41_untrusted_text_sanitization_worst_case_bounds_and_fail_closed_preparation() {
        // 1. Untrusted text neutralization: CRLF header injection, HTML/XSS, mentions, URLs, bidi, RFC 2047.
        let mut snap = sample_snapshot();
        snap.alert_title = "Host\r\nBcc: attacker@evil.test\r\n<script>alert(1)</script> @everyone https://evil.test www.phish.test \u{202E}rtl =?UTF-8?B?eA==?=".to_owned();
        snap.event_detail_json =
            r#"{"evil\r\nHeader":"<b>bold</b> https://bad.example/path www.bad.example @here"}"#.to_owned();
        let raw = build_real_smtp_message(
            &snap,
            "alerts@example.com",
            "example.com",
            &["ops1@example.com".to_owned(), "ops2@example.com".to_owned()],
        );
        let text = std::str::from_utf8(&raw).expect("ASCII RFC 5322 message");
        let (headers, body) = text.split_once("\r\n\r\n").expect("header/body split");

        assert!(headers.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(headers.contains("Content-Transfer-Encoding: quoted-printable\r\n"));
        assert!(headers.contains("Auto-Submitted: auto-generated\r\n"));
        assert!(!headers.to_ascii_lowercase().contains("text/html"));
        assert!(!headers.contains("\r\nBcc:"), "CRLF header injection must be impossible: {headers}");
        assert!(!headers.contains("attacker@evil.test"), "untrusted email must not appear raw in headers");
        assert!(
            headers.contains(&format!("Message-ID: <ownrmm.event.{}@example.com>\r\n", snap.alert_event_id.as_str()))
        );
        assert!(headers.contains(&format!("References: <ownrmm.incident.{}@example.com>\r\n", snap.alert_id.as_str())));
        assert!(!headers.contains("In-Reply-To:"), "seq 1 must omit In-Reply-To");
        assert!(!body.contains("<script>"));
        assert!(!body.contains("<b>"));
        assert!(!body.contains("https://"));
        assert!(!body.contains("www.phish"));
        assert!(!body.contains("@everyone"));
        assert!(!body.contains("@here"));

        // seq > 1 emits In-Reply-To referencing incident thread root.
        snap.event_seq = 2;
        snap.event_kind = AlertEventKind::Recovered;
        snap.event_state_after = AlertState::Resolved;
        let raw_seq2 =
            build_real_smtp_message(&snap, "alerts@example.com", "example.com", &["ops@example.com".to_owned()]);
        let text_seq2 = std::str::from_utf8(&raw_seq2).expect("utf8");
        assert!(
            text_seq2.contains(&format!("In-Reply-To: <ownrmm.incident.{}@example.com>\r\n", snap.alert_id.as_str()))
        );

        // 2. Worst-case RFC 5322 line lengths (`<= 350` octets `< 998`) and total message size (`<= 32 KiB < 64 KiB`).
        let max_domain = format!("{}.{}.{}.com", "a".repeat(63), "b".repeat(63), "c".repeat(63)); // 195 B
        let max_from = format!("{}@{max_domain}", "u".repeat(58)); // 254 B
        assert_eq!(max_from.len(), 254);
        assert!(validate_smtp_mailbox(&max_from));
        let max_to: Vec<String> =
            (0..SMTP_MAX_RECIPIENTS).map(|i| format!("r{i:02}{}@{max_domain}", "x".repeat(55))).collect();
        assert!(max_to.iter().all(|a| a.len() == 254 && validate_smtp_mailbox(a)));

        let mut huge = sample_snapshot();
        huge.event_seq = 5;
        huge.event_severity = AlertSeverity::Critical;
        huge.event_state_after = AlertState::Acknowledged;
        huge.event_flapping = true;
        huge.alert_kind = "k".repeat(64);
        huge.alert_title = "🔥".repeat(200);
        let mut detail_map = BTreeMap::new();
        for i in 0..30 {
            detail_map.insert(format!("鍵{i:02}_{}", "名".repeat(15)), JsonValue::Str("値".repeat(200)));
        }
        huge.event_detail_json =
            String::from_utf8(ownrmm_proto::json::to_canonical(&JsonValue::Object(detail_map))).expect("json");
        let worst = build_real_smtp_message(&huge, &max_from, &max_domain, &max_to);
        assert!(
            worst.len() <= SMTP_MESSAGE_GUARANTEED_MAX_BYTES,
            "worst-case SMTP message exceeded 32 KiB: {} B",
            worst.len()
        );
        let worst_text = std::str::from_utf8(&worst).expect("pure ASCII RFC 5322");
        let (worst_headers, worst_body) = worst_text.split_once("\r\n\r\n").expect("split");
        for line in worst_headers.split("\r\n") {
            assert!(line.len() <= 350, "header line exceeded 350 octets ({}): {line}", line.len());
            assert!(line.len() <= 998, "RFC 5322 hard limit violated");
        }
        for line in worst_body.split("\r\n") {
            assert!(line.len() <= 76, "QP body line exceeded 76 octets ({}): {line}", line.len());
        }

        // 3. Fail-closed preparation: blocked host, bad port/mode, missing secret on auth route, unexpected secret on unauth route.
        let keys =
            SealingKeys::parse("1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").expect("keys");
        let mut blocked = sample_snapshot();
        blocked.route_config_json = r#"{"from_address":"alerts@example.com","host":"mail.internal","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"]}"#.to_owned();
        assert_eq!(
            prepare_real_smtp_message(&blocked, &keys, 64 * 1024).expect_err("blocked"),
            SmtpPrepareError::Outbound(OutboundError::of(OutboundErrorKind::DestinationBlocked))
        );

        let mut bad_port = sample_snapshot();
        bad_port.route_config_json = r#"{"from_address":"alerts@example.com","host":"mail.example.com","port":25,"tls_mode":"starttls","to_addresses":["ops@example.com"]}"#.to_owned();
        assert_eq!(
            prepare_real_smtp_message(&bad_port, &keys, 64 * 1024).expect_err("port 25"),
            SmtpPrepareError::InvalidConfig
        );

        let mut missing_pw = sample_snapshot();
        missing_pw.route_config_json = r#"{"from_address":"alerts@example.com","host":"mail.example.com","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"],"username":"mailer"}"#.to_owned();
        assert_eq!(
            prepare_real_smtp_message(&missing_pw, &keys, 64 * 1024).expect_err("missing pw"),
            SmtpPrepareError::SecretUnreadable
        );

        let mut stray_secret = sample_snapshot();
        let sealed = keys
            .seal(SealedPlace::AlertRouteSecret, &stray_secret.alert_route_id, [9u8; 24], br#"{"password":"secret"}"#)
            .expect("seal");
        stray_secret.route_secret_sealed = Some(sealed.clone());
        assert_eq!(
            prepare_real_smtp_message(&stray_secret, &keys, 64 * 1024).expect_err("stray secret"),
            SmtpPrepareError::InvalidConfig
        );

        // Redacted Debug check (`AL-28`, `TM-34`).
        let mut ok_auth = sample_snapshot();
        ok_auth.route_config_json = r#"{"from_address":"alerts@example.com","host":"mail.example.com","port":465,"tls_mode":"implicit_tls","to_addresses":["ops@example.com"],"username":"mailer"}"#.to_owned();
        ok_auth.route_secret_sealed = Some(sealed);
        let prepared = prepare_real_smtp_message(&ok_auth, &keys, 64 * 1024).expect("prepared");
        let dbg = format!("{prepared:?}");
        assert!(!dbg.contains("mail.example.com"));
        assert!(!dbg.contains("alerts@example.com"));
        assert!(!dbg.contains("ops@example.com"));
        assert!(!dbg.contains("mailer"));
        assert!(!dbg.contains("secret"));
    }
}
