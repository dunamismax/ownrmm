//! Slack Incoming Webhook channel adapter (`P2.6e` Session 3; `docs/spec/alerting.md`, `AL-2`, `AL-4`,
//! `AL-22` to `AL-28`, `AL-31.3`, `AL-34`, `AL-38`; `docs/spec/threat-model.md`, `TM-34`, `TM-37`, `TM-38`).
//!
//! Built clean-room (`D-1`) from primary Slack Developer Documentation (`docs.slack.dev`: Sending Messages
//! using Incoming Webhooks, Formatting Text / `mrkdwn` & Escaping Text, Block Kit Layout Blocks & Text
//! Composition Objects, and Incoming Webhook Rate Limits & Errors).
//!
//! Security guarantees:
//! - Re-validates stored `config` (`AL-31.3`, strictly `{}`) and unseals mandatory `secret_sealed`
//!   (`{"webhook_url":"..."}`) into a [`ZeroizingSecret`] (failing closed as `route_secret_unreadable` when
//!   missing, empty, corrupt, or carrying unexpected keys, and moving zero-copy into `OutboundHttpRequest.url`).
//! - Re-validates the unsealed destination strictly against `AL-31.3` + `AL-23` + `AL-24` (`https://` on port
//!   `443` only, lowercased host `hooks.slack.com` or `hooks.slack-gov.com`, path `/services/<s1>/<s2>/<s3>`
//!   with `1..=64` ASCII `[A-Za-z0-9_-]` segments, zero query string) before dialing through the shared
//!   [`crate::outbound::OutboundClient`].
//! - Sets `"mrkdwn": false`, `"unfurl_links": false`, and `"unfurl_media": false` at the top level, renders
//!   all untrusted endpoint `title` and `detail` content inside Block Kit `"type": "plain_text", "emoji": false`
//!   blocks, sets `"verbatim": true` on server-controlled metadata fields, and applies two-stage sanitization
//!   (`escape_slack_text` for top-level `"text"`, `sanitize_slack_plain_text` for `plain_text` blocks) so
//!   untrusted endpoint text can never trigger `<!channel>`, `<!here>`, `<!everyone>`, `<!subteam^...>`,
//!   `<@U...>`, `<#C...>`, spoofed `<url|label>` links, bare `https://`/`www.` auto-links, `:emoji:` spoofing,
//!   or Slack Block Kit limit rejections (`400 invalid_blocks`).

use std::collections::BTreeMap;

use ownrmm_db::credentials::{Sealed, SealingKeys};
use ownrmm_db::{AlertDeliverySnapshot, AlertRouteTestTarget};
use ownrmm_proto::alert::AlertChannel;
use ownrmm_proto::api::AlertRouteConfig;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};

use crate::delivery::{
    ZeroizingSecret, format_rfc3339_utc_ms, is_safe_alert_kind, normalize_untrusted_single_line,
    open_sealed_webhook_url, render_detail_summary_with, resolve_snapshot_view, severity_upper, state_field_value,
    state_headline_label,
};
use crate::outbound::{
    OutboundError, OutboundErrorKind, OutboundHeader, OutboundHttpRequest, OutboundMethod, ValidatedHost,
    ValidatedHttpsUrl, parse_https_url,
};

/// Maximum UTF-16 code units for the top-level Slack `"text"` fallback headline (`AL-38.4`; Slack cap is `3,000`).
const SLACK_TEXT_MAX_UNITS: usize = 512;
/// Maximum UTF-8 bytes for the top-level Slack `"text"` fallback headline (`AL-38.4`).
const SLACK_TEXT_MAX_BYTES: usize = 1_536;

/// Maximum UTF-16 code units for the sanitized alert title inside Block 2 (`AL-38.4`).
const SLACK_SECTION_TITLE_MAX_UNITS: usize = 256;
/// Maximum UTF-8 bytes for the sanitized alert title inside Block 2 (`AL-38.4`).
const SLACK_SECTION_TITLE_MAX_BYTES: usize = 768;

/// Failure produced while preparing a Slack outbound HTTP request before dialing (`AL-38.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlackPrepareError {
    /// Stored `alert_routes.config` failed `AL-31.3` / `AL-38.2` validation.
    InvalidConfig,
    /// Mandatory `alert_routes.secret_sealed` was missing, unreadable, or malformed (`route_secret_unreadable`).
    SecretUnreadable,
    /// Unsealed Slack webhook URL failed `AL-31.3` / `AL-23` / `AL-24` destination validation.
    Outbound(OutboundError),
}

fn is_valid_slack_segment(seg: &str) -> bool {
    !seg.is_empty() && seg.len() <= 64 && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Single shared Slack Incoming Webhook URL validator (`AL-31.3`, `AL-23`, `AL-24`, `AL-38.2`).
///
/// Enforces:
/// - `https://` on port `443` only (`parse_https_url(raw, &[443])`), zero `@` userinfo, `<= 2,048` B.
/// - Lowercased DNS host strictly `hooks.slack.com` or `hooks.slack-gov.com` (`DestinationBlocked` otherwise).
/// - Zero query string and path strictly `/services/<s1>/<s2>/<s3>` where all three segments are `1..=64`
///   ASCII characters in `[A-Za-z0-9_-]` (`InvalidDestination` otherwise).
///
/// # Errors
///
/// Redacted [`OutboundError`] (`InvalidDestination`, `CredentialsInUrl`, or `DestinationBlocked`).
pub(crate) fn validate_slack_webhook_url(raw: &str) -> Result<ValidatedHttpsUrl, OutboundError> {
    let parsed = parse_https_url(raw, &[443])?;
    let ValidatedHost::Dns(ref host) = parsed.host else {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    };
    if host != "hooks.slack.com" && host != "hooks.slack-gov.com" {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    }
    if parsed.path_and_query.contains('?') {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    let Some(rest) = parsed.path_and_query.strip_prefix("/services/") else {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    };
    let mut segs = rest.split('/');
    let (Some(s1), Some(s2), Some(s3), None) = (segs.next(), segs.next(), segs.next(), segs.next()) else {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    };
    if !is_valid_slack_segment(s1) || !is_valid_slack_segment(s2) || !is_valid_slack_segment(s3) {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    Ok(parsed)
}

/// Parses and validates stored `alert_routes.config` for `channel = "slack"` (`AL-31.3`, `AL-38.2`).
fn parse_slack_config(config_json: &str) -> Result<(), ()> {
    let config = AlertRouteConfig::from_stored_json(AlertChannel::Slack, config_json).map_err(|_| ())?;
    let AlertRouteConfig::Slack {} = config else {
        return Err(());
    };
    Ok(())
}

/// Checks whether `rest` starts with ASCII case-insensitive `"www."`.
fn starts_with_www_dot(rest: &str) -> bool {
    rest.len() >= 4 && rest.as_bytes()[..4].eq_ignore_ascii_case(b"www.")
}

/// Two-stage sanitizer and entity escaper for Slack top-level `"text"` fallback (`AL-38.3`, `AL-2`, `TM-37`).
///
/// - **Stage 1:** Normalizes line/tab separators to `' '`, strips remaining control and Unicode bidi characters,
///   and trims whitespace so embedded control/bidi chars cannot smuggle `<!channel>`, `://`, or `www.`.
/// - **Stage 2a:** Single-pass escaping of `&` -> `&amp;`, `<` -> `&lt;`, `>` -> `&gt;`, `://` -> `:\u{200B}//`,
///   ASCII case-insensitive `www.` -> `<orig_www>.\u{200B}`, and `@` -> `@\u{200B}`, with atomic token-boundary
///   checkpoint truncation within `(max_units, max_bytes)` so no entity or token is ever split.
#[must_use]
pub fn escape_slack_text(input: &str, max_units: usize, max_bytes: usize) -> String {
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
    let mut www_buf = [0u8; 7]; // 4 ASCII bytes of "www." + 3 UTF-8 bytes of U+200B.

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
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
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

/// Two-stage defense-in-depth sanitizer for Slack Block Kit `"type": "plain_text", "emoji": false` blocks
/// (`AL-38.3`, `AL-2`, `TM-37`).
///
/// Omits HTML entities (`&amp;`/`&lt;`/`&gt;`, which Slack `plain_text` displays literally) while neutralizing
/// `<` -> `<\u{200B}`, `@` -> `@\u{200B}`, `://` -> `:\u{200B}//`, and case-insensitive `www.` -> `<orig_www>.\u{200B}`
/// with atomic token-boundary checkpoint truncation so raw Slack mention/link tokens never appear in wire bytes.
#[must_use]
pub fn sanitize_slack_plain_text(input: &str, max_units: usize, max_bytes: usize) -> String {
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

/// Formats monitor `kind` for Slack `plain_text` `header` block (`AL-38.4`).
#[must_use]
pub fn format_slack_plain_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) {
        kind.to_owned()
    } else {
        let sanitized = sanitize_slack_plain_text(kind, 64, 192);
        if sanitized.is_empty() { "unknown".to_owned() } else { sanitized }
    }
}

/// Formats monitor `kind` for Slack top-level `"text"` fallback (`"mrkdwn": false`, `AL-38.4`).
#[must_use]
pub fn format_slack_text_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) {
        kind.to_owned()
    } else {
        let escaped = escape_slack_text(kind, 64, 192);
        if escaped.is_empty() { "unknown".to_owned() } else { escaped }
    }
}

/// Formats monitor `kind` for Slack Block 3 `mrkdwn` metadata field (`AL-38.4`).
///
/// Wraps safe `[a-z0-9_.-]` kinds in inline code ticks so underscores are never italicized; for unexpected
/// non-allowlisted kinds, strips `mrkdwn` formatting metacharacters before applying [`escape_slack_text`].
#[must_use]
pub fn format_slack_mrkdwn_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) {
        format!("`{kind}`")
    } else {
        let stripped: String =
            kind.chars().map(|ch| if matches!(ch, '*' | '_' | '~' | '`' | '|') { ' ' } else { ch }).collect();
        let escaped = escape_slack_text(&stripped, 64, 192);
        if escaped.is_empty() { "unknown".to_owned() } else { escaped }
    }
}

/// Renders sorted `detail` JSON into a bounded, plain-text sanitized summary for Slack Block 2 (`AL-38.4`).
#[must_use]
pub fn render_slack_detail_summary(detail: &BTreeMap<String, JsonValue>) -> String {
    render_detail_summary_with(detail, sanitize_slack_plain_text)
}

fn plain_text_obj(text: String) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("emoji".to_owned(), JsonValue::Bool(false)),
        ("text".to_owned(), JsonValue::Str(text)),
        ("type".to_owned(), JsonValue::Str("plain_text".to_owned())),
    ]))
}

fn verbatim_mrkdwn_obj(text: String) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("text".to_owned(), JsonValue::Str(text)),
        ("type".to_owned(), JsonValue::Str("mrkdwn".to_owned())),
        ("verbatim".to_owned(), JsonValue::Bool(true)),
    ]))
}

fn header_block(text: String) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("text".to_owned(), plain_text_obj(text)),
        ("type".to_owned(), JsonValue::Str("header".to_owned())),
    ]))
}

fn plain_section_block(text: String) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("text".to_owned(), plain_text_obj(text)),
        ("type".to_owned(), JsonValue::Str("section".to_owned())),
    ]))
}

fn fields_section_block(fields: Vec<JsonValue>) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("fields".to_owned(), JsonValue::Array(fields)),
        ("type".to_owned(), JsonValue::Str("section".to_owned())),
    ]))
}

fn plain_context_block(text: String) -> JsonValue {
    JsonValue::Object(BTreeMap::from([
        ("elements".to_owned(), JsonValue::Array(vec![plain_text_obj(text)])),
        ("type".to_owned(), JsonValue::Str("context".to_owned())),
    ]))
}

fn build_slack_envelope(fallback_text: String, blocks: Vec<JsonValue>) -> Vec<u8> {
    let mut body = BTreeMap::new();
    body.insert("blocks".to_owned(), JsonValue::Array(blocks));
    body.insert("mrkdwn".to_owned(), JsonValue::Bool(false));
    body.insert("text".to_owned(), JsonValue::Str(fallback_text));
    body.insert("unfurl_links".to_owned(), JsonValue::Bool(false));
    body.insert("unfurl_media".to_owned(), JsonValue::Bool(false));
    json::to_canonical(&JsonValue::Object(body))
}

/// Builds the deterministic Slack Incoming Webhook JSON payload for a real alert event (`AL-38.3`, `AL-38.4`).
#[must_use]
pub fn build_real_slack_body(snap: &AlertDeliverySnapshot) -> Vec<u8> {
    let view = resolve_snapshot_view(snap);
    let sev_upper = severity_upper(view.severity);
    let state_label = state_headline_label(snap.event_state_after, snap.event_flapping);
    let plain_kind = format_slack_plain_kind(&snap.alert_kind);
    let text_kind = format_slack_text_kind(&snap.alert_kind);
    let mrkdwn_kind = format_slack_mrkdwn_kind(&snap.alert_kind);

    let prefix = format!("[{sev_upper}] [{state_label}] {text_kind}: ");
    let prefix_units = prefix.encode_utf16().count();
    let prefix_bytes = prefix.len();
    let title_units_budget = SLACK_TEXT_MAX_UNITS.saturating_sub(prefix_units);
    let title_bytes_budget = SLACK_TEXT_MAX_BYTES.saturating_sub(prefix_bytes);
    let escaped_fallback_title = escape_slack_text(&snap.alert_title, title_units_budget, title_bytes_budget);
    let fallback_title =
        if escaped_fallback_title.is_empty() { "(untitled alert)" } else { escaped_fallback_title.as_str() };
    let fallback_text = format!("{prefix}{fallback_title}");

    let header_text = format!("[{sev_upper}] [{state_label}] {plain_kind}");

    let sanitized_title =
        sanitize_slack_plain_text(&snap.alert_title, SLACK_SECTION_TITLE_MAX_UNITS, SLACK_SECTION_TITLE_MAX_BYTES);
    let display_title = if sanitized_title.is_empty() { "(untitled alert)" } else { sanitized_title.as_str() };
    let detail_summary = render_slack_detail_summary(&view.detail);
    let alert_section_text = format!("Alert: {display_title}\n\n{detail_summary}");

    let fields = vec![
        verbatim_mrkdwn_obj(format!("*Tenant*\n{}", snap.tenant_id.as_str())),
        verbatim_mrkdwn_obj(format!("*Incident*\n{}", snap.alert_id.as_str())),
        verbatim_mrkdwn_obj(format!("*Event*\n{}", snap.alert_event_id.as_str())),
        verbatim_mrkdwn_obj(format!("*Sequence / Kind*\n#{} (`{}`)", snap.event_seq, snap.event_kind.as_str())),
        verbatim_mrkdwn_obj(format!("*State*\n{}", state_field_value(snap.event_state_after, snap.event_flapping))),
        verbatim_mrkdwn_obj(format!("*Severity / Monitor*\n{} / {mrkdwn_kind}", view.severity.as_str())),
    ];

    let timestamp = format_rfc3339_utc_ms(snap.event_occurred_ms);
    let context_text = format!("OwnRMM · {} · seq {} · {timestamp}", snap.event_kind.as_str(), snap.event_seq);

    build_slack_envelope(
        fallback_text,
        vec![
            header_block(header_text),
            plain_section_block(alert_section_text),
            fields_section_block(fields),
            plain_context_block(context_text),
        ],
    )
}

/// Builds the deterministic Slack Incoming Webhook JSON payload for synchronous test-send (`AL-34.2`, `AL-38.4`).
#[must_use]
pub fn build_test_slack_body(tenant_id: &Id, now_ms: u64) -> Vec<u8> {
    let zero_id = Id::from_bytes([0u8; 16]);
    let timestamp = format_rfc3339_utc_ms(now_ms);
    let fields = vec![
        verbatim_mrkdwn_obj(format!("*Tenant*\n{}", tenant_id.as_str())),
        verbatim_mrkdwn_obj(format!("*Incident*\n{}", zero_id.as_str())),
        verbatim_mrkdwn_obj(format!("*Event*\n{}", zero_id.as_str())),
        verbatim_mrkdwn_obj("*Sequence / Kind*\n#0 (`test`)".to_owned()),
        verbatim_mrkdwn_obj("*State*\nopen".to_owned()),
        verbatim_mrkdwn_obj("*Severity / Monitor*\ninfo / `test`".to_owned()),
    ];

    build_slack_envelope(
        "[INFO] [TEST] OwnRMM test notification".to_owned(),
        vec![
            header_block("[INFO] [TEST] OwnRMM test notification".to_owned()),
            plain_section_block("Alert: OwnRMM test notification\n\nConnectivity test from OwnRMM.".to_owned()),
            fields_section_block(fields),
            plain_context_block(format!("OwnRMM · test · seq 0 · {timestamp}")),
        ],
    )
}

/// Validates stored Slack config and unseals/re-validates the mandatory webhook URL into a [`ZeroizingSecret`]
/// before preparing an [`OutboundHttpRequest`] (`AL-38.2`).
fn prepare_slack_target(
    route_id: &Id,
    config_json: &str,
    secret_sealed: Option<&Sealed>,
    sealing_keys: &SealingKeys,
) -> Result<ZeroizingSecret, SlackPrepareError> {
    parse_slack_config(config_json).map_err(|()| SlackPrepareError::InvalidConfig)?;
    let sealed = secret_sealed.ok_or(SlackPrepareError::SecretUnreadable)?;
    let url_secret =
        open_sealed_webhook_url(sealing_keys, route_id, sealed).map_err(|()| SlackPrepareError::SecretUnreadable)?;
    let url_str = std::str::from_utf8(url_secret.as_bytes()).map_err(|_| SlackPrepareError::SecretUnreadable)?;
    let _validated = validate_slack_webhook_url(url_str).map_err(SlackPrepareError::Outbound)?;
    Ok(url_secret)
}

/// Prepares a validated outbound HTTP request for a background Slack alert delivery (`AL-38`).
///
/// # Errors
///
/// [`SlackPrepareError`] if stored config, sealed secret, or destination URL fails validation (zero dials).
pub(crate) fn prepare_real_slack_request(
    snap: &AlertDeliverySnapshot,
    sealing_keys: &SealingKeys,
) -> Result<OutboundHttpRequest, SlackPrepareError> {
    let url_secret = prepare_slack_target(
        &snap.alert_route_id,
        &snap.route_config_json,
        snap.route_secret_sealed.as_ref(),
        sealing_keys,
    )?;
    let body = build_real_slack_body(snap);
    let url = url_secret.into_string().map_err(|()| SlackPrepareError::SecretUnreadable)?;
    Ok(OutboundHttpRequest {
        method: OutboundMethod::Post,
        url,
        headers: vec![OutboundHeader::plain("Content-Type", "application/json")],
        body,
        max_response_body_bytes: None,
    })
}

/// Prepares a validated outbound HTTP request for synchronous Slack test-send (`AL-34.2`, `AL-38`).
///
/// # Errors
///
/// [`SlackPrepareError`] if stored config, sealed secret, or destination URL fails validation (zero dials).
pub(crate) fn prepare_test_slack_request(
    tenant_id: &Id,
    target: &AlertRouteTestTarget,
    sealing_keys: &SealingKeys,
    now_ms: u64,
) -> Result<OutboundHttpRequest, SlackPrepareError> {
    let url_secret =
        prepare_slack_target(&target.id, &target.config_json, target.secret_sealed.as_ref(), sealing_keys)?;
    let body = build_test_slack_body(tenant_id, now_ms);
    let url = url_secret.into_string().map_err(|()| SlackPrepareError::SecretUnreadable)?;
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
    use crate::delivery::{DETAIL_DESC_MAX_BYTES, DETAIL_DESC_MAX_UNITS};
    use ownrmm_proto::alert::{AlertDeliveryStatus, AlertEventKind, AlertSeverity, AlertState};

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
            route_channel: AlertChannel::Slack,
            route_enabled: true,
            route_config_json: "{}".to_owned(),
            route_secret_sealed: None,
        }
    }

    #[test]
    fn al_31_al_38_validate_slack_webhook_url_and_config() {
        assert!(parse_slack_config("{}").is_ok());
        assert!(parse_slack_config(r#"{"channel":"slack"}"#).is_err());
        assert!(parse_slack_config(r#"{"extra":1}"#).is_err());

        let host_pub = "hooks.slack.com";
        let host_gov = "hooks.slack-gov.com";
        let pfx = "services";
        assert!(validate_slack_webhook_url(&format!("https://{host_pub}/{pfx}/T0001/B0002/abc_DEF-123")).is_ok());
        assert!(
            validate_slack_webhook_url(&format!(
                "https://{}:443/{pfx}/T0001/B0002/abc_DEF-123",
                host_gov.to_ascii_uppercase()
            ))
            .is_ok()
        );

        assert_eq!(
            validate_slack_webhook_url(&format!("https://evil.example.com/{pfx}/T1/B2/X3")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_slack_webhook_url(&format!("https://93.184.216.34/{pfx}/T1/B2/X3")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_slack_webhook_url(&format!("https://127.0.0.1/{pfx}/T1/B2/X3")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_slack_webhook_url(&format!("https://{host_pub}:8443/{pfx}/T1/B2/X3")).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked
        );
        assert_eq!(
            validate_slack_webhook_url(&format!("https://user:pass@{host_pub}/{pfx}/T1/B2/X3")).unwrap_err().kind,
            OutboundErrorKind::CredentialsInUrl
        );

        let seg65 = "A".repeat(65);
        for bad_path in [
            format!("http://{host_pub}/{pfx}/T1/B2/X3"),
            format!("https://{host_pub}/{pfx}/T1/B2/X3?foo=1"),
            format!("https://{host_pub}/{pfx}/T1/B2"),
            format!("https://{host_pub}/{pfx}/T1/B2/X3/extra"),
            format!("https://{host_pub}/{pfx}/T1/B2/."),
            format!("https://{host_pub}/{pfx}/T1/B2/.."),
            format!("https://{host_pub}/{pfx}/T1/B2/has.dot"),
            format!("https://{host_pub}/{pfx}/T1/B2/{seg65}"),
            format!("https://{host_pub}/api/chat.postMessage"),
        ] {
            assert_eq!(
                validate_slack_webhook_url(&bad_path).unwrap_err().kind,
                OutboundErrorKind::InvalidDestination,
                "must reject {bad_path}"
            );
        }
    }

    #[test]
    fn al_38_two_stage_escape_and_plain_text_neutralize_mentions_links_bidi_www_and_truncation() {
        let hostile = "<!channel> <!here> <!everyone> <!subteam^S123> <@U12345> <#C67890> <https://evil.example|click> A & B > q www.evil.example WWW.EVIL.TEST @here :white_check_mark:";
        let escaped = escape_slack_text(hostile, 512, 1_536);
        assert!(!escaped.contains("<!channel>"));
        assert!(!escaped.contains("<!here>"));
        assert!(!escaped.contains("<!everyone>"));
        assert!(!escaped.contains("<!subteam^"));
        assert!(!escaped.contains("<@U"));
        assert!(!escaped.contains("<#C"));
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains("https://"));
        assert!(!escaped.contains("www.evil"));
        assert!(!escaped.contains("WWW.EVIL"));
        assert!(!escaped.contains("@here"));
        assert!(escaped.contains("&lt;!channel&gt;"));
        assert!(escaped.contains("&lt;https:\u{200B}//evil.example|click&gt;"));
        assert!(escaped.contains("A &amp; B &gt; q"));
        assert!(escaped.contains("www.\u{200B}evil.example"));
        assert!(escaped.contains("WWW.\u{200B}EVIL.TEST"));
        assert!(escaped.contains("@\u{200B}here"));

        // Plain-text block sanitizer omits literal HTML entities while breaking raw mention/link patterns.
        let plain = sanitize_slack_plain_text(hostile, 512, 1_536);
        assert!(!plain.contains("&lt;"), "plain_text must not emit literal HTML entities: {plain}");
        assert!(!plain.contains("&amp;"), "plain_text must not emit literal HTML entities: {plain}");
        assert!(!plain.contains("<!channel>"));
        assert!(!plain.contains("<!here>"));
        assert!(!plain.contains("<!everyone>"));
        assert!(!plain.contains("<!subteam^"));
        assert!(!plain.contains("<@U"));
        assert!(!plain.contains("<#C"));
        assert!(!plain.contains("https://"));
        assert!(!plain.contains("www.evil"));
        assert!(!plain.contains("WWW.EVIL"));
        assert!(!plain.contains("@here"));
        assert!(plain.contains("<\u{200B}!channel>"));
        assert!(plain.contains("A & B > q"));

        // Stage 1 runs strictly before Stage 2: control/bidi chars splitting `<!channel>`, `://`, or `www.` never re-assemble!
        assert_eq!(escape_slack_text("<\x07!channel>", 64, 128), "&lt;!channel&gt;");
        assert_eq!(escape_slack_text("https:\x07//evil.com/p", 64, 128), "https:\u{200B}//evil.com/p");
        assert_eq!(escape_slack_text("https:\u{200E}//evil.com/p", 64, 128), "https:\u{200B}//evil.com/p");
        assert_eq!(escape_slack_text("w\u{202E}ww.evil.com", 64, 128), "www.\u{200B}evil.com");
        assert_eq!(sanitize_slack_plain_text("<\u{202E}!everyone>", 64, 128), "<\u{200B}!everyone>");
        assert_eq!(escape_slack_text("a\r\nb\nc\td\u{0085}e\u{2028}f\u{2029}g", 64, 128), "a b c d e f g");

        // Atomic token-boundary truncation never slices `&amp;`/`&lt;`/`www.` or leaves a bare `@`.
        assert_eq!(escape_slack_text("abcde", 5, 5), "abcde");
        assert_eq!(escape_slack_text("abcdef", 5, 5), "ab...");
        assert_eq!(escape_slack_text("&", 5, 5), "&amp;");
        assert_eq!(escape_slack_text("&&", 6, 6), "...");
        assert_eq!(escape_slack_text("a&b", 6, 6), "a...");
        assert_eq!(escape_slack_text("www.evil.com", 7, 10), "...");
        assert_eq!(sanitize_slack_plain_text("a<b", 5, 6), "a<\u{200B}b");
        assert_eq!(sanitize_slack_plain_text("a<bc", 5, 6), "a...");

        // Non-allowlisted `kind` in mrkdwn strips formatting metacharacters.
        assert_eq!(format_slack_mrkdwn_kind("defender_signature_age"), "`defender_signature_age`");
        assert_eq!(format_slack_mrkdwn_kind("*bold*_it_`cmd`|<!here>"), "bold  it  cmd  &lt;!here&gt;");
        assert_eq!(format_slack_mrkdwn_kind(""), "unknown");
        assert_eq!(format_slack_plain_kind("defender_signature_age"), "defender_signature_age");
        assert_eq!(format_slack_plain_kind("<!channel>"), "<\u{200B}!channel>");
    }

    #[test]
    fn al_38_payload_structure_mrkdwn_false_plain_text_and_caps_hold_on_adversarial_inputs() {
        let mut big_detail = BTreeMap::new();
        for i in 0..32 {
            let arr: Vec<JsonValue> = (0..20)
                .map(|j| JsonValue::Str(format!("<!channel> *bold* item-{i}-{j} https://evil.test www.evil.test")))
                .collect();
            big_detail.insert(format!("key_{i:02}_{}", "_".repeat(80)), JsonValue::Array(arr));
        }
        let mut snap = sample_snapshot();
        snap.alert_title = " \x07\u{202E}\n\t ".to_owned();
        snap.event_kind = AlertEventKind::SiteGroupUpdated;
        snap.event_detail_json = String::from_utf8(json::to_canonical(&JsonValue::Object(big_detail))).expect("utf8");

        let body = build_real_slack_body(&snap);
        assert!(body.len() <= 16 * 1024, "body must stay <= 16 KiB (was {} B)", body.len());
        let raw_text = std::str::from_utf8(&body).expect("utf8");
        assert!(!raw_text.contains("<!channel>"));
        assert!(!raw_text.contains("https://evil.test"));
        assert!(!raw_text.contains("www.evil.test"));

        let JsonValue::Object(root) = json::parse(&body, 64 * 1024).expect("json") else { panic!("obj") };
        assert_eq!(root.get("mrkdwn"), Some(&JsonValue::Bool(false)));
        assert_eq!(root.get("unfurl_links"), Some(&JsonValue::Bool(false)));
        assert_eq!(root.get("unfurl_media"), Some(&JsonValue::Bool(false)));

        let Some(JsonValue::Str(text)) = root.get("text") else { panic!("text") };
        assert!(text.encode_utf16().count() <= SLACK_TEXT_MAX_UNITS);
        assert!(text.len() <= SLACK_TEXT_MAX_BYTES);
        assert!(text.ends_with("(untitled alert)"), "empty title fallback in text: {text}");

        let Some(JsonValue::Array(blocks)) = root.get("blocks") else { panic!("blocks") };
        assert_eq!(blocks.len(), 4);

        // Block 1: header (`plain_text`, `emoji: false`, `<= 150` chars).
        let JsonValue::Object(b0) = &blocks[0] else { panic!("b0") };
        assert_eq!(b0.get("type"), Some(&JsonValue::Str("header".to_owned())));
        let JsonValue::Object(h_text) = b0.get("text").expect("header text") else { panic!("h_text") };
        assert_eq!(h_text.get("type"), Some(&JsonValue::Str("plain_text".to_owned())));
        assert_eq!(h_text.get("emoji"), Some(&JsonValue::Bool(false)));
        let Some(JsonValue::Str(h_str)) = h_text.get("text") else { panic!("h_str") };
        assert!(h_str.encode_utf16().count() <= 150);

        // Block 2: section (`plain_text`, `emoji: false`, `<= 3,000` chars).
        let JsonValue::Object(b1) = &blocks[1] else { panic!("b1") };
        assert_eq!(b1.get("type"), Some(&JsonValue::Str("section".to_owned())));
        let JsonValue::Object(s_text) = b1.get("text").expect("section text") else { panic!("s_text") };
        assert_eq!(s_text.get("type"), Some(&JsonValue::Str("plain_text".to_owned())));
        assert_eq!(s_text.get("emoji"), Some(&JsonValue::Bool(false)));
        let Some(JsonValue::Str(s_str)) = s_text.get("text") else { panic!("s_str") };
        assert!(s_str.starts_with("Alert: (untitled alert)\n\n"));
        assert!(s_str.encode_utf16().count() <= 3_000);
        let detail_part = s_str.strip_prefix("Alert: (untitled alert)\n\n").expect("prefix");
        assert!(detail_part.encode_utf16().count() <= DETAIL_DESC_MAX_UNITS);
        assert!(detail_part.len() <= DETAIL_DESC_MAX_BYTES);

        // Block 3: section with 6 `verbatim: true` `mrkdwn` fields (`site_group_updated` wrapped in ticks).
        let JsonValue::Object(b2) = &blocks[2] else { panic!("b2") };
        let Some(JsonValue::Array(fields)) = b2.get("fields") else { panic!("fields") };
        assert_eq!(fields.len(), 6);
        for f in fields {
            let JsonValue::Object(fm) = f else { panic!("field obj") };
            assert_eq!(fm.get("type"), Some(&JsonValue::Str("mrkdwn".to_owned())));
            assert_eq!(fm.get("verbatim"), Some(&JsonValue::Bool(true)));
            let Some(JsonValue::Str(ft)) = fm.get("text") else { panic!("ft") };
            assert!(!ft.is_empty() && ft.encode_utf16().count() <= 2_000);
        }
        let JsonValue::Object(seq_field) = &fields[3] else { panic!("seq field") };
        assert_eq!(
            seq_field.get("text"),
            Some(&JsonValue::Str("*Sequence / Kind*\n#1 (`site_group_updated`)".to_owned()))
        );

        // Block 4: context with 1 `plain_text` (`emoji: false`) element.
        let JsonValue::Object(b3) = &blocks[3] else { panic!("b3") };
        assert_eq!(b3.get("type"), Some(&JsonValue::Str("context".to_owned())));
        let Some(JsonValue::Array(elems)) = b3.get("elements") else { panic!("elements") };
        assert_eq!(elems.len(), 1);
        let JsonValue::Object(elem0) = &elems[0] else { panic!("elem0") };
        assert_eq!(elem0.get("type"), Some(&JsonValue::Str("plain_text".to_owned())));
        assert_eq!(elem0.get("emoji"), Some(&JsonValue::Bool(false)));

        // Resolved state suppresses `(flapping)` label even if `event_flapping` were true.
        let mut resolved = sample_snapshot();
        resolved.event_state_after = AlertState::Resolved;
        resolved.event_kind = AlertEventKind::Recovered;
        resolved.event_flapping = true;
        let res_body = build_real_slack_body(&resolved);
        let JsonValue::Object(res_root) = json::parse(&res_body, 64 * 1024).expect("json") else { panic!("obj") };
        let JsonValue::Array(res_blocks) = res_root.get("blocks").expect("blocks") else { panic!("arr") };
        let JsonValue::Object(res_b2) = &res_blocks[2] else { panic!("b2") };
        let JsonValue::Array(res_fields) = res_b2.get("fields").expect("fields") else { panic!("fields") };
        let JsonValue::Object(state_field) = &res_fields[4] else { panic!("state field") };
        assert_eq!(state_field.get("text"), Some(&JsonValue::Str("*State*\nresolved".to_owned())));
    }
}
