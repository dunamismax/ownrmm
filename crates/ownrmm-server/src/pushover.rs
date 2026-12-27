//! Pushover push notification channel adapter (`P2.6e` Session 5; `docs/spec/alerting.md`, `AL-2`, `AL-4`,
//! `AL-22` to `AL-28`, `AL-31.5`, `AL-34`, `AL-40`; `docs/spec/threat-model.md`, `TM-34`, `TM-37`, `TM-38`).
//!
//! Built clean-room (`D-1`) from primary Pushover Messages API Documentation (`https://pushover.net/api`:
//! `POST https://api.pushover.net/1/messages.json`, `Content-Type: application/json`, required `token`/`user`/
//! `message`, optional `title`/`device`/`sound`/`priority`/`timestamp`, non-emergency priorities `-1`/`0`/`1`,
//! plain text with `html` omitted, client auto-linking of HTTP/HTTPS URLs, `title <= 250` chars, `message <= 1,024`
//! UTF-8 chars, and JSON `{"status":1,"request":"..."}` vs `status != 1` response semantics).
//!
//! Security guarantees:
//! - Re-validates stored `config` (`device`, `sound`) against `AL-31.5` and checks that `OutboundClient`'s
//!   `https_ports` allows port `443` before unsealing `secret_sealed`, consuming send rate tokens, or dialing.
//! - Unseals mandatory `secret_sealed` (`{"api_token":"...","user_key":"..."}`) via [`open_sealed_json_pair`]
//!   into two [`ZeroizingSecret`]s (failing closed as `route_secret_unreadable` on missing, unreadable, malformed,
//!   extra-keyed, empty, or invalid-charset secrets with zero dials).
//! - Moves both secrets zero-copy into the canonical JSON object, encodes into a pre-allocated `8 KiB` buffer
//!   via `ownrmm_proto::json::to_canonical_with_capacity` (eliminating unzeroized heap reallocations of `token`/
//!   `user`), immediately wipes the intermediate `JsonValue` tree via [`wipe_json_strings`], and stores the body
//!   inside [`OutboundHttpRequest`] (whose `Drop` zeroizes `body` without `unsafe`, `TM-34`).
//! - Emits strictly plain-text notifications (`html`/`monospace`/`url`/`url_title`/`attachment*`/`ttl`/`retry`/
//!   `expire`/`callback`/`encrypted` never set), neutralizes HTML tags, mentions, `://` and `www.` auto-links,
//!   and control/bidi characters via two-stage [`sanitize_plain_text`], stays strictly within Pushover's `250`-char
//!   `title` and `1,024`-char `message` ceilings, and verifies Pushover's `2xx` JSON `"status": 1` contract without
//!   ever leaking remote response bodies or credentials (`AL-28`).

use std::collections::BTreeMap;

use ownrmm_db::credentials::{Sealed, SealingKeys};
use ownrmm_db::{AlertDeliverySnapshot, AlertRouteTestTarget};
use ownrmm_proto::alert::{AlertChannel, AlertSeverity, AlertState};
use ownrmm_proto::api::AlertRouteConfig;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};

use crate::delivery::{
    MAX_RFC3339_MS, ZeroizingSecret, format_rfc3339_utc_ms, is_safe_alert_kind, open_sealed_json_pair,
    render_detail_summary_bounded, resolve_snapshot_view, sanitize_plain_text, severity_upper, state_field_value,
    state_headline_label, wipe_json_strings,
};
use crate::outbound::{
    OutboundError, OutboundErrorKind, OutboundHeader, OutboundHttpRequest, OutboundHttpResponse, OutboundMethod,
    parse_https_url,
};

/// Fixed Pushover Messages API HTTPS endpoint (`https://pushover.net/api`, port `443` only, `AL-40.2`).
pub const PUSHOVER_MESSAGES_URL: &str = "https://api.pushover.net/1/messages.json";

/// Maximum ASCII bytes allowed for a Pushover device identifier (`AL-31.5`).
pub const PUSHOVER_DEVICE_MAX_BYTES: usize = 25;

/// Maximum ASCII bytes allowed for a Pushover sound identifier (`AL-31.5`).
pub const PUSHOVER_SOUND_MAX_BYTES: usize = 32;

/// Maximum ASCII bytes allowed for a Pushover application API token or user/group key (`AL-31.5`).
pub const PUSHOVER_TOKEN_MAX_BYTES: usize = 64;

/// Pushover's documented maximum `title` character limit (`https://pushover.net/api`, `AL-40.4`).
pub const PUSHOVER_TITLE_MAX_CHARS: usize = 250;

/// Maximum UTF-8 bytes allowed for Pushover's `title` field (`AL-40.4`).
const PUSHOVER_TITLE_MAX_BYTES: usize = 750;

/// Pushover's documented maximum `message` character limit (`https://pushover.net/api`, `AL-40.4`).
pub const PUSHOVER_MESSAGE_MAX_CHARS: usize = 1_024;

/// Maximum UTF-16 code units for the sanitized alert title line inside Pushover's `message` body (`AL-40.4`).
const PUSHOVER_BODY_TITLE_MAX_UNITS: usize = 160;
/// Maximum UTF-8 bytes for the sanitized alert title line inside Pushover's `message` body (`AL-40.4`).
const PUSHOVER_BODY_TITLE_MAX_BYTES: usize = 480;

/// Maximum UTF-8 bytes per rendered detail value inside Pushover's `message` body (`AL-40.4`).
const PUSHOVER_DETAIL_VAL_MAX_BYTES: usize = 512;
/// Maximum UTF-16 code units for the rendered detail summary inside Pushover's `message` body (`AL-40.4`).
const PUSHOVER_DETAIL_MAX_UNITS: usize = 440;
/// Maximum UTF-8 bytes for the rendered detail summary inside Pushover's `message` body (`AL-40.4`).
const PUSHOVER_DETAIL_MAX_BYTES: usize = 1_320;

/// Pre-allocated byte capacity for Pushover's canonical JSON body (`AL-40.2`, avoids reallocating `token`/`user`).
const PUSHOVER_JSON_BODY_CAPACITY: usize = 8 * 1024;

/// Maximum response bytes parsed by [`verify_pushover_response`] (`AL-40.5`).
const PUSHOVER_RESPONSE_PARSE_MAX_BYTES: usize = 64 * 1024;

/// Failure produced while preparing a Pushover outbound HTTP request before dialing (`AL-40.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushoverPrepareError {
    /// Stored `alert_routes.config` failed `AL-31.5` / `AL-40.2` validation.
    InvalidConfig,
    /// Mandatory `alert_routes.secret_sealed` was missing, unreadable, malformed, extra-keyed, or invalid charset
    /// (`route_secret_unreadable`).
    SecretUnreadable,
    /// Destination endpoint failed `AL-23` / `AL-24` port or URL validation.
    Outbound(OutboundError),
}

/// Validates a Pushover device identifier (`1..=25` ASCII bytes in `[A-Za-z0-9_-]`, `AL-31.5`).
#[must_use]
pub(crate) fn validate_pushover_device(device: &str) -> bool {
    !device.is_empty()
        && device.len() <= PUSHOVER_DEVICE_MAX_BYTES
        && device.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a Pushover sound identifier (`1..=32` ASCII bytes in `[a-z0-9_-]`, `AL-31.5`).
#[must_use]
pub(crate) fn validate_pushover_sound(sound: &str) -> bool {
    !sound.is_empty()
        && sound.len() <= PUSHOVER_SOUND_MAX_BYTES
        && sound.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validates a Pushover application API token or user/group key (`1..=64` ASCII bytes in `[A-Za-z0-9]`, `AL-31.5`).
#[must_use]
pub(crate) fn validate_pushover_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= PUSHOVER_TOKEN_MAX_BYTES && token.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Validated non-secret Pushover route options (`AL-31.5`).
struct PushoverConfig {
    device: Option<String>,
    sound: Option<String>,
}

/// Parses and validates stored `alert_routes.config` for `channel = "pushover"` (`AL-31.5`, `AL-40.2`).
fn parse_pushover_config(config_json: &str) -> Result<PushoverConfig, PushoverPrepareError> {
    let config = AlertRouteConfig::from_stored_json(AlertChannel::Pushover, config_json)
        .map_err(|_| PushoverPrepareError::InvalidConfig)?;
    let AlertRouteConfig::Pushover { device, sound } = config else {
        return Err(PushoverPrepareError::InvalidConfig);
    };
    if let Some(ref d) = device
        && !validate_pushover_device(d)
    {
        return Err(PushoverPrepareError::InvalidConfig);
    }
    if let Some(ref s) = sound
        && !validate_pushover_sound(s)
    {
        return Err(PushoverPrepareError::InvalidConfig);
    }
    Ok(PushoverConfig { device, sound })
}

/// Verifies that Pushover's fixed HTTPS port (`443`) is allowed by the active `OutboundClient` (`AL-40.2`).
fn check_pushover_endpoint_allowed(https_ports: &[u16]) -> Result<(), PushoverPrepareError> {
    if !https_ports.contains(&443) {
        return Err(PushoverPrepareError::Outbound(OutboundError::of(OutboundErrorKind::DestinationBlocked)));
    }
    let _parsed = parse_https_url(PUSHOVER_MESSAGES_URL, &[443]).map_err(PushoverPrepareError::Outbound)?;
    Ok(())
}

/// Unseals mandatory `alert_routes.secret_sealed` (`{"api_token":"...","user_key":"..."}`) into two validated
/// [`ZeroizingSecret`]s (`AL-31.5`, `AL-40.2`, `TM-34`).
fn open_pushover_credentials(
    route_id: &Id,
    secret_sealed: Option<&Sealed>,
    sealing_keys: &SealingKeys,
) -> Result<(ZeroizingSecret, ZeroizingSecret), PushoverPrepareError> {
    let Some(sealed) = secret_sealed else {
        return Err(PushoverPrepareError::SecretUnreadable);
    };
    let (api_token, user_key) = open_sealed_json_pair(sealing_keys, route_id, sealed, "api_token", "user_key")
        .map_err(|()| PushoverPrepareError::SecretUnreadable)?;
    let api_ok = std::str::from_utf8(api_token.as_bytes()).is_ok_and(validate_pushover_token);
    let user_ok = std::str::from_utf8(user_key.as_bytes()).is_ok_and(validate_pushover_token);
    if !api_ok || !user_ok {
        return Err(PushoverPrepareError::SecretUnreadable);
    }
    Ok((api_token, user_key))
}

/// Two-stage defense-in-depth plain-text sanitizer for Pushover `title` and `message` strings (`AL-40.3`, `AL-2`).
#[must_use]
pub fn sanitize_pushover_plain_text(input: &str, max_units: usize, max_bytes: usize) -> String {
    sanitize_plain_text(input, max_units, max_bytes)
}

/// Formats monitor `kind` for Pushover `title` and `message` (`AL-40.4`).
#[must_use]
pub fn format_pushover_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) {
        kind.to_owned()
    } else {
        let sanitized = sanitize_pushover_plain_text(kind, 64, 192);
        if sanitized.is_empty() { "unknown".to_owned() } else { sanitized }
    }
}

/// Maps OwnRMM incident state and effective severity to Pushover's documented non-emergency priorities (`-1`, `0`, `1`)
/// (`https://pushover.net/api`, `AL-40.3`).
///
/// Never emits `-2` (silent drop) or `2` (emergency repeat requiring `retry`/`expire` receipt lifecycle).
#[must_use]
pub const fn pushover_priority(state: AlertState, severity: AlertSeverity) -> i64 {
    if matches!(state, AlertState::Resolved) {
        return 0;
    }
    match severity {
        AlertSeverity::Critical | AlertSeverity::High => 1,
        AlertSeverity::Warning => 0,
        AlertSeverity::Info => -1,
    }
}

/// Converts millisecond wall timestamp into optional Pushover Unix seconds (`1..=253_402_300_799`, `AL-40.3`).
///
/// Returns `None` when `occurred_ms < 1_000` so epoch-0 is omitted rather than sent.
#[must_use]
pub fn pushover_timestamp_secs(occurred_ms: u64) -> Option<i64> {
    let secs = occurred_ms.min(MAX_RFC3339_MS) / 1_000;
    if secs == 0 { None } else { i64::try_from(secs).ok() }
}

/// Renders sorted `detail` JSON into a bounded plain-text summary fitting Pushover's `1,024`-char `message` cap (`AL-40.4`).
#[must_use]
pub fn render_pushover_detail_summary(detail: &BTreeMap<String, JsonValue>) -> String {
    render_detail_summary_bounded(
        detail,
        sanitize_pushover_plain_text,
        PUSHOVER_DETAIL_VAL_MAX_BYTES,
        PUSHOVER_DETAIL_MAX_UNITS,
        PUSHOVER_DETAIL_MAX_BYTES,
    )
}

/// Builds the deterministic sanitized Pushover `title` for a real alert event (`<= 250` UTF-16 units/chars, `<= 750` B,
/// `AL-40.4`).
#[must_use]
pub fn build_real_pushover_title(snap: &AlertDeliverySnapshot, severity: AlertSeverity) -> String {
    let prefix = format!(
        "[{}] [{}] {}: ",
        severity_upper(severity),
        state_headline_label(snap.event_state_after, snap.event_flapping),
        format_pushover_kind(&snap.alert_kind),
    );
    let prefix_units = prefix.encode_utf16().count();
    let prefix_bytes = prefix.len();
    let rem_units = PUSHOVER_TITLE_MAX_CHARS.saturating_sub(prefix_units);
    let rem_bytes = PUSHOVER_TITLE_MAX_BYTES.saturating_sub(prefix_bytes);
    let sanitized_title = sanitize_pushover_plain_text(&snap.alert_title, rem_units, rem_bytes);
    let display_title = if sanitized_title.is_empty() { "(untitled alert)" } else { sanitized_title.as_str() };
    format!("{prefix}{display_title}")
}

/// Builds the deterministic sanitized Pushover `message` for a real alert event (`<= 1,024` UTF-16 units/chars,
/// `<= 3,072` B, `AL-40.4`).
#[must_use]
pub fn build_real_pushover_message(snap: &AlertDeliverySnapshot) -> String {
    let view = resolve_snapshot_view(snap);
    let sanitized_title =
        sanitize_pushover_plain_text(&snap.alert_title, PUSHOVER_BODY_TITLE_MAX_UNITS, PUSHOVER_BODY_TITLE_MAX_BYTES);
    let display_title = if sanitized_title.is_empty() { "(untitled alert)" } else { sanitized_title.as_str() };
    let plain_kind = format_pushover_kind(&snap.alert_kind);
    let state_val = state_field_value(snap.event_state_after, snap.event_flapping);
    let timestamp = format_rfc3339_utc_ms(snap.event_occurred_ms);
    let detail_summary = render_pushover_detail_summary(&view.detail);

    format!(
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
    )
}

/// Builds the deterministic Pushover `message` for synchronous test-send (`AL-34.2`, `AL-40.4`).
#[must_use]
pub fn build_test_pushover_message(tenant_id: &Id, now_ms: u64) -> String {
    let zero_id = Id::from_bytes([0u8; 16]);
    let timestamp = format_rfc3339_utc_ms(now_ms);
    format!(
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
    )
}

/// Assembles the canonical Pushover JSON POST request body, zeroizing the intermediate [`JsonValue`] tree
/// immediately after serialization (`AL-40.2`, `AL-40.4`, `TM-34`).
fn encode_pushover_body(
    api_token: ZeroizingSecret,
    user_key: ZeroizingSecret,
    config: PushoverConfig,
    title: String,
    message: String,
    priority: i64,
    timestamp_secs: Option<i64>,
) -> Result<Vec<u8>, PushoverPrepareError> {
    let token_str = api_token.into_string().map_err(|()| PushoverPrepareError::SecretUnreadable)?;
    let user_str = match user_key.into_string() {
        Ok(s) => s,
        Err(()) => {
            let mut b = token_str.into_bytes();
            b.fill(0);
            return Err(PushoverPrepareError::SecretUnreadable);
        }
    };

    let mut obj = BTreeMap::new();
    if let Some(device) = config.device {
        obj.insert("device".to_owned(), JsonValue::Str(device));
    }
    obj.insert("message".to_owned(), JsonValue::Str(message));
    obj.insert("priority".to_owned(), JsonValue::Int(priority));
    if let Some(sound) = config.sound {
        obj.insert("sound".to_owned(), JsonValue::Str(sound));
    }
    if let Some(ts) = timestamp_secs {
        obj.insert("timestamp".to_owned(), JsonValue::Int(ts));
    }
    obj.insert("title".to_owned(), JsonValue::Str(title));
    obj.insert("token".to_owned(), JsonValue::Str(token_str));
    obj.insert("user".to_owned(), JsonValue::Str(user_str));

    let mut root = JsonValue::Object(obj);
    let body = json::to_canonical_with_capacity(&root, PUSHOVER_JSON_BODY_CAPACITY);
    wipe_json_strings(&mut root);
    Ok(body)
}

/// Prepares a validated outbound HTTP request for a background Pushover alert delivery (`AL-40`).
///
/// # Errors
///
/// [`PushoverPrepareError`] if stored config, port allowlist, or mandatory sealed credentials fail validation
/// (zero dials).
pub(crate) fn prepare_real_pushover_request(
    snap: &AlertDeliverySnapshot,
    sealing_keys: &SealingKeys,
    https_ports: &[u16],
) -> Result<OutboundHttpRequest, PushoverPrepareError> {
    let config = parse_pushover_config(&snap.route_config_json)?;
    check_pushover_endpoint_allowed(https_ports)?;
    let (api_token, user_key) =
        open_pushover_credentials(&snap.alert_route_id, snap.route_secret_sealed.as_ref(), sealing_keys)?;
    let view = resolve_snapshot_view(snap);
    let title = build_real_pushover_title(snap, view.severity);
    let message = build_real_pushover_message(snap);
    let priority = pushover_priority(snap.event_state_after, view.severity);
    let timestamp_secs = pushover_timestamp_secs(snap.event_occurred_ms);
    let body = encode_pushover_body(api_token, user_key, config, title, message, priority, timestamp_secs)?;
    Ok(OutboundHttpRequest {
        method: OutboundMethod::Post,
        url: PUSHOVER_MESSAGES_URL.to_owned(),
        headers: vec![OutboundHeader::plain("Content-Type", "application/json")],
        body,
        max_response_body_bytes: None,
    })
}

/// Prepares a validated outbound HTTP request for synchronous Pushover test-send (`AL-34.2`, `AL-40`).
///
/// # Errors
///
/// [`PushoverPrepareError`] if stored config, port allowlist, or mandatory sealed credentials fail validation
/// (zero dials).
pub(crate) fn prepare_test_pushover_request(
    tenant_id: &Id,
    target: &AlertRouteTestTarget,
    sealing_keys: &SealingKeys,
    now_ms: u64,
    https_ports: &[u16],
) -> Result<OutboundHttpRequest, PushoverPrepareError> {
    let config = parse_pushover_config(&target.config_json)?;
    check_pushover_endpoint_allowed(https_ports)?;
    let (api_token, user_key) = open_pushover_credentials(&target.id, target.secret_sealed.as_ref(), sealing_keys)?;
    let title = "[INFO] [TEST] OwnRMM test notification".to_owned();
    let message = build_test_pushover_message(tenant_id, now_ms);
    let timestamp_secs = pushover_timestamp_secs(now_ms);
    let body = encode_pushover_body(api_token, user_key, config, title, message, 0, timestamp_secs)?;
    Ok(OutboundHttpRequest {
        method: OutboundMethod::Post,
        url: PUSHOVER_MESSAGES_URL.to_owned(),
        headers: vec![OutboundHeader::plain("Content-Type", "application/json")],
        body,
        max_response_body_bytes: None,
    })
}

/// Verifies Pushover's `200..=299` JSON response contract (`{"status":1,...}`, `AL-40.5`, `AL-28`).
///
/// Returns `Ok(resp.status)` iff the bounded body parses via `ownrmm_proto::json::parse` as a JSON object with
/// integer `"status": 1`. A JSON object with integer `"status" != 1` returns permanent
/// [`OutboundErrorKind::HttpClientError`]; an empty, non-JSON, non-object, or missing/non-integer `"status"` body
/// returns permanent [`OutboundErrorKind::HttpProtocolError`]. Never echoes any remote response text.
///
/// # Errors
///
/// Redacted [`OutboundError`] with `resp.status` attached.
pub(crate) fn verify_pushover_response(resp: OutboundHttpResponse) -> Result<u16, OutboundError> {
    let parsed = json::parse(&resp.body, PUSHOVER_RESPONSE_PARSE_MAX_BYTES)
        .map_err(|_| OutboundError::with_status(OutboundErrorKind::HttpProtocolError, resp.status))?;
    let JsonValue::Object(map) = parsed else {
        return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, resp.status));
    };
    match map.get("status") {
        Some(JsonValue::Int(1)) => Ok(resp.status),
        Some(JsonValue::Int(_)) => Err(OutboundError::with_status(OutboundErrorKind::HttpClientError, resp.status)),
        _ => Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, resp.status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::DEFAULT_OUTBOUND_HTTPS_PORTS;
    use ownrmm_db::credentials::SealedPlace;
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
            route_channel: AlertChannel::Pushover,
            route_enabled: true,
            route_revision: 1,
            required_route_revision: None,
            route_config_json: r#"{"device":"oncall-phone_1","sound":"siren"}"#.to_owned(),
            route_secret_sealed: None,
        }
    }

    fn sealing_keys() -> SealingKeys {
        SealingKeys::parse("1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a").expect("keys")
    }

    fn synthetic_token(prefix: &str) -> String {
        format!("{prefix}{}", "A9".repeat(12))
    }

    #[test]
    fn al_31_al_40_validate_pushover_device_sound_and_tokens() {
        assert!(validate_pushover_device("oncall-phone_1"));
        assert!(validate_pushover_device(&"D".repeat(PUSHOVER_DEVICE_MAX_BYTES)));
        for bad_dev in
            ["", "has space", "bad.dot", "phone1,phone2", "bad/slash", &"d".repeat(PUSHOVER_DEVICE_MAX_BYTES + 1)]
        {
            assert!(!validate_pushover_device(bad_dev), "must reject device {bad_dev:?}");
        }

        assert!(validate_pushover_sound("siren"));
        assert!(validate_pushover_sound("space_alarm-2"));
        assert!(validate_pushover_sound(&"s".repeat(PUSHOVER_SOUND_MAX_BYTES)));
        for bad_sound in ["", "Siren", "has space", "bad.sound", &"s".repeat(PUSHOVER_SOUND_MAX_BYTES + 1)] {
            assert!(!validate_pushover_sound(bad_sound), "must reject sound {bad_sound:?}");
        }

        assert!(validate_pushover_token(&synthetic_token("App")));
        assert!(validate_pushover_token(&"X".repeat(PUSHOVER_TOKEN_MAX_BYTES)));
        for bad_tok in
            ["", "has-dash", "has_underscore", "has space", "has\nnewline", &"x".repeat(PUSHOVER_TOKEN_MAX_BYTES + 1)]
        {
            assert!(!validate_pushover_token(bad_tok), "must reject token {bad_tok:?}");
        }
    }

    #[test]
    fn al_40_plain_text_sanitization_priority_timestamp_and_1024_char_ceiling() {
        assert_eq!(pushover_priority(AlertState::Open, AlertSeverity::Critical), 1);
        assert_eq!(pushover_priority(AlertState::Open, AlertSeverity::High), 1);
        assert_eq!(pushover_priority(AlertState::Open, AlertSeverity::Warning), 0);
        assert_eq!(pushover_priority(AlertState::Open, AlertSeverity::Info), -1);
        assert_eq!(pushover_priority(AlertState::Resolved, AlertSeverity::Critical), 0);
        assert_eq!(pushover_priority(AlertState::Resolved, AlertSeverity::High), 0);
        assert_eq!(pushover_priority(AlertState::Resolved, AlertSeverity::Info), 0);

        assert_eq!(pushover_timestamp_secs(0), None);
        assert_eq!(pushover_timestamp_secs(999), None);
        assert_eq!(pushover_timestamp_secs(1_000), Some(1));
        assert_eq!(pushover_timestamp_secs(1_797_811_200_999), Some(1_797_811_200));
        assert_eq!(pushover_timestamp_secs(u64::MAX), Some(253_402_300_799));

        // HTML tags, mentions, auto-linked URLs, control, and bidi chars are neutralized in plain text.
        let hostile = "<b>Alert</b> <a href=\"https://evil.test\">click</a> @everyone @here https:\x07//phish.test w\u{202E}ww.evil.test WWW.BAD.TEST\r\nX-Injected: 1";
        let clean = sanitize_pushover_plain_text(hostile, 512, 1_024);
        for forbidden in [
            "<b>",
            "<a ",
            "@everyone",
            "@here",
            "https://evil.test",
            "https://phish.test",
            "www.evil.test",
            "WWW.BAD.TEST",
            "\r",
            "\n",
            "\x07",
            "\u{202E}",
        ] {
            assert!(!clean.contains(forbidden), "forbidden token {forbidden:?} survived: {clean}");
        }
        assert!(clean.contains("<\u{200B}b>"));
        assert!(clean.contains("<\u{200B}a href="));
        assert!(clean.contains("@\u{200B}everyone"));
        assert!(clean.contains("https:\u{200B}//phish.test"));
        assert!(clean.contains("www.\u{200B}evil.test"));
        assert!(clean.contains("WWW.\u{200B}BAD.TEST"));

        // Adversarial worst-case emojis, u64::MAX seq, flapping, and 32-key nested detail must fit <= 250 title / <= 1,024 message!
        let mut big_detail = BTreeMap::new();
        for i in 0..32 {
            let arr: Vec<JsonValue> = (0..20)
                .map(|j| JsonValue::Str(format!("🚨 <b>item-{i}-{j}</b> @everyone https://evil.test www.evil.test")))
                .collect();
            big_detail.insert(format!("key_{i:02}_{}", "é".repeat(40)), JsonValue::Array(arr));
        }
        let mut snap = sample_snapshot();
        snap.alert_kind = format!("<b>{}</b>", "🚨".repeat(40));
        snap.alert_title = format!("<b>{}</b> @everyone https://evil.test", "🚨".repeat(200));
        snap.event_severity = AlertSeverity::Critical;
        snap.event_state_after = AlertState::Acknowledged;
        snap.event_flapping = true;
        snap.event_seq = u64::MAX;
        snap.event_kind = AlertEventKind::FlappingSuppressed;
        snap.event_detail_json = String::from_utf8(json::to_canonical(&JsonValue::Object(big_detail))).expect("utf8");

        let title = build_real_pushover_title(&snap, AlertSeverity::Critical);
        assert!(title.chars().count() <= PUSHOVER_TITLE_MAX_CHARS, "title chars: {}", title.chars().count());
        assert!(
            title.encode_utf16().count() <= PUSHOVER_TITLE_MAX_CHARS,
            "title utf16 units: {}",
            title.encode_utf16().count()
        );
        assert!(title.len() <= PUSHOVER_TITLE_MAX_BYTES, "title bytes: {}", title.len());
        assert!(!title.contains("<b>"));
        assert!(!title.contains("@everyone"));
        assert!(!title.contains("https://"));

        let message = build_real_pushover_message(&snap);
        assert!(message.chars().count() <= PUSHOVER_MESSAGE_MAX_CHARS, "message chars: {}", message.chars().count());
        assert!(
            message.encode_utf16().count() <= PUSHOVER_MESSAGE_MAX_CHARS,
            "message utf16 units: {}",
            message.encode_utf16().count()
        );
        assert!(message.len() <= 3_072, "message bytes: {}", message.len());
        assert!(!message.contains("<b>"));
        assert!(!message.contains("@everyone"));
        assert!(!message.contains("https://"));
        assert!(!message.contains("www.evil.test"));
        assert!(message.contains("State: acknowledged (flapping)"));

        // Resolved suppresses `(flapping)` and empty sanitized title uses fallback.
        let mut resolved = sample_snapshot();
        resolved.event_state_after = AlertState::Resolved;
        resolved.event_kind = AlertEventKind::Recovered;
        resolved.event_flapping = true;
        resolved.alert_title = " \x07\u{202E}\n\t ".to_owned();
        let res_title = build_real_pushover_title(&resolved, AlertSeverity::High);
        assert!(res_title.ends_with(": (untitled alert)"), "res_title={res_title}");
        let res_msg = build_real_pushover_message(&resolved);
        assert!(res_msg.starts_with("Alert: (untitled alert)\n\n"));
        assert!(res_msg.contains("State: resolved\n"));
        assert!(!res_msg.contains("(flapping)"));
    }

    #[test]
    fn al_40_prepare_request_secret_hygiene_port_check_and_response_status_verification() {
        let keys = sealing_keys();
        let tok = synthetic_token("PoTok");
        let usr = synthetic_token("PoUsr");
        let mut snap = sample_snapshot();
        let sealed = keys
            .seal(
                SealedPlace::AlertRouteSecret,
                &snap.alert_route_id,
                [0x11u8; 24],
                format!(r#"{{"api_token":"{tok}","user_key":"{usr}"}}"#).as_bytes(),
            )
            .expect("seal");
        snap.route_secret_sealed = Some(sealed);

        // Port 443 disallowed -> DestinationBlocked before unsealing.
        assert_eq!(
            prepare_real_pushover_request(&snap, &keys, &[8443]).unwrap_err(),
            PushoverPrepareError::Outbound(OutboundError::of(OutboundErrorKind::DestinationBlocked))
        );

        // Coalesced `device_offline` `opened` reads live `alert_severity` (`high` -> priority `1`) rather than event `warning` (`0`)!
        let mut coalesced = snap.clone();
        coalesced.alert_kind = "device_offline".to_owned();
        coalesced.event_kind = AlertEventKind::Opened;
        coalesced.event_severity = AlertSeverity::Warning;
        coalesced.alert_severity = AlertSeverity::High;
        let req = prepare_real_pushover_request(&coalesced, &keys, DEFAULT_OUTBOUND_HTTPS_PORTS).expect("prepare");
        assert_eq!(req.url, PUSHOVER_MESSAGES_URL);
        assert_eq!(req.max_response_body_bytes, None);
        assert!(req.body.len() <= PUSHOVER_JSON_BODY_CAPACITY);
        let dbg = format!("{req:?}");
        assert!(!dbg.contains(&tok) && !dbg.contains(&usr), "Debug must redact Pushover request body: {dbg}");
        let parsed = json::parse(&req.body, 16 * 1024).expect("valid canonical json");
        let JsonValue::Object(map) = parsed else { panic!("object") };
        assert_eq!(map.get("priority"), Some(&JsonValue::Int(1)));
        assert_eq!(map.get("device"), Some(&JsonValue::Str("oncall-phone_1".to_owned())));
        assert_eq!(map.get("sound"), Some(&JsonValue::Str("siren".to_owned())));
        assert_eq!(map.get("token"), Some(&JsonValue::Str(tok.clone())));
        assert_eq!(map.get("user"), Some(&JsonValue::Str(usr.clone())));
        assert_eq!(map.get("timestamp"), Some(&JsonValue::Int(1_797_811_200)));
        for forbidden_key in [
            "html",
            "monospace",
            "url",
            "url_title",
            "attachment",
            "attachment_base64",
            "attachment_type",
            "ttl",
            "retry",
            "expire",
            "callback",
            "encrypted",
        ] {
            assert!(!map.contains_key(forbidden_key), "forbidden Pushover param {forbidden_key} emitted");
        }

        // Epoch-0 timestamp is omitted rather than sending `"timestamp":0`.
        let mut epoch0 = snap.clone();
        epoch0.event_occurred_ms = 500;
        let req0 = prepare_real_pushover_request(&epoch0, &keys, DEFAULT_OUTBOUND_HTTPS_PORTS).expect("prepare");
        let JsonValue::Object(map0) = json::parse(&req0.body, 16 * 1024).expect("json") else { panic!("obj") };
        assert!(!map0.contains_key("timestamp"));

        // Corrupt / missing / extra-keyed / invalid-charset secrets fail closed as SecretUnreadable.
        let mut no_secret = snap.clone();
        no_secret.route_secret_sealed = None;
        assert_eq!(
            prepare_real_pushover_request(&no_secret, &keys, DEFAULT_OUTBOUND_HTTPS_PORTS).unwrap_err(),
            PushoverPrepareError::SecretUnreadable
        );
        for bad_json in [
            format!(r#"{{"api_token":"{tok}"}}"#),
            format!(r#"{{"api_token":"{tok}","user_key":"{usr}","extra":"1"}}"#),
            format!(r#"{{"api_token":"","user_key":"{usr}"}}"#),
            format!(r#"{{"api_token":"{tok}","user_key":"bad-dash"}}"#),
            format!(r#"{{"api_token":"bad_under","user_key":"{usr}"}}"#),
            "not-json".to_owned(),
        ] {
            let mut bad = snap.clone();
            bad.route_secret_sealed = Some(
                keys.seal(SealedPlace::AlertRouteSecret, &snap.alert_route_id, [0x22u8; 24], bad_json.as_bytes())
                    .expect("seal"),
            );
            assert_eq!(
                prepare_real_pushover_request(&bad, &keys, DEFAULT_OUTBOUND_HTTPS_PORTS).unwrap_err(),
                PushoverPrepareError::SecretUnreadable,
                "must reject sealed payload {bad_json}"
            );
        }

        // Response status verification (`AL-40.5`).
        assert_eq!(
            verify_pushover_response(OutboundHttpResponse {
                status: 200,
                body: br#"{"status":1,"request":"647d2300-702c-4b38-8b2f-d56326ae460b"}"#.to_vec(),
            }),
            Ok(200)
        );
        assert_eq!(
            verify_pushover_response(OutboundHttpResponse {
                status: 200,
                body: br#"{"status":0,"errors":["user identifier is invalid"],"request":"abc"}"#.to_vec(),
            }),
            Err(OutboundError::with_status(OutboundErrorKind::HttpClientError, 200))
        );
        for bad_body in [
            b"".as_slice(),
            b"not-json",
            b"[]",
            br#"{"request":"missing-status"}"#,
            br#"{"status":"1"}"#,
            br#"{"status":true}"#,
        ] {
            assert_eq!(
                verify_pushover_response(OutboundHttpResponse { status: 200, body: bad_body.to_vec() }),
                Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, 200)),
                "must reject body {:?}",
                String::from_utf8_lossy(bad_body)
            );
        }
    }
}
