//! ntfy push notification channel adapter (`P2.6e` Session 4; `docs/spec/alerting.md`, `AL-2`, `AL-4`,
//! `AL-22` to `AL-28`, `AL-31.4`, `AL-34`, `AL-39`; `docs/spec/threat-model.md`, `TM-34`, `TM-37`, `TM-38`).
//!
//! Built clean-room (`D-1`) from primary ntfy Documentation (`docs.ntfy.sh/publish/` and
//! `docs.ntfy.sh/emojis/`: HTTP topic publishing `POST <server_url>/<topic>`, `X-Title`, `X-Priority`,
//! `X-Tags`, plain-text `Content-Type: text/plain; charset=utf-8` without `X-Markdown`, `Authorization: Bearer`,
//! 4,096-byte message threshold before automatic attachment conversion, and 1 KB title / 512 B tags ceilings).
//!
//! Security guarantees:
//! - Re-validates stored `config` (`AL-31.4`) and re-checks `(server_url, topic)` strictly against
//!   `AL-31.4` + `AL-23` + `AL-24` using the active `OutboundClient`'s `https_ports` before opening any secret
//!   or dialing through [`crate::outbound::OutboundClient`].
//! - When `secret_sealed IS NOT NULL`, unseals `{"access_token":"..."}` into a [`ZeroizingSecret`] (failing
//!   closed as `route_secret_unreadable` on decryption failure, invalid JSON, missing/empty/non-string value,
//!   extra keys, or disallowed bytes — never silently downgrading to unauthenticated) and pre-allocates
//!   `Authorization: Bearer <token>` directly into [`OutboundHeader::secret`] (redacted in `Debug`, zeroized
//!   on drop, never logged or echoed).
//! - Emits **zero** untrusted endpoint text into any HTTP header: `X-Title`, `X-Priority`, and `X-Tags` carry
//!   strictly server-controlled visible ASCII (blocking RFC 2047 MIME encoded-word smuggling and HTTP header
//!   injection), never sends `Markdown`/`Template`/`Click`/`Attach`/`Filename`/`Icon`/`Actions`/`Email`/`Call`/
//!   `Delay`/`Message`, applies two-stage plain-text sanitization to the UTF-8 body, and keeps every body
//!   strictly `<= 4,096` UTF-8 bytes so ntfy never converts alerts into file attachments.

use std::collections::BTreeMap;

use ownrmm_db::credentials::{Sealed, SealingKeys};
use ownrmm_db::{AlertDeliverySnapshot, AlertRouteTestTarget};
use ownrmm_proto::alert::{AlertChannel, AlertSeverity, AlertState};
use ownrmm_proto::api::AlertRouteConfig;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value as JsonValue;

use crate::delivery::{
    ZeroizingSecret, format_rfc3339_utc_ms, is_safe_alert_kind, normalize_untrusted_single_line,
    open_sealed_json_string, render_detail_summary_bounded, resolve_snapshot_view, sanitize_plain_text, severity_upper,
    state_field_value, state_headline_label,
};
use crate::outbound::{
    OUTBOUND_URL_MAX_BYTES, OutboundError, OutboundHeader, OutboundHttpRequest, OutboundMethod, parse_https_url,
};

/// Maximum ASCII bytes allowed for an ntfy topic identifier (`AL-31.4`).
pub const NTFY_TOPIC_MAX_BYTES: usize = 64;

/// Maximum visible ASCII bytes allowed for an ntfy Bearer access token (`AL-31.4`).
pub const NTFY_ACCESS_TOKEN_MAX_BYTES: usize = 512;

/// Maximum UTF-16 code units for the sanitized alert title inside the ntfy plain-text body (`AL-39.4`).
const NTFY_BODY_TITLE_MAX_UNITS: usize = 256;
/// Maximum UTF-8 bytes for the sanitized alert title inside the ntfy plain-text body (`AL-39.4`).
const NTFY_BODY_TITLE_MAX_BYTES: usize = 512;

/// Maximum UTF-8 bytes per rendered detail value inside the ntfy plain-text body (`AL-39.4`).
const NTFY_DETAIL_VAL_MAX_BYTES: usize = 512;
/// Maximum UTF-16 code units for the rendered detail summary inside the ntfy plain-text body (`AL-39.4`).
const NTFY_DETAIL_MAX_UNITS: usize = 1_000;
/// Maximum UTF-8 bytes for the rendered detail summary inside the ntfy plain-text body (`AL-39.4`).
const NTFY_DETAIL_MAX_BYTES: usize = 2_560;

/// ntfy's auto-attachment conversion threshold (`docs.ntfy.sh/publish/`, `AL-39.4`).
pub const NTFY_MESSAGE_MAX_BYTES: usize = 4_096;

/// Failure produced while validating an ntfy `(server_url, topic)` destination (`AL-31.4`, `AL-39.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NtfyDestinationError {
    /// Failed ntfy-specific path (`?`, `//`, `\`, `.`/`..`, trailing `//`), topic, or combined-length constraint.
    InvalidConfig,
    /// Failed `AL-23`/`AL-24` URL validation (`InvalidDestination`, `CredentialsInUrl`, or `DestinationBlocked`).
    Outbound(OutboundError),
}

/// Failure produced while preparing an ntfy outbound HTTP request before dialing (`AL-39.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NtfyPrepareError {
    /// Stored `alert_routes.config` failed `AL-31.4` / `AL-39.2` validation.
    InvalidConfig,
    /// Non-null `alert_routes.secret_sealed` was unreadable, malformed, extra-keyed, or invalid ASCII
    /// (`route_secret_unreadable`).
    SecretUnreadable,
    /// Destination URL failed `AL-23` / `AL-24` validation.
    Outbound(OutboundError),
}

/// Validates an ntfy topic identifier (`1..=64` ASCII bytes in `[A-Za-z0-9_-]`, `AL-31.4`).
#[must_use]
pub(crate) fn validate_ntfy_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= NTFY_TOPIC_MAX_BYTES
        && topic.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates an ntfy Bearer access token (`1..=512` visible ASCII bytes `0x21..=0x7E`, zero whitespace/control,
/// `AL-31.4`).
#[must_use]
pub(crate) fn validate_ntfy_access_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= NTFY_ACCESS_TOKEN_MAX_BYTES && token.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Single shared ntfy destination validator and normalizer (`AL-31.4`, `AL-23`, `AL-24`, `AL-39.2`).
///
/// Enforces:
/// - `parse_https_url(server_url, https_ports)` first (propagating `InvalidDestination`, `CredentialsInUrl`, or
///   `DestinationBlocked` directly so SSRF/port/credential violations keep their redacted outbound error codes).
/// - Zero `?` query string, zero `//` empty/repeated path segments, zero `\` backslashes in the path, zero `.`
///   or `..` dot-segments, and at most one trailing `/` (stripped so `normalized_server_url` has no trailing `/`).
/// - `topic` strictly `1..=64` ASCII `[A-Za-z0-9_-]`.
/// - Combined `normalized_server_url.len() + 1 + topic.len() <= OUTBOUND_URL_MAX_BYTES` (`2,048` B) checked before
///   assembling and re-verifying `delivery_url = "{normalized_server_url}/{topic}"` via `parse_https_url`.
///
/// Returns `(normalized_server_url, delivery_url)`.
///
/// # Errors
///
/// [`NtfyDestinationError::Outbound`] on `AL-23`/`AL-24` URL violations or
/// [`NtfyDestinationError::InvalidConfig`] on ntfy-specific path/topic/combined-length violations.
pub(crate) fn validate_and_normalize_ntfy_destination(
    server_url: &str,
    topic: &str,
    https_ports: &[u16],
) -> Result<(String, String), NtfyDestinationError> {
    let parsed = parse_https_url(server_url, https_ports).map_err(NtfyDestinationError::Outbound)?;
    let path = parsed.path_and_query.as_str();
    if path.contains('?') || path.contains("//") || path.contains('\\') {
        return Err(NtfyDestinationError::InvalidConfig);
    }
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(NtfyDestinationError::InvalidConfig);
        }
    }
    let normalized = server_url.strip_suffix('/').unwrap_or(server_url).to_owned();
    if normalized.ends_with('/') {
        return Err(NtfyDestinationError::InvalidConfig);
    }
    if !validate_ntfy_topic(topic) {
        return Err(NtfyDestinationError::InvalidConfig);
    }
    if normalized.len().saturating_add(1).saturating_add(topic.len()) > OUTBOUND_URL_MAX_BYTES {
        return Err(NtfyDestinationError::InvalidConfig);
    }
    let delivery_url = format!("{normalized}/{topic}");
    let _rechecked = parse_https_url(&delivery_url, https_ports).map_err(NtfyDestinationError::Outbound)?;
    Ok((normalized, delivery_url))
}

/// Parses and validates stored `alert_routes.config` for `channel = "ntfy"` and returns the validated
/// delivery URL (`AL-31.4`, `AL-39.2`).
fn parse_ntfy_delivery_url(config_json: &str, https_ports: &[u16]) -> Result<String, NtfyPrepareError> {
    let config = AlertRouteConfig::from_stored_json(AlertChannel::Ntfy, config_json)
        .map_err(|_| NtfyPrepareError::InvalidConfig)?;
    let AlertRouteConfig::Ntfy { server_url, topic } = config else {
        return Err(NtfyPrepareError::InvalidConfig);
    };
    let (_normalized, delivery_url) = validate_and_normalize_ntfy_destination(&server_url, &topic, https_ports)
        .map_err(|err| match err {
            NtfyDestinationError::InvalidConfig => NtfyPrepareError::InvalidConfig,
            NtfyDestinationError::Outbound(out) => NtfyPrepareError::Outbound(out),
        })?;
    Ok(delivery_url)
}

/// Unseals optional `alert_routes.secret_sealed` (`{"access_token":"..."}`) and builds a zeroized
/// `Authorization: Bearer <token>` [`OutboundHeader::secret`] (`AL-31.4`, `AL-39.2`, `TM-34`).
///
/// Fails closed as [`NtfyPrepareError::SecretUnreadable`] whenever `secret_sealed` is `Some` and decryption,
/// strict single-key JSON structure, or `validate_ntfy_access_token` fails — never silently downgrading to
/// unauthenticated.
fn open_optional_ntfy_auth_header(
    route_id: &Id,
    secret_sealed: Option<&Sealed>,
    sealing_keys: &SealingKeys,
) -> Result<Option<OutboundHeader>, NtfyPrepareError> {
    let Some(sealed) = secret_sealed else {
        return Ok(None);
    };
    let token_secret: ZeroizingSecret = open_sealed_json_string(sealing_keys, route_id, sealed, "access_token")
        .map_err(|()| NtfyPrepareError::SecretUnreadable)?;
    let token_str = std::str::from_utf8(token_secret.as_bytes()).map_err(|_| NtfyPrepareError::SecretUnreadable)?;
    if !validate_ntfy_access_token(token_str) {
        return Err(NtfyPrepareError::SecretUnreadable);
    }
    // Pre-allocate exact capacity so no intermediate heap reallocation leaves an unzeroized copy (`AL-39.2`).
    let mut bearer = String::with_capacity(7 + token_str.len());
    bearer.push_str("Bearer ");
    bearer.push_str(token_str);
    drop(token_secret);
    Ok(Some(OutboundHeader::secret("Authorization", bearer)))
}

/// Strict ASCII header token sanitizer for non-allowlisted monitor `kind` in `X-Title` (`AL-39.3`, `AL-2`, `AL-26.3`).
///
/// Runs Stage 1 control/bidi stripping, restricts every character strictly to `[A-Za-z0-9_.\- ]` (mapping all
/// other characters — including `=`, `?`, `:`, `/`, `@`, `<`, `>`, and non-ASCII — to `' '`, preventing RFC 2047
/// MIME encoded-word smuggling, mentions, URLs, and HTML tags in `X-Title`), collapses runs of spaces, caps to
/// `max_bytes`, and **then** trims leading/trailing ASCII spaces (`"unknown"` fallback if empty).
#[must_use]
pub fn sanitize_ntfy_ascii_header_token(input: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return "unknown".to_owned();
    }
    let stage1 = normalize_untrusted_single_line(input, max_bytes.saturating_mul(2));
    let mut collapsed = String::with_capacity(stage1.len().min(max_bytes));
    let mut prev_space = true;
    for ch in stage1.chars() {
        let safe = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-');
        if safe {
            if collapsed.len() >= max_bytes {
                break;
            }
            collapsed.push(ch);
            prev_space = false;
        } else if !prev_space {
            if collapsed.len() >= max_bytes {
                break;
            }
            collapsed.push(' ');
            prev_space = true;
        }
    }
    let trimmed = collapsed.trim_matches(' ');
    if trimmed.is_empty() { "unknown".to_owned() } else { trimmed.to_owned() }
}

/// Formats monitor `kind` for the server-controlled ASCII `X-Title` header (`AL-39.3`).
#[must_use]
pub fn format_ntfy_header_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) { kind.to_owned() } else { sanitize_ntfy_ascii_header_token(kind, 64) }
}

/// Two-stage defense-in-depth plain-text sanitizer for ntfy UTF-8 message bodies (`AL-39.3`, `AL-2`, `TM-37`).
#[must_use]
pub fn sanitize_ntfy_plain_text(input: &str, max_units: usize, max_bytes: usize) -> String {
    sanitize_plain_text(input, max_units, max_bytes)
}

/// Formats monitor `kind` for the ntfy plain-text body (`AL-39.4`).
#[must_use]
pub fn format_ntfy_body_kind(kind: &str) -> String {
    if is_safe_alert_kind(kind) {
        kind.to_owned()
    } else {
        let sanitized = sanitize_ntfy_plain_text(kind, 64, 192);
        if sanitized.is_empty() { "unknown".to_owned() } else { sanitized }
    }
}

/// Maps OwnRMM incident state and severity to an ntfy numeric priority (`"1"`..`"5"`, `AL-39.3`).
#[must_use]
pub const fn ntfy_priority(state: AlertState, severity: AlertSeverity) -> &'static str {
    if matches!(state, AlertState::Resolved) {
        return "3";
    }
    match severity {
        AlertSeverity::Critical => "5",
        AlertSeverity::High => "4",
        AlertSeverity::Warning => "3",
        AlertSeverity::Info => "2",
    }
}

/// Maps OwnRMM incident state and severity to static non-endpoint ntfy tags (`docs.ntfy.sh/emojis/`, `AL-39.3`).
#[must_use]
pub const fn ntfy_tags(state: AlertState, severity: AlertSeverity) -> &'static str {
    if matches!(state, AlertState::Resolved) {
        return "white_check_mark,ownrmm";
    }
    match severity {
        AlertSeverity::Critical => "rotating_light,ownrmm",
        AlertSeverity::High | AlertSeverity::Warning => "warning,ownrmm",
        AlertSeverity::Info => "information_source,ownrmm",
    }
}

/// Renders sorted `detail` JSON into a bounded plain-text summary fitting ntfy's 4,096-byte body ceiling (`AL-39.4`).
#[must_use]
pub fn render_ntfy_detail_summary(detail: &BTreeMap<String, JsonValue>) -> String {
    render_detail_summary_bounded(
        detail,
        sanitize_ntfy_plain_text,
        NTFY_DETAIL_VAL_MAX_BYTES,
        NTFY_DETAIL_MAX_UNITS,
        NTFY_DETAIL_MAX_BYTES,
    )
}

/// Builds the deterministic server-controlled ASCII `X-Title` header for a real alert event (`AL-39.3`).
#[must_use]
pub fn build_real_ntfy_title(snap: &AlertDeliverySnapshot, severity: AlertSeverity) -> String {
    format!(
        "[{}] [{}] {}",
        severity_upper(severity),
        state_headline_label(snap.event_state_after, snap.event_flapping),
        format_ntfy_header_kind(&snap.alert_kind),
    )
}

/// Builds the deterministic UTF-8 plain-text ntfy message body for a real alert event (`AL-39.4`).
///
/// Guaranteed strictly valid UTF-8 and `<= 3,600` UTF-8 bytes (well below ntfy's `4,096`-byte auto-attachment
/// conversion threshold and `AL-27.3`'s `64 KiB` ceiling).
#[must_use]
pub fn build_real_ntfy_body(snap: &AlertDeliverySnapshot) -> Vec<u8> {
    let view = resolve_snapshot_view(snap);
    let sanitized_title =
        sanitize_ntfy_plain_text(&snap.alert_title, NTFY_BODY_TITLE_MAX_UNITS, NTFY_BODY_TITLE_MAX_BYTES);
    let display_title = if sanitized_title.is_empty() { "(untitled alert)" } else { sanitized_title.as_str() };
    let body_kind = format_ntfy_body_kind(&snap.alert_kind);
    let state_val = state_field_value(snap.event_state_after, snap.event_flapping);
    let timestamp = format_rfc3339_utc_ms(snap.event_occurred_ms);
    let detail_summary = render_ntfy_detail_summary(&view.detail);

    format!(
        "Alert: {display_title}\n\n\
         Tenant: {}\n\
         Incident: {}\n\
         Event: {}\n\
         Sequence / Kind: #{} ({})\n\
         State: {state_val}\n\
         Severity / Monitor: {} / {body_kind}\n\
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
    .into_bytes()
}

/// Builds the deterministic UTF-8 plain-text ntfy message body for synchronous test-send (`AL-34.2`, `AL-39.4`).
#[must_use]
pub fn build_test_ntfy_body(tenant_id: &Id, now_ms: u64) -> Vec<u8> {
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
    .into_bytes()
}

fn assemble_ntfy_headers(
    title: String,
    priority: &'static str,
    tags: &'static str,
    auth: Option<OutboundHeader>,
) -> Vec<OutboundHeader> {
    let mut headers = Vec::with_capacity(4 + usize::from(auth.is_some()));
    headers.push(OutboundHeader::plain("Content-Type", "text/plain; charset=utf-8"));
    headers.push(OutboundHeader::plain("X-Title", title));
    headers.push(OutboundHeader::plain("X-Priority", priority));
    headers.push(OutboundHeader::plain("X-Tags", tags));
    if let Some(auth_header) = auth {
        headers.push(auth_header);
    }
    headers
}

/// Prepares a validated outbound HTTP request for a background ntfy alert delivery (`AL-39`).
///
/// # Errors
///
/// [`NtfyPrepareError`] if stored config, optional sealed secret, or destination URL fails validation (zero dials).
pub(crate) fn prepare_real_ntfy_request(
    snap: &AlertDeliverySnapshot,
    sealing_keys: &SealingKeys,
    https_ports: &[u16],
) -> Result<OutboundHttpRequest, NtfyPrepareError> {
    let url = parse_ntfy_delivery_url(&snap.route_config_json, https_ports)?;
    let auth = open_optional_ntfy_auth_header(&snap.alert_route_id, snap.route_secret_sealed.as_ref(), sealing_keys)?;
    let view = resolve_snapshot_view(snap);
    let title = build_real_ntfy_title(snap, view.severity);
    let priority = ntfy_priority(snap.event_state_after, view.severity);
    let tags = ntfy_tags(snap.event_state_after, view.severity);
    let body = build_real_ntfy_body(snap);
    Ok(OutboundHttpRequest {
        method: OutboundMethod::Post,
        url,
        headers: assemble_ntfy_headers(title, priority, tags, auth),
        body,
        max_response_body_bytes: None,
    })
}

/// Prepares a validated outbound HTTP request for synchronous ntfy test-send (`AL-34.2`, `AL-39`).
///
/// # Errors
///
/// [`NtfyPrepareError`] if stored config, optional sealed secret, or destination URL fails validation (zero dials).
pub(crate) fn prepare_test_ntfy_request(
    tenant_id: &Id,
    target: &AlertRouteTestTarget,
    sealing_keys: &SealingKeys,
    now_ms: u64,
    https_ports: &[u16],
) -> Result<OutboundHttpRequest, NtfyPrepareError> {
    let url = parse_ntfy_delivery_url(&target.config_json, https_ports)?;
    let auth = open_optional_ntfy_auth_header(&target.id, target.secret_sealed.as_ref(), sealing_keys)?;
    let headers = assemble_ntfy_headers(
        "[INFO] [TEST] OwnRMM test notification".to_owned(),
        "3",
        "information_source,ownrmm",
        auth,
    );
    let body = build_test_ntfy_body(tenant_id, now_ms);
    Ok(OutboundHttpRequest { method: OutboundMethod::Post, url, headers, body, max_response_body_bytes: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{DEFAULT_OUTBOUND_HTTPS_PORTS, OutboundErrorKind};
    use ownrmm_proto::alert::{AlertDeliveryStatus, AlertEventKind};
    use ownrmm_proto::json;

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
            route_channel: AlertChannel::Ntfy,
            route_enabled: true,
            route_revision: 1,
            required_route_revision: None,
            route_config_json: r#"{"server_url":"https://ntfy.example.com","topic":"ops_alerts"}"#.to_owned(),
            route_secret_sealed: None,
        }
    }

    #[test]
    fn al_31_al_39_validate_ntfy_destination_topic_and_access_token() {
        let (norm1, del1) = validate_and_normalize_ntfy_destination(
            "https://ntfy.example.com/",
            "ops_alerts-1",
            DEFAULT_OUTBOUND_HTTPS_PORTS,
        )
        .expect("root trailing slash normalizes");
        assert_eq!(norm1, "https://ntfy.example.com");
        assert_eq!(del1, "https://ntfy.example.com/ops_alerts-1");

        let subpath = "https://ntfy.example.com:8443/prefix/";
        assert_eq!(
            validate_and_normalize_ntfy_destination(subpath, "Clinic_Alerts-9", DEFAULT_OUTBOUND_HTTPS_PORTS)
                .unwrap_err(),
            NtfyDestinationError::Outbound(OutboundError::of(OutboundErrorKind::DestinationBlocked))
        );
        let (norm2, del2) = validate_and_normalize_ntfy_destination(subpath, "Clinic_Alerts-9", &[443, 8443])
            .expect("subpath on 8443 normalizes");
        assert_eq!(norm2, "https://ntfy.example.com:8443/prefix");
        assert_eq!(del2, "https://ntfy.example.com:8443/prefix/Clinic_Alerts-9");

        // SSRF, port, credentials, and raw URL length (> 2048) return redacted OutboundError codes.
        assert_eq!(
            validate_and_normalize_ntfy_destination("https://127.0.0.1", "ops", DEFAULT_OUTBOUND_HTTPS_PORTS)
                .unwrap_err(),
            NtfyDestinationError::Outbound(OutboundError::of(OutboundErrorKind::DestinationBlocked))
        );
        assert_eq!(
            validate_and_normalize_ntfy_destination(
                "https://ntfy.example.com:5432",
                "ops",
                DEFAULT_OUTBOUND_HTTPS_PORTS
            )
            .unwrap_err(),
            NtfyDestinationError::Outbound(OutboundError::of(OutboundErrorKind::DestinationBlocked))
        );
        assert_eq!(
            validate_and_normalize_ntfy_destination(
                "https://user:pass@ntfy.example.com",
                "ops",
                DEFAULT_OUTBOUND_HTTPS_PORTS
            )
            .unwrap_err(),
            NtfyDestinationError::Outbound(OutboundError::of(OutboundErrorKind::CredentialsInUrl))
        );
        assert_eq!(
            validate_and_normalize_ntfy_destination("http://ntfy.example.com", "ops", DEFAULT_OUTBOUND_HTTPS_PORTS)
                .unwrap_err(),
            NtfyDestinationError::Outbound(OutboundError::of(OutboundErrorKind::InvalidDestination))
        );
        let over_server = format!("https://ntfy.example.com/{}", "a".repeat(2_040));
        assert_eq!(
            validate_and_normalize_ntfy_destination(&over_server, "ops", DEFAULT_OUTBOUND_HTTPS_PORTS).unwrap_err(),
            NtfyDestinationError::Outbound(OutboundError::of(OutboundErrorKind::InvalidDestination))
        );

        // ntfy-specific path (`?`, `//`, `\`, `.`/`..`), topic, and combined > 2048 B fail InvalidConfig.
        let near_cap_server = format!("https://ntfy.example.com/{}", "a".repeat(2_015));
        assert!(near_cap_server.len() <= OUTBOUND_URL_MAX_BYTES);
        assert_eq!(
            validate_and_normalize_ntfy_destination(&near_cap_server, "topic_1234567890", DEFAULT_OUTBOUND_HTTPS_PORTS)
                .unwrap_err(),
            NtfyDestinationError::InvalidConfig
        );

        let topic_65 = "t".repeat(65);
        for (srv, topic) in [
            ("https://ntfy.example.com?x=1", "ops"),
            ("https://ntfy.example.com/a//b", "ops"),
            ("https://ntfy.example.com//", "ops"),
            ("https://ntfy.example.com/a\\b", "ops"),
            ("https://ntfy.example.com/prefix\\..", "ops"),
            ("https://ntfy.example.com/.", "ops"),
            ("https://ntfy.example.com/..", "ops"),
            ("https://ntfy.example.com", ""),
            ("https://ntfy.example.com", "bad/topic"),
            ("https://ntfy.example.com", "bad topic"),
            ("https://ntfy.example.com", "bad.topic"),
            ("https://ntfy.example.com", topic_65.as_str()),
        ] {
            assert_eq!(
                validate_and_normalize_ntfy_destination(srv, topic, DEFAULT_OUTBOUND_HTTPS_PORTS).unwrap_err(),
                NtfyDestinationError::InvalidConfig,
                "must reject ({srv}, {topic})"
            );
        }

        // Access token validation: 1..=512 visible ASCII 0x21..=0x7E only.
        assert!(validate_ntfy_access_token(&format!("tk_{}", "a".repeat(32))));
        assert!(validate_ntfy_access_token(&"x".repeat(NTFY_ACCESS_TOKEN_MAX_BYTES)));
        for bad_tok in [
            "",
            "has space",
            "has\r\nX-Injected: bad",
            "has\tTab",
            "has\x00nul",
            "non-ascii-\u{00E9}",
            &"x".repeat(NTFY_ACCESS_TOKEN_MAX_BYTES + 1),
        ] {
            assert!(!validate_ntfy_access_token(bad_tok), "must reject token {bad_tok:?}");
        }
    }

    #[test]
    fn al_39_header_hygiene_rfc2047_and_two_stage_plain_text_sanitization() {
        // RFC 2047 MIME encoded-word, CR/LF header injection, mentions, links, and non-ASCII are neutralized in X-Title!
        assert_eq!(format_ntfy_header_kind("defender_signature_age"), "defender_signature_age");
        assert_eq!(format_ntfy_header_kind("=?UTF-8?B?SGVsbG8NCg==?="), "UTF-8 B SGVsbG8NCg");
        assert_eq!(format_ntfy_header_kind("bad\r\nX-Injected: evil"), "bad X-Injected evil");
        assert_eq!(format_ntfy_header_kind("@everyone https://evil.test <script>"), "everyone https evil.test script");
        assert_eq!(format_ntfy_header_kind("   \x07\u{202E}?!@   "), "unknown");

        // Capping to 64 bytes runs BEFORE `.trim()` so no trailing ASCII space ever reaches an HTTP header!
        let boundary = format!("{} extra", "a".repeat(63));
        let capped = sanitize_ntfy_ascii_header_token(&boundary, 64);
        assert_eq!(capped.len(), 63, "must trim trailing space after 64-byte cap: {capped:?}");
        assert!(!capped.ends_with(' '));
        assert!(capped.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b' ')));

        // Plain-text body sanitizer neutralizes CR/LF, control, bidi, mentions, HTML tags, :// and www.
        let hostile = "Host\r\nX-Injected: bad\x00 @everyone @here <!channel> https:\x07//evil.test w\u{202E}ww.evil.test WWW.PHISH.TEST";
        let clean = sanitize_ntfy_plain_text(hostile, 512, 1_024);
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("@everyone"));
        assert!(!clean.contains("@here"));
        assert!(!clean.contains("<!channel>"));
        assert!(!clean.contains("https://"));
        assert!(!clean.contains("www.evil.test"));
        assert!(!clean.contains("WWW.PHISH.TEST"));
        assert!(clean.contains("@\u{200B}everyone"));
        assert!(clean.contains("<\u{200B}!channel>"));
        assert!(clean.contains("https:\u{200B}//evil.test"));
        assert!(clean.contains("www.\u{200B}evil.test"));
        assert!(clean.contains("WWW.\u{200B}PHISH.TEST"));
    }

    #[test]
    fn al_39_payload_priority_tags_and_4096_byte_ceiling_hold_on_adversarial_inputs() {
        assert_eq!(ntfy_priority(AlertState::Open, AlertSeverity::Critical), "5");
        assert_eq!(ntfy_priority(AlertState::Open, AlertSeverity::High), "4");
        assert_eq!(ntfy_priority(AlertState::Open, AlertSeverity::Warning), "3");
        assert_eq!(ntfy_priority(AlertState::Open, AlertSeverity::Info), "2");
        assert_eq!(ntfy_priority(AlertState::Resolved, AlertSeverity::Critical), "3");

        assert_eq!(ntfy_tags(AlertState::Open, AlertSeverity::Critical), "rotating_light,ownrmm");
        assert_eq!(ntfy_tags(AlertState::Open, AlertSeverity::High), "warning,ownrmm");
        assert_eq!(ntfy_tags(AlertState::Open, AlertSeverity::Warning), "warning,ownrmm");
        assert_eq!(ntfy_tags(AlertState::Open, AlertSeverity::Info), "information_source,ownrmm");
        assert_eq!(ntfy_tags(AlertState::Resolved, AlertSeverity::Critical), "white_check_mark,ownrmm");

        // Adversarial worst-case multi-byte UTF-8 title, kind, and huge 32-key detail map must stay <= 3,600 B (< 4,096 B)!
        let mut big_detail = BTreeMap::new();
        for i in 0..32 {
            let arr: Vec<JsonValue> = (0..20)
                .map(|j| JsonValue::Str(format!("🚨 @everyone item-{i}-{j} https://evil.test www.evil.test")))
                .collect();
            big_detail.insert(format!("key_{i:02}_{}", "é".repeat(40)), JsonValue::Array(arr));
        }
        let mut snap = sample_snapshot();
        snap.alert_kind = "=?UTF-8?B?YmFk?=\r\nX-Click: https://evil.test".to_owned();
        snap.alert_title = format!("{}\r\nX-Markdown: yes\r\n@everyone", "🚨".repeat(200));
        snap.event_severity = AlertSeverity::Critical;
        snap.event_state_after = AlertState::Acknowledged;
        snap.event_flapping = true;
        snap.event_seq = u64::MAX;
        snap.event_kind = AlertEventKind::FlappingSuppressed;
        snap.event_detail_json = String::from_utf8(json::to_canonical(&JsonValue::Object(big_detail))).expect("utf8");

        let title_hdr = build_real_ntfy_title(&snap, AlertSeverity::Critical);
        assert!(title_hdr.len() <= 128, "X-Title must stay <= 128 B (was {} B)", title_hdr.len());
        assert!(title_hdr.bytes().all(|b| (0x20..=0x7E).contains(&b)));
        assert!(!title_hdr.contains("=?"));
        assert!(!title_hdr.contains("https://"));

        let body = build_real_ntfy_body(&snap);
        assert!(
            body.len() <= 3_600 && body.len() <= NTFY_MESSAGE_MAX_BYTES,
            "ntfy body must stay strictly below 4,096 B attachment threshold (was {} B)",
            body.len()
        );
        let text = std::str::from_utf8(&body).expect("strictly valid UTF-8");
        assert!(!text.contains('\r'));
        assert!(!text.contains("@everyone"));
        assert!(!text.contains("https://evil.test"));
        assert!(!text.contains("www.evil.test"));
        assert!(text.contains("State: acknowledged (flapping)"));

        // Resolved state suppresses `(flapping)` label even if `event_flapping` is true.
        let mut resolved = sample_snapshot();
        resolved.event_state_after = AlertState::Resolved;
        resolved.event_kind = AlertEventKind::Recovered;
        resolved.event_flapping = true;
        resolved.alert_title = " \x07\u{202E}\n\t ".to_owned();
        let res_body = String::from_utf8(build_real_ntfy_body(&resolved)).expect("utf8");
        assert!(res_body.starts_with("Alert: (untitled alert)\n\n"));
        assert!(res_body.contains("State: resolved\n"));
        assert!(!res_body.contains("(flapping)"));
    }
}
