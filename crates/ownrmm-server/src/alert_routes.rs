//! Tenant alert routes API: `/api/v1/tenants/{tenant_id}/alert-routes` (`P2.6e` Session 1;
//! `docs/spec/alerting.md`, `AL-28`, `AL-31` to `AL-36`; `docs/spec/multi-tenancy.md`, `MT-16`,
//! `MT-23`, `MT-64`, `MT-65`, `MT-72`, `MT-95`, `MT-138`).
//!
//! Six operator routes, all behind `Action::ManageTenantObjects` (`super_admin` and `tenant_admin`, ruling
//! out `Condition::TagChangeWeakensDefender` so route management requires no step-up; `403` for `technician`
//! and `auditor`; `404` for foreign tenants):
//! - `GET /api/v1/tenants/{tenant_id}/alert-routes`: paginated list ordered `name ASC` (`limit + 1`).
//! - `POST /api/v1/tenants/{tenant_id}/alert-routes`: creates a validated route under `Tenant (8, E)` with
//!   sealed secret persistence (`SealedPlace::AlertRouteSecret`) and `alert_routes_per_tenant` cap.
//! - `GET /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`: redacted route detail with health counters.
//! - `PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`: updates mutable fields and/or rotates/clears
//!   sealed secrets under `Tenant (8, E)` without allowing channel switches; no-op edits write `0` audit entries.
//! - `DELETE /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`: deletes an unreferenced route under
//!   `Tenant (8, E)` (`409 conflict` when referenced by `app.alert_deliveries`, `MT-16`, `AL-30.3`).
//! - `POST /api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test`: two-phase synchronous test-send through
//!   the shared `OutboundClient` holding zero DB connections or operator turns during outbound I/O (`AL-34`).

use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::credentials::{Sealed, SealedPlace, SealingKeys};
use ownrmm_db::{
    AlertRouteRecord, AlertRouteSecretMutation, AuditRecord, CreatedAlertRoute, DeletedAlertRoute, ErrorKind, Hold,
    NewAlertRoute, UpdateAlertRouteInput, UpdatedAlertRoute,
};
use ownrmm_proto::api::{
    ALERT_ROUTE_REQUEST_BYTES, AlertRouteConfig, AlertRouteInfo, AlertRouteSecretInput, AlertRouteSecretUpdate,
    CreateAlertRouteRequest, EmptyRequest, Page, SMALL_REQUEST_BYTES, SmtpTlsMode, TestAlertRouteResponse,
    UpdateAlertRouteRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode};
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::delivery::{TestSendAdmission, TestSendOutcome};
use crate::entropy::{new_id, random_bytes};
use crate::outbound::{OUTBOUND_URL_MAX_BYTES, ValidatedHost, parse_https_url, validate_target_host};
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::tenants::is_entity_name;

/// Path parameter naming an alert route (`AL-33`).
pub const ROUTE_PARAMETER: &str = "route_id";

/// Maximum UTF-8 bytes allowed for a route secret string (`AL-31`).
const ROUTE_SECRET_MAX_BYTES: usize = 512;

/// Maximum UTF-8 bytes allowed for a Discord display username override (`AL-31.2`).
const DISCORD_USERNAME_MAX_BYTES: usize = 80;

/// Maximum ASCII bytes allowed for an ntfy topic identifier (`AL-31.4`).
const NTFY_TOPIC_MAX_BYTES: usize = 64;

/// Maximum ASCII bytes allowed for a Pushover device identifier (`AL-31.5`).
const PUSHOVER_DEVICE_MAX_BYTES: usize = 25;

/// Maximum ASCII bytes allowed for a Pushover sound identifier (`AL-31.5`).
const PUSHOVER_SOUND_MAX_BYTES: usize = 32;

/// Maximum ASCII bytes allowed for a Pushover API token or user key (`AL-31.5`).
const PUSHOVER_TOKEN_MAX_BYTES: usize = 64;

/// Maximum recipient mailboxes on an SMTP route (`AL-31.6`).
const SMTP_MAX_RECIPIENTS: usize = 20;

/// Maximum UTF-8 bytes allowed for an SMTP AUTH username (`AL-31.6`).
const SMTP_USERNAME_MAX_BYTES: usize = 256;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The route identifier named in the path. Malformed UUIDs return `404 not_found` (`MT-65`).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == ROUTE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn reject_non_empty_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_some_and(|q| !q.is_empty()) { Err(Refusal::BadRequest) } else { Ok(()) }
}

/// Strict `PR-17` positive integer parser for `limit` (`[1-9][0-9]*` in `1..=max_limit`).
fn parse_limit(raw: &str, max_limit: u32) -> Result<u32, Refusal> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Refusal::BadRequest);
    }
    let parsed: u32 = raw.parse().map_err(|_| Refusal::BadRequest)?;
    if parsed == 0 || parsed > max_limit {
        return Err(Refusal::BadRequest);
    }
    Ok(parsed)
}

/// Decodes `?after=<unpadded base64url of 1..=128 B route name without control chars>` (`AL-33`).
fn decode_name_cursor(cursor: &str) -> Result<String, Refusal> {
    if cursor.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let bytes = b64_decode(cursor, 128).map_err(|_| Refusal::BadRequest)?;
    if bytes.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let name = String::from_utf8(bytes).map_err(|_| Refusal::BadRequest)?;
    if name.chars().any(char::is_control) {
        return Err(Refusal::BadRequest);
    }
    Ok(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListQuery {
    after: Option<String>,
    limit: u32,
}

fn parse_list_query(query: Option<&str>, default_limit: u32, max_limit: u32) -> Result<ListQuery, Refusal> {
    let mut parsed = ListQuery { after: None, limit: default_limit.clamp(1, max_limit) };
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(parsed);
    };
    let mut saw_limit = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(decode_name_cursor(value)?);
            }
            "limit" => {
                if saw_limit {
                    return Err(Refusal::BadRequest);
                }
                saw_limit = true;
                parsed.limit = parse_limit(value, max_limit)?;
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

fn has_control_char(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn is_valid_ascii_ident(s: &str, max_len: usize, allow_upper: bool, allow_dash_underscore: bool) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || (allow_upper && b.is_ascii_uppercase())
            || (allow_dash_underscore && (b == b'-' || b == b'_'))
    })
}

/// Validates a strict ASCII RFC 5321 mailbox (`local@domain`, `3..=254` B, zero CR/LF/whitespace/control chars,
/// `AL-31.6`).
fn is_valid_smtp_mailbox(raw: &str) -> bool {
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

/// Validates and normalizes `AlertRouteConfig` per `AL-31`, `AL-23`, and `AL-24`.
pub(crate) fn validate_and_normalize_config(
    config: AlertRouteConfig,
    https_ports: &[u16],
) -> Result<AlertRouteConfig, Refusal> {
    match config {
        AlertRouteConfig::Webhook { url } => {
            parse_https_url(&url, https_ports).map_err(|_| Refusal::BadRequest)?;
            Ok(AlertRouteConfig::Webhook { url })
        }
        AlertRouteConfig::Discord { username } => {
            if let Some(ref u) = username
                && (u.is_empty() || u.len() > DISCORD_USERNAME_MAX_BYTES || u.trim() != u || has_control_char(u))
            {
                return Err(Refusal::BadRequest);
            }
            Ok(AlertRouteConfig::Discord { username })
        }
        AlertRouteConfig::Slack {} => Ok(AlertRouteConfig::Slack {}),
        AlertRouteConfig::Ntfy { server_url, topic } => {
            let parsed = parse_https_url(&server_url, https_ports).map_err(|_| Refusal::BadRequest)?;
            if parsed.path_and_query.contains('?') {
                return Err(Refusal::BadRequest);
            }
            // Reject empty/repeated slashes (`//`) and dot-segments (`.`/`..`) in path (`AL-31.4`).
            let path = parsed.path_and_query.as_str();
            if path.contains("//") {
                return Err(Refusal::BadRequest);
            }
            for seg in path.split('/').filter(|s| !s.is_empty()) {
                if seg == "." || seg == ".." {
                    return Err(Refusal::BadRequest);
                }
            }
            // Normalize server_url to have NO trailing `/` even for root (`AL-31.4`).
            let normalized = server_url.strip_suffix('/').unwrap_or(&server_url).to_owned();
            if normalized.ends_with('/') {
                return Err(Refusal::BadRequest);
            }
            if !is_valid_ascii_ident(&topic, NTFY_TOPIC_MAX_BYTES, true, true) {
                return Err(Refusal::BadRequest);
            }
            // Combined `{normalized}/{topic}` must fit inside `OUTBOUND_URL_MAX_BYTES` (`AL-31.4`).
            if normalized.len().saturating_add(1).saturating_add(topic.len()) > OUTBOUND_URL_MAX_BYTES {
                return Err(Refusal::BadRequest);
            }
            Ok(AlertRouteConfig::Ntfy { server_url: normalized, topic })
        }
        AlertRouteConfig::Pushover { device, sound } => {
            if let Some(ref d) = device
                && !is_valid_ascii_ident(d, PUSHOVER_DEVICE_MAX_BYTES, true, true)
            {
                return Err(Refusal::BadRequest);
            }
            if let Some(ref s) = sound
                && !is_valid_ascii_ident(s, PUSHOVER_SOUND_MAX_BYTES, false, true)
            {
                return Err(Refusal::BadRequest);
            }
            Ok(AlertRouteConfig::Pushover { device, sound })
        }
        AlertRouteConfig::Smtp { host, port, tls_mode, from_address, to_addresses, username } => {
            validate_target_host(&host).map_err(|_| Refusal::BadRequest)?;
            let port_ok = matches!((port, tls_mode), (465, SmtpTlsMode::ImplicitTls) | (587, SmtpTlsMode::Starttls));
            if !port_ok {
                return Err(Refusal::BadRequest);
            }
            if !is_valid_smtp_mailbox(&from_address) {
                return Err(Refusal::BadRequest);
            }
            if to_addresses.is_empty() || to_addresses.len() > SMTP_MAX_RECIPIENTS {
                return Err(Refusal::BadRequest);
            }
            let mut seen = BTreeSet::new();
            for addr in &to_addresses {
                if !is_valid_smtp_mailbox(addr) {
                    return Err(Refusal::BadRequest);
                }
                if !seen.insert(addr.to_ascii_lowercase()) {
                    return Err(Refusal::BadRequest);
                }
            }
            if let Some(ref u) = username
                && (u.is_empty() || u.len() > SMTP_USERNAME_MAX_BYTES || has_control_char(u))
            {
                return Err(Refusal::BadRequest);
            }
            Ok(AlertRouteConfig::Smtp { host, port, tls_mode, from_address, to_addresses, username })
        }
    }
}

/// Validates write-only secret input per `AL-31`.
pub(crate) fn validate_secret(secret: &AlertRouteSecretInput) -> Result<(), Refusal> {
    match secret {
        AlertRouteSecretInput::Webhook { signing_secret } => {
            if signing_secret.is_empty()
                || signing_secret.len() > ROUTE_SECRET_MAX_BYTES
                || signing_secret.bytes().any(|b| b.is_ascii_control())
            {
                return Err(Refusal::BadRequest);
            }
            Ok(())
        }
        AlertRouteSecretInput::Discord { webhook_url } => {
            let parsed = parse_https_url(webhook_url, &[443]).map_err(|_| Refusal::BadRequest)?;
            let ValidatedHost::Dns(ref host) = parsed.host else {
                return Err(Refusal::BadRequest);
            };
            if host != "discord.com" && host != "discordapp.com" {
                return Err(Refusal::BadRequest);
            }
            if parsed.path_and_query.contains('?') {
                return Err(Refusal::BadRequest);
            }
            let Some(rest) = parsed.path_and_query.strip_prefix("/api/webhooks/") else {
                return Err(Refusal::BadRequest);
            };
            let Some((id_part, token_part)) = rest.split_once('/') else {
                return Err(Refusal::BadRequest);
            };
            if token_part.contains('/') {
                return Err(Refusal::BadRequest);
            }
            if id_part.is_empty() || id_part.len() > 32 || !id_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Refusal::BadRequest);
            }
            if token_part.is_empty()
                || token_part.len() > 256
                || token_part == "."
                || token_part == ".."
                || !token_part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(Refusal::BadRequest);
            }
            Ok(())
        }
        AlertRouteSecretInput::Slack { webhook_url } => {
            let parsed = parse_https_url(webhook_url, &[443]).map_err(|_| Refusal::BadRequest)?;
            let ValidatedHost::Dns(ref host) = parsed.host else {
                return Err(Refusal::BadRequest);
            };
            if host != "hooks.slack.com" && host != "hooks.slack-gov.com" {
                return Err(Refusal::BadRequest);
            }
            if parsed.path_and_query.contains('?') {
                return Err(Refusal::BadRequest);
            }
            let Some(rest) = parsed.path_and_query.strip_prefix("/services/") else {
                return Err(Refusal::BadRequest);
            };
            let segs: Vec<&str> = rest.split('/').collect();
            if segs.len() != 3 || !segs.iter().all(|s| is_valid_ascii_ident(s, 64, true, true)) {
                return Err(Refusal::BadRequest);
            }
            Ok(())
        }
        AlertRouteSecretInput::Ntfy { access_token } => {
            if access_token.is_empty()
                || access_token.len() > ROUTE_SECRET_MAX_BYTES
                || !access_token.bytes().all(|b| (0x21..=0x7E).contains(&b))
            {
                return Err(Refusal::BadRequest);
            }
            Ok(())
        }
        AlertRouteSecretInput::Pushover { api_token, user_key } => {
            if !is_valid_ascii_ident(api_token, PUSHOVER_TOKEN_MAX_BYTES, true, false)
                || !is_valid_ascii_ident(user_key, PUSHOVER_TOKEN_MAX_BYTES, true, false)
            {
                return Err(Refusal::BadRequest);
            }
            Ok(())
        }
        AlertRouteSecretInput::Smtp { password } => {
            if password.is_empty() || password.len() > ROUTE_SECRET_MAX_BYTES || has_control_char(password) {
                return Err(Refusal::BadRequest);
            }
            Ok(())
        }
    }
}

/// Validates channel-level secret requirements against the final merged `(config, has_secret)` (`AL-31`).
fn validate_channel_secret_pairing(config: &AlertRouteConfig, has_secret: bool) -> Result<(), Refusal> {
    if config.channel().requires_secret() && !has_secret {
        return Err(Refusal::BadRequest);
    }
    if let AlertRouteConfig::Smtp { username, .. } = config
        && username.is_some() != has_secret
    {
        return Err(Refusal::BadRequest);
    }
    Ok(())
}

/// Seals a validated secret payload under `SealedPlace::AlertRouteSecret` and zeroizes the plaintext buffer (`TM-34`).
fn seal_secret_input(
    sealing_keys: &SealingKeys,
    route_id: &Id,
    secret: &AlertRouteSecretInput,
) -> Result<Sealed, Refusal> {
    let mut plaintext = secret.to_sealed_json_bytes();
    let nonce: [u8; 24] = random_bytes().map_err(|_| Refusal::Internal)?;
    let sealed = sealing_keys.seal(SealedPlace::AlertRouteSecret, route_id, nonce, &plaintext);
    plaintext.fill(0);
    plaintext.clear();
    sealed.map_err(|_| Refusal::Internal)
}

fn route_info(record: AlertRouteRecord) -> Result<AlertRouteInfo, Refusal> {
    let config =
        AlertRouteConfig::from_stored_json(record.channel, &record.config_json).map_err(|_| Refusal::Internal)?;
    Ok(AlertRouteInfo {
        id: record.id,
        name: record.name,
        channel: record.channel,
        channel_supported: record.channel.is_delivery_supported(),
        min_severity: record.min_severity,
        enabled: record.enabled,
        config,
        has_secret: record.has_secret,
        last_delivery_status: record.last_delivery_status,
        last_delivery_ms: record.last_delivery_ms,
        last_permanent_failure_ms: record.last_permanent_failure_ms,
        consecutive_failures: record.consecutive_failures,
        permanent_failure_count: record.permanent_failure_count,
        last_error_code: record.last_error_code,
        last_error_summary: record.last_error_summary,
        updated_ms: record.updated_ms,
    })
}

/// `GET /api/v1/tenants/{tenant_id}/alert-routes`: paginated route list ordered `name ASC` (`AL-33`, `MT-138`).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let parsed = parse_list_query(query, state.bounds.alert_routes_page, state.bounds.alert_routes_page)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let (found, has_more) =
        reading.tx.list_alert_routes(parsed.after.as_deref(), parsed.limit).await.map_err(failed)?;
    let next_cursor = if has_more { found.last().map(|last| b64_encode(last.name.as_bytes())) } else { None };
    let mut items = Vec::with_capacity(found.len());
    for row in found {
        items.push(route_info(row)?);
    }
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`: redacted route detail (`AL-33`, `MT-138`).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_show(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_show(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    reject_non_empty_query(query)?;
    let route_id = named(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let record = reading.tx.get_alert_route(&route_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &route_info(record)?))
}

/// `POST /api/v1/tenants/{tenant_id}/alert-routes`: creates a route under `Tenant (8, E)` (`AL-31`–`AL-33`, `MT-138`).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_create(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_create(
    state: &Shared,
    granted: Granted,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    reject_non_empty_query(query)?;
    let req: CreateAlertRouteRequest = respond::read_json(request_body, ALERT_ROUTE_REQUEST_BYTES).await?;
    if !is_entity_name(&req.name) {
        return Err(Refusal::BadRequest);
    }
    let config = validate_and_normalize_config(req.config, state.bounds.outbound.https_ports)?;
    let channel = config.channel();
    if let Some(ref secret) = req.secret {
        if secret.channel() != channel {
            return Err(Refusal::BadRequest);
        }
        validate_secret(secret)?;
    }
    validate_channel_secret_pairing(&config, req.secret.is_some())?;

    let route_id = new_id().map_err(|_| Refusal::Internal)?;
    let secret_sealed = match &req.secret {
        Some(secret) => Some(seal_secret_input(&state.sealing_keys, &route_id, secret)?),
        None => None,
    };
    let config_json = config.to_stored_json();
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let created = match change
        .tx
        .create_alert_route_checked(
            &NewAlertRoute {
                id: route_id.clone(),
                name: req.name,
                channel,
                min_severity: req.min_severity,
                enabled: req.enabled,
                config_json,
                secret_sealed,
                updated_ms: now_ms,
            },
            state.bounds.alert_routes_per_tenant,
        )
        .await
    {
        Ok(CreatedAlertRoute::Created(record)) => record,
        Ok(CreatedAlertRoute::DuplicateName | CreatedAlertRoute::LimitReached) => return Err(Refusal::Conflict),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "alert_route.create".to_owned(),
        target: Some(("alert_route".to_owned(), Some(created.id.clone()))),
        detail: BTreeMap::from([
            ("channel".to_owned(), Value::Str(created.channel.as_str().to_owned())),
            ("enabled".to_owned(), Value::Bool(created.enabled)),
            ("has_secret".to_owned(), Value::Bool(created.has_secret)),
            ("min_severity".to_owned(), Value::Str(created.min_severity.as_str().to_owned())),
            ("name".to_owned(), Value::Str(created.name.clone())),
        ]),
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::CREATED, &route_info(created)?))
}

/// `PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`: updates a route under `Tenant (8, E)` (`AL-33`, `MT-138`).
pub async fn update(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_update(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_update(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    reject_non_empty_query(query)?;
    let route_id = named(parameters)?;
    let req: UpdateAlertRouteRequest = respond::read_json(request_body, ALERT_ROUTE_REQUEST_BYTES).await?;
    if req.is_empty() {
        return Err(Refusal::BadRequest);
    }
    if let Some(ref name) = req.name
        && !is_entity_name(name)
    {
        return Err(Refusal::BadRequest);
    }
    let normalized_config = match req.config {
        Some(cfg) => Some(validate_and_normalize_config(cfg, state.bounds.outbound.https_ports)?),
        None => None,
    };
    if let Some(AlertRouteSecretUpdate::Replace { ref secret }) = req.secret_update {
        validate_secret(secret)?;
    }

    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // Pre-seal replacement secret BEFORE opening the transaction / taking the operator's turn (`MT-95`).
    let pre_sealed = match &req.secret_update {
        Some(AlertRouteSecretUpdate::Replace { secret }) => {
            Some((secret.channel(), seal_secret_input(&state.sealing_keys, &route_id, secret)?))
        }
        _ => None,
    };

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let existing = change.tx.lock_alert_route(&route_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let existing_config =
        AlertRouteConfig::from_stored_json(existing.channel, &existing.config_json).map_err(|_| Refusal::Internal)?;

    // Channel is immutable after creation (`AL-31`).
    if let Some(ref cfg) = normalized_config
        && cfg.channel() != existing.channel
    {
        return Err(Refusal::BadRequest);
    }
    if let Some((secret_ch, _)) = &pre_sealed
        && *secret_ch != existing.channel
    {
        return Err(Refusal::BadRequest);
    }

    let final_name = req.name.unwrap_or_else(|| existing.name.clone());
    let final_min_severity = req.min_severity.unwrap_or(existing.min_severity);
    let final_enabled = req.enabled.unwrap_or(existing.enabled);
    let final_config = normalized_config.unwrap_or_else(|| existing_config.clone());

    let (secret_mutation, final_has_secret, secret_changed) = match (req.secret_update, pre_sealed) {
        (None | Some(AlertRouteSecretUpdate::Keep {}), _) => {
            (AlertRouteSecretMutation::Keep, existing.has_secret, false)
        }
        (Some(AlertRouteSecretUpdate::Clear {}), _) => {
            if existing.channel.requires_secret() {
                return Err(Refusal::BadRequest);
            }
            if existing.has_secret {
                (AlertRouteSecretMutation::Clear, false, true)
            } else {
                (AlertRouteSecretMutation::Keep, false, false)
            }
        }
        (Some(AlertRouteSecretUpdate::Replace { .. }), Some((_, sealed))) => {
            (AlertRouteSecretMutation::Replace(sealed), true, true)
        }
        (Some(AlertRouteSecretUpdate::Replace { .. }), None) => return Err(Refusal::Internal),
    };

    validate_channel_secret_pairing(&final_config, final_has_secret)?;

    // Collect sorted closed vocabulary of changed fields (`AL-33`, Q-87 finding #4).
    let mut changed_fields: Vec<Value> = Vec::new();
    if final_config != existing_config {
        changed_fields.push(Value::Str("config".to_owned()));
    }
    if final_enabled != existing.enabled {
        changed_fields.push(Value::Str("enabled".to_owned()));
    }
    if final_min_severity != existing.min_severity {
        changed_fields.push(Value::Str("min_severity".to_owned()));
    }
    if final_name != existing.name {
        changed_fields.push(Value::Str("name".to_owned()));
    }
    if secret_changed {
        changed_fields.push(Value::Str("secret".to_owned()));
    }

    if changed_fields.is_empty() {
        // Pure no-op: skip UPDATE (preserving updated_at) and write 0 audit entries (`MT-72`, `AL-33`).
        change.commit(state).await?;
        return Ok(respond::body(StatusCode::OK, &route_info(existing)?));
    }

    let updated = match change
        .tx
        .apply_alert_route_update(&UpdateAlertRouteInput {
            route_id: route_id.clone(),
            name: final_name,
            min_severity: final_min_severity,
            enabled: final_enabled,
            config_json: final_config.to_stored_json(),
            secret: secret_mutation,
            updated_ms: now_ms,
        })
        .await
    {
        Ok(UpdatedAlertRoute::Updated(record)) => record,
        Ok(UpdatedAlertRoute::DuplicateName) => return Err(Refusal::Conflict),
        Ok(UpdatedAlertRoute::NotFound) => return Err(Refusal::NotFound),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "alert_route.update".to_owned(),
        target: Some(("alert_route".to_owned(), Some(updated.id.clone()))),
        detail: BTreeMap::from([
            ("changed_fields".to_owned(), Value::Array(changed_fields)),
            ("channel".to_owned(), Value::Str(updated.channel.as_str().to_owned())),
            ("enabled".to_owned(), Value::Bool(updated.enabled)),
            ("has_secret".to_owned(), Value::Bool(updated.has_secret)),
            ("min_severity".to_owned(), Value::Str(updated.min_severity.as_str().to_owned())),
            ("name".to_owned(), Value::Str(updated.name.clone())),
        ]),
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &route_info(updated)?))
}

/// `DELETE /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`: deletes an unreferenced route under `Tenant (8, E)`
/// (`MT-16`, `MT-95`, `AL-30.3`, `AL-33`).
pub async fn delete(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_delete(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_delete(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    reject_non_empty_query(query)?;
    let route_id = named(parameters)?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let (deleted_id, deleted_name, deleted_channel) = match change.tx.delete_alert_route(&route_id).await {
        Ok(DeletedAlertRoute::Deleted { id, name, channel }) => (id, name, channel),
        Ok(DeletedAlertRoute::InUse) => return Err(Refusal::Conflict),
        Ok(DeletedAlertRoute::NotFound) => return Err(Refusal::NotFound),
        Err(error) if error.kind() == ErrorKind::ForeignKey => return Err(Refusal::Conflict),
        Err(error) => return Err(failed(error)),
    };

    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "alert_route.delete".to_owned(),
        target: Some(("alert_route".to_owned(), Some(deleted_id))),
        detail: BTreeMap::from([
            ("channel".to_owned(), Value::Str(deleted_channel.as_str().to_owned())),
            ("name".to_owned(), Value::Str(deleted_name)),
        ]),
    });
    change.commit(state).await?;
    Ok(respond::no_content())
}

/// `POST /api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test`: two-phase synchronous test-send (`AL-34`, `MT-138`).
pub async fn test_send(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_test_send(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_test_send(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    reject_non_empty_query(query)?;
    let route_id = named(parameters)?;
    let _empty: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let tenant_id = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // Phase 1: short read-only snapshot; verify tenant is active and load route, then release DB connection
    // completely before any rate check or outbound network I/O (`AL-34.1`, `MT-23`, `MT-95`).
    let target = {
        let mut reading = cleared.tenant_read(state).await?;
        let tenant = reading.tx.tenant().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        if tenant.archived {
            // super_admin can read archived tenants (`MT-7`), but must never dispatch outbound probes from one.
            return Err(Refusal::Conflict);
        }
        reading.tx.get_alert_route_for_test(&route_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?
    };

    // Phase 2: constrained outbound send with ZERO DB connections and ZERO operator turn held (`AL-34.2`).
    let admission = state
        .delivery
        .test_send_route(&tenant_id, &target, &state.sealing_keys, &state.clock, state.wall.now_ms())
        .await;
    let response_body = match admission {
        TestSendAdmission::Busy => return Err(Refusal::Unavailable),
        TestSendAdmission::RateLimited { retry_after_s } => return Err(Refusal::RateLimited { retry_after_s }),
        TestSendAdmission::Allowed(TestSendOutcome::Delivered { http_status }) => TestAlertRouteResponse {
            delivered: true,
            http_status: Some(http_status),
            error_code: None,
            error_summary: None,
        },
        TestSendAdmission::Allowed(TestSendOutcome::Failed { error_code, error_summary, http_status }) => {
            TestAlertRouteResponse {
                delivered: false,
                http_status,
                error_code: Some(error_code.to_owned()),
                error_summary: Some(error_summary.to_owned()),
            }
        }
    };

    // Phase 3: short audited commit re-judging authority under MT-95 locks (`AL-34.3`).
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let mut detail = BTreeMap::from([
        ("channel".to_owned(), Value::Str(target.channel.as_str().to_owned())),
        ("delivered".to_owned(), Value::Bool(response_body.delivered)),
    ]);
    if let Some(ref code) = response_body.error_code {
        detail.insert("error_code".to_owned(), Value::Str(code.clone()));
    }
    if let Some(status) = response_body.http_status {
        detail.insert("http_status".to_owned(), Value::Int(i64::from(status)));
    }
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "alert_route.test".to_owned(),
        target: Some(("alert_route".to_owned(), Some(route_id))),
        detail,
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &response_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::DEFAULT_OUTBOUND_HTTPS_PORTS;

    #[test]
    fn al_31_channel_validators_accept_valid_inputs_and_refuse_ssrf_and_malformed_configs() {
        // Webhook URL validation blocks SSRF literals, plaintext http, userinfo, non-allowed ports, local suffixes.
        assert!(
            validate_and_normalize_config(
                AlertRouteConfig::Webhook { url: "https://hooks.example.com/ownrmm?v=1".to_owned() },
                DEFAULT_OUTBOUND_HTTPS_PORTS
            )
            .is_ok()
        );
        for bad_url in [
            "http://hooks.example.com/ownrmm",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/hook",
            "https://10.0.0.5/hook",
            "https://[::1]/hook",
            "https://localhost/hook",
            "https://api.internal/hook",
            "https://user:pass@hooks.example.com/hook",
            "https://hooks.example.com:5432/hook",
        ] {
            assert_eq!(
                validate_and_normalize_config(
                    AlertRouteConfig::Webhook { url: bad_url.to_owned() },
                    DEFAULT_OUTBOUND_HTTPS_PORTS
                ),
                Err(Refusal::BadRequest),
                "webhook validator must reject {bad_url}"
            );
        }

        // Discord config & secret validation (trimmed username, allowlisted host, reject `.` / `..` tokens).
        assert!(
            validate_and_normalize_config(AlertRouteConfig::Discord { username: Some("OwnRMM".to_owned()) }, &[443])
                .is_ok()
        );
        assert_eq!(
            validate_and_normalize_config(AlertRouteConfig::Discord { username: Some("   ".to_owned()) }, &[443]),
            Err(Refusal::BadRequest)
        );
        let discord_host = "discord.com";
        let discord_prefix = "api/webhooks";
        assert!(
            validate_secret(&AlertRouteSecretInput::Discord {
                webhook_url: format!(
                    "https://{}/{discord_prefix}/123456789012345678/abcDEF_123-xyz.456",
                    discord_host.to_ascii_uppercase()
                ),
            })
            .is_ok()
        );
        for bad_discord in [
            format!("https://evil.example.com/{discord_prefix}/123456/token"),
            format!("https://{discord_host}:8443/{discord_prefix}/123456/token"),
            format!("https://{discord_host}/{discord_prefix}/123456/."),
            format!("https://{discord_host}/{discord_prefix}/123456/.."),
            format!("https://{discord_host}/{discord_prefix}/notdigits/token"),
            format!("https://{discord_host}/{discord_prefix}/123456/token?wait=true"),
        ] {
            assert_eq!(
                validate_secret(&AlertRouteSecretInput::Discord { webhook_url: bad_discord.clone() }),
                Err(Refusal::BadRequest),
                "discord secret must reject {bad_discord}"
            );
        }

        // Slack secret validation (synthetic URLs assembled at runtime so secret scanners never false-positive).
        let slack_host = "hooks.slack.com";
        let slack_prefix = "services";
        assert!(
            validate_secret(&AlertRouteSecretInput::Slack {
                webhook_url: format!("https://{slack_host}/{slack_prefix}/T00000000/B00000000/{}", "X".repeat(24)),
            })
            .is_ok()
        );
        for bad_slack in [
            format!("https://evil.example.com/{slack_prefix}/T1/B1/X1"),
            format!("https://{slack_host}/{slack_prefix}/T1/B1"),
            format!("https://{slack_host}/{slack_prefix}/T1/B1/X1/extra"),
            format!("https://{slack_host}/{slack_prefix}/T1/B1/X1?a=1"),
        ] {
            assert_eq!(
                validate_secret(&AlertRouteSecretInput::Slack { webhook_url: bad_slack.clone() }),
                Err(Refusal::BadRequest),
                "slack secret must reject {bad_slack}"
            );
        }

        // ntfy normalization (strips trailing `/`, rejects `//`, `.`/`..`, query, and combined length > 2048).
        let ntfy_ok = validate_and_normalize_config(
            AlertRouteConfig::Ntfy {
                server_url: "https://ntfy.example.com/".to_owned(),
                topic: "ops_alerts-1".to_owned(),
            },
            DEFAULT_OUTBOUND_HTTPS_PORTS,
        )
        .expect("valid ntfy");
        assert_eq!(
            ntfy_ok,
            AlertRouteConfig::Ntfy {
                server_url: "https://ntfy.example.com".to_owned(),
                topic: "ops_alerts-1".to_owned()
            }
        );
        let too_long_server = format!("https://ntfy.example.com/{}", "a".repeat(2_010));
        assert_eq!(
            validate_and_normalize_config(
                AlertRouteConfig::Ntfy { server_url: too_long_server, topic: "topic_20_bytes_long!".replace('!', "a") },
                DEFAULT_OUTBOUND_HTTPS_PORTS,
            ),
            Err(Refusal::BadRequest)
        );
        for (srv, topic) in [
            ("https://ntfy.example.com/a//b", "ops"),
            ("https://ntfy.example.com/..", "ops"),
            ("https://ntfy.example.com/.", "ops"),
            ("https://ntfy.example.com?x=1", "ops"),
            ("https://ntfy.example.com", "bad/topic"),
            ("https://127.0.0.1", "ops"),
        ] {
            assert_eq!(
                validate_and_normalize_config(
                    AlertRouteConfig::Ntfy { server_url: srv.to_owned(), topic: topic.to_owned() },
                    DEFAULT_OUTBOUND_HTTPS_PORTS,
                ),
                Err(Refusal::BadRequest),
                "ntfy must reject ({srv}, {topic})"
            );
        }

        // SMTP validation: ports 465/587 matched to tls_mode, rejects 25, SSRF host, bad email, duplicate recipients.
        assert!(
            validate_and_normalize_config(
                AlertRouteConfig::Smtp {
                    host: "mail.example.com".to_owned(),
                    port: 587,
                    tls_mode: SmtpTlsMode::Starttls,
                    from_address: "alerts@example.com".to_owned(),
                    to_addresses: vec!["oncall@example.com".to_owned()],
                    username: Some("mailer".to_owned()),
                },
                DEFAULT_OUTBOUND_HTTPS_PORTS,
            )
            .is_ok()
        );
        assert_eq!(
            validate_and_normalize_config(
                AlertRouteConfig::Smtp {
                    host: "mail.example.com".to_owned(),
                    port: 25,
                    tls_mode: SmtpTlsMode::Starttls,
                    from_address: "alerts@example.com".to_owned(),
                    to_addresses: vec!["oncall@example.com".to_owned()],
                    username: None,
                },
                DEFAULT_OUTBOUND_HTTPS_PORTS,
            ),
            Err(Refusal::BadRequest)
        );
        assert_eq!(
            validate_and_normalize_config(
                AlertRouteConfig::Smtp {
                    host: "mail.example.com".to_owned(),
                    port: 465,
                    tls_mode: SmtpTlsMode::Starttls,
                    from_address: "alerts@example.com".to_owned(),
                    to_addresses: vec!["oncall@example.com".to_owned()],
                    username: None,
                },
                DEFAULT_OUTBOUND_HTTPS_PORTS,
            ),
            Err(Refusal::BadRequest)
        );
        assert_eq!(
            validate_and_normalize_config(
                AlertRouteConfig::Smtp {
                    host: "127.0.0.1".to_owned(),
                    port: 587,
                    tls_mode: SmtpTlsMode::Starttls,
                    from_address: "alerts@example.com".to_owned(),
                    to_addresses: vec!["oncall@example.com".to_owned()],
                    username: None,
                },
                DEFAULT_OUTBOUND_HTTPS_PORTS,
            ),
            Err(Refusal::BadRequest)
        );
        assert_eq!(
            validate_and_normalize_config(
                AlertRouteConfig::Smtp {
                    host: "mail.example.com".to_owned(),
                    port: 587,
                    tls_mode: SmtpTlsMode::Starttls,
                    from_address: "alerts@example.com".to_owned(),
                    to_addresses: vec!["OnCall@example.com".to_owned(), "oncall@example.com".to_owned()],
                    username: None,
                },
                DEFAULT_OUTBOUND_HTTPS_PORTS,
            ),
            Err(Refusal::BadRequest)
        );
    }

    #[test]
    fn al_33_list_query_parser_rejects_bad_cursors_and_limits() {
        let cursor = b64_encode(b"Primary Webhook");
        let parsed = parse_list_query(Some(&format!("after={cursor}&limit=25")), 100, 100).expect("valid");
        assert_eq!(parsed.after.as_deref(), Some("Primary Webhook"));
        assert_eq!(parsed.limit, 25);

        for bad in ["limit=0", "limit=101", "limit=01", "after=", "extra=1", "limit=1&limit=2"] {
            assert_eq!(parse_list_query(Some(bad), 100, 100), Err(Refusal::BadRequest), "must reject {bad}");
        }
    }
}
