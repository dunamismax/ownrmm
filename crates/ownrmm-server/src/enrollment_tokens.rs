//! Enrollment tokens of a tenant: `/api/v1/tenants/{tenant_id}/enrollment-tokens` (PR-27, PR-28, PR-113,
//! Q-46, MT-100 to MT-106).
//!
//! Every route here sits behind `Action::ManageEnrollmentTokens` (`super_admin` and `tenant_admin`).
//! Creating a token establishes `Condition::CreatesToken` and therefore demands fresh step-up (D-14, PR-28);
//! listing, reading and revoking rule out `Condition::CreatesToken` and ask for no step-up (MT-100).
//!
//! Every token is generated from 32 bytes of `entropy::random_bytes` (`EnrollmentToken::from_random`),
//! returned once in the `201` body (`Cache-Control: no-store`), and stored only as the SHA-256 of the whole
//! token string (PR-27, Q-46, TM-34).

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, CreatedEnrollmentTokenRecord, EnrollmentTokenRecord, ErrorKind, Hold, NewEnrollmentToken,
    RevokedEnrollmentToken,
};
use ownrmm_proto::api::{
    CreateEnrollmentTokenRequest, CreatedEnrollmentToken, EmptyRequest, EnrollmentTokenInfo, Page, SMALL_REQUEST_BYTES,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::entropy::{new_id, random_bytes};
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// The name of the path parameter that names an enrollment token.
pub const TOKEN_PARAMETER: &str = "token_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The enrollment token a route's path names. A malformed identifier is `404 not_found`, matching an unknown
/// or foreign-tenant token (MT-65, MT-102).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == TOKEN_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

/// Parsed query parameters of `GET /api/v1/tenants/{tenant_id}/enrollment-tokens` (MT-103).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ListQuery {
    site_id: Option<Id>,
    after: Option<Id>,
}

/// Strict query parser: accepts any subset of `site_id=<uuid>` and `after=<uuid>`, in either order, and
/// rejects unknown parameters, repeated parameters, empty values or malformed UUIDs with `400` (MT-103).
fn parse_list_query(query: Option<&str>) -> Result<ListQuery, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(ListQuery::default());
    };
    let mut parsed = ListQuery::default();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "site_id" => {
                if parsed.site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

/// How long an enrollment token lives, in milliseconds: default when `None`, or validated against the
/// configured bounds when `Some` (PR-28, MT-102, MT-104).
fn lifetime_ms(state: &Shared, asked_s: Option<u64>) -> Result<u64, Refusal> {
    let bounds = &state.bounds;
    let seconds = match asked_s {
        None => bounds.enrollment_token_lifetime.as_secs(),
        Some(asked) => {
            let allowed =
                bounds.enrollment_token_lifetime_least.as_secs()..=bounds.enrollment_token_lifetime_most.as_secs();
            if !allowed.contains(&asked) {
                return Err(Refusal::BadRequest);
            }
            asked
        }
    };
    Ok(seconds.saturating_mul(1_000))
}

/// How many devices may enroll with one token: default when `None`, or `1..=max` when `Some` (PR-28, MT-102,
/// MT-104).
fn max_uses_of(state: &Shared, asked: Option<u32>) -> Result<u32, Refusal> {
    let bounds = &state.bounds;
    match asked {
        None => Ok(bounds.enrollment_token_uses_default),
        Some(count) if (1..=bounds.enrollment_token_uses_most).contains(&count) => Ok(count),
        Some(_) => Err(Refusal::BadRequest),
    }
}

fn token_info(record: EnrollmentTokenRecord) -> EnrollmentTokenInfo {
    EnrollmentTokenInfo {
        id: record.id,
        site_id: record.site,
        max_uses: record.max_uses,
        uses: record.uses,
        created_by: record.created_by,
        created_ms: record.created_ms,
        expires_ms: record.expires_ms,
        revoked_ms: record.revoked_ms,
    }
}

/// `GET /api/v1/tenants/{tenant_id}/enrollment-tokens`: paginated list of enrollment tokens ordered
/// `(created_at DESC, id DESC)`, optionally filtered by `site_id` (MT-100, MT-103).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::CreatesToken))?;
    let query = parse_list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.enrollment_tokens_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found =
        reading.tx.enrollment_tokens(query.site_id.as_ref(), query.after.as_ref(), page).await.map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.id.as_str().to_owned());
    let items: Vec<EnrollmentTokenInfo> = found.into_iter().map(token_info).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}`: metadata of one enrollment token (MT-100,
/// MT-102). Never returns the secret token or its hash.
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show(&state.0, granted, &parameters).await)
}

async fn try_show(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::CreatesToken))?;
    let token_id = named(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.enrollment_token(&token_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &token_info(found)))
}

/// `POST /api/v1/tenants/{tenant_id}/enrollment-tokens`: issues an enrollment token bound to one site of this
/// tenant, requiring fresh step-up (`Condition::CreatesToken`), storing only the SHA-256 of the whole token
/// string and returning the token once (D-14, PR-27, PR-28, Q-46, MT-100 to MT-106).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create(&state.0, granted, request_body).await)
}

async fn try_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::CreatesToken))?;
    let request: CreateEnrollmentTokenRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let lifetime_ms = lifetime_ms(state, request.lifetime_s)?;
    let max_uses = max_uses_of(state, request.max_uses)?;

    // Generate the identifier and random token before taking the operator's turn or any lock (MT-95).
    let id = new_id().map_err(|_| Refusal::Internal)?;
    let secret_bytes: [u8; 32] = random_bytes().map_err(|_| Refusal::Internal)?;
    let secret = EnrollmentToken::from_random(&secret_bytes);
    let token_sha256 = secret.sha256().0;

    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    // Exclusive tenant lock serializes `enrollment_tokens_per_tenant` and guards `sites` against concurrent
    // delete/rename without taking place 13 before place 10 (MT-105).
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let expires_ms = now_ms.saturating_add(lifetime_ms);
    let new_token = NewEnrollmentToken {
        id,
        site: request.site_id,
        token_sha256,
        max_uses,
        created_by: actor.clone(),
        created_ms: now_ms,
        expires_ms,
    };
    let record = match change.tx.create_enrollment_token(&new_token, state.bounds.enrollment_tokens_per_tenant).await {
        Ok(CreatedEnrollmentTokenRecord::Created(record)) => record,
        Ok(CreatedEnrollmentTokenRecord::SiteNotFound) => return Err(Refusal::NotFound),
        Ok(CreatedEnrollmentTokenRecord::LimitReached) => return Err(Refusal::Conflict),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "enrollment_token.create".to_owned(),
        target: Some(("enrollment_token".to_owned(), Some(record.id.clone()))),
        detail: BTreeMap::from([
            ("expires_ms".to_owned(), Value::Int(i64::try_from(record.expires_ms).unwrap_or(i64::MAX))),
            ("max_uses".to_owned(), Value::Int(i64::from(record.max_uses))),
            ("site_id".to_owned(), Value::Str(record.site.as_str().to_owned())),
        ]),
    });
    change.commit(state).await?;
    let answer = CreatedEnrollmentToken { enrollment_token: token_info(record), token: secret.expose().to_owned() };
    Ok(respond::body(StatusCode::CREATED, &answer))
}

/// `POST /api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}/revoke`: revokes an enrollment token
/// without requiring step-up (PR-113, MT-100, MT-102, MT-105, MT-106). Revoking an already-revoked token
/// succeeds (`200`) and writes no audit entry (MT-72).
pub async fn revoke(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_revoke(&state.0, granted, &parameters, request_body).await)
}

async fn try_revoke(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::CreatesToken))?;
    let token_id = named(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;

    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let record = match change.tx.revoke_enrollment_token(&token_id, now_ms).await.map_err(failed)? {
        RevokedEnrollmentToken::Revoked(record) => {
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "enrollment_token.revoke".to_owned(),
                target: Some(("enrollment_token".to_owned(), Some(record.id.clone()))),
                detail: BTreeMap::from([
                    ("max_uses".to_owned(), Value::Int(i64::from(record.max_uses))),
                    ("site_id".to_owned(), Value::Str(record.site.as_str().to_owned())),
                    ("uses".to_owned(), Value::Int(i64::from(record.uses))),
                ]),
            });
            record
        }
        RevokedEnrollmentToken::AlreadyRevoked(record) => record,
        RevokedEnrollmentToken::NotFound => return Err(Refusal::NotFound),
    };
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &token_info(record)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_103_enrollment_tokens_query_accepts_only_valid_non_repeating_site_id_and_after() {
        let site = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        let after = "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f0";
        let site_id = Id::parse(site).expect("site id");
        let after_id = Id::parse(after).expect("after id");

        assert_eq!(parse_list_query(None), Ok(ListQuery::default()));
        assert_eq!(parse_list_query(Some("")), Ok(ListQuery::default()));
        assert_eq!(
            parse_list_query(Some(&format!("site_id={site}"))),
            Ok(ListQuery { site_id: Some(site_id.clone()), after: None })
        );
        assert_eq!(
            parse_list_query(Some(&format!("after={after}"))),
            Ok(ListQuery { site_id: None, after: Some(after_id.clone()) })
        );
        assert_eq!(
            parse_list_query(Some(&format!("site_id={site}&after={after}"))),
            Ok(ListQuery { site_id: Some(site_id.clone()), after: Some(after_id.clone()) })
        );
        assert_eq!(
            parse_list_query(Some(&format!("after={after}&site_id={site}"))),
            Ok(ListQuery { site_id: Some(site_id), after: Some(after_id) })
        );

        for bad in [
            "site_id=".to_owned(),
            "after=".to_owned(),
            "site_id=not-a-uuid".to_owned(),
            "after=not-a-uuid".to_owned(),
            format!("site_id={}", site.to_uppercase()),
            format!("after={}", after.to_uppercase()),
            format!("site_id={site}&site_id={site}"),
            format!("after={after}&after={after}"),
            format!("site_id={site}&unknown=1"),
            format!("&site_id={site}"),
            format!("site_id={site}&"),
            format!("site_id={site}&&after={after}"),
            "bare".to_owned(),
        ] {
            assert_eq!(parse_list_query(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
