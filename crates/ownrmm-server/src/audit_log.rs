//! Reading the audit chains: a tenant's, and the platform's (MT-48).
//!
//! A tenant's chain is read by its `tenant_admin`, its `auditor` and a `super_admin`; the platform's, which
//! holds every sign-in, by a `super_admin` alone. Both are read a page at a time, oldest first, from a
//! position: `?after=<seq>`.

use axum::Extension;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::platform::PlatformTx;
use ownrmm_proto::api::{AuditEvent, Page};
use ownrmm_proto::audit::{AuditActor, StoredEntry};
use ownrmm_proto::encoding::hex_encode;
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::Facts;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// The entries in one page.
pub const PAGE: u32 = 100;

/// The position a request asks to read after: the `after` of its query, or zero, which is the start.
fn after_of(query: Option<&str>) -> Result<u64, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(0);
    };
    let digits = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    let canonical = !digits.is_empty() && digits.len() <= 16 && (digits == "0" || !digits.starts_with('0'));
    if !canonical || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Refusal::BadRequest);
    }
    digits.parse().map_err(|_| Refusal::BadRequest)
}

fn event(stored: StoredEntry) -> AuditEvent {
    let (actor_kind, actor_id) = match stored.entry.actor {
        AuditActor::Operator(id) => ("operator", Some(id)),
        AuditActor::Device(id) => ("device", Some(id)),
        AuditActor::Rule(id) => ("rule", Some(id)),
        AuditActor::System => ("system", None),
    };
    let (target_kind, target_id) = match stored.entry.target {
        Some((kind, id)) => (Some(kind), id),
        None => (None, None),
    };
    AuditEvent {
        seq: stored.entry.seq,
        time_ms: stored.entry.time_ms,
        actor_kind: actor_kind.to_owned(),
        actor_id,
        action: stored.entry.action,
        target_kind,
        target_id,
        detail: Value::Object(stored.entry.detail).into(),
        entry_hash: hex_encode(&stored.entry_hash),
    }
}

fn page(entries: Vec<StoredEntry>) -> Response {
    let full = entries.len() >= usize::try_from(PAGE).unwrap_or(usize::MAX);
    let next_cursor = entries.last().filter(|_| full).map(|last| last.entry.seq.to_string());
    let items: Vec<AuditEvent> = entries.into_iter().map(event).collect();
    respond::body(StatusCode::OK, &Page { items, next_cursor })
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// `GET /api/v1/tenants/{tenant_id}/audit`.
pub async fn tenant(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = after_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut tx = cleared.scope()?.begin(&state.db).await.map_err(failed)?;
    Ok(page(tx.audit_entries(after, PAGE).await.map_err(failed)?))
}

/// `GET /api/v1/audit`.
pub async fn platform(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_platform(&state.0, granted, request.uri().query()).await)
}

async fn try_platform(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    granted.confirm(Facts::none())?;
    let after = after_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut tx = PlatformTx::begin(&state.db).await.map_err(failed)?;
    Ok(page(tx.audit_entries(after, PAGE).await.map_err(failed)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_starts_after_a_position_written_one_way() {
        assert_eq!(after_of(None), Ok(0));
        assert_eq!(after_of(Some("")), Ok(0));
        assert_eq!(after_of(Some("after=0")), Ok(0));
        assert_eq!(after_of(Some("after=41")), Ok(41));
        assert_eq!(after_of(Some("after=9007199254740991")), Ok(9_007_199_254_740_991));
        for bad in [
            "after=",
            "after=-1",
            "after=01",
            "after=1.5",
            "after=1&after=2",
            "before=3",
            "after=12345678901234567",
            "after=1 ",
        ] {
            assert_eq!(after_of(Some(bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
