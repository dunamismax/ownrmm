//! Sites of a tenant: `/api/v1/tenants/{tenant_id}/sites` (MT-2, MT-16, MT-95, MT-100 to MT-106).
//!
//! Any role in the tenant may list and read sites (`Action::SeeDevices`); a `super_admin` or `tenant_admin`
//! creates, renames and deletes them (`Action::ManageTenantObjects`, ruling out `TagChangeWeakensDefender`
//! so site management asks for no step-up). Every mutation holds the tenant's row exclusively (MT-95
//! "Statements that are stronger by themselves", MT-105) and records one entry in the tenant's audit chain
//! (MT-106), except a rename to the site's existing name, which changes nothing and writes no entry (MT-72).

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{AuditRecord, CreatedSite, DeletedSite, ErrorKind, Hold, RenamedSite, Site};
use ownrmm_proto::api::{CreateSiteRequest, Page, RenameSiteRequest, SMALL_REQUEST_BYTES, SiteInfo};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode};
use ownrmm_proto::json::Value;

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::entropy::new_id;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::tenants::is_entity_name;

/// The name of the path parameter that names a site.
pub const SITE_PARAMETER: &str = "site_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The site a route's path names. A malformed identifier is `404 not_found`, matching an unknown or
/// foreign-tenant site (MT-65, MT-102).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == SITE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

/// The site name a page starts after: `?after=<cursor>`, where `<cursor>` is unpadded base64url of 1 to 128
/// UTF-8 bytes with no control character (MT-103).
fn after_of(query: Option<&str>) -> Result<Option<String>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    let cursor = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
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
    Ok(Some(name))
}

fn site_info(site: Site) -> SiteInfo {
    SiteInfo { id: site.id, name: site.name, created_ms: site.created_ms }
}

/// `GET /api/v1/tenants/{tenant_id}/sites`: paginated list of sites, ordered by `name ASC` (MT-100, MT-103).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = after_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.sites_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.sites(after.as_deref(), page).await.map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| b64_encode(last.name.as_bytes()));
    let items: Vec<SiteInfo> = found.into_iter().map(site_info).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/sites/{site_id}`: one site of the tenant (MT-100, MT-102).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show(&state.0, granted, &parameters).await)
}

async fn try_show(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let site_id = named(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let site = reading.tx.site(&site_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &site_info(site)))
}

/// `POST /api/v1/tenants/{tenant_id}/sites`: creates a site under the tenant's exclusive lock (MT-100, MT-104,
/// MT-105, MT-106).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create(&state.0, granted, request_body).await)
}

async fn try_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let request: CreateSiteRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if !is_entity_name(&request.name) {
        return Err(Refusal::BadRequest);
    }
    let id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let created = match change.tx.create_site(&id, &request.name, now_ms, state.bounds.sites_per_tenant).await {
        Ok(CreatedSite::Created(site)) => site,
        Ok(CreatedSite::DuplicateName | CreatedSite::LimitReached) => return Err(Refusal::Conflict),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "site.create".to_owned(),
        target: Some(("site".to_owned(), Some(created.id.clone()))),
        detail: BTreeMap::from([("name".to_owned(), Value::Str(created.name.clone()))]),
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::CREATED, &site_info(created)))
}

/// `PUT /api/v1/tenants/{tenant_id}/sites/{site_id}`: renames a site under the tenant's exclusive lock (MT-95,
/// MT-100, MT-102, MT-105, MT-106).
pub async fn rename(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_rename(&state.0, granted, &parameters, request_body).await)
}

async fn try_rename(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let site_id = named(parameters)?;
    let request: RenameSiteRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if !is_entity_name(&request.name) {
        return Err(Refusal::BadRequest);
    }
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let site = match change.tx.rename_site(&site_id, &request.name).await {
        Ok(RenamedSite::Renamed { site, previous_name }) => {
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "site.rename".to_owned(),
                target: Some(("site".to_owned(), Some(site.id.clone()))),
                detail: BTreeMap::from([
                    ("name".to_owned(), Value::Str(site.name.clone())),
                    ("previous_name".to_owned(), Value::Str(previous_name)),
                ]),
            });
            site
        }
        Ok(RenamedSite::Unchanged(site)) => site,
        Ok(RenamedSite::DuplicateName) => return Err(Refusal::Conflict),
        Ok(RenamedSite::NotFound) => return Err(Refusal::NotFound),
        Err(error) if error.kind() == ErrorKind::Check => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &site_info(site)))
}

/// `DELETE /api/v1/tenants/{tenant_id}/sites/{site_id}`: deletes an unreferenced site under the tenant's
/// exclusive lock (MT-16, MT-95, MT-100, MT-102, MT-105, MT-106).
pub async fn delete(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_delete(&state.0, granted, &parameters).await)
}

async fn try_delete(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    let site_id = named(parameters)?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let deleted = match change.tx.delete_site(&site_id).await {
        Ok(DeletedSite::Deleted(site)) => site,
        Ok(DeletedSite::InUse) => return Err(Refusal::Conflict),
        Ok(DeletedSite::NotFound) => return Err(Refusal::NotFound),
        Err(error) if error.kind() == ErrorKind::ForeignKey => return Err(Refusal::Conflict),
        Err(error) => return Err(failed(error)),
    };
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "site.delete".to_owned(),
        target: Some(("site".to_owned(), Some(deleted.id))),
        detail: BTreeMap::from([("name".to_owned(), Value::Str(deleted.name))]),
    });
    change.commit(state).await?;
    Ok(respond::no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_103_site_cursor_is_strict_unpadded_base64url_of_1_to_128_utf8_bytes_without_control_chars() {
        assert_eq!(after_of(None), Ok(None));
        assert_eq!(after_of(Some("")), Ok(None));
        for good in ["Clinic", "Branch B", "Ærø Tandklinik", "a", &"s".repeat(128)] {
            let encoded = b64_encode(good.as_bytes());
            assert_eq!(after_of(Some(&format!("after={encoded}"))), Ok(Some(good.to_owned())), "{good:?}");
        }
        let too_long = b64_encode("s".repeat(129).as_bytes());
        let with_ctrl = b64_encode(b"Bad\nName");
        let with_nul = b64_encode(b"Bad\0Name");
        let with_del = b64_encode(b"Bad\x7fName");
        let with_c1 = b64_encode("Bad\u{85}Name".as_bytes());
        let bad_utf8 = b64_encode(&[0xff, 0xfe]);
        let padded = format!("{}=", b64_encode(b"ab"));
        let non_canonical = "ab"; // non-zero trailing bits in 2-char base64url
        let clinic = b64_encode(b"Clinic");
        for bad in [
            "after=".to_owned(),
            format!("before={clinic}"),
            format!("after={clinic}&extra=1"),
            format!("after={clinic}&after={clinic}"),
            format!("after= {clinic}"),
            format!("after={clinic} "),
            format!("after={too_long}"),
            format!("after={with_ctrl}"),
            format!("after={with_nul}"),
            format!("after={with_del}"),
            format!("after={with_c1}"),
            format!("after={bad_utf8}"),
            format!("after={padded}"),
            format!("after={non_canonical}"),
            "after=bad+char/here".to_owned(),
        ] {
            assert_eq!(after_of(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
