//! Operator inventory inspection and tenant-scoped software search routes
//! (`docs/spec/inventory.md`, IN-1 to IN-15; `docs/spec/multi-tenancy.md`, MT-107 to MT-110; `P1.6b`):
//!
//! - `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory`
//! - `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}`
//! - `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}/history`
//! - `GET /api/v1/tenants/{tenant_id}/inventory/software`
//!
//! Every route is a `GET` behind `Action::SeeDevices` (all four roles in assigned tenants; `super_admin` reads
//! archived tenants while tenant roles receive `404`), runs on one `REPEATABLE READ, READ ONLY` snapshot
//! (`Cleared::tenant_read`), never renews the session (`Q-45`), and writes **0** audit entries (`MT-110`).

use axum::Extension;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{SoftwareSearchFilter, StoredInventorySnapshot};
use ownrmm_proto::api::{
    DeviceInventory, DeviceInventorySection, InventoryHistoryEntry, InventorySectionSnapshot, InventorySnapshot, Page,
    SoftwareSearchHit,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{InventorySection, InventorySectionData};

use crate::access::Granted;
use crate::authz::Facts;
use crate::devices::{DEVICE_PARAMETER, parse_bool};
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// Path parameter name for `{section}` (IN-1).
pub const SECTION_PARAMETER: &str = "section";

/// Maximum UTF-8 byte length of the `name` query parameter on `GET .../inventory/software` (MT-107).
const MAX_SOFTWARE_NAME_FILTER_BYTES: usize = 128;

/// Maximum UTF-8 byte length of the `version` query parameter on `GET .../inventory/software` (MT-107).
const MAX_SOFTWARE_VERSION_FILTER_BYTES: usize = 64;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn named_device(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn named_section(parameters: &RawPathParams) -> Result<InventorySection, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == SECTION_PARAMETER)
        .and_then(|(_, value)| InventorySection::parse(value))
        .ok_or(Refusal::NotFound)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Strictly decodes an `application/x-www-form-urlencoded` query value (`+` -> space, `%XX` -> byte),
/// enforcing valid UTF-8, `1..=max_bytes` length, and zero control characters (`MT-103`, `MT-107`).
fn decode_text_filter(raw: &str, max_bytes: usize) -> Result<String, Refusal> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len().min(max_bytes + 1));
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let hi = bytes.get(index + 1).copied().and_then(hex_nibble).ok_or(Refusal::BadRequest)?;
                let lo = bytes.get(index + 2).copied().and_then(hex_nibble).ok_or(Refusal::BadRequest)?;
                decoded.push((hi << 4) | lo);
                index += 3;
            }
            other => {
                decoded.push(other);
                index += 1;
            }
        }
        if decoded.len() > max_bytes {
            return Err(Refusal::BadRequest);
        }
    }
    if decoded.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let text = String::from_utf8(decoded).map_err(|_| Refusal::BadRequest)?;
    if text.chars().any(char::is_control) {
        return Err(Refusal::BadRequest);
    }
    Ok(text)
}

/// Strict query parser for `GET .../devices/{device_id}/inventory/{section}/history`: accepts only an optional
/// `after=<uuid>` (`MT-103`, `MT-107`).
fn parse_history_after(query: Option<&str>) -> Result<Option<Id>, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    let cursor = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    if cursor.is_empty() || cursor.contains('&') {
        return Err(Refusal::BadRequest);
    }
    Id::parse(cursor).map(Some).map_err(|_| Refusal::BadRequest)
}

/// Parsed query parameters of `GET /api/v1/tenants/{tenant_id}/inventory/software` (MT-107).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct SoftwareQuery {
    name: Option<String>,
    version: Option<String>,
    site_id: Option<Id>,
    include_revoked: bool,
    after: Option<Id>,
}

/// Strict query parser for `GET /api/v1/tenants/{tenant_id}/inventory/software` (`MT-103`, `MT-107`).
/// Rejects unknown, repeated, empty, or malformed parameters with `400 bad_request`.
fn parse_software_query(query: Option<&str>) -> Result<SoftwareQuery, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(SoftwareQuery::default());
    };
    let mut parsed = SoftwareQuery::default();
    let mut saw_include_revoked = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "name" => {
                if parsed.name.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.name = Some(decode_text_filter(value, MAX_SOFTWARE_NAME_FILTER_BYTES)?);
            }
            "version" => {
                if parsed.version.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.version = Some(decode_text_filter(value, MAX_SOFTWARE_VERSION_FILTER_BYTES)?);
            }
            "site_id" => {
                if parsed.site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "include_revoked" => {
                if saw_include_revoked {
                    return Err(Refusal::BadRequest);
                }
                saw_include_revoked = true;
                parsed.include_revoked = parse_bool(value)?;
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

fn into_inventory_snapshot(row: StoredInventorySnapshot) -> InventorySnapshot {
    InventorySnapshot {
        generation: row.generation,
        section_sha256: row.section_sha256,
        collected_at_ms: row.collected_at_ms,
        time_source: row.time_source,
        received_at_ms: row.received_at_ms,
        payload: row.payload,
    }
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory`: latest observation for all seven sections
/// of one device (`null` for any section never reported; offline devices keep their last observation; MT-107).
pub async fn device(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_device(&state.0, granted, &parameters).await)
}

async fn try_device(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named_device(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let (header, snapshots) =
        reading.tx.device_inventory(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;

    let mut inv = DeviceInventory {
        device_id: header.device_id,
        site_id: header.site_id,
        connected: header.connected,
        last_seen_ms: header.last_seen_ms,
        hardware: None,
        os: None,
        network: None,
        software: None,
        services: None,
        accounts: None,
        readiness: None,
    };
    for snap in snapshots {
        let StoredInventorySnapshot {
            generation,
            section_sha256,
            collected_at_ms,
            time_source,
            received_at_ms,
            payload,
            ..
        } = snap;
        match payload {
            InventorySectionData::Hardware(data) => {
                inv.hardware = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
            InventorySectionData::Os(data) => {
                inv.os = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
            InventorySectionData::Network(data) => {
                inv.network = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
            InventorySectionData::Software(data) => {
                inv.software = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
            InventorySectionData::Services(data) => {
                inv.services = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
            InventorySectionData::Accounts(data) => {
                inv.accounts = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
            InventorySectionData::Readiness(data) => {
                inv.readiness = Some(InventorySectionSnapshot {
                    generation,
                    section_sha256,
                    collected_at_ms,
                    time_source,
                    received_at_ms,
                    data: *data,
                });
            }
        }
    }
    Ok(respond::body(StatusCode::OK, &inv))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}`: latest snapshot of one named
/// inventory section (`null` if never reported; `404` for an unknown section or device; MT-107).
pub async fn section(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_section(&state.0, granted, &parameters).await)
}

async fn try_section(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named_device(parameters)?;
    let section = named_section(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let snapshot = reading
        .tx
        .device_inventory_section(&device_id, section)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?
        .map(into_inventory_snapshot);
    Ok(respond::body(StatusCode::OK, &DeviceInventorySection { device_id, section, snapshot }))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}/history`: paginated change
/// history ordered `(generation DESC, id DESC)` (`MT-107`).
pub async fn history(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_history(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_history(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named_device(parameters)?;
    let section = named_section(parameters)?;
    let after = parse_history_after(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.inventory_history_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading
        .tx
        .device_inventory_history_page(&device_id, section, after.as_ref(), page)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.id.as_str().to_owned());
    let items: Vec<InventoryHistoryEntry> = found
        .into_iter()
        .map(|row| InventoryHistoryEntry {
            id: row.id,
            section: row.section,
            generation: row.generation,
            section_sha256: row.section_sha256,
            collected_at_ms: row.collected_at_ms,
            time_source: row.time_source,
            received_at_ms: row.received_at_ms,
            payload: row.payload,
        })
        .collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/inventory/software`: tenant-scoped installed software search ordered
/// `(lower(name) ASC, lower(version) ASC, device_id ASC, id ASC)` (`MT-107`, `MT-108`, `IN-13`).
pub async fn software_search(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_software_search(&state.0, granted, request.uri().query()).await)
}

async fn try_software_search(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let parsed = parse_software_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.software_search_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading
        .tx
        .search_installed_software(&SoftwareSearchFilter {
            name: parsed.name,
            version: parsed.version,
            site_id: parsed.site_id,
            include_revoked: parsed.include_revoked,
            after: parsed.after,
            limit: page,
        })
        .await
        .map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.id.as_str().to_owned());
    let items: Vec<SoftwareSearchHit> = found
        .into_iter()
        .map(|row| SoftwareSearchHit {
            id: row.id,
            device_id: row.device_id,
            hostname: row.hostname,
            site_id: row.site_id,
            site_name: row.site_name,
            connected: row.connected,
            package: row.package,
            collected_at_ms: row.collected_at_ms,
            time_source: row.time_source,
            received_at_ms: row.received_at_ms,
        })
        .collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_107_history_query_parser_is_strict() {
        let id = Id::from_bytes([0x11; 16]);
        assert_eq!(parse_history_after(None), Ok(None));
        assert_eq!(parse_history_after(Some("")), Ok(None));
        assert_eq!(parse_history_after(Some(&format!("after={id}"))), Ok(Some(id.clone())));
        for bad in [
            "after=".to_owned(),
            "after=not-a-uuid".to_owned(),
            format!("after={id}&after={id}"),
            format!("after={id}&extra=1"),
            "other=1".to_owned(),
            "after".to_owned(),
        ] {
            assert_eq!(parse_history_after(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }

    #[test]
    fn mt_107_software_search_query_parser_is_strict_and_decodes_safely() {
        let site = Id::from_bytes([0x22; 16]);
        let after = Id::from_bytes([0x33; 16]);
        assert_eq!(parse_software_query(None), Ok(SoftwareQuery::default()));
        assert_eq!(parse_software_query(Some("")), Ok(SoftwareQuery::default()));

        let ok = parse_software_query(Some(&format!(
            "name=Visual+C%2B%2B%20100%25_test%5Cx&version=14.40%2Brc1&site_id={site}&include_revoked=true&after={after}"
        )))
        .expect("valid query");
        assert_eq!(ok.name.as_deref(), Some(r"Visual C++ 100%_test\x"));
        assert_eq!(ok.version.as_deref(), Some("14.40+rc1"));
        assert_eq!(ok.site_id, Some(site.clone()));
        assert!(ok.include_revoked);
        assert_eq!(ok.after, Some(after.clone()));

        // Exact boundary lengths: 128 bytes for name, 64 bytes for version.
        let max_name = "a".repeat(128);
        let max_ver = "1".repeat(64);
        assert!(parse_software_query(Some(&format!("name={max_name}&version={max_ver}"))).is_ok());

        for bad in [
            format!("name={}a", max_name),
            format!("version={}1", max_ver),
            "name=".to_owned(),
            "version=".to_owned(),
            "name=foo%00bar".to_owned(),
            "name=foo%0Abar".to_owned(),
            "version=1.0%09".to_owned(),
            "name=bad%2".to_owned(),
            "name=bad%ZZ".to_owned(),
            "name=bad%FF".to_owned(),
            "name=a&name=b".to_owned(),
            "version=1&version=2".to_owned(),
            format!("site_id={site}&site_id={site}"),
            "include_revoked=true&include_revoked=false".to_owned(),
            "include_revoked=1".to_owned(),
            format!("after={after}&after={after}"),
            "after=bad".to_owned(),
            "site_id=bad".to_owned(),
            "unknown=1".to_owned(),
            "name".to_owned(),
        ] {
            assert_eq!(parse_software_query(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
