//! Operator Defender compliance matrix and per-device compliance detail routes (`P2.5`;
//! `docs/spec/multi-tenancy.md`, `MT-44`, `MT-65`, `MT-94`, `MT-95`, `MT-127` to `MT-129`;
//! `docs/spec/defender-baseline.md`, `DF-39`, `DF-56`, `DF-61`, `DF-65`; `docs/decisions.md`, `Q-50`).
//!
//! Three read-only `GET` routes (never renewing the session, `Q-45`):
//! - `GET /api/v1/fleet/compliance/defender` (`Access::Session`): fleet-wide Defender compliance matrix across
//!   every authorized active tenant (`super_admin` via `PlatformTx::sa_defender_compliance_matrix`; non-`super_admin`
//!   via sequential `TenantScope` reads under `Action::SeeDevices`).
//! - `GET /api/v1/tenants/{tenant_id}/compliance/defender` (`Action::SeeDevices`): single-tenant Defender
//!   compliance matrix on one `REPEATABLE READ, READ ONLY` snapshot (supports archived tenants for `super_admin`).
//! - `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/compliance` (`Action::SeeDevices`): full Defender
//!   compliance observation and all stored `DF-56` settings for one device (active or revoked).

use std::collections::BTreeMap;

use axum::Extension;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::cross_tenant::{self, SaComplianceMatrixQuery};
use ownrmm_db::{
    ComplianceDeviceRow, ComplianceDevicesQuery, ComplianceDiffRow, ComplianceSiteRollupRow, ErrorKind, SuperAdminView,
    TenantScope,
};
use ownrmm_policy::{
    DefenderComplianceInput, DefenderReportSnapshot, classify_defender_device, defender_stale_after_ms,
};
use ownrmm_proto::api::{
    ComplianceDeviceSummary, ComplianceRollupCounts, ComplianceSettingDiff, ComplianceSiteSummary, ComplianceStatus,
    ComplianceTenantSummary, DefenderComplianceMatrixResponse, DeviceComplianceSettingDetail,
    DeviceDefenderComplianceDetail, Df56Counts,
};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy_report::{ComplianceState, DefenderReportObservation, PolicyOwner};

use crate::access::Granted;
use crate::authz::{Action, Facts, Verdict, decide};
use crate::devices::DEVICE_PARAMETER;
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};

/// Maximum decoded UTF-8 bytes accepted for the hostname substring filter `q` (`MT-128`).
pub const MAX_COMPLIANCE_QUERY_BYTES: usize = 64;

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

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Strictly decodes an `application/x-www-form-urlencoded` query filter value (`MT-128`), enforcing valid
/// UTF-8, `1..=max_bytes` length, and zero Unicode control characters.
fn decode_text_filter(raw: &str, max_bytes: usize) -> Result<String, Refusal> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len().min(max_bytes + 1));
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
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

/// Strict `PR-17` positive integer parser for `limit` (`[1-9][0-9]*` in `1..=max_limit`; `MT-128`).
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

/// Parsed query parameters for fleet and tenant Defender compliance matrix routes (`MT-128`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MatrixQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    status: Option<ComplianceStatus>,
    df56_state: Option<ComplianceState>,
    owner: Option<PolicyOwner>,
    q: Option<String>,
    after: Option<Id>,
    limit: u32,
}

fn parse_matrix_query(
    query: Option<&str>,
    allow_tenant_id: bool,
    default_limit: u32,
    max_limit: u32,
) -> Result<MatrixQuery, Refusal> {
    let mut parsed = MatrixQuery {
        tenant_id: None,
        site_id: None,
        status: None,
        df56_state: None,
        owner: None,
        q: None,
        after: None,
        limit: default_limit.clamp(1, max_limit),
    };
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
            "tenant_id" if allow_tenant_id => {
                if parsed.tenant_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "site_id" => {
                if parsed.site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "status" => {
                if parsed.status.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.status = Some(ComplianceStatus::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "df56_state" => {
                if parsed.df56_state.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.df56_state = Some(ComplianceState::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "owner" => {
                if parsed.owner.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.owner = Some(PolicyOwner::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "q" => {
                if parsed.q.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.q = Some(decode_text_filter(value, MAX_COMPLIANCE_QUERY_BYTES)?);
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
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

/// Decodes one stored JSON column (`desired` / `actual`) through the single parser `ownrmm_proto::json`
/// (`AGENTS.md` §8) and converts to `serde_json::Value` for API output.
fn decode_stored_json_value(raw: Option<&str>) -> Result<Option<serde_json::Value>, Refusal> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let wrapped = format!("{{\"v\":{raw}}}");
    let parsed = json::parse(wrapped.as_bytes(), 128 * 1024).map_err(|_| Refusal::Internal)?;
    let Value::Object(mut obj) = parsed else {
        return Err(Refusal::Internal);
    };
    Ok(obj.remove("v").map(Into::into))
}

fn decode_stored_observation(raw: &str) -> Result<Option<DefenderReportObservation>, Refusal> {
    let parsed = json::parse(raw.as_bytes(), 256 * 1024).map_err(|_| Refusal::Internal)?;
    if let Value::Object(map) = &parsed
        && map.is_empty()
    {
        return Ok(None);
    }
    DefenderReportObservation::from_value(&parsed).map(Some).map_err(|_| Refusal::Internal)
}

fn build_tenants_and_sites(
    site_rows: Vec<ComplianceSiteRollupRow>,
) -> (Vec<ComplianceTenantSummary>, Vec<ComplianceSiteSummary>) {
    let mut tenant_map: BTreeMap<(String, Id), ComplianceRollupCounts> = BTreeMap::new();
    let mut sites = Vec::with_capacity(site_rows.len());

    for row in site_rows {
        let entry = tenant_map.entry((row.tenant_name.clone(), row.tenant_id.clone())).or_default();
        entry.add_assign(row.counts);
        sites.push(ComplianceSiteSummary {
            tenant_id: row.tenant_id,
            tenant_name: row.tenant_name,
            site_id: row.site_id,
            site_name: row.site_name,
            counts: row.counts,
        });
    }

    let tenants = tenant_map
        .into_iter()
        .map(|((tenant_name, tenant_id), counts)| ComplianceTenantSummary { tenant_id, tenant_name, counts })
        .collect();

    (tenants, sites)
}

fn build_device_summaries(
    device_rows: Vec<ComplianceDeviceRow>,
    diff_rows: Vec<ComplianceDiffRow>,
) -> Result<Vec<ComplianceDeviceSummary>, Refusal> {
    let mut diffs_by_device: BTreeMap<(Id, Id), Vec<ComplianceSettingDiff>> = BTreeMap::new();
    for diff in diff_rows {
        let entry = diffs_by_device.entry((diff.tenant_id, diff.device_id)).or_default();
        entry.push(ComplianceSettingDiff {
            setting: diff.setting,
            state: diff.state,
            reason: diff.reason,
            owner: diff.owner,
            desired: decode_stored_json_value(diff.desired_json.as_deref())?,
            actual: decode_stored_json_value(diff.actual_json.as_deref())?,
            unmet_dependencies: diff.unmet_dependencies,
        });
    }

    let mut out = Vec::with_capacity(device_rows.len());
    for row in device_rows {
        let key = (row.tenant_id.clone(), row.device_id.clone());
        let differing_fields = diffs_by_device.remove(&key).unwrap_or_default();
        let stale_after_ms = defender_stale_after_ms(row.drift_interval_minutes);
        out.push(ComplianceDeviceSummary {
            tenant_id: row.tenant_id,
            tenant_name: row.tenant_name,
            site_id: row.site_id,
            site_name: row.site_name,
            device_id: row.device_id,
            hostname: row.hostname,
            ring: row.ring,
            connected: row.connected,
            last_seen_ms: row.last_seen_ms,
            revoked_ms: row.revoked_ms,
            status: row.status,
            stale_reason: row.stale_reason,
            unknown_reason: row.unknown_reason,
            drift_interval_minutes: row.drift_interval_minutes,
            stale_after_ms,
            last_observation_received_ms: row.received_ms,
            last_observation_collected_ms: row.collected_ms,
            last_observation_time_source: row.time_source,
            policy_sha256_matches: row.policy_sha256_matches,
            defender_running_mode: row.running_mode,
            tamper_protected: row.tamper_protected,
            tamper_protection_source: row.tamper_protection_source,
            signature_age_hours: row.signature_age_hours,
            signature_never_updated: row.signature_never_updated,
            df56_counts: row.df56_counts,
            owners: row.owners,
            differing_count: row.differing_count,
            differing_fields,
        });
    }
    Ok(out)
}

/// `GET /api/v1/fleet/compliance/defender` (`MT-44`, `MT-94`, `MT-95`, `MT-127` to `MT-129`, `DF-65`).
pub async fn fleet_defender(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_defender(&state.0, signed, request.uri().query()).await)
}

/// Executes the `super_admin` cross-tenant Defender compliance matrix under the actor's turn and locked
/// operator/session rows (`MT-44`, `MT-94`, `MT-95`, `MT-127`). Returns `Ok(None)` if demoted under the lock.
async fn super_admin_fleet_compliance(
    state: &Shared,
    signed: &Signed,
    query: &MatrixQuery,
) -> Result<Option<Response>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let limit_usize = usize::try_from(query.limit).unwrap_or(usize::MAX);

    let mut change = signed.change(state).await?;
    if !change.session().operator.is_super_admin {
        change.tx.rolled_back().await;
        return Ok(None);
    }
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let eval_now_ms = change.now_ms;
    let sa_query = SaComplianceMatrixQuery {
        tenant_id: query.tenant_id.as_ref(),
        site_id: query.site_id.as_ref(),
        status: query.status,
        df56_state: query.df56_state,
        owner: query.owner,
        query: query.q.as_deref(),
        after: query.after.as_ref(),
        limit: query.limit,
    };

    let found = match change.tx.sa_defender_compliance_matrix(&view, &sa_query, eval_now_ms).await {
        Ok(Some(res)) => res,
        Ok(None) => {
            // Unknown/archived tenant_id or mismatched site_id: roll back cleanly with 0 audit entries (MT-94).
            change.tx.rolled_back().await;
            return Err(Refusal::NotFound);
        }
        Err(error) if error.kind() == ErrorKind::Denied => return Err(Refusal::PermissionDenied),
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;

    let full = found.devices.len() >= limit_usize;
    let next_cursor = found.devices.last().filter(|_| full).map(|d| d.device_id.as_str().to_owned());
    let (tenants, sites) = build_tenants_and_sites(found.summary.sites);
    let devices = build_device_summaries(found.devices, found.diffs)?;

    Ok(Some(respond::body(
        StatusCode::OK,
        &DefenderComplianceMatrixResponse {
            evaluated_at_ms: eval_now_ms,
            totals: found.summary.totals,
            tenants,
            sites,
            sites_truncated: found.summary.sites_truncated,
            devices,
            next_cursor,
        },
    )))
}

async fn try_fleet_defender(state: &Shared, signed: Signed, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let query = parse_matrix_query(raw_query, true, state.bounds.compliance_page, state.bounds.compliance_page_max)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let limit_usize = usize::try_from(query.limit).unwrap_or(usize::MAX);
    let sites_cap = state.bounds.compliance_summary_sites_max;

    if signed.session.operator.is_super_admin
        && let Some(response) = super_admin_fleet_compliance(state, &signed, &query).await?
    {
        return Ok(response);
    }

    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let all_tenants = cross_tenant::operator_tenants(&state.db, &operator_id).await.map_err(failed)?;

    if all_tenants.len() > state.bounds.fleet_max_tenants {
        // Re-judge session on a read snapshot first so an ended session gets `401` and a concurrently
        // promoted `super_admin` ignores legacy tenant roles (`MT-66`, `MT-95`, `MT-128`).
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet_compliance(state, &signed, &query).await?
        {
            return Ok(response);
        }
        return Err(Refusal::Conflict);
    }

    if all_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet_compliance(state, &signed, &query).await?
        {
            return Ok(response);
        }
        if query.tenant_id.is_some() || query.site_id.is_some() {
            return Err(Refusal::NotFound);
        }
        return Ok(respond::body(
            StatusCode::OK,
            &DefenderComplianceMatrixResponse {
                evaluated_at_ms: state.wall.now_ms(),
                totals: ComplianceRollupCounts::default(),
                tenants: Vec::new(),
                sites: Vec::new(),
                sites_truncated: false,
                devices: Vec::new(),
                next_cursor: None,
            },
        ));
    }

    // Filter target tenants by explicit `tenant_id` if given; if absent, re-judge session first then `404` (MT-65).
    let target_tenants: Vec<_> = match &query.tenant_id {
        Some(wanted) => all_tenants.into_iter().filter(|t| &t.tenant == wanted).collect(),
        None => all_tenants,
    };
    if target_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet_compliance(state, &signed, &query).await?
        {
            return Ok(response);
        }
        return Err(Refusal::NotFound);
    }

    // Freeze one `eval_now_ms` for consistent DF-65 classification across tenants, while checking session
    // liveness against live `state.wall.now_ms()` on every snapshot (`MT-129`).
    let eval_now_ms = state.wall.now_ms();
    let limits = signed.limits();
    let single_tenant_mode = target_tenants.len() == 1;

    let mut totals = ComplianceRollupCounts::default();
    let mut site_rows: Vec<ComplianceSiteRollupRow> = Vec::new();
    let mut sites_truncated = false;
    let mut merged_devices: Vec<ComplianceDeviceRow> = Vec::new();
    let mut single_tenant_diffs: Vec<ComplianceDiffRow> = Vec::new();
    let mut matched_scope = false;

    for op_tenant in target_tenants {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &op_tenant.tenant).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if session.operator.is_super_admin
                && let Some(response) = super_admin_fleet_compliance(state, &signed, &query).await?
            {
                return Ok(response);
            }
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let live_now_ms = state.wall.now_ms();
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, live_now_ms) {
            return Err(Refusal::Unauthenticated);
        }
        if session.operator.is_super_admin {
            drop(tx);
            if let Some(response) = super_admin_fleet_compliance(state, &signed, &query).await? {
                return Ok(response);
            }
            continue;
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
            continue;
        };
        if !matches!(decide(Action::SeeDevices, role, Facts::none()), Verdict::Allowed { step_up: false }) {
            continue;
        }

        let Some(summary) =
            tx.defender_compliance_summary(eval_now_ms, query.site_id.as_ref(), false).await.map_err(failed)?
        else {
            // `site_id` does not belong to this tenant.
            drop(tx);
            continue;
        };
        matched_scope = true;
        totals.add_assign(summary.totals);
        if summary.sites_truncated {
            sites_truncated = true;
        }
        for site in summary.sites {
            if site_rows.len() < sites_cap {
                site_rows.push(site);
            } else {
                sites_truncated = true;
            }
        }

        let dev_query = ComplianceDevicesQuery {
            now_ms: eval_now_ms,
            site_id: query.site_id.as_ref(),
            status: query.status,
            df56_state: query.df56_state,
            owner: query.owner,
            query: query.q.as_deref(),
            after: query.after.as_ref(),
            limit: query.limit,
        };
        let rows = tx.defender_compliance_devices(&dev_query, false).await.map_err(failed)?;
        if single_tenant_mode {
            let diff_ids: Vec<Id> =
                rows.iter().filter(|d| d.differing_count > 0).map(|d| d.device_id.clone()).collect();
            single_tenant_diffs = tx.defender_compliance_diffs(&diff_ids, false).await.map_err(failed)?;
        }
        drop(tx);
        merged_devices.extend(rows);
    }

    if (query.tenant_id.is_some() || query.site_id.is_some()) && !matched_scope {
        return Err(Refusal::NotFound);
    }

    merged_devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let full = merged_devices.len() >= limit_usize;
    merged_devices.truncate(limit_usize);
    let next_cursor = merged_devices.last().filter(|_| full).map(|d| d.device_id.as_str().to_owned());

    // For multi-tenant results, fetch differing fields ONLY for the surviving page's devices (MT-129).
    let diffs = if single_tenant_mode {
        single_tenant_diffs
    } else {
        let mut by_tenant: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for dev in &merged_devices {
            if dev.differing_count > 0 {
                by_tenant.entry(dev.tenant_id.clone()).or_default().push(dev.device_id.clone());
            }
        }
        let mut collected = Vec::new();
        for (tid, dev_ids) in by_tenant {
            let scope = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)?;
            let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
                let (tx, _) = signed.read_session(state).await?;
                drop(tx);
                continue;
            };
            let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
            let session =
                tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
            if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
                return Err(Refusal::Unauthenticated);
            }
            let Some(tenant) = tx.tenant().await.map_err(failed)? else {
                continue;
            };
            if tenant.archived {
                continue;
            }
            let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
                continue;
            };
            if !matches!(decide(Action::SeeDevices, role, Facts::none()), Verdict::Allowed { step_up: false }) {
                continue;
            }
            let tenant_diffs = tx.defender_compliance_diffs(&dev_ids, false).await.map_err(failed)?;
            drop(tx);
            collected.extend(tenant_diffs);
        }
        collected
    };

    site_rows.sort_by(|a, b| {
        a.tenant_name
            .cmp(&b.tenant_name)
            .then_with(|| a.tenant_id.cmp(&b.tenant_id))
            .then_with(|| a.site_name.cmp(&b.site_name))
            .then_with(|| a.site_id.cmp(&b.site_id))
    });
    let (tenants, sites) = build_tenants_and_sites(site_rows);
    let devices = build_device_summaries(merged_devices, diffs)?;

    Ok(respond::body(
        StatusCode::OK,
        &DefenderComplianceMatrixResponse {
            evaluated_at_ms: eval_now_ms,
            totals,
            tenants,
            sites,
            sites_truncated,
            devices,
            next_cursor,
        },
    ))
}

/// `GET /api/v1/tenants/{tenant_id}/compliance/defender` (`Action::SeeDevices`, `MT-7`, `MT-128`).
pub async fn tenant_defender(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_defender(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_defender(state: &Shared, granted: Granted, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_matrix_query(raw_query, false, state.bounds.compliance_page, state.bounds.compliance_page_max)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let limit_usize = usize::try_from(query.limit).unwrap_or(usize::MAX);

    let mut reading = cleared.tenant_read(state).await?;
    let eval_now_ms = state.wall.now_ms();
    // Active tenants show non-revoked devices; archived tenants show all devices for historical `super_admin` audit (MT-7, MT-128).
    let include_revoked = reading.tenant_archived;

    let summary = reading
        .tx
        .defender_compliance_summary(eval_now_ms, query.site_id.as_ref(), include_revoked)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;

    let dev_query = ComplianceDevicesQuery {
        now_ms: eval_now_ms,
        site_id: query.site_id.as_ref(),
        status: query.status,
        df56_state: query.df56_state,
        owner: query.owner,
        query: query.q.as_deref(),
        after: query.after.as_ref(),
        limit: query.limit,
    };
    let device_rows = reading.tx.defender_compliance_devices(&dev_query, include_revoked).await.map_err(failed)?;
    let diff_ids: Vec<Id> = device_rows.iter().filter(|d| d.differing_count > 0).map(|d| d.device_id.clone()).collect();
    let diff_rows = reading.tx.defender_compliance_diffs(&diff_ids, include_revoked).await.map_err(failed)?;
    drop(reading);

    let full = device_rows.len() >= limit_usize;
    let next_cursor = device_rows.last().filter(|_| full).map(|d| d.device_id.as_str().to_owned());
    let (tenants, sites) = build_tenants_and_sites(summary.sites);
    let devices = build_device_summaries(device_rows, diff_rows)?;

    Ok(respond::body(
        StatusCode::OK,
        &DefenderComplianceMatrixResponse {
            evaluated_at_ms: eval_now_ms,
            totals: summary.totals,
            tenants,
            sites,
            sites_truncated: summary.sites_truncated,
            devices,
            next_cursor,
        },
    ))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/compliance` (`Action::SeeDevices`, `MT-128`).
pub async fn device_defender(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_device_defender(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_device_defender(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    if raw_query.is_some_and(|q| !q.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let device_id = named_device(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let eval_now_ms = state.wall.now_ms();
    let detail =
        reading.tx.device_defender_compliance_detail(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    drop(reading);

    let report_snapshot = match (&detail.report, &detail.report_metrics) {
        (Some(rep), Some(metrics)) => Some(DefenderReportSnapshot {
            policy_sha256: rep.policy_sha256,
            collected_at_ms: metrics.collected_at_ms_signed,
            received_at_ms: rep.received_at_ms,
            time_source: rep.time_source,
            collected_offline: rep.collected_offline,
            settings_total: metrics.settings_total,
            df56_counts: metrics.df56_counts,
            has_blocking_not_enforced: metrics.has_blocking_not_enforced,
            has_observation_only: metrics.has_observation_only,
        }),
        _ => None,
    };

    let cls = classify_defender_device(&DefenderComplianceInput {
        now_ms: eval_now_ms,
        compiled_policy_sha256: detail.compiled_policy_sha256,
        drift_interval_minutes: Some(detail.drift_interval_minutes),
        report: report_snapshot.as_ref(),
    });

    let observation = match &detail.report {
        Some(rep) => decode_stored_observation(&rep.summary_json)?,
        None => None,
    };

    let (df56_counts, owners, differing_count, collected_pre_epoch) = match detail.report_metrics {
        Some(metrics) => {
            (metrics.df56_counts, metrics.owners, metrics.differing_count, metrics.collected_at_ms_signed < 0)
        }
        None => (Df56Counts::default(), Vec::new(), 0, false),
    };

    let mut settings = Vec::with_capacity(detail.settings.len());
    for row in detail.settings {
        settings.push(DeviceComplianceSettingDetail {
            setting: row.setting,
            state: row.state,
            reason: row.reason,
            owner: row.owner,
            desired: decode_stored_json_value(row.desired_json.as_deref())?,
            actual: decode_stored_json_value(row.actual_json.as_deref())?,
            unmet_dependencies: row.unmet_dependencies,
            collected_ms: row.collected_at_ms,
            time_source: row.time_source,
            reported_ms: row.reported_at_ms,
        });
    }

    let (
        report_sequence,
        report_schema_version,
        report_policy_sha256,
        last_obs_received_ms,
        last_obs_collected_ms,
        last_obs_time_source,
    ) = match detail.report {
        Some(rep) => (
            Some(rep.sequence),
            Some(rep.schema_version),
            rep.policy_sha256.map(|h| Sha256Hex(h).to_string()),
            Some(rep.received_at_ms),
            if collected_pre_epoch { None } else { Some(rep.collected_at_ms) },
            Some(rep.time_source),
        ),
        None => (None, None, None, None, None, None),
    };

    Ok(respond::body(
        StatusCode::OK,
        &DeviceDefenderComplianceDetail {
            evaluated_at_ms: eval_now_ms,
            tenant_id: detail.tenant_id,
            tenant_name: detail.tenant_name,
            site_id: detail.site_id,
            site_name: detail.site_name,
            device_id: detail.device_id,
            hostname: detail.hostname,
            ring: detail.ring,
            connected: detail.connected,
            last_seen_ms: detail.last_seen_ms,
            revoked_ms: detail.revoked_ms,
            status: cls.status,
            stale_reason: cls.stale_reason,
            unknown_reason: cls.unknown_reason,
            drift_interval_minutes: cls.drift_interval_minutes,
            stale_after_ms: cls.stale_after_ms,
            compiled_policy_sha256: detail.compiled_policy_sha256.map(|h| Sha256Hex(h).to_string()),
            report_sequence,
            report_schema_version,
            report_policy_sha256,
            policy_sha256_matches: cls.policy_sha256_matches,
            last_observation_received_ms: last_obs_received_ms,
            last_observation_collected_ms: last_obs_collected_ms,
            last_observation_time_source: last_obs_time_source,
            observation,
            df56_counts,
            owners,
            differing_count,
            settings,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_128_matrix_query_parser_enforces_strict_bounds_and_rejects_malformed() {
        let uuid = "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f0";
        let q = parse_matrix_query(
            Some(&format!(
                "tenant_id={uuid}&site_id={uuid}&status=failing&df56_state=managed_elsewhere&owner=group_policy&q=ws-01+lab%20pc&after={uuid}&limit=50"
            )),
            true,
            100,
            200,
        )
        .expect("valid query");
        assert_eq!(q.status, Some(ComplianceStatus::Failing));
        assert_eq!(q.df56_state, Some(ComplianceState::ManagedElsewhere));
        assert_eq!(q.owner, Some(PolicyOwner::GroupPolicy));
        assert_eq!(q.q.as_deref(), Some("ws-01 lab pc"));
        assert_eq!(q.limit, 50);

        // tenant_id forbidden on tenant-scoped route.
        assert_eq!(parse_matrix_query(Some(&format!("tenant_id={uuid}")), false, 100, 200), Err(Refusal::BadRequest));

        for bad in [
            "limit=0",
            "limit=201",
            "limit=+10",
            "limit=010",
            "limit=10&limit=20",
            "status=bogus",
            "df56_state=bogus",
            "owner=bogus",
            "q=",
            "q=%00",
            "q=%ZZ",
            "unknown=1",
            "status=stale&status=failing",
        ] {
            assert_eq!(parse_matrix_query(Some(bad), true, 100, 200), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
