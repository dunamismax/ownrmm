//! Frozen-scope CSV and PDF 1.4 exports for patch compliance, Defender compliance, and inventory
//! (`P3.3c`; `docs/spec/multi-tenancy.md`, `MT-298` to `MT-303`; `docs/spec/patching.md`, `WU-101`
//! to `WU-112`, esp. `WU-109`; `docs/spec/defender-baseline.md`, `DF-39`, `DF-56`, `DF-65`;
//! `docs/spec/inventory.md`, `IN-1` to `IN-14`; `docs/spec/threat-model.md`, `TM-34`, `TM-35`, `TM-36`).
//!
//! Six read-only `GET` routes (never renewing sessions, `Q-45`):
//! - `GET /api/v1/patch-compliance/export` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/patch-compliance/export` (`Action::ExportReports`)
//! - `GET /api/v1/fleet/compliance/defender/export` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/compliance/defender/export` (`Action::ExportReports`)
//! - `GET /api/v1/fleet/inventory/export` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/inventory/export` (`Action::ExportReports`)

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Extension;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use axum::response::Response;
use hyper::body::{Frame, SizeHint};
use ownrmm_db::cross_tenant::SaPatchComplianceScope;
use ownrmm_db::{
    ComplianceDeviceRow, ComplianceDevicesQuery, DefenderExportDiffRow, ErrorKind, InventoryExportDeviceRow,
    SuperAdminView, TenantDefenderExportLoad, TenantInventoryExportLoad, TenantScope,
};
use ownrmm_policy::export_csv::{CsvWriter, ExportSizeExceeded, format_utc_filename_stamp, format_utc_iso_ms};
use ownrmm_policy::export_pdf::PdfBuilder;
use ownrmm_policy::{EvaluatedDevicePatch, LIFECYCLE_TABLE_VERSION, PatchSummaryAccumulator, SummarySiteMeta};
use ownrmm_proto::api::{
    ComplianceRollupCounts, ComplianceStatus, DevicePatchHistoryEntry, DeviceRing, PatchComplianceDeviceRow,
    PatchComplianceSummaryResponse, PatchDeviceState, PatchEvidenceLifecycleState, PatchExceptionRef,
    PatchExceptionSource, PatchLatencyBucket, PatchLatencyBySeverity, PatchLatencyCounts, PatchLatencyTargetsResponse,
    PatchServicingStatus,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::EsuStatus;
use ownrmm_proto::policy::PolicyLevel;
use ownrmm_proto::policy_report::{ComplianceState, PolicyOwner};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::access::Granted;
use crate::authz::{Action, Facts, Verdict, decide as decide_authz};
use crate::listener::{Answer, Connection};
use crate::patch_compliance::{MAX_PATCH_COMPLIANCE_QUERY_BYTES, evaluate_tenant_snapshot};
use crate::respond::{ExportLimitDetail, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};

const SA_VIEW_PATCH_EXPORT: &str = "patch_compliance_export";
const SA_VIEW_DEFENDER_EXPORT: &str = "defender_compliance_export";
const SA_VIEW_INVENTORY_EXPORT: &str = "inventory_export";

/// Test-only `(entered, proceed)` barrier pair for deterministic export synchronization.
#[cfg(test)]
pub(crate) type ExportBarrierPair = (Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>);

/// Test-only deterministic synchronization hook for proving `MT-298` / `WU-109` snapshot isolation
/// and pre-send revocation checks. Each stage uses an `(entered, proceed)` barrier pair so the test
/// deterministically mutates PostgreSQL while the export is paused.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ExportHook {
    /// Fires inside a tenant export's `REPEATABLE READ, READ ONLY` transaction after its first
    /// statement (`Cleared::tenant_read`) and before reading the export snapshot.
    pub(crate) after_snapshot_start: Option<ExportBarrierPair>,
    /// Fires after CPU rendering finishes and `ExportPermit` is dropped, immediately before the
    /// pre-send authorization re-check.
    pub(crate) before_presend_check: Option<ExportBarrierPair>,
}

#[cfg(test)]
async fn fire_hook(state: &Shared, which: fn(&ExportHook) -> Option<ExportBarrierPair>) {
    let pair = state.export_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().and_then(which);
    if let Some((entered, proceed)) = pair {
        entered.wait().await;
        proceed.wait().await;
    }
}

/// Bounded server-wide and per-operator concurrency gate for frozen-scope exports (`MT-299` item 3).
pub(crate) struct ExportGate {
    global: Arc<Semaphore>,
    per_operator: Arc<Mutex<BTreeMap<Id, usize>>>,
    max_per_operator: usize,
    wait: Duration,
}

struct OperatorSlotGuard {
    per_operator: Arc<Mutex<BTreeMap<Id, usize>>>,
    operator_id: Id,
}

impl Drop for OperatorSlotGuard {
    fn drop(&mut self) {
        let mut guard = self.per_operator.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = guard.get_mut(&self.operator_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.operator_id);
            }
        }
    }
}

/// Held export concurrency permit (`Send + 'static` so it moves cleanly into `spawn_blocking`).
pub(crate) struct ExportPermit {
    _global: OwnedSemaphorePermit,
    _operator: OperatorSlotGuard,
}

impl ExportGate {
    pub(crate) fn new(max_global: usize, max_per_operator: usize, wait: Duration) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(max_global.max(1))),
            per_operator: Arc::new(Mutex::new(BTreeMap::new())),
            max_per_operator: max_per_operator.max(1),
            wait,
        })
    }

    pub(crate) async fn acquire(&self, operator_id: &Id) -> Result<ExportPermit, Refusal> {
        {
            let mut guard = self.per_operator.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.entry(operator_id.clone()).or_insert(0);
            if *entry >= self.max_per_operator {
                return Err(Refusal::RateLimited { retry_after_s: 1 });
            }
            *entry += 1;
        }
        let op_guard = OperatorSlotGuard { per_operator: self.per_operator.clone(), operator_id: operator_id.clone() };
        let global = tokio::time::timeout(self.wait, self.global.clone().acquire_owned())
            .await
            .map_err(|_| Refusal::Unavailable)?
            .map_err(|_| Refusal::Unavailable)?;
        Ok(ExportPermit { _global: global, _operator: op_guard })
    }
}

// ---------------------------------------------------------------------------------------------------------
// Format & Query Parsing (`MT-298` item 2)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Csv,
    Pdf,
}

impl ExportFormat {
    fn parse(raw: &str) -> Result<Self, Refusal> {
        match raw {
            "csv" => Ok(Self::Csv),
            "pdf" => Ok(Self::Pdf),
            _ => Err(Refusal::BadRequest),
        }
    }

    const fn is_pdf(self) -> bool {
        matches!(self, Self::Pdf)
    }

    const fn ext(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Pdf => "pdf",
        }
    }

    const fn content_type(self) -> &'static str {
        match self {
            Self::Csv => "text/csv; charset=utf-8",
            Self::Pdf => "application/pdf",
        }
    }

    fn max_rows(self, state: &Shared) -> usize {
        match self {
            Self::Csv => state.bounds.export_csv_max_rows,
            Self::Pdf => state.bounds.export_pdf_max_rows,
        }
    }
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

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

fn parse_ring_query(raw: &str) -> Result<DeviceRing, Refusal> {
    match raw {
        "canary" => Ok(DeviceRing::Canary),
        "standard" => Ok(DeviceRing::Standard),
        "critical" => Ok(DeviceRing::Critical),
        _ => Err(Refusal::BadRequest),
    }
}

fn hostname_matches(hostname: Option<&str>, q_lower: Option<&str>) -> bool {
    let Some(needle) = q_lower else { return true };
    hostname.is_some_and(|h| h.to_lowercase().contains(needle))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PatchExportQuery {
    format: ExportFormat,
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    ring: Option<DeviceRing>,
    state: Option<PatchDeviceState>,
    servicing: Option<PatchServicingStatus>,
    q: Option<String>,
}

fn parse_patch_export_query(raw: Option<&str>, allow_tenant_id: bool) -> Result<PatchExportQuery, Refusal> {
    let query = raw.filter(|q| !q.is_empty()).ok_or(Refusal::BadRequest)?;
    let mut format: Option<ExportFormat> = None;
    let mut tenant_id = None;
    let mut site_id = None;
    let mut ring = None;
    let mut state = None;
    let mut servicing = None;
    let mut q = None;

    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "format" => {
                if format.is_some() {
                    return Err(Refusal::BadRequest);
                }
                format = Some(ExportFormat::parse(value)?);
            }
            "tenant_id" if allow_tenant_id => {
                if tenant_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "site_id" => {
                if site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "ring" => {
                if ring.is_some() {
                    return Err(Refusal::BadRequest);
                }
                ring = Some(parse_ring_query(value)?);
            }
            "state" => {
                if state.is_some() {
                    return Err(Refusal::BadRequest);
                }
                state = Some(PatchDeviceState::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "servicing" => {
                if servicing.is_some() {
                    return Err(Refusal::BadRequest);
                }
                servicing = Some(PatchServicingStatus::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "q" => {
                if q.is_some() {
                    return Err(Refusal::BadRequest);
                }
                q = Some(decode_text_filter(value, MAX_PATCH_COMPLIANCE_QUERY_BYTES)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }

    let format = format.ok_or(Refusal::BadRequest)?;
    Ok(PatchExportQuery { format, tenant_id, site_id, ring, state, servicing, q })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefenderExportQuery {
    format: ExportFormat,
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    status: Option<ComplianceStatus>,
    df56_state: Option<ComplianceState>,
    owner: Option<PolicyOwner>,
    q: Option<String>,
}

fn parse_defender_export_query(raw: Option<&str>, allow_tenant_id: bool) -> Result<DefenderExportQuery, Refusal> {
    let query = raw.filter(|q| !q.is_empty()).ok_or(Refusal::BadRequest)?;
    let mut format: Option<ExportFormat> = None;
    let mut tenant_id = None;
    let mut site_id = None;
    let mut status = None;
    let mut df56_state = None;
    let mut owner = None;
    let mut q = None;

    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "format" => {
                if format.is_some() {
                    return Err(Refusal::BadRequest);
                }
                format = Some(ExportFormat::parse(value)?);
            }
            "tenant_id" if allow_tenant_id => {
                if tenant_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "site_id" => {
                if site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "status" => {
                if status.is_some() {
                    return Err(Refusal::BadRequest);
                }
                status = Some(ComplianceStatus::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "df56_state" => {
                if df56_state.is_some() {
                    return Err(Refusal::BadRequest);
                }
                df56_state = Some(ComplianceState::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "owner" => {
                if owner.is_some() {
                    return Err(Refusal::BadRequest);
                }
                owner = Some(PolicyOwner::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "q" => {
                if q.is_some() {
                    return Err(Refusal::BadRequest);
                }
                q = Some(decode_text_filter(value, MAX_PATCH_COMPLIANCE_QUERY_BYTES)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }

    let format = format.ok_or(Refusal::BadRequest)?;
    Ok(DefenderExportQuery { format, tenant_id, site_id, status, df56_state, owner, q })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InventoryExportQuery {
    format: ExportFormat,
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    ring: Option<DeviceRing>,
    q: Option<String>,
}

fn parse_inventory_export_query(raw: Option<&str>, allow_tenant_id: bool) -> Result<InventoryExportQuery, Refusal> {
    let query = raw.filter(|q| !q.is_empty()).ok_or(Refusal::BadRequest)?;
    let mut format: Option<ExportFormat> = None;
    let mut tenant_id = None;
    let mut site_id = None;
    let mut ring = None;
    let mut q = None;

    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "format" => {
                if format.is_some() {
                    return Err(Refusal::BadRequest);
                }
                format = Some(ExportFormat::parse(value)?);
            }
            "tenant_id" if allow_tenant_id => {
                if tenant_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "site_id" => {
                if site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "ring" => {
                if ring.is_some() {
                    return Err(Refusal::BadRequest);
                }
                ring = Some(parse_ring_query(value)?);
            }
            "q" => {
                if q.is_some() {
                    return Err(Refusal::BadRequest);
                }
                q = Some(decode_text_filter(value, MAX_PATCH_COMPLIANCE_QUERY_BYTES)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }

    let format = format.ok_or(Refusal::BadRequest)?;
    Ok(InventoryExportQuery { format, tenant_id, site_id, ring, q })
}

// ---------------------------------------------------------------------------------------------------------
// Fleet Scope Resolution & Pre-Send Re-Verification (`MT-298` items 4–5, `MT-94`, `MT-303`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum FleetPath {
    SuperAdmin,
    Operator { included_tenants: Vec<Id> },
}

struct ResolvedFleetScope {
    as_super_admin: bool,
    eval_now_ms: u64,
    global_policy_version: u64,
    builtin_policy_version: u64,
    tenant_ids: Vec<Id>,
}

/// Resolves active tenant IDs and policy versions read-only (`0` audit writes, `MT-94`, `MT-298` item 4).
async fn resolve_fleet_scope(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<ResolvedFleetScope, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator_id = signed.session.operator.id.clone();

    let (mut ptx, session) = signed.read_session(state).await?;
    let (global_policy_version, builtin_policy_version) =
        ptx.global_and_builtin_policy_versions().await.map_err(failed)?;
    let eval_now_ms = state.wall.now_ms();

    if session.operator.is_super_admin {
        let scope_res =
            ptx.sa_active_tenant_scope_read(&operator_id, tenant_id, site_id, state.bounds.export_max_tenants).await;
        drop(ptx);
        return match scope_res {
            Ok(SaPatchComplianceScope::Ready(tenant_ids)) => Ok(ResolvedFleetScope {
                as_super_admin: true,
                eval_now_ms,
                global_policy_version,
                builtin_policy_version,
                tenant_ids,
            }),
            Ok(SaPatchComplianceScope::NotFound) => Err(Refusal::NotFound),
            Ok(SaPatchComplianceScope::TooManyTenants) => Err(Refusal::Conflict),
            Err(error) if error.kind() == ErrorKind::Denied => Err(Refusal::PermissionDenied),
            Err(error) => Err(failed(error)),
        };
    }

    let all_tenants = ptx.operator_tenants(&operator_id).await.map_err(failed)?;
    drop(ptx);

    if all_tenants.len() > state.bounds.fleet_max_tenants {
        return Err(Refusal::Conflict);
    }

    let target_ids: Vec<Id> = match tenant_id {
        Some(wanted) => all_tenants.into_iter().filter(|t| &t.tenant == wanted).map(|t| t.tenant).collect(),
        None => all_tenants.into_iter().map(|t| t.tenant).collect(),
    };

    if target_ids.is_empty() && (tenant_id.is_some() || site_id.is_some()) {
        return Err(Refusal::NotFound);
    }

    Ok(ResolvedFleetScope {
        as_super_admin: false,
        eval_now_ms,
        global_policy_version,
        builtin_policy_version,
        tenant_ids: target_ids,
    })
}

/// Re-judges live session when `TenantScope::for_operator` returns `None`/read-only or before empty-match
/// `404` (`MT-298` item 4, `M1`).
async fn recheck_session_during_fleet(state: &Shared, signed: &Signed, as_super_admin: bool) -> Result<(), Refusal> {
    let (tx, session) = signed.read_session(state).await?;
    drop(tx);
    if as_super_admin && !session.operator.is_super_admin {
        return Err(Refusal::PermissionDenied);
    }
    Ok(())
}

/// Pre-send authorization re-check and atomic `super_admin.view` commit for fleet exports (`MT-298` item 5,
/// `MT-94`, `WU-109`). Must run strictly AFTER releasing `ExportPermit` and BEFORE returning bytes.
async fn presend_verify_fleet(
    state: &Shared,
    signed: &Signed,
    path: &FleetPath,
    view_name: &'static str,
    explicit_scope_filter: bool,
) -> Result<(), Refusal> {
    #[cfg(test)]
    fire_hook(state, |h| h.before_presend_check.clone()).await;

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    match path {
        FleetPath::SuperAdmin => {
            let mut change = signed.change(state).await?;
            if !change.session().operator.is_super_admin {
                change.tx.rolled_back().await;
                return Err(Refusal::PermissionDenied);
            }
            let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
            let now_ms = change.now_ms;
            if let Err(err) = change.tx.record_super_admin_view(&view, view_name, now_ms).await {
                change.tx.rolled_back().await;
                return Err(failed(err));
            }
            change.commit(state).await?;
            Ok(())
        }
        FleetPath::Operator { included_tenants } => {
            let (mut ptx, session) = signed.read_session(state).await?;
            if session.operator.is_super_admin {
                drop(ptx);
                return Ok(());
            }
            let current = ptx.operator_tenants(&signed.session.operator.id).await.map_err(failed)?;
            drop(ptx);
            let active_allowed: BTreeSet<Id> = current
                .into_iter()
                .filter(|t| {
                    matches!(
                        decide_authz(Action::ExportReports, t.role, Facts::none()),
                        Verdict::Allowed { step_up: false }
                    )
                })
                .map(|t| t.tenant)
                .collect();
            for tid in included_tenants {
                if !active_allowed.contains(tid) {
                    return Err(if explicit_scope_filter { Refusal::NotFound } else { Refusal::PermissionDenied });
                }
            }
            Ok(())
        }
    }
}

/// Pre-send authorization re-check for tenant exports (`MT-298` item 5, `WU-109`).
async fn presend_verify_tenant(state: &Shared, cleared: &crate::access::Cleared) -> Result<(), Refusal> {
    #[cfg(test)]
    fire_hook(state, |h| h.before_presend_check.clone()).await;

    let reading = cleared.tenant_read(state).await?;
    drop(reading);
    Ok(())
}

/// Chunk size for streamed export responses (`TM-57`, `MT-299`, `Q-300`): 64 KiB, matching `releases.rs`.
const EXPORT_CHUNK_BYTES: usize = 64 * 1024;

/// Streamed response body for CSV/PDF exports (`TM-57`, `MT-299`, `Q-300`).
///
/// Yields 64 KiB chunks while advancing [`Answer::moves`] and retains [`ExportPermit`] until write
/// completion or connection abort/drop so a slow-reading client cannot bypass `export_concurrency` /
/// `export_per_operator` or hold unbounded export buffers indefinitely.
struct ExportBody {
    bytes: Bytes,
    pos: usize,
    answer: Answer,
    _permit: ExportPermit,
}

impl HttpBody for ExportBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.pos >= self.bytes.len() {
            return Poll::Ready(None);
        }
        let end = self.pos.saturating_add(EXPORT_CHUNK_BYTES).min(self.bytes.len());
        let chunk = self.bytes.slice(self.pos..end);
        self.pos = end;
        self.answer.moves();
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(u64::try_from(self.bytes.len().saturating_sub(self.pos)).unwrap_or(u64::MAX))
    }
}

/// Builds the binary download HTTP response with strict `Content-Type`, exact `Content-Length`, fixed-ASCII
/// `Content-Disposition` (`MT-298` item 6), explicit export response-write deadlines (`TM-57`, `Q-300`), and
/// [`ExportPermit`] retained until write completion or abort. Global middleware applies `nosniff`, `no-store`,
/// and CSP.
fn file_response(
    state: &Shared,
    connection: &Connection,
    family_slug: &str,
    format: ExportFormat,
    eval_now_ms: u64,
    bytes: Vec<u8>,
    permit: ExportPermit,
) -> Result<Response, Refusal> {
    let stamp = format_utc_filename_stamp(eval_now_ms);
    let filename = format!("ownrmm-{family_slug}-{stamp}.{}", format.ext());
    let disp = format!("attachment; filename=\"{filename}\"");
    let len = bytes.len();
    let answer = connection.answer_within(state.bounds.export_time, state.bounds.export_idle);
    let body = ExportBody { bytes: Bytes::from(bytes), pos: 0, answer, _permit: permit };
    let mut response = Response::new(Body::new(body));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(format.content_type()));
    response.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from(len));
    response.headers_mut().insert(CONTENT_DISPOSITION, HeaderValue::from_str(&disp).map_err(|_| Refusal::Internal)?);
    Ok(response)
}

// ---------------------------------------------------------------------------------------------------------
// Formatting Helpers
// ---------------------------------------------------------------------------------------------------------

fn opt_utc(ms: Option<u64>) -> String {
    ms.map(format_utc_iso_ms).unwrap_or_default()
}

fn opt_u64(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_default()
}

fn opt_u32(v: Option<u32>) -> String {
    v.map(|n| n.to_string()).unwrap_or_default()
}

fn opt_bool(v: Option<bool>) -> String {
    match v {
        Some(true) => "true".to_owned(),
        Some(false) => "false".to_owned(),
        None => String::new(),
    }
}

fn ring_label(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

fn share_pct_str(counts: &PatchLatencyCounts) -> String {
    match counts.share_basis_points {
        Some(bps) => format!("{}.{:02}%", bps / 100, bps % 100),
        None => "no_data".to_owned(),
    }
}

fn target_str(days: Option<u16>) -> String {
    days.map_or_else(|| "none".to_owned(), |d| format!("{d}d"))
}

fn format_targets_kv(t: &PatchLatencyTargetsResponse) -> String {
    format!(
        "critical={}, important={}, moderate={}, low={}, not_rated={}",
        target_str(t.critical_days),
        target_str(t.important_days),
        target_str(t.moderate_days),
        target_str(t.low_days),
        target_str(t.not_rated_days),
    )
}

fn format_patch_servicing_label(row: &PatchComplianceDeviceRow) -> String {
    let base = row.servicing.status.as_str();
    match (
        row.servicing.status,
        row.servicing.esu_year.or(row.servicing.esu_observed_year),
        row.servicing.consumer_esu_caveat,
    ) {
        (PatchServicingStatus::EsuCovered, Some(y), _) => format!("esu_covered(year_{y})"),
        (PatchServicingStatus::OutOfServicing, _, true) => match row.servicing.esu_observed_status {
            Some(EsuStatus::Unknown) | None => "out_of_servicing(esu_unknown; commercial_esu_only_caveat)".to_owned(),
            Some(EsuStatus::Absent) => "out_of_servicing(esu_absent; commercial_esu_only_caveat)".to_owned(),
            Some(EsuStatus::Expired) => "out_of_servicing(esu_expired; commercial_esu_only_caveat)".to_owned(),
            Some(EsuStatus::Activated) => {
                "out_of_servicing(esu_not_covering_current_year; commercial_esu_only_caveat)".to_owned()
            }
            Some(EsuStatus::NotApplicable) => "out_of_servicing(commercial_esu_only_caveat)".to_owned(),
        },
        _ => base.to_owned(),
    }
}

fn format_patch_filters(q: &PatchExportQuery, filtered_site_name: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(tid) = &q.tenant_id {
        parts.push(format!("tenant_id={}", tid.as_str()));
    }
    if let Some(sid) = &q.site_id {
        if let Some(name) = filtered_site_name {
            parts.push(format!("site={} ({name})", sid.as_str()));
        } else {
            parts.push(format!("site_id={}", sid.as_str()));
        }
    }
    if let Some(ring) = q.ring {
        parts.push(format!("ring={}", ring_label(ring)));
    }
    if let Some(st) = q.state {
        parts.push(format!("state={}", st.as_str()));
    }
    if let Some(sv) = q.servicing {
        parts.push(format!("servicing={}", sv.as_str()));
    }
    if let Some(needle) = &q.q {
        parts.push(format!("q={needle}"));
    }
    if parts.is_empty() { "none".to_owned() } else { parts.join("; ") }
}

fn format_defender_filters(q: &DefenderExportQuery, filtered_site_name: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(tid) = &q.tenant_id {
        parts.push(format!("tenant_id={}", tid.as_str()));
    }
    if let Some(sid) = &q.site_id {
        if let Some(name) = filtered_site_name {
            parts.push(format!("site={} ({name})", sid.as_str()));
        } else {
            parts.push(format!("site_id={}", sid.as_str()));
        }
    }
    if let Some(st) = q.status {
        parts.push(format!("status={}", st.as_str()));
    }
    if let Some(df) = q.df56_state {
        parts.push(format!("df56_state={}", df.as_str()));
    }
    if let Some(owner) = q.owner {
        parts.push(format!("owner={}", owner.as_str()));
    }
    if let Some(needle) = &q.q {
        parts.push(format!("q={needle}"));
    }
    if parts.is_empty() { "none".to_owned() } else { parts.join("; ") }
}

fn format_inventory_filters(q: &InventoryExportQuery, filtered_site_name: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(tid) = &q.tenant_id {
        parts.push(format!("tenant_id={}", tid.as_str()));
    }
    if let Some(sid) = &q.site_id {
        if let Some(name) = filtered_site_name {
            parts.push(format!("site={} ({name})", sid.as_str()));
        } else {
            parts.push(format!("site_id={}", sid.as_str()));
        }
    }
    if let Some(ring) = q.ring {
        parts.push(format!("ring={}", ring_label(ring)));
    }
    if let Some(needle) = &q.q {
        parts.push(format!("q={needle}"));
    }
    if parts.is_empty() { "none".to_owned() } else { parts.join("; ") }
}

fn patch_exception_source_str(source: PatchExceptionSource) -> &'static str {
    match source {
        PatchExceptionSource::Exception => "exception",
        PatchExceptionSource::Hold => "hold",
        PatchExceptionSource::Decline => "decline",
    }
}

fn latency_bucket_str(bucket: PatchLatencyBucket) -> &'static str {
    match bucket {
        PatchLatencyBucket::Met => "met",
        PatchLatencyBucket::Missed => "missed",
        PatchLatencyBucket::NotDue => "not_due",
        PatchLatencyBucket::Outside => "outside",
    }
}

fn enum_serde_str<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(ToOwned::to_owned)).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------------------
// 1. Patch Compliance Export (`MT-298`, `MT-299`, `MT-300` item 2, `WU-101`–`WU-109`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PatchTenantExportMeta {
    tenant_id: Id,
    tenant_name: String,
    tenant_archived: bool,
    policy_revision: u64,
    targets: PatchLatencyTargetsResponse,
    total_devices: u64,
    current: u64,
    behind: u64,
    out_of_servicing: u64,
}

#[derive(Debug, Clone)]
struct PatchDeviceExportItem {
    row: PatchComplianceDeviceRow,
    policy_revision: u64,
    os_name: Option<String>,
    os_build: Option<String>,
    os_display_version: Option<String>,
    os_edition: Option<String>,
    latency: PatchLatencyBySeverity,
    max_verified_latency_days: Option<u32>,
    exception_count: usize,
}

#[derive(Debug, Clone)]
struct PatchUpdateExportItem {
    tenant_id: Id,
    tenant_name: String,
    policy_revision: u64,
    site_id: Id,
    site_name: String,
    device_id: Id,
    hostname: Option<String>,
    ring: DeviceRing,
    entry: DevicePatchHistoryEntry,
}

#[derive(Debug, Clone)]
struct PatchExceptionExportItem {
    tenant_id: Id,
    tenant_name: String,
    policy_revision: u64,
    device_id: Option<Id>,
    hostname: Option<String>,
    exception: PatchExceptionRef,
}

struct PatchExportModel {
    eval_now_ms: u64,
    scope_label: String,
    filters_label: String,
    global_policy_version: u64,
    single_tenant_policy_revision: Option<u64>,
    single_tenant_targets: Option<PatchLatencyTargetsResponse>,
    summary: PatchComplianceSummaryResponse,
    consumer_esu_caveat_devices: u64,
    tenants: Vec<PatchTenantExportMeta>,
    devices: Vec<PatchDeviceExportItem>,
    updates: Vec<PatchUpdateExportItem>,
    exceptions: Vec<PatchExceptionExportItem>,
}

const PATCH_CSV_HEADERS: [&str; 50] = [
    "record_type",
    "exported_at_utc",
    "evaluated_at_ms",
    "scope",
    "filters",
    "lifecycle_table_version",
    "global_policy_version",
    "tenant_id",
    "tenant_name",
    "policy_revision",
    "site_id",
    "site_name",
    "device_id",
    "hostname",
    "ring",
    "connected",
    "last_seen_utc",
    "revoked_utc",
    "agent_removed_utc",
    "state",
    "servicing_status",
    "servicing_label",
    "esu_licensed_year",
    "consumer_esu_caveat",
    "os_name",
    "os_build",
    "os_display_version",
    "os_edition",
    "last_complete_scan_utc",
    "latest_attempt_result",
    "latest_attempt_reason",
    "source_kind",
    "update_manager",
    "next_window_utc",
    "missed_window",
    "missing_count",
    "missing_past_target_count",
    "target_days",
    "latency_met",
    "latency_missed",
    "latency_not_due",
    "latency_outside",
    "latency_share_pct",
    "missed_with_exception",
    "detail_id",
    "detail_key",
    "detail_title",
    "detail_classification",
    "detail_severity",
    "detail_meta",
];

fn render_patch_csv(model: &PatchExportModel, max_bytes: usize) -> Result<Vec<u8>, ExportSizeExceeded> {
    let mut csv = CsvWriter::new(&PATCH_CSV_HEADERS, max_bytes)?;
    let exported_utc = format_utc_iso_ms(model.eval_now_ms);
    let eval_ms_str = model.eval_now_ms.to_string();
    let gpv_str = model.global_policy_version.to_string();

    let single_tid = model.tenants.first().filter(|_| model.single_tenant_policy_revision.is_some());
    let summary_meta = format!(
        "total_devices={}; current={}; waiting={}; restart_pending={}; behind={}; unverified={}; stale={}; never_scanned={}; out_of_servicing={}; serviced={}; esu_covered={}; unknown_servicing={}; consumer_esu_caveat_devices={}; latency_critical={}; latency_important={}; latency_moderate={}; latency_low={}; latency_not_rated={}{}",
        model.summary.totals.total_devices,
        model.summary.totals.current,
        model.summary.totals.waiting,
        model.summary.totals.restart_pending,
        model.summary.totals.behind,
        model.summary.totals.unverified,
        model.summary.totals.stale,
        model.summary.totals.never_scanned,
        model.summary.totals.out_of_servicing,
        model.summary.servicing.serviced,
        model.summary.servicing.esu_covered,
        model.summary.servicing.unknown_servicing,
        model.consumer_esu_caveat_devices,
        share_pct_str(&model.summary.latency.critical),
        share_pct_str(&model.summary.latency.important),
        share_pct_str(&model.summary.latency.moderate),
        share_pct_str(&model.summary.latency.low),
        share_pct_str(&model.summary.latency.not_rated),
        model
            .single_tenant_targets
            .as_ref()
            .map_or_else(String::new, |t| format!("; targets=({})", format_targets_kv(t))),
    );

    // 1. Summary row
    let mut row = vec![String::new(); 50];
    row[0] = "summary".to_owned();
    row[1] = exported_utc.clone();
    row[2] = eval_ms_str.clone();
    row[3] = model.scope_label.clone();
    row[4] = model.filters_label.clone();
    row[5] = LIFECYCLE_TABLE_VERSION.to_owned();
    row[6] = gpv_str.clone();
    if let Some(t) = single_tid {
        row[7] = t.tenant_id.as_str().to_owned();
        row[8] = t.tenant_name.clone();
        row[9] = t.policy_revision.to_string();
    }
    row[38] = model.summary.latency.overall.met.to_string();
    row[39] = model.summary.latency.overall.missed.to_string();
    row[40] = model.summary.latency.overall.not_due.to_string();
    row[41] = model.summary.latency.overall.outside.to_string();
    row[42] = share_pct_str(&model.summary.latency.overall);
    row[43] = model.summary.latency.overall.missed_with_exception.to_string();
    row[49] = summary_meta;
    csv.write_row(&row)?;

    // 2. Tenant policy rows
    for t in &model.tenants {
        let mut r = vec![String::new(); 50];
        r[0] = "tenant_policy".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = LIFECYCLE_TABLE_VERSION.to_owned();
        r[6] = gpv_str.clone();
        r[7] = t.tenant_id.as_str().to_owned();
        r[8] = t.tenant_name.clone();
        r[9] = t.policy_revision.to_string();
        r[49] = format!(
            "archived={}; total_devices={}; current={}; behind={}; out_of_servicing={}; targets=({})",
            t.tenant_archived,
            t.total_devices,
            t.current,
            t.behind,
            t.out_of_servicing,
            format_targets_kv(&t.targets),
        );
        csv.write_row(&r)?;
    }

    // 3. Device rows
    for item in &model.devices {
        let d = &item.row;
        let mut r = vec![String::new(); 50];
        r[0] = "device".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = LIFECYCLE_TABLE_VERSION.to_owned();
        r[6] = gpv_str.clone();
        r[7] = d.tenant_id.as_str().to_owned();
        r[8] = d.tenant_name.clone();
        r[9] = item.policy_revision.to_string();
        r[10] = d.site_id.as_str().to_owned();
        r[11] = d.site_name.clone();
        r[12] = d.device_id.as_str().to_owned();
        r[13] = d.hostname.clone().unwrap_or_default();
        r[14] = ring_label(d.ring).to_owned();
        r[15] = d.connected.to_string();
        r[16] = opt_utc(d.last_seen_ms);
        r[17] = opt_utc(d.revoked_ms);
        r[18] = opt_utc(d.agent_removed_ms);
        r[19] = d.state.as_str().to_owned();
        r[20] = d.servicing.status.as_str().to_owned();
        r[21] = format_patch_servicing_label(d);
        r[22] = d.servicing.esu_year.or(d.servicing.esu_observed_year).map(|y| y.to_string()).unwrap_or_default();
        r[23] = d.servicing.consumer_esu_caveat.to_string();
        r[24] = item.os_name.clone().unwrap_or_default();
        r[25] = item.os_build.clone().or_else(|| d.servicing.build.clone()).unwrap_or_default();
        r[26] = item.os_display_version.clone().or_else(|| d.servicing.version.clone()).unwrap_or_default();
        r[27] = item.os_edition.clone().or_else(|| d.servicing.edition_group.clone()).unwrap_or_default();
        r[28] = opt_utc(d.last_complete_scan_observed_ms);
        if let Some(att) = &d.latest_attempt {
            r[29] = enum_serde_str(&att.result);
            r[30] = att.hresult.map(|h| format!("0x{h:08X}")).unwrap_or_default();
        }
        r[31] = d.source.as_ref().map(enum_serde_str).unwrap_or_default();
        r[32] = d.manager.as_ref().map(enum_serde_str).unwrap_or_default();
        r[33] = opt_utc(d.next_window.as_ref().map(|w| w.start_ms));
        r[34] = d.missed_window.is_some().to_string();
        r[35] = d.missing_count.to_string();
        r[36] = d.missing_past_target_count.to_string();
        r[38] = item.latency.overall.met.to_string();
        r[39] = item.latency.overall.missed.to_string();
        r[40] = item.latency.overall.not_due.to_string();
        r[41] = item.latency.overall.outside.to_string();
        r[42] = share_pct_str(&item.latency.overall);
        r[43] = item.latency.overall.missed_with_exception.to_string();
        r[49] = format!(
            "critical={}; important={}; moderate={}; low={}; not_rated={}; max_verified_latency_days={}; exceptions={}",
            share_pct_str(&item.latency.critical),
            share_pct_str(&item.latency.important),
            share_pct_str(&item.latency.moderate),
            share_pct_str(&item.latency.low),
            share_pct_str(&item.latency.not_rated),
            item.max_verified_latency_days.map_or_else(|| "none".to_owned(), |n| n.to_string()),
            item.exception_count,
        );
        csv.write_row(&r)?;
    }

    // 4. Per-device rolling-year update latency rows
    for u in &model.updates {
        let e = &u.entry;
        let mut r = vec![String::new(); 50];
        r[0] = "update_latency".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = LIFECYCLE_TABLE_VERSION.to_owned();
        r[6] = gpv_str.clone();
        r[7] = u.tenant_id.as_str().to_owned();
        r[8] = u.tenant_name.clone();
        r[9] = u.policy_revision.to_string();
        r[10] = u.site_id.as_str().to_owned();
        r[11] = u.site_name.clone();
        r[12] = u.device_id.as_str().to_owned();
        r[13] = u.hostname.clone().unwrap_or_default();
        r[14] = ring_label(u.ring).to_owned();
        r[19] = enum_serde_str(&e.state);
        r[37] = e.target_days.map(|d| d.to_string()).unwrap_or_default();
        r[44] = e.update_id.as_str().to_owned();
        r[45] = e.kb_numbers.iter().map(|n| format!("KB{n}")).collect::<Vec<_>>().join(";");
        r[46] = e.title.clone();
        r[47] = enum_serde_str(&e.classification);
        r[48] = e.severity.as_ref().map(enum_serde_str).unwrap_or_else(|| "not_rated".to_owned());
        let has_exception = !e.exceptions.is_empty();
        r[49] = format!(
            "bucket={}; latency_days={}; outside_reason={}; release_utc={}; release_kind={}; verified_utc={}; verified_time_source={}; has_exception={has_exception}",
            latency_bucket_str(e.latency_bucket),
            e.latency_days.map_or_else(|| "none".to_owned(), |d| d.to_string()),
            e.outside_reason.as_ref().map(enum_serde_str).unwrap_or_else(|| "none".to_owned()),
            e.release_evidence_ms.map_or_else(|| "none".to_owned(), format_utc_iso_ms),
            e.release_evidence_kind.as_ref().map(enum_serde_str).unwrap_or_else(|| "none".to_owned()),
            e.verified_at_ms.map_or_else(|| "none".to_owned(), format_utc_iso_ms),
            e.verified_time_source.as_ref().map(enum_serde_str).unwrap_or_else(|| "none".to_owned()),
        );
        csv.write_row(&r)?;
    }

    // 5. Deduplicated exception / hold / decline rows
    for ex_item in &model.exceptions {
        let ex = &ex_item.exception;
        let mut r = vec![String::new(); 50];
        r[0] = "exception".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = LIFECYCLE_TABLE_VERSION.to_owned();
        r[6] = gpv_str.clone();
        r[7] = ex_item.tenant_id.as_str().to_owned();
        r[8] = ex_item.tenant_name.clone();
        r[9] = ex_item.policy_revision.to_string();
        if let Some(did) = &ex_item.device_id {
            r[12] = did.as_str().to_owned();
        }
        if let Some(host) = &ex_item.hostname {
            r[13] = host.clone();
        }
        r[44] = ex.id.as_str().to_owned();
        r[45] = ex.key.clone();
        r[46] = ex.reason.clone();
        r[47] = patch_exception_source_str(ex.source).to_owned();
        r[48] = ex.level.as_str().to_owned();
        r[49] = format!(
            "actor_name={}; actor_id={}; recorded_utc={}; active={}; ended_utc={}; closes_missing={}; target_id={}",
            ex.actor_display_name.as_deref().unwrap_or("unknown"),
            ex.actor_id.as_str(),
            format_utc_iso_ms(ex.recorded_ms),
            ex.active,
            ex.ended_ms.map_or_else(|| "none".to_owned(), format_utc_iso_ms),
            ex.closes_missing,
            ex.target_id.as_deref().unwrap_or("all"),
        );
        csv.write_row(&r)?;
    }

    Ok(csv.finish())
}

fn render_patch_pdf(model: &PatchExportModel, max_bytes: usize) -> Result<Vec<u8>, ExportSizeExceeded> {
    let mut pdf = PdfBuilder::new("OwnRMM Patch Compliance Report", model.eval_now_ms, max_bytes)?;
    pdf.add_section("SECTION: SUMMARY")?;
    pdf.add_kv(
        "Snapshot UTC",
        &format!("{} (evaluated_at_ms={})", format_utc_iso_ms(model.eval_now_ms), model.eval_now_ms),
    )?;
    pdf.add_kv("Scope", &model.scope_label)?;
    pdf.add_kv("Filters", &model.filters_label)?;
    let policy_line = match model.single_tenant_policy_revision {
        Some(rev) => format!(
            "policy_revision={rev}, global_policy_version={}, lifecycle_table_version={LIFECYCLE_TABLE_VERSION}",
            model.global_policy_version
        ),
        None => format!(
            "global_policy_version={}, lifecycle_table_version={LIFECYCLE_TABLE_VERSION} (per-tenant policy_revision below)",
            model.global_policy_version
        ),
    };
    pdf.add_kv("Policy in Force", &policy_line)?;
    if let Some(targets) = &model.single_tenant_targets {
        pdf.add_kv("Latency Targets", &format_targets_kv(targets))?;
    }
    let t = &model.summary.totals;
    pdf.add_kv(
        "Device States (WU-104)",
        &format!(
            "total={} | current={} | waiting={} | restart_pending={} | behind={} | unverified={} | stale={} | never_scanned={} | out_of_servicing={}",
            t.total_devices, t.current, t.waiting, t.restart_pending, t.behind, t.unverified, t.stale, t.never_scanned, t.out_of_servicing
        ),
    )?;
    let s = &model.summary.servicing;
    pdf.add_kv(
        "Servicing & ESU",
        &format!(
            "serviced={} | esu_covered={} | out_of_servicing={} | unknown_servicing={} | commercial_esu_caveat_devices={}",
            s.serviced, s.esu_covered, s.out_of_servicing, s.unknown_servicing, model.consumer_esu_caveat_devices
        ),
    )?;
    if model.consumer_esu_caveat_devices > 0 {
        pdf.add_note(
            "ESU Caveat (WU-102): Windows 10 ESU detection reads commercial ESU licences only (IN-11); consumer or cloud-enrolled ESU devices read as out_of_servicing.",
        )?;
    }
    let l = &model.summary.latency;
    pdf.add_kv(
        "12-Month Latency",
        &format!(
            "overall: met={} missed={} not_due={} outside={} share={} missed_with_exception={} | critical={} | important={} | moderate={} | low={} | not_rated={}",
            l.overall.met,
            l.overall.missed,
            l.overall.not_due,
            l.overall.outside,
            share_pct_str(&l.overall),
            l.overall.missed_with_exception,
            share_pct_str(&l.critical),
            share_pct_str(&l.important),
            share_pct_str(&l.moderate),
            share_pct_str(&l.low),
            share_pct_str(&l.not_rated),
        ),
    )?;

    pdf.add_section(&format!("SECTION: TENANT POLICIES ({})", model.tenants.len()))?;
    for (idx, ten) in model.tenants.iter().enumerate() {
        pdf.add_numbered_row(
            idx + 1,
            &format!(
                "tenant={} ({}) | policy_rev={} | archived={} | total={} current={} behind={} oos={} | targets=({})",
                ten.tenant_name,
                ten.tenant_id.as_str(),
                ten.policy_revision,
                ten.tenant_archived,
                ten.total_devices,
                ten.current,
                ten.behind,
                ten.out_of_servicing,
                format_targets_kv(&ten.targets),
            ),
        )?;
    }

    pdf.add_section(&format!("SECTION: DEVICES ({})", model.devices.len()))?;
    for (idx, item) in model.devices.iter().enumerate() {
        let d = &item.row;
        let host = d.hostname.as_deref().unwrap_or("(unnamed)");
        let attempt = d.latest_attempt.as_ref().map_or_else(
            || "none".to_owned(),
            |a| {
                format!(
                    "{}{}",
                    enum_serde_str(&a.result),
                    a.hresult.map_or_else(String::new, |h| format!("(0x{h:08X})"))
                )
            },
        );
        let next_win = d.next_window.as_ref().map_or_else(|| "none".to_owned(), |w| format_utc_iso_ms(w.start_ms));
        let missed_win = d.missed_window.as_ref().map_or_else(|| "none".to_owned(), |w| format_utc_iso_ms(w.start_ms));
        let line = format!(
            "host={host} | id={} | tenant={} | site={} | ring={} | state={} | servicing={} | os={} {} ({}) | scan={} | attempt={} | next_win={next_win} | missed_win={missed_win} | missing={}/past={} | latency={} (crit={} imp={}) | max_days={} | exc={}",
            d.device_id.as_str(),
            d.tenant_name,
            d.site_name,
            ring_label(d.ring),
            d.state.as_str(),
            format_patch_servicing_label(d),
            item.os_name.as_deref().unwrap_or("unknown"),
            item.os_display_version.as_deref().or(d.servicing.version.as_deref()).unwrap_or(""),
            item.os_build.as_deref().or(d.servicing.build.as_deref()).unwrap_or("?"),
            d.last_complete_scan_observed_ms.map_or_else(|| "never".to_owned(), format_utc_iso_ms),
            attempt,
            d.missing_count,
            d.missing_past_target_count,
            share_pct_str(&item.latency.overall),
            share_pct_str(&item.latency.critical),
            share_pct_str(&item.latency.important),
            item.max_verified_latency_days.map_or_else(|| "none".to_owned(), |n| n.to_string()),
            item.exception_count,
        );
        pdf.add_numbered_row(idx + 1, &line)?;
    }

    pdf.add_section(&format!("SECTION: UPDATE LATENCY ({})", model.updates.len()))?;
    for (idx, u) in model.updates.iter().enumerate() {
        let e = &u.entry;
        let host = u.hostname.as_deref().unwrap_or("(unnamed)");
        let kbs = if e.kb_numbers.is_empty() {
            e.update_id.as_str().to_owned()
        } else {
            e.kb_numbers.iter().map(|n| format!("KB{n}")).collect::<Vec<_>>().join(",")
        };
        let has_exception = !e.exceptions.is_empty();
        let line = format!(
            "host={host} ({}) | {kbs} | sev={} | cls={} | state={} | bucket={} | days={} | target={} | rel={} | ver={} | exc={has_exception} | title={}",
            u.device_id.as_str(),
            e.severity.as_ref().map(enum_serde_str).unwrap_or_else(|| "not_rated".to_owned()),
            enum_serde_str(&e.classification),
            enum_serde_str(&e.state),
            latency_bucket_str(e.latency_bucket),
            e.latency_days.map_or_else(|| "none".to_owned(), |d| d.to_string()),
            e.target_days.map_or_else(|| "none".to_owned(), |d| format!("{d}d")),
            e.release_evidence_ms.map_or_else(|| "none".to_owned(), format_utc_iso_ms),
            e.verified_at_ms.map_or_else(|| "none".to_owned(), format_utc_iso_ms),
            e.title,
        );
        pdf.add_numbered_row(idx + 1, &line)?;
    }

    pdf.add_section(&format!("SECTION: EXCEPTIONS AND HOLDS ({})", model.exceptions.len()))?;
    for (idx, ex_item) in model.exceptions.iter().enumerate() {
        let ex = &ex_item.exception;
        let target_desc = match (&ex_item.device_id, &ex_item.hostname) {
            (Some(did), Some(h)) => format!("device:{h}({})", did.as_str()),
            (Some(did), None) => format!("device:{}", did.as_str()),
            _ => format!("{}:{}", ex.level.as_str(), ex.target_id.as_deref().unwrap_or("all")),
        };
        let line = format!(
            "tenant={} | {} | key={} | scope={} | actor={} ({}) | at={} | active={} | closes_missing={} | reason={}",
            ex_item.tenant_name,
            patch_exception_source_str(ex.source),
            ex.key,
            target_desc,
            ex.actor_display_name.as_deref().unwrap_or("unknown"),
            ex.actor_id.as_str(),
            format_utc_iso_ms(ex.recorded_ms),
            ex.active,
            ex.closes_missing,
            ex.reason,
        );
        pdf.add_numbered_row(idx + 1, &line)?;
    }

    pdf.finish()
}

/// Evaluates one tenant's patch snapshot into the export accumulator, enforcing row limits incrementally
/// without buffering excess rows (`MT-299`, `MT-300` item 2).
#[allow(clippy::too_many_arguments)]
fn fold_patch_tenant(
    snap: &ownrmm_db::TenantPatchComplianceSnapshot,
    query: &PatchExportQuery,
    q_lower: Option<&str>,
    eval_now_ms: u64,
    row_limit: usize,
    acc: &mut PatchSummaryAccumulator,
    tenants: &mut Vec<PatchTenantExportMeta>,
    devices: &mut Vec<PatchDeviceExportItem>,
    updates: &mut Vec<PatchUpdateExportItem>,
    exceptions: &mut Vec<PatchExceptionExportItem>,
    consumer_esu_caveat_devices: &mut u64,
    detail_rows: &mut usize,
    overflowed: &mut bool,
) {
    let mut tenant_total = 0u64;
    let mut tenant_current = 0u64;
    let mut tenant_behind = 0u64;
    let mut tenant_oos = 0u64;
    let mut seen_exceptions: BTreeSet<(Id, PatchExceptionSource, Id)> = BTreeSet::new();

    if !*overflowed {
        acc.register_tenant(snap.tenant_id.clone(), snap.tenant_name.clone(), snap.policy_revision);
        for site in &snap.sites {
            acc.register_site(SummarySiteMeta {
                tenant_id: snap.tenant_id.clone(),
                tenant_name: snap.tenant_name.clone(),
                policy_revision: snap.policy_revision,
                site_id: site.id.clone(),
                site_name: site.name.clone(),
            });
        }
    }

    let mut evaluated: Vec<EvaluatedDevicePatch> = evaluate_tenant_snapshot(snap, eval_now_ms)
        .into_iter()
        .filter(|eval| {
            if let Some(ring) = query.ring
                && eval.row.ring != ring
            {
                return false;
            }
            if let Some(st) = query.state
                && eval.row.state != st
            {
                return false;
            }
            if let Some(sv) = query.servicing
                && eval.row.servicing.status != sv
            {
                return false;
            }
            hostname_matches(eval.row.hostname.as_deref(), q_lower)
        })
        .collect();
    evaluated.sort_by(|a, b| a.row.device_id.cmp(&b.row.device_id));

    for eval in evaluated {
        let non_oos_updates: Vec<DevicePatchHistoryEntry> =
            eval.updates.iter().filter(|u| u.state != PatchEvidenceLifecycleState::OutOfScope).cloned().collect();
        let mut new_exceptions = Vec::new();
        for ex in &eval.exceptions {
            let dedup_key = (snap.tenant_id.clone(), ex.source, ex.id.clone());
            if seen_exceptions.insert(dedup_key) {
                let (dev_id, host) = if ex.level == PolicyLevel::Device {
                    (Some(eval.row.device_id.clone()), eval.row.hostname.clone())
                } else {
                    (None, None)
                };
                new_exceptions.push(PatchExceptionExportItem {
                    tenant_id: snap.tenant_id.clone(),
                    tenant_name: snap.tenant_name.clone(),
                    policy_revision: snap.policy_revision,
                    device_id: dev_id,
                    hostname: host,
                    exception: ex.clone(),
                });
            }
        }

        let added_rows = 1usize.saturating_add(non_oos_updates.len()).saturating_add(new_exceptions.len());
        *detail_rows = detail_rows.saturating_add(added_rows);
        if !*overflowed && *detail_rows > row_limit {
            *overflowed = true;
            devices.clear();
            devices.shrink_to_fit();
            updates.clear();
            updates.shrink_to_fit();
            exceptions.clear();
            exceptions.shrink_to_fit();
        }
        if *overflowed {
            continue;
        }

        acc.push_device(snap.policy_revision, &eval);
        tenant_total += 1;
        match eval.row.state {
            PatchDeviceState::Current => tenant_current += 1,
            PatchDeviceState::Behind => tenant_behind += 1,
            PatchDeviceState::OutOfServicing => tenant_oos += 1,
            _ => {}
        }
        if eval.row.servicing.consumer_esu_caveat {
            *consumer_esu_caveat_devices += 1;
        }

        let max_verified_latency_days = non_oos_updates
            .iter()
            .filter(|u| {
                matches!(u.state, PatchEvidenceLifecycleState::Verified | PatchEvidenceLifecycleState::Superseded)
            })
            .filter_map(|u| u.latency_days)
            .max();

        let dev_id = eval.row.device_id.clone();
        let host = eval.row.hostname.clone();
        let site_id = eval.row.site_id.clone();
        let site_name = eval.row.site_name.clone();
        let ring = eval.row.ring;
        let os_inv = snap.os_inventory.get(&dev_id);

        devices.push(PatchDeviceExportItem {
            row: eval.row,
            policy_revision: snap.policy_revision,
            os_name: os_inv.map(|o| o.os.name.clone()),
            os_build: os_inv.map(|o| o.os.build.clone()),
            os_display_version: os_inv.and_then(|o| o.os.display_version.clone()),
            os_edition: os_inv.map(|o| o.os.edition.clone()),
            latency: eval.latency_by_severity,
            max_verified_latency_days,
            exception_count: eval.exceptions.len(),
        });
        for entry in non_oos_updates {
            updates.push(PatchUpdateExportItem {
                tenant_id: snap.tenant_id.clone(),
                tenant_name: snap.tenant_name.clone(),
                policy_revision: snap.policy_revision,
                site_id: site_id.clone(),
                site_name: site_name.clone(),
                device_id: dev_id.clone(),
                hostname: host.clone(),
                ring,
                entry,
            });
        }
        exceptions.extend(new_exceptions);
    }

    if !*overflowed {
        tenants.push(PatchTenantExportMeta {
            tenant_id: snap.tenant_id.clone(),
            tenant_name: snap.tenant_name.clone(),
            tenant_archived: snap.tenant_archived,
            policy_revision: snap.policy_revision,
            targets: PatchLatencyTargetsResponse {
                critical_days: snap.targets.critical_days,
                important_days: snap.targets.important_days,
                moderate_days: snap.targets.moderate_days,
                low_days: snap.targets.low_days,
                not_rated_days: snap.targets.not_rated_days,
            },
            total_devices: tenant_total,
            current: tenant_current,
            behind: tenant_behind,
            out_of_servicing: tenant_oos,
        });
    }
}

/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/export` (`Action::ExportReports`, `MT-298`–`MT-302`).
pub async fn tenant_patch_compliance(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    answer(try_tenant_patch_compliance(&state.0, granted, &connection, request.uri().query()).await)
}

async fn try_tenant_patch_compliance(
    state: &Shared,
    granted: Granted,
    connection: &Connection,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_patch_export_query(raw_query, false)?;
    let row_limit = query.format.max_rows(state);
    let max_bytes = state.bounds.export_max_bytes;
    let permit = state.export_gate.acquire(&cleared.operator().id).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    #[cfg(test)]
    fire_hook(state, |h| h.after_snapshot_start.clone()).await;

    let eval_now_ms = state.wall.now_ms();
    let include_inactive = reading.tenant_archived;
    let snap = reading
        .tx
        .load_patch_compliance_snapshot(query.site_id.as_ref(), include_inactive)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let filtered_site_name =
        query.site_id.as_ref().and_then(|sid| snap.sites.iter().find(|s| &s.id == sid).map(|s| s.name.clone()));
    let scope_label = format!(
        "tenant: {} ({}){}",
        snap.tenant_name,
        snap.tenant_id.as_str(),
        if snap.tenant_archived { " [archived]" } else { "" }
    );
    let filters_label = format_patch_filters(&query, filtered_site_name.as_deref());
    let q_lower = query.q.as_deref().map(str::to_lowercase);
    let single_rev = snap.policy_revision;
    let gpv = snap.global_policy_version;
    let single_targets = PatchLatencyTargetsResponse {
        critical_days: snap.targets.critical_days,
        important_days: snap.targets.important_days,
        moderate_days: snap.targets.moderate_days,
        low_days: snap.targets.low_days,
        not_rated_days: snap.targets.not_rated_days,
    };

    let mut acc = PatchSummaryAccumulator::new(state.bounds.patch_compliance_summary_sites_max);
    let mut tenants = Vec::new();
    let mut devices = Vec::new();
    let mut updates = Vec::new();
    let mut exceptions = Vec::new();
    let mut caveat_count = 0u64;
    let mut detail_rows = 0usize;
    let mut overflowed = false;

    fold_patch_tenant(
        &snap,
        &query,
        q_lower.as_deref(),
        eval_now_ms,
        row_limit,
        &mut acc,
        &mut tenants,
        &mut devices,
        &mut updates,
        &mut exceptions,
        &mut caveat_count,
        &mut detail_rows,
        &mut overflowed,
    );
    drop(snap);

    if overflowed {
        drop(permit);
        return Err(Refusal::ExportTooLarge(ExportLimitDetail::Rows {
            count: detail_rows,
            limit: row_limit,
            is_pdf: query.format.is_pdf(),
        }));
    }

    exceptions.sort_by(|a, b| {
        a.tenant_id
            .cmp(&b.tenant_id)
            .then_with(|| b.exception.recorded_ms.cmp(&a.exception.recorded_ms))
            .then_with(|| a.exception.id.cmp(&b.exception.id))
    });
    let summary = acc.finish(eval_now_ms, gpv, Some(single_rev));
    let model = PatchExportModel {
        eval_now_ms,
        scope_label,
        filters_label,
        global_policy_version: gpv,
        single_tenant_policy_revision: Some(single_rev),
        single_tenant_targets: Some(single_targets),
        summary,
        consumer_esu_caveat_devices: caveat_count,
        tenants,
        devices,
        updates,
        exceptions,
    };

    let fmt = query.format;
    let (permit, rendered) = tokio::task::spawn_blocking(move || {
        let result = match fmt {
            ExportFormat::Csv => render_patch_csv(&model, max_bytes),
            ExportFormat::Pdf => render_patch_pdf(&model, max_bytes),
        };
        (permit, result)
    })
    .await
    .map_err(|_| Refusal::Internal)?;
    let rendered = rendered.map_err(|_| Refusal::ExportTooLarge(ExportLimitDetail::Bytes))?;

    presend_verify_tenant(state, &cleared).await?;
    file_response(state, connection, "patch-compliance", fmt, eval_now_ms, rendered, permit)
}

/// `GET /api/v1/patch-compliance/export` (`Access::Session`, `MT-298`–`MT-302`).
pub async fn fleet_patch_compliance(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    answer(try_fleet_patch_compliance(&state.0, signed, &connection, request.uri().query()).await)
}

async fn try_fleet_patch_compliance(
    state: &Shared,
    signed: Signed,
    connection: &Connection,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let query = parse_patch_export_query(raw_query, true)?;
    let row_limit = query.format.max_rows(state);
    let max_bytes = state.bounds.export_max_bytes;
    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let limits = signed.limits();
    let permit = state.export_gate.acquire(&operator_id).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let resolved = resolve_fleet_scope(state, &signed, query.tenant_id.as_ref(), query.site_id.as_ref()).await?;
    let eval_now_ms = resolved.eval_now_ms;
    let expected_gpv = resolved.global_policy_version;
    let q_lower = query.q.as_deref().map(str::to_lowercase);

    let mut acc = PatchSummaryAccumulator::new(state.bounds.patch_compliance_summary_sites_max);
    let mut tenants = Vec::new();
    let mut devices = Vec::new();
    let mut updates = Vec::new();
    let mut exceptions = Vec::new();
    let mut caveat_count = 0u64;
    let mut detail_rows = 0usize;
    let mut overflowed = false;
    let mut included_tenants = Vec::new();
    let mut filtered_site_name: Option<String> = None;

    for tid in resolved.tenant_ids {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            recheck_session_during_fleet(state, &signed, resolved.as_super_admin).await?;
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if resolved.as_super_admin {
            if !session.operator.is_super_admin {
                return Err(Refusal::PermissionDenied);
            }
        } else if !session.operator.is_super_admin {
            let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
                continue;
            };
            if !matches!(decide_authz(Action::ExportReports, role, Facts::none()), Verdict::Allowed { step_up: false })
            {
                continue;
            }
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let snap = tx.load_patch_compliance_snapshot(query.site_id.as_ref(), false).await.map_err(failed)?;
        drop(tx);
        let Some(snap) = snap else {
            continue;
        };
        if snap.global_policy_version != expected_gpv {
            return Err(Refusal::Conflict);
        }
        if filtered_site_name.is_none()
            && let Some(sid) = &query.site_id
        {
            filtered_site_name = snap.sites.iter().find(|s| &s.id == sid).map(|s| s.name.clone());
        }
        included_tenants.push(snap.tenant_id.clone());
        fold_patch_tenant(
            &snap,
            &query,
            q_lower.as_deref(),
            eval_now_ms,
            row_limit,
            &mut acc,
            &mut tenants,
            &mut devices,
            &mut updates,
            &mut exceptions,
            &mut caveat_count,
            &mut detail_rows,
            &mut overflowed,
        );
    }

    let explicit_filter = query.tenant_id.is_some() || query.site_id.is_some();
    if explicit_filter && included_tenants.is_empty() {
        recheck_session_during_fleet(state, &signed, resolved.as_super_admin).await?;
        return Err(Refusal::NotFound);
    }
    if overflowed {
        drop(permit);
        return Err(Refusal::ExportTooLarge(ExportLimitDetail::Rows {
            count: detail_rows,
            limit: row_limit,
            is_pdf: query.format.is_pdf(),
        }));
    }

    devices.sort_by(|a, b| a.row.device_id.cmp(&b.row.device_id));
    updates.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    exceptions.sort_by(|a, b| {
        a.tenant_id
            .cmp(&b.tenant_id)
            .then_with(|| b.exception.recorded_ms.cmp(&a.exception.recorded_ms))
            .then_with(|| a.exception.id.cmp(&b.exception.id))
    });
    tenants.sort_by(|a, b| a.tenant_name.cmp(&b.tenant_name).then_with(|| a.tenant_id.cmp(&b.tenant_id)));

    let scope_label = if query.tenant_id.is_some() && tenants.len() == 1 {
        format!("fleet (tenant: {} ({}))", tenants[0].tenant_name, tenants[0].tenant_id.as_str())
    } else {
        format!("fleet ({} active tenants)", tenants.len())
    };
    let filters_label = format_patch_filters(&query, filtered_site_name.as_deref());
    let summary = acc.finish(eval_now_ms, expected_gpv, None);
    let model = PatchExportModel {
        eval_now_ms,
        scope_label,
        filters_label,
        global_policy_version: expected_gpv,
        single_tenant_policy_revision: None,
        single_tenant_targets: None,
        summary,
        consumer_esu_caveat_devices: caveat_count,
        tenants,
        devices,
        updates,
        exceptions,
    };

    let fmt = query.format;
    let (permit, rendered) = tokio::task::spawn_blocking(move || {
        let result = match fmt {
            ExportFormat::Csv => render_patch_csv(&model, max_bytes),
            ExportFormat::Pdf => render_patch_pdf(&model, max_bytes),
        };
        (permit, result)
    })
    .await
    .map_err(|_| Refusal::Internal)?;
    let rendered = rendered.map_err(|_| Refusal::ExportTooLarge(ExportLimitDetail::Bytes))?;

    let fleet_path =
        if resolved.as_super_admin { FleetPath::SuperAdmin } else { FleetPath::Operator { included_tenants } };
    presend_verify_fleet(state, &signed, &fleet_path, SA_VIEW_PATCH_EXPORT, explicit_filter).await?;
    file_response(state, connection, "patch-compliance", fmt, eval_now_ms, rendered, permit)
}

// ---------------------------------------------------------------------------------------------------------
// 2. Defender Compliance Export (`MT-298`, `MT-299`, `MT-300` item 3, `DF-39`, `DF-56`, `DF-65`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DefenderTenantExportMeta {
    tenant_id: Id,
    tenant_name: String,
    tenant_archived: bool,
    policy_revision: u64,
    counts: ComplianceRollupCounts,
}

struct DefenderExportModel {
    eval_now_ms: u64,
    scope_label: String,
    filters_label: String,
    global_policy_version: u64,
    builtin_policy_version: u64,
    single_tenant_policy_revision: Option<u64>,
    totals: ComplianceRollupCounts,
    tenants: Vec<DefenderTenantExportMeta>,
    devices: Vec<(u64, ComplianceDeviceRow, String)>,
}

const DEFENDER_CSV_HEADERS: [&str; 34] = [
    "record_type",
    "exported_at_utc",
    "evaluated_at_ms",
    "scope",
    "filters",
    "global_policy_version",
    "builtin_policy_version",
    "tenant_id",
    "tenant_name",
    "policy_revision",
    "site_id",
    "site_name",
    "device_id",
    "hostname",
    "ring",
    "connected",
    "last_seen_utc",
    "revoked_utc",
    "status",
    "stale_reason",
    "unknown_reason",
    "drift_interval_minutes",
    "last_observation_utc",
    "policy_sha256_matches",
    "running_mode",
    "tamper_protected",
    "tamper_protection_source",
    "signature_age_hours",
    "signature_never_updated",
    "df56_counts",
    "owners",
    "differing_count",
    "differing_settings",
    "summary_totals",
];

fn accumulate_defender_device_counts(totals: &mut ComplianceRollupCounts, d: &ComplianceDeviceRow) {
    totals.total_devices += 1;
    match d.status {
        ComplianceStatus::Compliant => totals.compliant += 1,
        ComplianceStatus::Drifting => totals.drifting += 1,
        ComplianceStatus::Failing => totals.failing += 1,
        ComplianceStatus::NotApplicable => totals.not_applicable += 1,
        ComplianceStatus::Stale => totals.stale += 1,
        ComplianceStatus::Unknown => totals.unknown += 1,
    }
    // Fresh-device DF-56 counts (`MT-300` item 3, matching `compliance.rs:410-427`).
    if !matches!(d.status, ComplianceStatus::Stale | ComplianceStatus::Unknown) {
        if d.df56_counts.not_applicable > 0 {
            totals.df56.not_applicable += 1;
        }
        if d.df56_counts.not_enforced > 0 {
            totals.df56.not_enforced += 1;
        }
        if d.df56_counts.defender_off > 0 {
            totals.df56.defender_off += 1;
        }
        if d.df56_counts.managed_elsewhere > 0 {
            totals.df56.managed_elsewhere += 1;
        }
        if d.df56_counts.not_auditable > 0 {
            totals.df56.not_auditable += 1;
        }
        if d.df56_counts.error > 0 {
            totals.df56.error += 1;
        }
        if d.df56_counts.compliant > 0 {
            totals.df56.compliant += 1;
        }
        if d.df56_counts.repaired > 0 {
            totals.df56.repaired += 1;
        }
        if d.df56_counts.drift > 0 {
            totals.df56.drift += 1;
        }
    }
}

fn format_df56_inline(c: &ownrmm_proto::api::Df56Counts) -> String {
    format!(
        "compliant={}; repaired={}; drift={}; defender_off={}; managed_elsewhere={}; not_enforced={}; not_auditable={}; error={}; not_applicable={}",
        c.compliant,
        c.repaired,
        c.drift,
        c.defender_off,
        c.managed_elsewhere,
        c.not_enforced,
        c.not_auditable,
        c.error,
        c.not_applicable,
    )
}

fn format_defender_totals(t: &ComplianceRollupCounts) -> String {
    format!(
        "total_devices={}; compliant={}; drifting={}; failing={}; not_applicable={}; stale={}; unknown={}; df56_fresh_devices=({})",
        t.total_devices,
        t.compliant,
        t.drifting,
        t.failing,
        t.not_applicable,
        t.stale,
        t.unknown,
        format_df56_inline(&t.df56),
    )
}

fn format_defender_diffs(diffs: &[DefenderExportDiffRow]) -> BTreeMap<Id, String> {
    let mut grouped: BTreeMap<Id, Vec<String>> = BTreeMap::new();
    for diff in diffs {
        let mut entry = format!("{}={}", diff.setting, diff.state.as_str());
        match (diff.owner, diff.reason.as_deref()) {
            (Some(o), Some(r)) => {
                let _ = write!(entry, "({}/{r})", o.as_str());
            }
            (Some(o), None) => {
                let _ = write!(entry, "({})", o.as_str());
            }
            (None, Some(r)) => {
                let _ = write!(entry, "({r})");
            }
            (None, None) => {}
        }
        grouped.entry(diff.device_id.clone()).or_default().push(entry);
    }
    grouped.into_iter().map(|(k, v)| (k, v.join("; "))).collect()
}

fn render_defender_csv(model: &DefenderExportModel, max_bytes: usize) -> Result<Vec<u8>, ExportSizeExceeded> {
    let mut csv = CsvWriter::new(&DEFENDER_CSV_HEADERS, max_bytes)?;
    let exported_utc = format_utc_iso_ms(model.eval_now_ms);
    let eval_ms_str = model.eval_now_ms.to_string();
    let gpv_str = model.global_policy_version.to_string();
    let bpv_str = model.builtin_policy_version.to_string();

    let single_t = model.tenants.first().filter(|_| model.single_tenant_policy_revision.is_some());
    let mut row = vec![String::new(); 34];
    row[0] = "summary".to_owned();
    row[1] = exported_utc.clone();
    row[2] = eval_ms_str.clone();
    row[3] = model.scope_label.clone();
    row[4] = model.filters_label.clone();
    row[5] = gpv_str.clone();
    row[6] = bpv_str.clone();
    if let Some(t) = single_t {
        row[7] = t.tenant_id.as_str().to_owned();
        row[8] = t.tenant_name.clone();
        row[9] = t.policy_revision.to_string();
    }
    row[33] = format_defender_totals(&model.totals);
    csv.write_row(&row)?;

    for t in &model.tenants {
        let mut r = vec![String::new(); 34];
        r[0] = "tenant_policy".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = gpv_str.clone();
        r[6] = bpv_str.clone();
        r[7] = t.tenant_id.as_str().to_owned();
        r[8] = t.tenant_name.clone();
        r[9] = t.policy_revision.to_string();
        r[33] = format!("archived={}; {}", t.tenant_archived, format_defender_totals(&t.counts));
        csv.write_row(&r)?;
    }

    for (policy_rev, d, diff_text) in &model.devices {
        let mut r = vec![String::new(); 34];
        r[0] = "device".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = gpv_str.clone();
        r[6] = bpv_str.clone();
        r[7] = d.tenant_id.as_str().to_owned();
        r[8] = d.tenant_name.clone();
        r[9] = policy_rev.to_string();
        r[10] = d.site_id.as_str().to_owned();
        r[11] = d.site_name.clone();
        r[12] = d.device_id.as_str().to_owned();
        r[13] = d.hostname.clone().unwrap_or_default();
        r[14] = ring_label(d.ring).to_owned();
        r[15] = d.connected.to_string();
        r[16] = opt_utc(d.last_seen_ms);
        r[17] = opt_utc(d.revoked_ms);
        r[18] = d.status.as_str().to_owned();
        r[19] = d.stale_reason.as_ref().map(enum_serde_str).unwrap_or_default();
        r[20] = d.unknown_reason.as_ref().map(enum_serde_str).unwrap_or_default();
        r[21] = d.drift_interval_minutes.to_string();
        r[22] = opt_utc(d.received_ms);
        r[23] = d.policy_sha256_matches.to_string();
        r[24] = d.running_mode.as_ref().map(enum_serde_str).unwrap_or_default();
        r[25] = opt_bool(d.tamper_protected);
        r[26] = d.tamper_protection_source.clone().unwrap_or_default();
        r[27] = opt_u64(d.signature_age_hours);
        r[28] = d.signature_never_updated.to_string();
        r[29] = format_df56_inline(&d.df56_counts);
        r[30] = d.owners.iter().map(|o| o.as_str()).collect::<Vec<_>>().join(";");
        r[31] = d.differing_count.to_string();
        r[32] = diff_text.clone();
        csv.write_row(&r)?;
    }

    Ok(csv.finish())
}

fn render_defender_pdf(model: &DefenderExportModel, max_bytes: usize) -> Result<Vec<u8>, ExportSizeExceeded> {
    let mut pdf = PdfBuilder::new("OwnRMM Defender Compliance Report", model.eval_now_ms, max_bytes)?;
    pdf.add_section("SECTION: SUMMARY")?;
    pdf.add_kv(
        "Snapshot UTC",
        &format!("{} (evaluated_at_ms={})", format_utc_iso_ms(model.eval_now_ms), model.eval_now_ms),
    )?;
    pdf.add_kv("Scope", &model.scope_label)?;
    pdf.add_kv("Filters", &model.filters_label)?;
    let policy_line = match model.single_tenant_policy_revision {
        Some(rev) => format!(
            "policy_revision={rev}, global_policy_version={}, builtin_policy_version={}",
            model.global_policy_version, model.builtin_policy_version
        ),
        None => format!(
            "global_policy_version={}, builtin_policy_version={} (per-tenant policy_revision below)",
            model.global_policy_version, model.builtin_policy_version
        ),
    };
    pdf.add_kv("Policy in Force", &policy_line)?;
    pdf.add_kv("Compliance Totals", &format_defender_totals(&model.totals))?;

    pdf.add_section(&format!("SECTION: TENANT POLICIES ({})", model.tenants.len()))?;
    for (idx, ten) in model.tenants.iter().enumerate() {
        pdf.add_numbered_row(
            idx + 1,
            &format!(
                "tenant={} ({}) | policy_rev={} | archived={} | {}",
                ten.tenant_name,
                ten.tenant_id.as_str(),
                ten.policy_revision,
                ten.tenant_archived,
                format_defender_totals(&ten.counts),
            ),
        )?;
    }

    pdf.add_section(&format!("SECTION: DEVICES ({})", model.devices.len()))?;
    for (idx, (_, d, diff_text)) in model.devices.iter().enumerate() {
        let host = d.hostname.as_deref().unwrap_or("(unnamed)");
        let line = format!(
            "host={host} | id={} | tenant={} | site={} | ring={} | status={} | mode={} | tamper={} | sig_age_h={} | policy_match={} | diff_cnt={} | diffs={}",
            d.device_id.as_str(),
            d.tenant_name,
            d.site_name,
            ring_label(d.ring),
            d.status.as_str(),
            d.running_mode.as_ref().map(enum_serde_str).unwrap_or_else(|| "unknown".to_owned()),
            d.tamper_protected.map_or_else(|| "unknown".to_owned(), |b| b.to_string()),
            d.signature_age_hours.map_or_else(|| "unknown".to_owned(), |h| h.to_string()),
            d.policy_sha256_matches,
            d.differing_count,
            if diff_text.is_empty() { "none" } else { diff_text.as_str() },
        );
        pdf.add_numbered_row(idx + 1, &line)?;
    }

    pdf.finish()
}

/// `GET /api/v1/tenants/{tenant_id}/compliance/defender/export` (`Action::ExportReports`, `MT-298`–`MT-303`).
pub async fn tenant_defender_compliance(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    answer(try_tenant_defender_compliance(&state.0, granted, &connection, request.uri().query()).await)
}

async fn try_tenant_defender_compliance(
    state: &Shared,
    granted: Granted,
    connection: &Connection,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_defender_export_query(raw_query, false)?;
    let row_limit = query.format.max_rows(state);
    let diff_limit = state.bounds.export_defender_diffs_max;
    let max_bytes = state.bounds.export_max_bytes;
    let permit = state.export_gate.acquire(&cleared.operator().id).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    #[cfg(test)]
    fire_hook(state, |h| h.after_snapshot_start.clone()).await;

    let eval_now_ms = state.wall.now_ms();
    let include_revoked = reading.tenant_archived;
    let db_query = ComplianceDevicesQuery {
        now_ms: eval_now_ms,
        site_id: query.site_id.as_ref(),
        status: query.status,
        df56_state: query.df56_state,
        owner: query.owner,
        query: query.q.as_deref(),
        after: None,
        limit: ownrmm_db::COMPLIANCE_PAGE_MAX,
    };
    let loaded = reading
        .tx
        .load_defender_export_snapshot(&db_query, include_revoked, row_limit, diff_limit)
        .await
        .map_err(failed)?;
    drop(reading);

    let snap = match loaded {
        TenantDefenderExportLoad::Loaded(s) => s,
        TenantDefenderExportLoad::NotFound => return Err(Refusal::NotFound),
        TenantDefenderExportLoad::TooManyRows { total_matching } => {
            drop(permit);
            return Err(Refusal::ExportTooLarge(ExportLimitDetail::Rows {
                count: total_matching,
                limit: row_limit,
                is_pdf: query.format.is_pdf(),
            }));
        }
        TenantDefenderExportLoad::TooManyDiffs { .. } => {
            drop(permit);
            return Err(Refusal::ExportTooLarge(ExportLimitDetail::Bytes));
        }
    };

    let mut diff_map = format_defender_diffs(&snap.diffs);
    let mut totals = ComplianceRollupCounts::default();
    let mut devices = Vec::with_capacity(snap.devices.len());
    for d in snap.devices {
        accumulate_defender_device_counts(&mut totals, &d);
        let diff_text = diff_map.remove(&d.device_id).unwrap_or_default();
        devices.push((snap.policy_revision, d, diff_text));
    }

    let scope_label = format!(
        "tenant: {} ({}){}",
        snap.tenant_name,
        snap.tenant_id.as_str(),
        if snap.tenant_archived { " [archived]" } else { "" }
    );
    let filters_label = format_defender_filters(&query, snap.filtered_site_name.as_deref());
    let model = DefenderExportModel {
        eval_now_ms,
        scope_label,
        filters_label,
        global_policy_version: snap.global_policy_version,
        builtin_policy_version: snap.builtin_policy_version,
        single_tenant_policy_revision: Some(snap.policy_revision),
        totals,
        tenants: vec![DefenderTenantExportMeta {
            tenant_id: snap.tenant_id,
            tenant_name: snap.tenant_name,
            tenant_archived: snap.tenant_archived,
            policy_revision: snap.policy_revision,
            counts: totals,
        }],
        devices,
    };

    let fmt = query.format;
    let (permit, rendered) = tokio::task::spawn_blocking(move || {
        let result = match fmt {
            ExportFormat::Csv => render_defender_csv(&model, max_bytes),
            ExportFormat::Pdf => render_defender_pdf(&model, max_bytes),
        };
        (permit, result)
    })
    .await
    .map_err(|_| Refusal::Internal)?;
    let rendered = rendered.map_err(|_| Refusal::ExportTooLarge(ExportLimitDetail::Bytes))?;

    presend_verify_tenant(state, &cleared).await?;
    file_response(state, connection, "defender-compliance", fmt, eval_now_ms, rendered, permit)
}

/// `GET /api/v1/fleet/compliance/defender/export` (`Access::Session`, `MT-298`–`MT-303`).
pub async fn fleet_defender_compliance(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    answer(try_fleet_defender_compliance(&state.0, signed, &connection, request.uri().query()).await)
}

async fn try_fleet_defender_compliance(
    state: &Shared,
    signed: Signed,
    connection: &Connection,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let query = parse_defender_export_query(raw_query, true)?;
    let row_limit = query.format.max_rows(state);
    let diff_limit = state.bounds.export_defender_diffs_max;
    let max_bytes = state.bounds.export_max_bytes;
    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let limits = signed.limits();
    let permit = state.export_gate.acquire(&operator_id).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let resolved = resolve_fleet_scope(state, &signed, query.tenant_id.as_ref(), query.site_id.as_ref()).await?;
    let eval_now_ms = resolved.eval_now_ms;
    let expected_gpv = resolved.global_policy_version;
    let expected_bpv = resolved.builtin_policy_version;

    let mut totals = ComplianceRollupCounts::default();
    let mut tenants = Vec::new();
    let mut devices = Vec::new();
    let mut included_tenants = Vec::new();
    let mut filtered_site_name: Option<String> = None;
    let mut total_rows = 0usize;
    let mut total_diffs = 0usize;
    let mut overflowed_rows = false;

    for tid in resolved.tenant_ids {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            recheck_session_during_fleet(state, &signed, resolved.as_super_admin).await?;
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if resolved.as_super_admin {
            if !session.operator.is_super_admin {
                return Err(Refusal::PermissionDenied);
            }
        } else if !session.operator.is_super_admin {
            let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
                continue;
            };
            if !matches!(decide_authz(Action::ExportReports, role, Facts::none()), Verdict::Allowed { step_up: false })
            {
                continue;
            }
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let remaining_rows = if overflowed_rows { 0 } else { row_limit.saturating_sub(total_rows) };
        let remaining_diffs = diff_limit.saturating_sub(total_diffs);
        let db_query = ComplianceDevicesQuery {
            now_ms: eval_now_ms,
            site_id: query.site_id.as_ref(),
            status: query.status,
            df56_state: query.df56_state,
            owner: query.owner,
            query: query.q.as_deref(),
            after: None,
            limit: ownrmm_db::COMPLIANCE_PAGE_MAX,
        };
        let loaded = tx
            .load_defender_export_snapshot(&db_query, false, remaining_rows, remaining_diffs)
            .await
            .map_err(failed)?;
        drop(tx);

        match loaded {
            TenantDefenderExportLoad::NotFound => continue,
            TenantDefenderExportLoad::TooManyRows { total_matching } => {
                total_rows = total_rows.saturating_add(total_matching);
                overflowed_rows = true;
                devices.clear();
                devices.shrink_to_fit();
                included_tenants.push(tid);
            }
            TenantDefenderExportLoad::TooManyDiffs { .. } => {
                drop(permit);
                return Err(Refusal::ExportTooLarge(ExportLimitDetail::Bytes));
            }
            TenantDefenderExportLoad::Loaded(snap) => {
                if snap.global_policy_version != expected_gpv || snap.builtin_policy_version != expected_bpv {
                    return Err(Refusal::Conflict);
                }
                if filtered_site_name.is_none() {
                    filtered_site_name = snap.filtered_site_name;
                }
                included_tenants.push(snap.tenant_id.clone());
                total_rows = total_rows.saturating_add(snap.devices.len());
                total_diffs = total_diffs.saturating_add(snap.diffs.len());
                if total_rows > row_limit {
                    overflowed_rows = true;
                    devices.clear();
                    devices.shrink_to_fit();
                    continue;
                }
                if overflowed_rows {
                    continue;
                }
                let mut diff_map = format_defender_diffs(&snap.diffs);
                let mut t_counts = ComplianceRollupCounts::default();
                for d in snap.devices {
                    accumulate_defender_device_counts(&mut totals, &d);
                    accumulate_defender_device_counts(&mut t_counts, &d);
                    let diff_text = diff_map.remove(&d.device_id).unwrap_or_default();
                    devices.push((snap.policy_revision, d, diff_text));
                }
                tenants.push(DefenderTenantExportMeta {
                    tenant_id: snap.tenant_id,
                    tenant_name: snap.tenant_name,
                    tenant_archived: snap.tenant_archived,
                    policy_revision: snap.policy_revision,
                    counts: t_counts,
                });
            }
        }
    }

    let explicit_filter = query.tenant_id.is_some() || query.site_id.is_some();
    if explicit_filter && included_tenants.is_empty() {
        recheck_session_during_fleet(state, &signed, resolved.as_super_admin).await?;
        return Err(Refusal::NotFound);
    }
    if overflowed_rows {
        drop(permit);
        return Err(Refusal::ExportTooLarge(ExportLimitDetail::Rows {
            count: total_rows,
            limit: row_limit,
            is_pdf: query.format.is_pdf(),
        }));
    }

    devices.sort_by(|a, b| a.1.device_id.cmp(&b.1.device_id));
    tenants.sort_by(|a, b| a.tenant_name.cmp(&b.tenant_name).then_with(|| a.tenant_id.cmp(&b.tenant_id)));

    let scope_label = if query.tenant_id.is_some() && tenants.len() == 1 {
        format!("fleet (tenant: {} ({}))", tenants[0].tenant_name, tenants[0].tenant_id.as_str())
    } else {
        format!("fleet ({} active tenants)", tenants.len())
    };
    let filters_label = format_defender_filters(&query, filtered_site_name.as_deref());
    let model = DefenderExportModel {
        eval_now_ms,
        scope_label,
        filters_label,
        global_policy_version: expected_gpv,
        builtin_policy_version: expected_bpv,
        single_tenant_policy_revision: None,
        totals,
        tenants,
        devices,
    };

    let fmt = query.format;
    let (permit, rendered) = tokio::task::spawn_blocking(move || {
        let result = match fmt {
            ExportFormat::Csv => render_defender_csv(&model, max_bytes),
            ExportFormat::Pdf => render_defender_pdf(&model, max_bytes),
        };
        (permit, result)
    })
    .await
    .map_err(|_| Refusal::Internal)?;
    let rendered = rendered.map_err(|_| Refusal::ExportTooLarge(ExportLimitDetail::Bytes))?;

    let fleet_path =
        if resolved.as_super_admin { FleetPath::SuperAdmin } else { FleetPath::Operator { included_tenants } };
    presend_verify_fleet(state, &signed, &fleet_path, SA_VIEW_DEFENDER_EXPORT, explicit_filter).await?;
    file_response(state, connection, "defender-compliance", fmt, eval_now_ms, rendered, permit)
}

// ---------------------------------------------------------------------------------------------------------
// 3. Inventory Export (`MT-298`, `MT-299`, `MT-300` item 4, `IN-1`–`IN-14`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct InventoryExportTotals {
    total_devices: u64,
    connected: u64,
    with_inventory: u64,
    bitlocker_protected: u64,
    tpm_present: u64,
    pending_reboot: u64,
}

impl InventoryExportTotals {
    fn add_device(&mut self, d: &InventoryExportDeviceRow) {
        self.total_devices += 1;
        if d.connected {
            self.connected += 1;
        }
        if d.sections_reported > 0 {
            self.with_inventory += 1;
        }
        if d.bitlocker_status == "protected" {
            self.bitlocker_protected += 1;
        }
        if d.tpm_present == Some(true) {
            self.tpm_present += 1;
        }
        if d.pending_reboot == Some(true) {
            self.pending_reboot += 1;
        }
    }

    fn format_summary(&self) -> String {
        format!(
            "total_devices={}; connected={}; with_inventory={}; bitlocker_protected={}; tpm_present={}; pending_reboot={}",
            self.total_devices,
            self.connected,
            self.with_inventory,
            self.bitlocker_protected,
            self.tpm_present,
            self.pending_reboot,
        )
    }
}

#[derive(Debug, Clone)]
struct InventoryTenantExportMeta {
    tenant_id: Id,
    tenant_name: String,
    tenant_archived: bool,
    policy_revision: u64,
    totals: InventoryExportTotals,
}

struct InventoryExportModel {
    eval_now_ms: u64,
    scope_label: String,
    filters_label: String,
    global_policy_version: u64,
    builtin_policy_version: u64,
    single_tenant_policy_revision: Option<u64>,
    totals: InventoryExportTotals,
    tenants: Vec<InventoryTenantExportMeta>,
    devices: Vec<(u64, InventoryExportDeviceRow)>,
}

const INVENTORY_CSV_HEADERS: [&str; 52] = [
    "record_type",
    "exported_at_utc",
    "evaluated_at_ms",
    "scope",
    "filters",
    "global_policy_version",
    "builtin_policy_version",
    "tenant_id",
    "tenant_name",
    "policy_revision",
    "site_id",
    "site_name",
    "device_id",
    "hostname",
    "ring",
    "connected",
    "last_seen_utc",
    "enrolled_utc",
    "revoked_utc",
    "agent_removed_utc",
    "agent_version",
    "arch",
    "os_family",
    "os_name",
    "os_version",
    "os_display_version",
    "os_build",
    "os_edition",
    "manufacturer",
    "model",
    "serial_number",
    "cpu_name",
    "ram_mib",
    "disk_count",
    "volume_count",
    "bitlocker_status",
    "tpm_present",
    "tpm_spec_version",
    "secure_boot_enabled",
    "secure_boot_2023_firmware_capable",
    "secure_boot_2023_certs_present",
    "secure_boot_2023_servicing_status",
    "esu_status",
    "esu_licensed_year",
    "pending_reboot",
    "software_count",
    "service_count",
    "local_admin_count",
    "adapter_count",
    "sections_reported",
    "last_inventory_received_utc",
    "summary_totals",
];

fn render_inventory_csv(model: &InventoryExportModel, max_bytes: usize) -> Result<Vec<u8>, ExportSizeExceeded> {
    let mut csv = CsvWriter::new(&INVENTORY_CSV_HEADERS, max_bytes)?;
    let exported_utc = format_utc_iso_ms(model.eval_now_ms);
    let eval_ms_str = model.eval_now_ms.to_string();
    let gpv_str = model.global_policy_version.to_string();
    let bpv_str = model.builtin_policy_version.to_string();

    let single_t = model.tenants.first().filter(|_| model.single_tenant_policy_revision.is_some());
    let mut row = vec![String::new(); 52];
    row[0] = "summary".to_owned();
    row[1] = exported_utc.clone();
    row[2] = eval_ms_str.clone();
    row[3] = model.scope_label.clone();
    row[4] = model.filters_label.clone();
    row[5] = gpv_str.clone();
    row[6] = bpv_str.clone();
    if let Some(t) = single_t {
        row[7] = t.tenant_id.as_str().to_owned();
        row[8] = t.tenant_name.clone();
        row[9] = t.policy_revision.to_string();
    }
    row[51] = model.totals.format_summary();
    csv.write_row(&row)?;

    for t in &model.tenants {
        let mut r = vec![String::new(); 52];
        r[0] = "tenant_policy".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = gpv_str.clone();
        r[6] = bpv_str.clone();
        r[7] = t.tenant_id.as_str().to_owned();
        r[8] = t.tenant_name.clone();
        r[9] = t.policy_revision.to_string();
        r[51] = format!("archived={}; {}", t.tenant_archived, t.totals.format_summary());
        csv.write_row(&r)?;
    }

    for (policy_rev, d) in &model.devices {
        let mut r = vec![String::new(); 52];
        r[0] = "device".to_owned();
        r[1] = exported_utc.clone();
        r[2] = eval_ms_str.clone();
        r[3] = model.scope_label.clone();
        r[4] = model.filters_label.clone();
        r[5] = gpv_str.clone();
        r[6] = bpv_str.clone();
        r[7] = d.tenant_id.as_str().to_owned();
        r[8] = d.tenant_name.clone();
        r[9] = policy_rev.to_string();
        r[10] = d.site_id.as_str().to_owned();
        r[11] = d.site_name.clone();
        r[12] = d.device_id.as_str().to_owned();
        r[13] = d.hostname.clone().unwrap_or_default();
        r[14] = ring_label(d.ring).to_owned();
        r[15] = d.connected.to_string();
        r[16] = opt_utc(d.last_seen_ms);
        r[17] = format_utc_iso_ms(d.enrolled_ms);
        r[18] = opt_utc(d.revoked_ms);
        r[19] = opt_utc(d.agent_removed_ms);
        r[20] = d.agent_version.clone().unwrap_or_default();
        r[21] = d.arch.as_ref().map(enum_serde_str).unwrap_or_default();
        r[22] = d.os_family.as_ref().map(enum_serde_str).unwrap_or_default();
        r[23] = d.os_name.clone().unwrap_or_default();
        r[24] = d.os_version.clone().unwrap_or_default();
        r[25] = d.os_display_version.clone().unwrap_or_default();
        r[26] = d.os_build.clone().unwrap_or_default();
        r[27] = d.os_edition.clone().unwrap_or_default();
        r[28] = d.manufacturer.clone().unwrap_or_default();
        r[29] = d.model.clone().unwrap_or_default();
        r[30] = d.serial_number.clone().unwrap_or_default();
        r[31] = d.cpu_name.clone().unwrap_or_default();
        r[32] = opt_u64(d.ram_mib);
        r[33] = opt_u64(d.disk_count);
        r[34] = opt_u64(d.volume_count);
        r[35] = d.bitlocker_status.clone();
        r[36] = opt_bool(d.tpm_present);
        r[37] = d.tpm_spec_version.clone().unwrap_or_default();
        r[38] = d.secure_boot_enabled.clone().unwrap_or_default();
        r[39] = d.secure_boot_2023_firmware_capable.clone().unwrap_or_default();
        r[40] = d.secure_boot_2023_certs_present.clone().unwrap_or_default();
        r[41] = d.secure_boot_2023_servicing_status.clone().unwrap_or_default();
        r[42] = d.esu_status.clone().unwrap_or_default();
        r[43] = opt_u32(d.esu_licensed_year);
        r[44] = opt_bool(d.pending_reboot);
        r[45] = opt_u64(d.software_count);
        r[46] = opt_u64(d.service_count);
        r[47] = opt_u64(d.local_admin_count);
        r[48] = opt_u64(d.adapter_count);
        r[49] = d.sections_reported.to_string();
        r[50] = opt_utc(d.last_inventory_received_ms);
        csv.write_row(&r)?;
    }

    Ok(csv.finish())
}

fn render_inventory_pdf(model: &InventoryExportModel, max_bytes: usize) -> Result<Vec<u8>, ExportSizeExceeded> {
    let mut pdf = PdfBuilder::new("OwnRMM Endpoint Inventory Report", model.eval_now_ms, max_bytes)?;
    pdf.add_section("SECTION: SUMMARY")?;
    pdf.add_kv(
        "Snapshot UTC",
        &format!("{} (evaluated_at_ms={})", format_utc_iso_ms(model.eval_now_ms), model.eval_now_ms),
    )?;
    pdf.add_kv("Scope", &model.scope_label)?;
    pdf.add_kv("Filters", &model.filters_label)?;
    let policy_line = match model.single_tenant_policy_revision {
        Some(rev) => format!(
            "policy_revision={rev}, global_policy_version={}, builtin_policy_version={}",
            model.global_policy_version, model.builtin_policy_version
        ),
        None => format!(
            "global_policy_version={}, builtin_policy_version={} (per-tenant policy_revision below)",
            model.global_policy_version, model.builtin_policy_version
        ),
    };
    pdf.add_kv("Policy in Force", &policy_line)?;
    pdf.add_kv("Inventory Totals", &model.totals.format_summary())?;

    pdf.add_section(&format!("SECTION: TENANT POLICIES ({})", model.tenants.len()))?;
    for (idx, ten) in model.tenants.iter().enumerate() {
        pdf.add_numbered_row(
            idx + 1,
            &format!(
                "tenant={} ({}) | policy_rev={} | archived={} | {}",
                ten.tenant_name,
                ten.tenant_id.as_str(),
                ten.policy_revision,
                ten.tenant_archived,
                ten.totals.format_summary(),
            ),
        )?;
    }

    pdf.add_section(&format!("SECTION: DEVICES ({})", model.devices.len()))?;
    for (idx, (_, d)) in model.devices.iter().enumerate() {
        let host = d.hostname.as_deref().unwrap_or("(unnamed)");
        let serial_part = d.serial_number.as_deref().map_or_else(String::new, |s| format!(" | serial={s}"));
        let line = format!(
            "host={host} | id={} | tenant={} | site={} | ring={} | os={} {} ({} {}) | hw={} {}{serial_part} | ram_mib={} | bitlocker={} | tpm={}({}) | sb2023=cap:{}/cert:{} | esu={}({}) | reboot={} | sw={} svc={} adm={} | sec={}/7",
            d.device_id.as_str(),
            d.tenant_name,
            d.site_name,
            ring_label(d.ring),
            d.os_name.as_deref().unwrap_or("unknown"),
            d.os_display_version.as_deref().unwrap_or(""),
            d.os_build.as_deref().unwrap_or("?"),
            d.os_edition.as_deref().unwrap_or(""),
            d.manufacturer.as_deref().unwrap_or("?"),
            d.model.as_deref().unwrap_or("?"),
            d.ram_mib.map_or_else(|| "?".to_owned(), |m| m.to_string()),
            d.bitlocker_status,
            d.tpm_present.map_or_else(|| "?".to_owned(), |b| b.to_string()),
            d.tpm_spec_version.as_deref().unwrap_or("-"),
            d.secure_boot_2023_firmware_capable.as_deref().unwrap_or("?"),
            d.secure_boot_2023_certs_present.as_deref().unwrap_or("?"),
            d.esu_status.as_deref().unwrap_or("?"),
            d.esu_licensed_year.map_or_else(|| "-".to_owned(), |y| y.to_string()),
            d.pending_reboot.map_or_else(|| "?".to_owned(), |b| b.to_string()),
            d.software_count.map_or_else(|| "?".to_owned(), |n| n.to_string()),
            d.service_count.map_or_else(|| "?".to_owned(), |n| n.to_string()),
            d.local_admin_count.map_or_else(|| "?".to_owned(), |n| n.to_string()),
            d.sections_reported,
        );
        pdf.add_numbered_row(idx + 1, &line)?;
    }

    pdf.finish()
}

/// `GET /api/v1/tenants/{tenant_id}/inventory/export` (`Action::ExportReports`, `MT-298`–`MT-303`, `IN-12`, `IN-13`).
pub async fn tenant_inventory(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    answer(try_tenant_inventory(&state.0, granted, &connection, request.uri().query()).await)
}

async fn try_tenant_inventory(
    state: &Shared,
    granted: Granted,
    connection: &Connection,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_inventory_export_query(raw_query, false)?;
    let row_limit = query.format.max_rows(state);
    let max_bytes = state.bounds.export_max_bytes;
    let permit = state.export_gate.acquire(&cleared.operator().id).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    #[cfg(test)]
    fire_hook(state, |h| h.after_snapshot_start.clone()).await;

    let eval_now_ms = state.wall.now_ms();
    let include_revoked = reading.tenant_archived;
    let loaded = reading
        .tx
        .load_inventory_export_snapshot(
            query.site_id.as_ref(),
            query.ring,
            query.q.as_deref(),
            include_revoked,
            true,
            row_limit,
        )
        .await
        .map_err(failed)?;
    drop(reading);

    let snap = match loaded {
        TenantInventoryExportLoad::Loaded(s) => s,
        TenantInventoryExportLoad::NotFound => return Err(Refusal::NotFound),
        TenantInventoryExportLoad::TooManyRows { total_matching } => {
            drop(permit);
            return Err(Refusal::ExportTooLarge(ExportLimitDetail::Rows {
                count: total_matching,
                limit: row_limit,
                is_pdf: query.format.is_pdf(),
            }));
        }
    };

    let mut totals = InventoryExportTotals::default();
    let mut devices = Vec::with_capacity(snap.devices.len());
    for d in snap.devices {
        totals.add_device(&d);
        devices.push((snap.policy_revision, d));
    }

    let scope_label = format!(
        "tenant: {} ({}){}",
        snap.tenant_name,
        snap.tenant_id.as_str(),
        if snap.tenant_archived { " [archived]" } else { "" }
    );
    let filters_label = format_inventory_filters(&query, snap.filtered_site_name.as_deref());
    let model = InventoryExportModel {
        eval_now_ms,
        scope_label,
        filters_label,
        global_policy_version: snap.global_policy_version,
        builtin_policy_version: snap.builtin_policy_version,
        single_tenant_policy_revision: Some(snap.policy_revision),
        totals,
        tenants: vec![InventoryTenantExportMeta {
            tenant_id: snap.tenant_id,
            tenant_name: snap.tenant_name,
            tenant_archived: snap.tenant_archived,
            policy_revision: snap.policy_revision,
            totals,
        }],
        devices,
    };

    let fmt = query.format;
    let (permit, rendered) = tokio::task::spawn_blocking(move || {
        let result = match fmt {
            ExportFormat::Csv => render_inventory_csv(&model, max_bytes),
            ExportFormat::Pdf => render_inventory_pdf(&model, max_bytes),
        };
        (permit, result)
    })
    .await
    .map_err(|_| Refusal::Internal)?;
    let rendered = rendered.map_err(|_| Refusal::ExportTooLarge(ExportLimitDetail::Bytes))?;

    presend_verify_tenant(state, &cleared).await?;
    file_response(state, connection, "inventory", fmt, eval_now_ms, rendered, permit)
}

/// `GET /api/v1/fleet/inventory/export` (`Access::Session`, `MT-298`–`MT-303`, `IN-12`, `IN-13`).
pub async fn fleet_inventory(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    Extension(connection): Extension<Connection>,
    request: Request,
) -> Response {
    answer(try_fleet_inventory(&state.0, signed, &connection, request.uri().query()).await)
}

async fn try_fleet_inventory(
    state: &Shared,
    signed: Signed,
    connection: &Connection,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let query = parse_inventory_export_query(raw_query, true)?;
    let row_limit = query.format.max_rows(state);
    let max_bytes = state.bounds.export_max_bytes;
    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let limits = signed.limits();
    let permit = state.export_gate.acquire(&operator_id).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let resolved = resolve_fleet_scope(state, &signed, query.tenant_id.as_ref(), query.site_id.as_ref()).await?;
    let eval_now_ms = resolved.eval_now_ms;
    let expected_gpv = resolved.global_policy_version;
    let expected_bpv = resolved.builtin_policy_version;

    let mut totals = InventoryExportTotals::default();
    let mut tenants = Vec::new();
    let mut devices = Vec::new();
    let mut included_tenants = Vec::new();
    let mut filtered_site_name: Option<String> = None;
    let mut total_rows = 0usize;
    let mut overflowed_rows = false;

    for tid in resolved.tenant_ids {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            recheck_session_during_fleet(state, &signed, resolved.as_super_admin).await?;
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if resolved.as_super_admin {
            if !session.operator.is_super_admin {
                return Err(Refusal::PermissionDenied);
            }
        } else if !session.operator.is_super_admin {
            let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
                continue;
            };
            if !matches!(decide_authz(Action::ExportReports, role, Facts::none()), Verdict::Allowed { step_up: false })
            {
                continue;
            }
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let remaining_rows = if overflowed_rows { 0 } else { row_limit.saturating_sub(total_rows) };
        let loaded = tx
            .load_inventory_export_snapshot(
                query.site_id.as_ref(),
                query.ring,
                query.q.as_deref(),
                false,
                false, // `IN-13`: omit serial_number on cross-tenant fleet exports.
                remaining_rows,
            )
            .await
            .map_err(failed)?;
        drop(tx);

        match loaded {
            TenantInventoryExportLoad::NotFound => continue,
            TenantInventoryExportLoad::TooManyRows { total_matching } => {
                total_rows = total_rows.saturating_add(total_matching);
                overflowed_rows = true;
                devices.clear();
                devices.shrink_to_fit();
                included_tenants.push(tid);
            }
            TenantInventoryExportLoad::Loaded(snap) => {
                if snap.global_policy_version != expected_gpv || snap.builtin_policy_version != expected_bpv {
                    return Err(Refusal::Conflict);
                }
                if filtered_site_name.is_none() {
                    filtered_site_name = snap.filtered_site_name;
                }
                included_tenants.push(snap.tenant_id.clone());
                total_rows = total_rows.saturating_add(snap.devices.len());
                if total_rows > row_limit {
                    overflowed_rows = true;
                    devices.clear();
                    devices.shrink_to_fit();
                    continue;
                }
                if overflowed_rows {
                    continue;
                }
                let mut t_totals = InventoryExportTotals::default();
                for d in snap.devices {
                    totals.add_device(&d);
                    t_totals.add_device(&d);
                    devices.push((snap.policy_revision, d));
                }
                tenants.push(InventoryTenantExportMeta {
                    tenant_id: snap.tenant_id,
                    tenant_name: snap.tenant_name,
                    tenant_archived: snap.tenant_archived,
                    policy_revision: snap.policy_revision,
                    totals: t_totals,
                });
            }
        }
    }

    let explicit_filter = query.tenant_id.is_some() || query.site_id.is_some();
    if explicit_filter && included_tenants.is_empty() {
        recheck_session_during_fleet(state, &signed, resolved.as_super_admin).await?;
        return Err(Refusal::NotFound);
    }
    if overflowed_rows {
        drop(permit);
        return Err(Refusal::ExportTooLarge(ExportLimitDetail::Rows {
            count: total_rows,
            limit: row_limit,
            is_pdf: query.format.is_pdf(),
        }));
    }

    devices.sort_by(|a, b| a.1.device_id.cmp(&b.1.device_id));
    tenants.sort_by(|a, b| a.tenant_name.cmp(&b.tenant_name).then_with(|| a.tenant_id.cmp(&b.tenant_id)));

    let scope_label = if query.tenant_id.is_some() && tenants.len() == 1 {
        format!("fleet (tenant: {} ({}))", tenants[0].tenant_name, tenants[0].tenant_id.as_str())
    } else {
        format!("fleet ({} active tenants)", tenants.len())
    };
    let filters_label = format_inventory_filters(&query, filtered_site_name.as_deref());
    let model = InventoryExportModel {
        eval_now_ms,
        scope_label,
        filters_label,
        global_policy_version: expected_gpv,
        builtin_policy_version: expected_bpv,
        single_tenant_policy_revision: None,
        totals,
        tenants,
        devices,
    };

    let fmt = query.format;
    let (permit, rendered) = tokio::task::spawn_blocking(move || {
        let result = match fmt {
            ExportFormat::Csv => render_inventory_csv(&model, max_bytes),
            ExportFormat::Pdf => render_inventory_pdf(&model, max_bytes),
        };
        (permit, result)
    })
    .await
    .map_err(|_| Refusal::Internal)?;
    let rendered = rendered.map_err(|_| Refusal::ExportTooLarge(ExportLimitDetail::Bytes))?;

    let fleet_path =
        if resolved.as_super_admin { FleetPath::SuperAdmin } else { FleetPath::Operator { included_tenants } };
    presend_verify_fleet(state, &signed, &fleet_path, SA_VIEW_INVENTORY_EXPORT, explicit_filter).await?;
    file_response(state, connection, "inventory", fmt, eval_now_ms, rendered, permit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_298_export_query_parsers_require_format_and_reject_bad_params() {
        let id = Id::from_bytes([0x11; 16]);
        // Missing format is rejected on all three families.
        assert_eq!(parse_patch_export_query(None, true), Err(Refusal::BadRequest));
        assert_eq!(parse_defender_export_query(Some(""), true), Err(Refusal::BadRequest));
        assert_eq!(parse_inventory_export_query(Some("ring=canary"), false), Err(Refusal::BadRequest));

        // Passing tenant_id on a tenant route is rejected.
        assert_eq!(
            parse_patch_export_query(Some(&format!("format=csv&tenant_id={id}")), false),
            Err(Refusal::BadRequest)
        );
        assert_eq!(
            parse_defender_export_query(Some(&format!("format=pdf&tenant_id={id}")), false),
            Err(Refusal::BadRequest)
        );
        assert_eq!(
            parse_inventory_export_query(Some(&format!("format=csv&tenant_id={id}")), false),
            Err(Refusal::BadRequest)
        );

        // Duplicate/unknown/control-char params rejected.
        assert_eq!(parse_patch_export_query(Some("format=csv&format=pdf"), true), Err(Refusal::BadRequest));
        assert_eq!(parse_patch_export_query(Some("format=xlsx"), true), Err(Refusal::BadRequest));
        assert_eq!(parse_patch_export_query(Some("format=csv&q=bad%0A"), true), Err(Refusal::BadRequest));
        assert_eq!(parse_defender_export_query(Some("format=pdf&unknown=1"), true), Err(Refusal::BadRequest));
        assert_eq!(parse_inventory_export_query(Some("format=csv&q="), true), Err(Refusal::BadRequest));

        // Valid queries succeed.
        let p = parse_patch_export_query(
            Some(&format!("format=pdf&tenant_id={id}&ring=canary&state=behind&servicing=out_of_servicing&q=srv")),
            true,
        )
        .expect("valid patch query");
        assert_eq!(p.format, ExportFormat::Pdf);
        assert_eq!(p.ring, Some(DeviceRing::Canary));
        assert_eq!(p.state, Some(PatchDeviceState::Behind));
        assert_eq!(p.servicing, Some(PatchServicingStatus::OutOfServicing));
        assert_eq!(p.q.as_deref(), Some("srv"));

        let d = parse_defender_export_query(
            Some("format=csv&status=failing&df56_state=defender_off&owner=group_policy"),
            false,
        )
        .expect("valid defender query");
        assert_eq!(d.format, ExportFormat::Csv);
        assert_eq!(d.status, Some(ComplianceStatus::Failing));
        assert_eq!(d.df56_state, Some(ComplianceState::DefenderOff));
        assert_eq!(d.owner, Some(PolicyOwner::GroupPolicy));

        let inv = parse_inventory_export_query(Some("format=pdf&ring=critical&q=ws"), false).expect("valid inv query");
        assert_eq!(inv.format, ExportFormat::Pdf);
        assert_eq!(inv.ring, Some(DeviceRing::Critical));
        assert_eq!(inv.q.as_deref(), Some("ws"));
    }
}
