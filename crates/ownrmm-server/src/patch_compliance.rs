//! Operator patch compliance rollups, paginated device drilldown, fleet-wide pending reboots, and
//! per-device rolling-year patch history (`P3.3b`; `docs/spec/multi-tenancy.md`, `MT-293` to `MT-297`;
//! `docs/spec/patching.md`, `WU-21` to `WU-180`).
//!
//! Seven read-only `GET` routes (never renewing sessions, `Q-45`):
//! - `GET /api/v1/patch-compliance/summary` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/patch-compliance/summary` (`Action::SeeDevices`)
//! - `GET /api/v1/patch-compliance/devices` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/patch-compliance/devices` (`Action::SeeDevices`)
//! - `GET /api/v1/patch-compliance/pending-reboots` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/patch-compliance/pending-reboots` (`Action::SeeDevices`)
//! - `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/patch-history` (`Action::SeeDevices`)
//!
//! All evaluation helpers are `pub(crate)` so `P3.3c` frozen-scope CSV/PDF exports (`WU-109`) evaluate
//! the exact same `REPEATABLE READ` snapshot through the exact same `ownrmm-policy` functions.

use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::cross_tenant::{self, SaPatchComplianceScope};
use ownrmm_db::{
    DeviceCompiledPolicyDoc, DevicePatchHistorySnapshot, ErrorKind, SnapshotActiveDecision, SnapshotDevice,
    SnapshotException, SnapshotHistoricalHold, SnapshotOpenOutcome, SnapshotPatchReport, StoredEvidenceReleaseKind,
    StoredPatchEvidence, StoredPatchEvidenceState, StoredPatchLatencyTargets, SuperAdminView,
    TenantPatchComplianceSnapshot, TenantPendingRebootsSnapshot, TenantScope,
};
use ownrmm_policy::{
    ActiveDecisionInput, Cause, Decided, DevicePatchEvalInput, EvaluatedDevicePatch, Evidence, EvidenceRowInput,
    ExplicitExceptionInput, HeartbeatPendingRebootInput, HistoricalHoldInput, LIFECYCLE_TABLE_VERSION, Offer,
    OpenOutcomeInput, PatchEvidenceState, PatchLatencyTargets, PatchSummaryAccumulator, PendingRebootEvalInput,
    StoredReleaseEvidence, StoredReleaseEvidenceKind, SummarySiteMeta, UpdateSettings, decide,
    evaluate_device_patch_compliance, evaluate_device_pending_reboot, pending_reboot_priority, pending_reboot_sort_key,
};
use ownrmm_proto::api::{
    DevicePatchHistoryResponse, DeviceRing, PatchComplianceDeviceRow, PatchComplianceDevicesResponse,
    PatchComplianceSummaryResponse, PatchDeviceState, PatchLatencyTargetsResponse, PatchServicingStatus,
    PendingRebootDeviceRow, PendingRebootsResponse, UpdateCause,
};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::{IncompleteReason, PatchDecision, PatchReport, PatchSnapshot, UpdateIdentity};
use ownrmm_proto::policy::{
    CompiledPolicyDocument, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, PolicyLevel, WINDOWS_UPDATE_FAMILY,
    WINDOWS_UPDATE_SCHEMA_V1_0,
};

use crate::access::Granted;
use crate::authz::{Action, Facts, Verdict, decide as decide_authz};
use crate::devices::DEVICE_PARAMETER;
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};
use crate::update_decisions::read_ms;

/// Maximum decoded UTF-8 bytes accepted for the hostname substring filter `q` (`MT-294`, `MT-295`).
pub const MAX_PATCH_COMPLIANCE_QUERY_BYTES: usize = 64;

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

fn parse_ring_query(raw: &str) -> Result<DeviceRing, Refusal> {
    match raw {
        "canary" => Ok(DeviceRing::Canary),
        "standard" => Ok(DeviceRing::Standard),
        "critical" => Ok(DeviceRing::Critical),
        _ => Err(Refusal::BadRequest),
    }
}

/// Composite keyset cursor for `/pending-reboots`: `<priority>.<since_ms_or_none>.<device_id>` (`MT-295`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingRebootCursor {
    priority: u8,
    since_key: u64,
    device_id: Id,
}

impl PendingRebootCursor {
    fn parse(raw: &str) -> Result<Self, Refusal> {
        let mut parts = raw.split('.');
        let (Some(prio), Some(since), Some(dev), None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refusal::BadRequest);
        };
        let priority = match prio {
            "0" => 0,
            "1" => 1,
            "2" => 2,
            _ => return Err(Refusal::BadRequest),
        };
        let since_key = if since == "none" { u64::MAX } else { read_ms(since)? };
        let device_id = Id::parse(dev).map_err(|_| Refusal::BadRequest)?;
        Ok(Self { priority, since_key, device_id })
    }

    fn format_for(row: &PendingRebootDeviceRow) -> String {
        let prio = pending_reboot_priority(row.problem);
        let since = row.since_ms.map_or_else(|| "none".to_owned(), |ms| ms.to_string());
        format!("{prio}.{since}.{}", row.device_id.as_str())
    }

    fn key(&self) -> (u8, u64, &Id) {
        (self.priority, self.since_key, &self.device_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SummaryQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    ring: Option<DeviceRing>,
    state: Option<PatchDeviceState>,
    servicing: Option<PatchServicingStatus>,
}

fn parse_summary_query(query: Option<&str>, allow_tenant_id: bool) -> Result<SummaryQuery, Refusal> {
    let mut parsed = SummaryQuery { tenant_id: None, site_id: None, ring: None, state: None, servicing: None };
    let Some(query) = query.filter(|q| !q.is_empty()) else { return Ok(parsed) };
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
            "ring" => {
                if parsed.ring.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.ring = Some(parse_ring_query(value)?);
            }
            "state" => {
                if parsed.state.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.state = Some(PatchDeviceState::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "servicing" => {
                if parsed.servicing.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.servicing = Some(PatchServicingStatus::parse(value).ok_or(Refusal::BadRequest)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DevicesQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    ring: Option<DeviceRing>,
    state: Option<PatchDeviceState>,
    servicing: Option<PatchServicingStatus>,
    q: Option<String>,
    after: Option<Id>,
    limit: u32,
}

fn parse_devices_query(
    query: Option<&str>,
    allow_tenant_id: bool,
    default_limit: u32,
    max_limit: u32,
) -> Result<DevicesQuery, Refusal> {
    let mut parsed = DevicesQuery {
        tenant_id: None,
        site_id: None,
        ring: None,
        state: None,
        servicing: None,
        q: None,
        after: None,
        limit: default_limit.clamp(1, max_limit),
    };
    let Some(query) = query.filter(|q| !q.is_empty()) else { return Ok(parsed) };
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
            "ring" => {
                if parsed.ring.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.ring = Some(parse_ring_query(value)?);
            }
            "state" => {
                if parsed.state.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.state = Some(PatchDeviceState::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "servicing" => {
                if parsed.servicing.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.servicing = Some(PatchServicingStatus::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "q" => {
                if parsed.q.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.q = Some(decode_text_filter(value, MAX_PATCH_COMPLIANCE_QUERY_BYTES)?);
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingRebootsQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    ring: Option<DeviceRing>,
    q: Option<String>,
    after: Option<PendingRebootCursor>,
    limit: u32,
}

fn parse_pending_reboots_query(
    query: Option<&str>,
    allow_tenant_id: bool,
    default_limit: u32,
    max_limit: u32,
) -> Result<PendingRebootsQuery, Refusal> {
    let mut parsed = PendingRebootsQuery {
        tenant_id: None,
        site_id: None,
        ring: None,
        q: None,
        after: None,
        limit: default_limit.clamp(1, max_limit),
    };
    let Some(query) = query.filter(|q| !q.is_empty()) else { return Ok(parsed) };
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
            "ring" => {
                if parsed.ring.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.ring = Some(parse_ring_query(value)?);
            }
            "q" => {
                if parsed.q.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.q = Some(decode_text_filter(value, MAX_PATCH_COMPLIANCE_QUERY_BYTES)?);
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(PendingRebootCursor::parse(value)?);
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

fn hostname_matches(hostname: Option<&str>, q_lower: Option<&str>) -> bool {
    let Some(needle) = q_lower else { return true };
    hostname.is_some_and(|h| h.to_lowercase().contains(needle))
}

// ---------------------------------------------------------------------------------------------------------
// Pure snapshot-to-evaluation bridge (shared with `P3.3c` exports, `WU-109`)
// ---------------------------------------------------------------------------------------------------------

fn to_policy_evidence_kind(kind: StoredEvidenceReleaseKind) -> StoredReleaseEvidenceKind {
    match kind {
        StoredEvidenceReleaseKind::MicrosoftDated => StoredReleaseEvidenceKind::MicrosoftDated,
        StoredEvidenceReleaseKind::Published => StoredReleaseEvidenceKind::Published,
        StoredEvidenceReleaseKind::ServerDeployed => StoredReleaseEvidenceKind::ServerDeployed,
    }
}

fn to_policy_evidence_state(state: StoredPatchEvidenceState) -> PatchEvidenceState {
    match state {
        StoredPatchEvidenceState::Missing => PatchEvidenceState::Missing,
        StoredPatchEvidenceState::Verified => PatchEvidenceState::Verified,
        StoredPatchEvidenceState::Superseded => PatchEvidenceState::Superseded,
        StoredPatchEvidenceState::NoLongerOffered => PatchEvidenceState::NoLongerOffered,
        StoredPatchEvidenceState::ClosedByOperator => PatchEvidenceState::ClosedByOperator,
        StoredPatchEvidenceState::OutOfScope => PatchEvidenceState::OutOfScope,
    }
}

pub(crate) fn convert_targets(t: StoredPatchLatencyTargets) -> PatchLatencyTargets {
    PatchLatencyTargets {
        critical_days: t.critical_days,
        important_days: t.important_days,
        moderate_days: t.moderate_days,
        low_days: t.low_days,
        not_rated_days: t.not_rated_days,
    }
}

fn convert_evidence_rows(rows: &[StoredPatchEvidence]) -> Vec<EvidenceRowInput> {
    rows.iter()
        .map(|r| EvidenceRowInput {
            update_id: r.identity.update_id().clone(),
            revision: r.identity.revision(),
            kb_numbers: r.kb_numbers.clone(),
            kb_truncated: r.kb_truncated,
            title: r.title.clone(),
            classification: r.classification,
            severity: r.severity,
            optional: r.optional,
            beta: r.beta,
            in_scope: r.in_scope,
            attention: r.attention,
            last_decision: r.last_decision,
            first_offered_at_ms: r.first_offered_at_ms,
            last_offered_at_ms: r.last_offered_at_ms,
            currently_offered: r.currently_offered,
            release_evidence: r
                .release_evidence
                .map(|(k, at_ms)| StoredReleaseEvidence { kind: to_policy_evidence_kind(k), at_ms }),
            state: to_policy_evidence_state(r.state),
            verified_at_ms: r.verified.map(|m| m.at_ms),
            verified_time_source: r.verified.map(|m| m.time_source),
            verified_received_at_ms: r.verified_received_at_ms,
            verified_by_operation: r.verified_by_operation,
            verified_policy_sha256: r.verified_policy_sha256.map(|h| h.to_string()),
            closed_at_ms: r.closed_at_ms,
            closed_by_update_id: r.closed_by.as_ref().map(|id| id.update_id().clone()),
            closed_by_revision: r.closed_by.as_ref().map(UpdateIdentity::revision),
            closed_exception_id: r.closed_exception_id.clone(),
            reopened_at_ms: r.reopened_at_ms,
            updated_at_ms: r.updated_at_ms,
        })
        .collect()
}

fn convert_open_outcomes(rows: &[SnapshotOpenOutcome]) -> Vec<OpenOutcomeInput> {
    rows.iter()
        .map(|o| OpenOutcomeInput {
            update_id: o.update_id.clone(),
            revision: o.revision,
            operation: o.operation,
            state: o.state,
            changed: o.changed,
            first_received_at_ms: o.first_received_at_ms,
            last_received_at_ms: o.last_received_at_ms,
        })
        .collect()
}

fn ring_str(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

fn device_matches_level(
    level: PolicyLevel,
    target_id: Option<&str>,
    dev: &SnapshotDevice,
    tags_map: &BTreeMap<String, i32>,
) -> Option<Option<i32>> {
    match level {
        PolicyLevel::Global | PolicyLevel::Tenant => Some(None),
        PolicyLevel::Site => (target_id == Some(dev.site_id.as_str())).then_some(None),
        PolicyLevel::Ring => (target_id == Some(ring_str(dev.ring))).then_some(None),
        PolicyLevel::Tag => target_id.and_then(|t| tags_map.get(t).copied()).map(Some),
        PolicyLevel::Device => (target_id == Some(dev.id.as_str())).then_some(None),
        PolicyLevel::Builtin => None,
    }
}

fn collect_device_active_decisions(
    decisions: &[SnapshotActiveDecision],
    dev: &SnapshotDevice,
    tags_map: &BTreeMap<String, i32>,
    operator_names: &BTreeMap<Id, String>,
) -> Vec<ActiveDecisionInput> {
    decisions
        .iter()
        .filter_map(|d| {
            let tag_priority = device_matches_level(d.level, d.target_id.as_deref(), dev, tags_map)?;
            Some(ActiveDecisionInput {
                id: d.id.clone(),
                key: d.key.clone(),
                decision: d.decision,
                locked: d.locked,
                level: d.level,
                target_id: d.target_id.clone(),
                tag_priority,
                version: d.version,
                reason: d.reason.clone(),
                actor_id: d.actor_id.clone(),
                actor_display_name: operator_names.get(&d.actor_id).cloned(),
                decided_ms: d.decided_ms,
            })
        })
        .collect()
}

fn collect_device_historical_holds(
    holds: &[SnapshotHistoricalHold],
    dev: &SnapshotDevice,
    tags_map: &BTreeMap<String, i32>,
    operator_names: &BTreeMap<Id, String>,
) -> Vec<HistoricalHoldInput> {
    holds
        .iter()
        .filter_map(|h| {
            device_matches_level(h.level, h.target_id.as_deref(), dev, tags_map)?;
            Some(HistoricalHoldInput {
                id: h.id.clone(),
                key: h.key.clone(),
                source: h.source,
                level: h.level,
                target_id: h.target_id.clone(),
                reason: h.reason.clone(),
                actor_id: h.actor_id.clone(),
                actor_display_name: operator_names.get(&h.actor_id).cloned(),
                decided_ms: h.decided_ms,
                ended_ms: h.ended_ms,
            })
        })
        .collect()
}

fn collect_device_exceptions(
    exceptions: &[SnapshotException],
    dev: &SnapshotDevice,
    operator_names: &BTreeMap<Id, String>,
) -> Vec<ExplicitExceptionInput> {
    let empty_tags = BTreeMap::new();
    exceptions
        .iter()
        .filter_map(|e| {
            device_matches_level(e.level, e.target_id.as_deref(), dev, &empty_tags)?;
            Some(ExplicitExceptionInput {
                id: e.id.clone(),
                key: e.key.clone(),
                level: e.level,
                target_id: e.target_id.clone(),
                reason: e.reason.clone(),
                actor_id: e.actor_id.clone(),
                actor_display_name: operator_names.get(&e.actor_id).cloned(),
                recorded_ms: e.recorded_ms,
                closes_missing: e.closes_missing,
            })
        })
        .collect()
}

/// Evaluates every device in a [`TenantPatchComplianceSnapshot`] via `ownrmm-policy` (`MT-293`, `WU-109`).
/// Runs purely in memory after `TenantTx` has been dropped (`MT-23`).
pub(crate) fn evaluate_tenant_snapshot(
    snap: &TenantPatchComplianceSnapshot,
    eval_now_ms: u64,
) -> Vec<EvaluatedDevicePatch> {
    let site_names: BTreeMap<&Id, &str> = snap.sites.iter().map(|s| (&s.id, s.name.as_str())).collect();
    let targets = convert_targets(snap.targets);
    let mut out = Vec::with_capacity(snap.devices.len());

    for dev in &snap.devices {
        let site_name = site_names.get(&dev.site_id).copied().unwrap_or_default().to_owned();
        let tags_map: BTreeMap<String, i32> = snap
            .device_tags
            .get(&dev.id)
            .map(|list| list.iter().map(|(tid, prio)| (tid.as_str().to_owned(), *prio)).collect())
            .unwrap_or_default();
        let projected = snap.policies.get(&dev.id);
        let (report, report_received_at_ms, snapshot_received_at_ms, unreadable_report) =
            match snap.reports.get(&dev.id) {
                Some(SnapshotPatchReport::Readable(r)) => {
                    (Some(&r.report), Some(r.received_at_ms), r.snapshot_received_at_ms, false)
                }
                Some(SnapshotPatchReport::Unreadable) => (None, None, None, true),
                None => (None, None, None, false),
            };
        let evidence_rows = snap.evidence.get(&dev.id).map(|v| convert_evidence_rows(v)).unwrap_or_default();
        let open_outcomes = snap.open_outcomes.get(&dev.id).map(|v| convert_open_outcomes(v)).unwrap_or_default();
        let hb_input = snap
            .heartbeat_pending_reboots
            .get(&dev.id)
            .map(|hb| HeartbeatPendingRebootInput { since_ms: hb.since_ms, reasons: hb.reasons.clone() });
        let active_decisions =
            collect_device_active_decisions(&snap.active_decisions, dev, &tags_map, &snap.operator_names);
        let historical_holds =
            collect_device_historical_holds(&snap.historical_holds, dev, &tags_map, &snap.operator_names);
        let explicit_exceptions = collect_device_exceptions(&snap.exceptions, dev, &snap.operator_names);

        let eval = evaluate_device_patch_compliance(&DevicePatchEvalInput {
            tenant_id: snap.tenant_id.clone(),
            tenant_name: snap.tenant_name.clone(),
            site_id: dev.site_id.clone(),
            site_name,
            device_id: dev.id.clone(),
            hostname: dev.hostname.clone(),
            ring: dev.ring,
            connected: dev.connected,
            last_seen_ms: dev.last_seen_ms,
            enrolled_ms: dev.enrolled_ms,
            revoked_ms: dev.revoked_ms,
            agent_removed_ms: dev.agent_removed_ms,
            device_os_family: dev.os_family,
            os_inventory: snap.os_inventory.get(&dev.id),
            esu_readiness: snap.esu_readiness.get(&dev.id),
            scan_interval_hours: projected.map_or(22, |p| p.scan_interval_hours),
            restart_policy: projected.and_then(|p| p.restart_policy),
            report,
            report_received_at_ms,
            snapshot_received_at_ms,
            unreadable_report,
            evidence_rows: &evidence_rows,
            open_outcomes: &open_outcomes,
            heartbeat_pending_reboot: hb_input.as_ref(),
            explicit_exceptions: &explicit_exceptions,
            active_decisions: &active_decisions,
            historical_holds: &historical_holds,
            targets,
            eval_now_ms,
        });
        out.push(eval);
    }

    out
}

/// Evaluates pending-reboot rows for a lightweight [`TenantPendingRebootsSnapshot`] (`MT-295`).
pub(crate) fn evaluate_tenant_pending_reboots(snap: &TenantPendingRebootsSnapshot) -> Vec<PendingRebootDeviceRow> {
    let mut out = Vec::new();
    for dev in &snap.devices {
        let site_name = snap.sites.get(&dev.site_id).cloned().unwrap_or_default();
        let stored_report = snap.reports.get(&dev.id);
        let open_restart_outcomes =
            snap.open_restart_outcomes.get(&dev.id).map(|v| convert_open_outcomes(v)).unwrap_or_default();
        let hb_input = snap
            .heartbeat_pending_reboots
            .get(&dev.id)
            .map(|hb| HeartbeatPendingRebootInput { since_ms: hb.since_ms, reasons: hb.reasons.clone() });
        let row = evaluate_device_pending_reboot(&PendingRebootEvalInput {
            tenant_id: snap.tenant_id.clone(),
            tenant_name: snap.tenant_name.clone(),
            site_id: dev.site_id.clone(),
            site_name,
            device_id: dev.id.clone(),
            hostname: dev.hostname.clone(),
            ring: dev.ring,
            connected: dev.connected,
            last_seen_ms: dev.last_seen_ms,
            restart_policy: snap.policies.get(&dev.id).and_then(|p| p.restart_policy),
            os_inventory: snap.os_inventory.get(&dev.id),
            report: stored_report.map(|r| &r.report),
            report_received_at_ms: stored_report.map(|r| r.received_at_ms),
            open_restart_outcomes: &open_restart_outcomes,
            heartbeat_pending_reboot: hb_input.as_ref(),
        });
        if let Some(row) = row {
            out.push(row);
        }
    }
    out
}

fn wu64_settings_of(
    report: &PatchReport,
    device: &Id,
    compiled: Option<&DeviceCompiledPolicyDoc>,
) -> Option<UpdateSettings> {
    let Some(named) = report.policy_sha256 else { return Some(UpdateSettings::of(None)) };
    let stored = compiled.filter(|stored| Sha256Hex(stored.sha256) == named)?;
    let families = BTreeMap::from([
        (DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major),
        (WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major),
    ]);
    let document = CompiledPolicyDocument::decode_canonical_bytes(&stored.document, &named, device, &families).ok()?;
    let family = document.families.get(WINDOWS_UPDATE_FAMILY).and_then(|family| family.as_windows_update());
    Some(UpdateSettings::of(family.map(|(_, settings)| settings)))
}

fn wu64_cause_info(cause: Cause) -> UpdateCause {
    match cause {
        Cause::NeverInstalled => UpdateCause::NeverInstalled,
        Cause::UnknownClassification => UpdateCause::UnknownClassification,
        Cause::Unreadable => UpdateCause::Unreadable,
        Cause::Key(key, source) => UpdateCause::Decision { key, level: source.level, decision_id: source.decision_id },
        Cause::ReplacedBy(update_id) => UpdateCause::ReplacedBy { update_id },
        Cause::Setting(setting) => UpdateCause::Setting { setting: setting.to_owned() },
        Cause::NoEvidence => UpdateCause::NoEvidence,
    }
}

fn wu64_causes_by_update_id(
    report: &PatchReport,
    snapshot: &PatchSnapshot,
    settings: Option<&UpdateSettings>,
) -> BTreeMap<Id, UpdateCause> {
    let is_certain = report.collected.time_source == InventoryTimeSource::ServerEstimate;
    let offered: Vec<Offer<'_>> = snapshot.updates.iter().map(|update| Offer { update, unreadable: false }).collect();
    let evidence = Evidence {
        offered: &offered,
        source: snapshot.source.kind,
        replaces: &BTreeMap::new(),
        verified: &BTreeSet::new(),
        unsettled: &BTreeSet::new(),
        now_ms: is_certain.then_some(report.collected.at_ms),
    };
    let decided: BTreeMap<UpdateIdentity, Decided> =
        settings.map(|settings| decide(settings, &evidence)).unwrap_or_default();
    let was_unreadable = snapshot.incomplete.contains(&IncompleteReason::Unreadable);
    let mut out = BTreeMap::new();
    for update in &snapshot.updates {
        let cause = decided.get(&update.identity).and_then(|d| {
            if d.decision == update.decision {
                Some(wu64_cause_info(d.cause.clone()))
            } else {
                (update.decision == PatchDecision::Held && was_unreadable).then_some(UpdateCause::Unreadable)
            }
        });
        if let Some(c) = cause {
            out.insert(update.identity.update_id().clone(), c);
        }
    }
    out
}

/// Evaluates a single-device [`DevicePatchHistorySnapshot`] into [`DevicePatchHistoryResponse`] (`MT-296`).
pub(crate) fn evaluate_device_history_snapshot(
    snap: &DevicePatchHistorySnapshot,
    eval_now_ms: u64,
) -> DevicePatchHistoryResponse {
    let dev = &snap.device;
    let tags_map: BTreeMap<String, i32> =
        snap.device_tags.iter().map(|(tid, prio)| (tid.as_str().to_owned(), *prio)).collect();
    let (report, report_received_at_ms, snapshot_received_at_ms, unreadable_report) = match &snap.report {
        Some(SnapshotPatchReport::Readable(r)) => {
            (Some(&r.report), Some(r.received_at_ms), r.snapshot_received_at_ms, false)
        }
        Some(SnapshotPatchReport::Unreadable) => (None, None, None, true),
        None => (None, None, None, false),
    };
    let evidence_rows = convert_evidence_rows(&snap.evidence);
    let open_outcomes = convert_open_outcomes(&snap.open_outcomes);
    let hb_input = snap
        .heartbeat_pending_reboot
        .as_ref()
        .map(|hb| HeartbeatPendingRebootInput { since_ms: hb.since_ms, reasons: hb.reasons.clone() });
    let active_decisions =
        collect_device_active_decisions(&snap.active_decisions, dev, &tags_map, &snap.operator_names);
    let historical_holds =
        collect_device_historical_holds(&snap.historical_holds, dev, &tags_map, &snap.operator_names);
    let explicit_exceptions = collect_device_exceptions(&snap.exceptions, dev, &snap.operator_names);
    let targets = convert_targets(snap.targets);

    let mut eval = evaluate_device_patch_compliance(&DevicePatchEvalInput {
        tenant_id: snap.tenant_id.clone(),
        tenant_name: snap.tenant_name.clone(),
        site_id: dev.site_id.clone(),
        site_name: snap.site_name.clone(),
        device_id: dev.id.clone(),
        hostname: dev.hostname.clone(),
        ring: dev.ring,
        connected: dev.connected,
        last_seen_ms: dev.last_seen_ms,
        enrolled_ms: dev.enrolled_ms,
        revoked_ms: dev.revoked_ms,
        agent_removed_ms: dev.agent_removed_ms,
        device_os_family: dev.os_family,
        os_inventory: snap.os_inventory.as_ref(),
        esu_readiness: snap.esu_readiness.as_ref(),
        scan_interval_hours: snap.projected_policy.map_or(22, |p| p.scan_interval_hours),
        restart_policy: snap.projected_policy.and_then(|p| p.restart_policy),
        report,
        report_received_at_ms,
        snapshot_received_at_ms,
        unreadable_report,
        evidence_rows: &evidence_rows,
        open_outcomes: &open_outcomes,
        heartbeat_pending_reboot: hb_input.as_ref(),
        explicit_exceptions: &explicit_exceptions,
        active_decisions: &active_decisions,
        historical_holds: &historical_holds,
        targets,
        eval_now_ms,
    });

    // Attach `WU-64` `decision_cause` for `currently_offered` updates when compiled policy matches (`MT-296`).
    if let Some(rep) = report
        && let Some(snapshot) = &rep.snapshot
    {
        let settings = wu64_settings_of(rep, &dev.id, snap.compiled_policy.as_ref());
        let mut cause_map = wu64_causes_by_update_id(rep, snapshot, settings.as_ref());
        for entry in &mut eval.updates {
            if entry.currently_offered {
                entry.decision_cause = cause_map.remove(&entry.update_id);
            }
        }
    }

    let outcomes_truncated = snap.outcomes_total > u64::try_from(snap.recent_outcomes.len()).unwrap_or(u64::MAX);
    DevicePatchHistoryResponse {
        evaluated_at_ms: eval_now_ms,
        lifecycle_table_version: LIFECYCLE_TABLE_VERSION.to_owned(),
        policy_revision: snap.policy_revision,
        global_policy_version: snap.global_policy_version,
        device: eval.row,
        targets: PatchLatencyTargetsResponse {
            critical_days: snap.targets.critical_days,
            important_days: snap.targets.important_days,
            moderate_days: snap.targets.moderate_days,
            low_days: snap.targets.low_days,
            not_rated_days: snap.targets.not_rated_days,
        },
        latency_by_severity: eval.latency_by_severity,
        updates: eval.updates,
        exceptions: eval.exceptions,
        recent_outcomes: snap.recent_outcomes.clone(),
        outcomes_total: snap.outcomes_total,
        outcomes_truncated,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Fleet tenant loading helpers (`MT-294`, `MT-295`, `MT-94`, `MT-95`)
// ---------------------------------------------------------------------------------------------------------

/// Loaded fleet snapshots for `/summary` and `/devices`.
struct FleetPatchSnapshots {
    eval_now_ms: u64,
    global_policy_version: u64,
    snapshots: Vec<TenantPatchComplianceSnapshot>,
}

/// Loads fleet patch compliance snapshots for `super_admin` via `app.x_sa_active_tenant_scope` + `sa_view_uses`
/// committed strictly before reading any tenant (`MT-94`, `MT-294`, `MT-297`).
/// Returns `Ok(None)` if demoted under lock or mid-loop (caller abandons partial results and runs non-`super_admin`).
async fn super_admin_load_patch_snapshots(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<Option<FleetPatchSnapshots>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let limits = signed.limits();

    let mut change = signed.change(state).await?;
    if !change.session().operator.is_super_admin {
        change.tx.rolled_back().await;
        return Ok(None);
    }
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let eval_now_ms = change.now_ms;
    let global_policy_version = change.tx.global_policy_version().await.map_err(failed)?;

    let tenant_ids = match change
        .tx
        .sa_patch_compliance_scope(&view, tenant_id, site_id, state.bounds.patch_compliance_max_tenants, eval_now_ms)
        .await
    {
        Ok(SaPatchComplianceScope::Ready(ids)) => ids,
        Ok(SaPatchComplianceScope::NotFound) => {
            change.tx.rolled_back().await;
            return Err(Refusal::NotFound);
        }
        Ok(SaPatchComplianceScope::TooManyTenants) => {
            change.tx.rolled_back().await;
            return Err(Refusal::Conflict);
        }
        Err(error) if error.kind() == ErrorKind::Denied => {
            change.tx.rolled_back().await;
            return Err(Refusal::PermissionDenied);
        }
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;

    let mut snapshots = Vec::with_capacity(tenant_ids.len());
    let mut latest_global_version = global_policy_version;
    for (idx, tid) in tenant_ids.into_iter().enumerate() {
        #[cfg(test)]
        if idx == 1 {
            let hook = state.patch_fleet_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            if let Some((entered, proceed)) = hook {
                entered.wait().await;
                proceed.wait().await;
            }
        }
        let _ = idx;
        let Some(scope) = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)? else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if !session.operator.is_super_admin {
                return Ok(None);
            }
            continue;
        };
        if scope.is_read_only() {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if !session.operator.is_super_admin {
                return Ok(None);
            }
            continue;
        }
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if !session.operator.is_super_admin {
            drop(tx);
            return Ok(None);
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let snap = tx.load_patch_compliance_snapshot(site_id, false).await.map_err(failed)?;
        drop(tx);
        if let Some(snap) = snap {
            latest_global_version = snap.global_policy_version;
            snapshots.push(snap);
        }
    }

    if (tenant_id.is_some() || site_id.is_some()) && snapshots.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if !session.operator.is_super_admin {
            return Ok(None);
        }
        return Err(Refusal::NotFound);
    }

    Ok(Some(FleetPatchSnapshots { eval_now_ms, global_policy_version: latest_global_version, snapshots }))
}

/// Loads fleet patch compliance snapshots for either `super_admin` or non-`super_admin` (`MT-294`).
async fn load_fleet_patch_snapshots(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<FleetPatchSnapshots, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    if signed.session.operator.is_super_admin
        && let Some(loaded) = super_admin_load_patch_snapshots(state, signed, tenant_id, site_id).await?
    {
        return Ok(loaded);
    }

    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let all_tenants = cross_tenant::operator_tenants(&state.db, &operator_id).await.map_err(failed)?;

    if all_tenants.len() > state.bounds.fleet_max_tenants {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_patch_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        return Err(Refusal::Conflict);
    }

    if all_tenants.is_empty() {
        let (mut tx, session) = signed.read_session(state).await?;
        let gpv = tx.global_policy_version().await.map_err(failed)?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_patch_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        if tenant_id.is_some() || site_id.is_some() {
            return Err(Refusal::NotFound);
        }
        return Ok(FleetPatchSnapshots {
            eval_now_ms: state.wall.now_ms(),
            global_policy_version: gpv,
            snapshots: Vec::new(),
        });
    }

    let target_tenants: Vec<_> = match tenant_id {
        Some(wanted) => all_tenants.into_iter().filter(|t| &t.tenant == wanted).collect(),
        None => all_tenants,
    };
    if target_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_patch_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        return Err(Refusal::NotFound);
    }

    let eval_now_ms = state.wall.now_ms();
    let limits = signed.limits();
    let mut snapshots = Vec::with_capacity(target_tenants.len());
    let mut global_policy_version = 0u64;
    let mut saw_any_tenant = false;

    for op_tenant in target_tenants {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &op_tenant.tenant).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if session.operator.is_super_admin
                && let Some(loaded) = super_admin_load_patch_snapshots(state, signed, tenant_id, site_id).await?
            {
                return Ok(loaded);
            }
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if session.operator.is_super_admin {
            drop(tx);
            if let Some(loaded) = super_admin_load_patch_snapshots(state, signed, tenant_id, site_id).await? {
                return Ok(loaded);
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
        if !matches!(decide_authz(Action::SeeDevices, role, Facts::none()), Verdict::Allowed { step_up: false }) {
            continue;
        }
        let snap = tx.load_patch_compliance_snapshot(site_id, false).await.map_err(failed)?;
        drop(tx);
        if let Some(snap) = snap {
            saw_any_tenant = true;
            global_policy_version = snap.global_policy_version;
            snapshots.push(snap);
        }
    }

    if (tenant_id.is_some() || site_id.is_some()) && !saw_any_tenant {
        return Err(Refusal::NotFound);
    }
    if !saw_any_tenant {
        let (mut tx, _) = signed.read_session(state).await?;
        global_policy_version = tx.global_policy_version().await.map_err(failed)?;
        drop(tx);
    }

    Ok(FleetPatchSnapshots { eval_now_ms, global_policy_version, snapshots })
}

struct FleetPendingRebootSnapshots {
    eval_now_ms: u64,
    snapshots: Vec<TenantPendingRebootsSnapshot>,
}

async fn super_admin_load_pending_reboot_snapshots(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<Option<FleetPendingRebootSnapshots>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let limits = signed.limits();

    let mut change = signed.change(state).await?;
    if !change.session().operator.is_super_admin {
        change.tx.rolled_back().await;
        return Ok(None);
    }
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let eval_now_ms = change.now_ms;

    let tenant_ids = match change
        .tx
        .sa_patch_compliance_scope(&view, tenant_id, site_id, state.bounds.patch_compliance_max_tenants, eval_now_ms)
        .await
    {
        Ok(SaPatchComplianceScope::Ready(ids)) => ids,
        Ok(SaPatchComplianceScope::NotFound) => {
            change.tx.rolled_back().await;
            return Err(Refusal::NotFound);
        }
        Ok(SaPatchComplianceScope::TooManyTenants) => {
            change.tx.rolled_back().await;
            return Err(Refusal::Conflict);
        }
        Err(error) if error.kind() == ErrorKind::Denied => {
            change.tx.rolled_back().await;
            return Err(Refusal::PermissionDenied);
        }
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;

    let mut snapshots = Vec::with_capacity(tenant_ids.len());
    for (idx, tid) in tenant_ids.into_iter().enumerate() {
        #[cfg(test)]
        if idx == 1 {
            let hook = state.patch_fleet_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            if let Some((entered, proceed)) = hook {
                entered.wait().await;
                proceed.wait().await;
            }
        }
        let _ = idx;
        let Some(scope) = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)? else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if !session.operator.is_super_admin {
                return Ok(None);
            }
            continue;
        };
        if scope.is_read_only() {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if !session.operator.is_super_admin {
                return Ok(None);
            }
            continue;
        }
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if !session.operator.is_super_admin {
            drop(tx);
            return Ok(None);
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let snap = tx.load_pending_reboots_snapshot(site_id, false).await.map_err(failed)?;
        drop(tx);
        if let Some(snap) = snap {
            snapshots.push(snap);
        }
    }

    if (tenant_id.is_some() || site_id.is_some()) && snapshots.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if !session.operator.is_super_admin {
            return Ok(None);
        }
        return Err(Refusal::NotFound);
    }

    Ok(Some(FleetPendingRebootSnapshots { eval_now_ms, snapshots }))
}

async fn load_fleet_pending_reboot_snapshots(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<FleetPendingRebootSnapshots, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    if signed.session.operator.is_super_admin
        && let Some(loaded) = super_admin_load_pending_reboot_snapshots(state, signed, tenant_id, site_id).await?
    {
        return Ok(loaded);
    }

    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let all_tenants = cross_tenant::operator_tenants(&state.db, &operator_id).await.map_err(failed)?;

    if all_tenants.len() > state.bounds.fleet_max_tenants {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_pending_reboot_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        return Err(Refusal::Conflict);
    }

    if all_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_pending_reboot_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        if tenant_id.is_some() || site_id.is_some() {
            return Err(Refusal::NotFound);
        }
        return Ok(FleetPendingRebootSnapshots { eval_now_ms: state.wall.now_ms(), snapshots: Vec::new() });
    }

    let target_tenants: Vec<_> = match tenant_id {
        Some(wanted) => all_tenants.into_iter().filter(|t| &t.tenant == wanted).collect(),
        None => all_tenants,
    };
    if target_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_pending_reboot_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        return Err(Refusal::NotFound);
    }

    let eval_now_ms = state.wall.now_ms();
    let limits = signed.limits();
    let mut snapshots = Vec::with_capacity(target_tenants.len());
    let mut matched = false;

    for op_tenant in target_tenants {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &op_tenant.tenant).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if session.operator.is_super_admin
                && let Some(loaded) =
                    super_admin_load_pending_reboot_snapshots(state, signed, tenant_id, site_id).await?
            {
                return Ok(loaded);
            }
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if session.operator.is_super_admin {
            drop(tx);
            if let Some(loaded) = super_admin_load_pending_reboot_snapshots(state, signed, tenant_id, site_id).await? {
                return Ok(loaded);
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
        if !matches!(decide_authz(Action::SeeDevices, role, Facts::none()), Verdict::Allowed { step_up: false }) {
            continue;
        }
        let snap = tx.load_pending_reboots_snapshot(site_id, false).await.map_err(failed)?;
        drop(tx);
        if let Some(snap) = snap {
            matched = true;
            snapshots.push(snap);
        }
    }

    if (tenant_id.is_some() || site_id.is_some()) && !matched {
        return Err(Refusal::NotFound);
    }

    Ok(FleetPendingRebootSnapshots { eval_now_ms, snapshots })
}

fn build_summary_response(
    snapshots: &[TenantPatchComplianceSnapshot],
    query: &SummaryQuery,
    eval_now_ms: u64,
    global_policy_version: u64,
    single_tenant_policy_revision: Option<u64>,
    sites_cap: usize,
) -> PatchComplianceSummaryResponse {
    let mut acc = PatchSummaryAccumulator::new(sites_cap);
    for snap in snapshots {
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
        for eval in evaluate_tenant_snapshot(snap, eval_now_ms) {
            if let Some(ring) = query.ring
                && eval.row.ring != ring
            {
                continue;
            }
            if let Some(state) = query.state
                && eval.row.state != state
            {
                continue;
            }
            if let Some(servicing) = query.servicing
                && eval.row.servicing.status != servicing
            {
                continue;
            }
            acc.push_device(snap.policy_revision, &eval);
        }
    }
    acc.finish(eval_now_ms, global_policy_version, single_tenant_policy_revision)
}

fn build_devices_response(
    snapshots: &[TenantPatchComplianceSnapshot],
    query: &DevicesQuery,
    eval_now_ms: u64,
) -> PatchComplianceDevicesResponse {
    let q_lower = query.q.as_deref().map(str::to_lowercase);
    let mut matching: Vec<PatchComplianceDeviceRow> = Vec::new();
    for snap in snapshots {
        for eval in evaluate_tenant_snapshot(snap, eval_now_ms) {
            if let Some(ring) = query.ring
                && eval.row.ring != ring
            {
                continue;
            }
            if let Some(state) = query.state
                && eval.row.state != state
            {
                continue;
            }
            if let Some(servicing) = query.servicing
                && eval.row.servicing.status != servicing
            {
                continue;
            }
            if !hostname_matches(eval.row.hostname.as_deref(), q_lower.as_deref()) {
                continue;
            }
            matching.push(eval.row);
        }
    }
    matching.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let total_matching = u64::try_from(matching.len()).unwrap_or(u64::MAX);

    let limit = usize::try_from(query.limit).unwrap_or(usize::MAX);
    let mut iter = matching.into_iter().filter(|d| query.after.as_ref().is_none_or(|cursor| d.device_id > *cursor));
    let mut page: Vec<PatchComplianceDeviceRow> = iter.by_ref().take(limit).collect();
    let has_more = iter.next().is_some();
    let next_cursor = has_more.then(|| page.last().map(|d| d.device_id.as_str().to_owned())).flatten();
    page.shrink_to_fit();

    PatchComplianceDevicesResponse {
        evaluated_at_ms: eval_now_ms,
        lifecycle_table_version: LIFECYCLE_TABLE_VERSION.to_owned(),
        total_matching,
        devices: page,
        next_cursor,
    }
}

fn build_pending_reboots_response(
    snapshots: &[TenantPendingRebootsSnapshot],
    query: &PendingRebootsQuery,
    eval_now_ms: u64,
) -> PendingRebootsResponse {
    let q_lower = query.q.as_deref().map(str::to_lowercase);
    let mut matching: Vec<PendingRebootDeviceRow> = Vec::new();
    for snap in snapshots {
        for row in evaluate_tenant_pending_reboots(snap) {
            if let Some(ring) = query.ring
                && row.ring != ring
            {
                continue;
            }
            if !hostname_matches(row.hostname.as_deref(), q_lower.as_deref()) {
                continue;
            }
            matching.push(row);
        }
    }

    matching.sort_by(|a, b| pending_reboot_sort_key(a).cmp(&pending_reboot_sort_key(b)));
    let total_matching = u64::try_from(matching.len()).unwrap_or(u64::MAX);
    let restart_not_observed_count =
        u64::try_from(matching.iter().filter(|r| pending_reboot_priority(r.problem) == 0).count()).unwrap_or(u64::MAX);

    let limit = usize::try_from(query.limit).unwrap_or(usize::MAX);
    let mut iter = matching
        .into_iter()
        .filter(|r| query.after.as_ref().is_none_or(|cursor| pending_reboot_sort_key(r) > cursor.key()));
    let page: Vec<PendingRebootDeviceRow> = iter.by_ref().take(limit).collect();
    let has_more = iter.next().is_some();
    let next_cursor = has_more.then(|| page.last().map(PendingRebootCursor::format_for)).flatten();

    PendingRebootsResponse {
        evaluated_at_ms: eval_now_ms,
        total_matching,
        restart_not_observed_count,
        devices: page,
        next_cursor,
    }
}

// ---------------------------------------------------------------------------------------------------------
// HTTP Handlers (`MT-294` to `MT-296`)
// ---------------------------------------------------------------------------------------------------------

/// `GET /api/v1/patch-compliance/summary` (`MT-294`).
pub async fn fleet_summary(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_summary(&state.0, signed, request.uri().query()).await)
}

async fn try_fleet_summary(state: &Shared, signed: Signed, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let query = parse_summary_query(raw_query, true)?;
    let loaded = load_fleet_patch_snapshots(state, &signed, query.tenant_id.as_ref(), query.site_id.as_ref()).await?;
    let response = build_summary_response(
        &loaded.snapshots,
        &query,
        loaded.eval_now_ms,
        loaded.global_policy_version,
        None,
        state.bounds.patch_compliance_summary_sites_max,
    );
    Ok(respond::body(StatusCode::OK, &response))
}

/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/summary` (`MT-294`).
pub async fn tenant_summary(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_summary(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_summary(state: &Shared, granted: Granted, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_summary_query(raw_query, false)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let eval_now_ms = state.wall.now_ms();
    let include_inactive = reading.tenant_archived;
    let snap = reading
        .tx
        .load_patch_compliance_snapshot(query.site_id.as_ref(), include_inactive)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let response = build_summary_response(
        std::slice::from_ref(&snap),
        &query,
        eval_now_ms,
        snap.global_policy_version,
        Some(snap.policy_revision),
        state.bounds.patch_compliance_summary_sites_max,
    );
    Ok(respond::body(StatusCode::OK, &response))
}

/// `GET /api/v1/patch-compliance/devices` (`MT-294`).
pub async fn fleet_devices(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_devices(&state.0, signed, request.uri().query()).await)
}

async fn try_fleet_devices(state: &Shared, signed: Signed, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let query = parse_devices_query(
        raw_query,
        true,
        state.bounds.patch_compliance_page,
        state.bounds.patch_compliance_page_max,
    )?;
    let loaded = load_fleet_patch_snapshots(state, &signed, query.tenant_id.as_ref(), query.site_id.as_ref()).await?;
    let response = build_devices_response(&loaded.snapshots, &query, loaded.eval_now_ms);
    Ok(respond::body(StatusCode::OK, &response))
}

/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/devices` (`MT-294`).
pub async fn tenant_devices(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_devices(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_devices(state: &Shared, granted: Granted, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_devices_query(
        raw_query,
        false,
        state.bounds.patch_compliance_page,
        state.bounds.patch_compliance_page_max,
    )?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let eval_now_ms = state.wall.now_ms();
    let include_inactive = reading.tenant_archived;
    let snap = reading
        .tx
        .load_patch_compliance_snapshot(query.site_id.as_ref(), include_inactive)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let response = build_devices_response(std::slice::from_ref(&snap), &query, eval_now_ms);
    Ok(respond::body(StatusCode::OK, &response))
}

/// `GET /api/v1/patch-compliance/pending-reboots` (`MT-295`).
pub async fn fleet_pending_reboots(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_pending_reboots(&state.0, signed, request.uri().query()).await)
}

async fn try_fleet_pending_reboots(
    state: &Shared,
    signed: Signed,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let query = parse_pending_reboots_query(
        raw_query,
        true,
        state.bounds.patch_compliance_page,
        state.bounds.patch_compliance_page_max,
    )?;
    let loaded =
        load_fleet_pending_reboot_snapshots(state, &signed, query.tenant_id.as_ref(), query.site_id.as_ref()).await?;
    let response = build_pending_reboots_response(&loaded.snapshots, &query, loaded.eval_now_ms);
    Ok(respond::body(StatusCode::OK, &response))
}

/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/pending-reboots` (`MT-295`).
pub async fn tenant_pending_reboots(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_pending_reboots(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_pending_reboots(
    state: &Shared,
    granted: Granted,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_pending_reboots_query(
        raw_query,
        false,
        state.bounds.patch_compliance_page,
        state.bounds.patch_compliance_page_max,
    )?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let eval_now_ms = state.wall.now_ms();
    let include_inactive = reading.tenant_archived;
    let snap = reading
        .tx
        .load_pending_reboots_snapshot(query.site_id.as_ref(), include_inactive)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let response = build_pending_reboots_response(std::slice::from_ref(&snap), &query, eval_now_ms);
    Ok(respond::body(StatusCode::OK, &response))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/patch-history` (`MT-296`).
pub async fn device_history(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_device_history(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_device_history(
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
    let snap = reading
        .tx
        .load_device_patch_history_snapshot(&device_id, state.bounds.patch_history_outcomes_max)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let response = evaluate_device_history_snapshot(&snap, eval_now_ms);
    Ok(respond::body(StatusCode::OK, &response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_294_mt_295_query_and_cursor_parsers_reject_malformed_inputs() {
        let uuid = "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f0";
        let s = parse_summary_query(
            Some(&format!("tenant_id={uuid}&site_id={uuid}&ring=canary&state=behind&servicing=esu_covered")),
            true,
        )
        .expect("valid summary query");
        assert_eq!(s.ring, Some(DeviceRing::Canary));
        assert_eq!(s.state, Some(PatchDeviceState::Behind));
        assert_eq!(s.servicing, Some(PatchServicingStatus::EsuCovered));
        assert_eq!(parse_summary_query(Some(&format!("tenant_id={uuid}")), false), Err(Refusal::BadRequest));

        let pr = parse_pending_reboots_query(
            Some(&format!("tenant_id={uuid}&after=0.0.{uuid}&limit=50&q=lab+pc")),
            true,
            100,
            200,
        )
        .expect("valid pending reboots query");
        assert_eq!(pr.after.as_ref().map(|c| (c.priority, c.since_key)), Some((0, 0)));
        assert_eq!(pr.q.as_deref(), Some("lab pc"));

        let pr_none = PendingRebootCursor::parse(&format!("2.none.{uuid}")).expect("none cursor");
        assert_eq!((pr_none.priority, pr_none.since_key), (2, u64::MAX));

        for bad in [
            format!("3.0.{uuid}"),
            format!("0.00.{uuid}"),
            format!("0.01.{uuid}"),
            format!("0.-1.{uuid}"),
            format!("0.+1.{uuid}"),
            format!("0.9007199254740992.{uuid}"),
            "0.0.not-a-uuid".to_owned(),
            format!("0.0.{uuid}.extra"),
        ] {
            assert_eq!(PendingRebootCursor::parse(&bad), Err(Refusal::BadRequest), "{bad}");
        }

        for bad in ["limit=0", "limit=201", "limit=+10", "limit=010", "q=", "q=%00", "unknown=1", "ring=bogus"] {
            assert_eq!(parse_devices_query(Some(bad), true, 100, 200), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
