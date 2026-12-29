//! Pure patch compliance evaluation, per-`UpdateID` revision grouping, `WU-107` exception/hold matching,
//! `WU-110` pending-reboot normalization/ordering, and rollup aggregation
//! (`docs/spec/multi-tenancy.md`, `MT-293` to `MT-296`; `docs/spec/patching.md`, `WU-21` to `WU-180`).
//!
//! Zero I/O, zero system clock, integer arithmetic only. Shared identically by `P3.3b` dashboard APIs
//! and `P3.3c` frozen-scope exports (`WU-109`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::api::{
    DevicePatchHistoryEntry, DeviceRing, DeviceScanAttempt, DeviceUpdateWindow, LastRestartInfo,
    PatchComplianceDeviceRow, PatchComplianceSummaryResponse, PatchDeviceState, PatchEvidenceLifecycleState,
    PatchEvidenceRevisionInfo, PatchExceptionRef, PatchExceptionSource, PatchLatencyBucket, PatchLatencyBySeverity,
    PatchLatencyCounts, PatchLatencyOutsideReason, PatchRestartPolicy, PatchRingRollup, PatchServicingCounts,
    PatchServicingInfo, PatchServicingStatus, PatchSiteRollup, PatchStateCounts, PatchStoredEvidenceKind,
    PatchTenantRollup, PatchUnknownServicingReason, PendingRebootCause, PendingRebootDeviceRow,
};
use ownrmm_proto::encoding::{Id, OsFamily};
use ownrmm_proto::inventory::{EsuReadiness, InventoryTimeSource, ObservationStatus, OsInventory, PendingRebootReason};
use ownrmm_proto::patch::{
    AttentionReason, Classification, IncompleteReason, Moment, OutcomeOperation, OutcomeState, PatchControl,
    PatchControlState, PatchDecision, PatchReport, PatchSeverity, PatchSnapshot, RestartCause, RestartProblem,
    RestartReport, RestartState, SourceKind, UpdateManager, is_in_scope, validate_release_evidence,
};
use ownrmm_proto::policy::{
    ApprovalLimit, DecisionSource, PolicyLevel, RestartPolicy, ScalarOverride, UpdateDecision, UpdateKey,
};

use crate::patch_compliance::{
    BEHIND_FALLBACK_TARGET_DAYS, DevicePatchState, DevicePatchStateInput, LatencyBucket, MissingUpdateFact,
    OutsideReason, PATCH_DAY_MS, PatchEvidenceState, PatchLatencyTargets, StoredReleaseEvidence,
    StoredReleaseEvidenceKind, UpdateLatencyInput, classify_patch_device_state, classify_update_latency,
    effective_release_ms, select_best_release_evidence,
};
use crate::servicing::{
    LIFECYCLE_TABLE_VERSION, OutOfServicingReason, ServicingInput, ServicingStatus, UnknownServicingReason,
    WindowsProduct, active_windows_10_esu_year, evaluate_servicing,
};
use crate::updates::{DecisionLayer, fold_decisions_unbounded, is_snapshot_current};

/// Converts `ownrmm_proto::policy::RestartPolicy` into the API enum `PatchRestartPolicy`.
#[must_use]
pub const fn to_api_restart_policy(policy: RestartPolicy) -> PatchRestartPolicy {
    match policy {
        RestartPolicy::Suppress => PatchRestartPolicy::Suppress,
        RestartPolicy::Notify => PatchRestartPolicy::Notify,
        RestartPolicy::WindowOnly => PatchRestartPolicy::WindowOnly,
    }
}

/// Converts `DevicePatchState` into the API enum `PatchDeviceState`.
#[must_use]
pub const fn to_api_device_state(state: DevicePatchState) -> PatchDeviceState {
    match state {
        DevicePatchState::OutOfServicing => PatchDeviceState::OutOfServicing,
        DevicePatchState::NeverScanned => PatchDeviceState::NeverScanned,
        DevicePatchState::Stale => PatchDeviceState::Stale,
        DevicePatchState::Unverified => PatchDeviceState::Unverified,
        DevicePatchState::Behind => PatchDeviceState::Behind,
        DevicePatchState::RestartPending => PatchDeviceState::RestartPending,
        DevicePatchState::Waiting => PatchDeviceState::Waiting,
        DevicePatchState::Current => PatchDeviceState::Current,
    }
}

/// Converts `StoredReleaseEvidenceKind` into the API enum `PatchStoredEvidenceKind`.
#[must_use]
pub const fn to_api_evidence_kind(kind: StoredReleaseEvidenceKind) -> PatchStoredEvidenceKind {
    match kind {
        StoredReleaseEvidenceKind::MicrosoftDated => PatchStoredEvidenceKind::MicrosoftDated,
        StoredReleaseEvidenceKind::Published => PatchStoredEvidenceKind::Published,
        StoredReleaseEvidenceKind::ServerDeployed => PatchStoredEvidenceKind::ServerDeployed,
    }
}

/// Converts `PatchEvidenceState` into the API enum `PatchEvidenceLifecycleState`.
#[must_use]
pub const fn to_api_evidence_state(state: PatchEvidenceState) -> PatchEvidenceLifecycleState {
    match state {
        PatchEvidenceState::Missing => PatchEvidenceLifecycleState::Missing,
        PatchEvidenceState::Verified => PatchEvidenceLifecycleState::Verified,
        PatchEvidenceState::Superseded => PatchEvidenceLifecycleState::Superseded,
        PatchEvidenceState::NoLongerOffered => PatchEvidenceLifecycleState::NoLongerOffered,
        PatchEvidenceState::ClosedByOperator => PatchEvidenceLifecycleState::ClosedByOperator,
        PatchEvidenceState::OutOfScope => PatchEvidenceLifecycleState::OutOfScope,
    }
}

/// Converts `OutsideReason` into the API enum `PatchLatencyOutsideReason`.
#[must_use]
pub const fn to_api_outside_reason(reason: OutsideReason) -> PatchLatencyOutsideReason {
    match reason {
        OutsideReason::OutOfScope => PatchLatencyOutsideReason::OutOfScope,
        OutsideReason::NoReleaseDate => PatchLatencyOutsideReason::NoReleaseDate,
        OutsideReason::OutsideRollingWindow => PatchLatencyOutsideReason::OutsideRollingWindow,
        OutsideReason::NoTarget => PatchLatencyOutsideReason::NoTarget,
        OutsideReason::ReleasedBeforeEnrollment => PatchLatencyOutsideReason::ReleasedBeforeEnrollment,
        OutsideReason::ClosedBeforeTarget => PatchLatencyOutsideReason::ClosedBeforeTarget,
        OutsideReason::SupersededWithoutVerifiedTime => PatchLatencyOutsideReason::SupersededWithoutVerifiedTime,
    }
}

const fn to_api_unknown_servicing(reason: UnknownServicingReason) -> PatchUnknownServicingReason {
    match reason {
        UnknownServicingReason::NonWindows => PatchUnknownServicingReason::NonWindows,
        UnknownServicingReason::UnknownEdition => PatchUnknownServicingReason::UnknownEdition,
        UnknownServicingReason::UnknownBuild => PatchUnknownServicingReason::UnknownBuild,
        UnknownServicingReason::ContradictoryMetadata => PatchUnknownServicingReason::ContradictoryMetadata,
        UnknownServicingReason::UnmatchedRelease => PatchUnknownServicingReason::UnmatchedRelease,
    }
}

/// One stored per-revision evidence row input (or cold-start synthesized snapshot row, `MT-293` item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRowInput {
    /// Update identifier (`UpdateID`).
    pub update_id: Id,
    /// WUA revision number.
    pub revision: u32,
    /// Ascending unique KB numbers (`0..=16`).
    pub kb_numbers: Vec<u32>,
    /// Whether valid KB numbers were truncated at 16.
    pub kb_truncated: bool,
    /// Untrusted title text.
    pub title: String,
    /// Update classification.
    pub classification: Classification,
    /// Optional MSRC severity.
    pub severity: Option<PatchSeverity>,
    /// Whether optional.
    pub optional: bool,
    /// Whether beta.
    pub beta: bool,
    /// Whether in scope for compliance (`WU-103`).
    pub in_scope: bool,
    /// Optional attention reason.
    pub attention: Option<AttentionReason>,
    /// Last reported agent decision.
    pub last_decision: Option<PatchDecision>,
    /// First server receipt time when offered.
    pub first_offered_at_ms: Option<u64>,
    /// Latest server receipt time when offered.
    pub last_offered_at_ms: Option<u64>,
    /// Whether currently offered in the latest snapshot.
    pub currently_offered: bool,
    /// Best stored release evidence.
    pub release_evidence: Option<StoredReleaseEvidence>,
    /// Lifecycle state.
    pub state: PatchEvidenceState,
    /// Verification scan observation time.
    pub verified_at_ms: Option<u64>,
    /// Verification clock source.
    pub verified_time_source: Option<InventoryTimeSource>,
    /// Server receipt time of verification.
    pub verified_received_at_ms: Option<u64>,
    /// Verifying operation (`install` or `observed`).
    pub verified_by_operation: Option<OutcomeOperation>,
    /// Policy SHA-256 that authorized an `install` verification.
    pub verified_policy_sha256: Option<String>,
    /// Server timestamp when closed.
    pub closed_at_ms: Option<u64>,
    /// Superseding update ID (`WU-112` item 1).
    pub closed_by_update_id: Option<Id>,
    /// Superseding update revision (`WU-112` item 1).
    pub closed_by_revision: Option<u32>,
    /// Closing exception ID (`WU-112` item 3).
    pub closed_exception_id: Option<Id>,
    /// Last timestamp when reopened.
    pub reopened_at_ms: Option<u64>,
    /// Last server update timestamp.
    pub updated_at_ms: u64,
}

/// One open outcome from `app.device_patch_outcomes` (`state IN (unknown, installed_unverified, unresolved, restart_pending)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenOutcomeInput {
    /// Update identifier.
    pub update_id: Id,
    /// Revision number.
    pub revision: u32,
    /// Operation (`install` / `observed` / `download`).
    pub operation: OutcomeOperation,
    /// Open outcome state.
    pub state: OutcomeState,
    /// Endpoint moment when state last changed.
    pub changed: Moment,
    /// First time server received this outcome.
    pub first_received_at_ms: u64,
    /// Last time server received this outcome.
    pub last_received_at_ms: u64,
}

/// Heartbeat pending-reboot signal from `app.monitor_states` (`kind = 'pending_reboot' AND last_sample_failing IS TRUE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatPendingRebootInput {
    /// Earliest known server-clock timestamp (`coalesce(first_fail_at, last_reopened_at, opened_at, last_observed_at)`).
    pub since_ms: Option<u64>,
    /// Optional sorted pending-reboot reasons from `monitor_states.last_detail`.
    pub reasons: Vec<PendingRebootReason>,
}

/// One active update decision covering a device (global or tenant, `WU-61`, `WU-107`, `WU-123`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDecisionInput {
    /// Decision identifier.
    pub id: Id,
    /// Decision key (`kb:<n>` or `update:<id>`).
    pub key: UpdateKey,
    /// Decision (`Approve`, `Hold`, or `Decline`).
    pub decision: UpdateDecision,
    /// Whether locked against narrower levels.
    pub locked: bool,
    /// Cascade level.
    pub level: PolicyLevel,
    /// Target identifier or ring name (`None` for `global` / `tenant`).
    pub target_id: Option<String>,
    /// Tag priority for `PolicyLevel::Tag`.
    pub tag_priority: Option<i32>,
    /// Decision version.
    pub version: u64,
    /// Operator reason.
    pub reason: String,
    /// Deciding operator ID.
    pub actor_id: Id,
    /// Deciding operator display name (if available; never email/status, `MT-87`).
    pub actor_display_name: Option<String>,
    /// When decided (Unix ms).
    pub decided_ms: u64,
}

/// One historical `hold` or `decline` decision covering a device (`MT-293` item 8(c), `WU-107`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalHoldInput {
    /// Decision identifier.
    pub id: Id,
    /// Decision key.
    pub key: UpdateKey,
    /// `PatchExceptionSource::Hold` or `PatchExceptionSource::Decline`.
    pub source: PatchExceptionSource,
    /// Cascade level.
    pub level: PolicyLevel,
    /// Target identifier or ring name (`None` for `global` / `tenant`).
    pub target_id: Option<String>,
    /// Operator reason.
    pub reason: String,
    /// Deciding operator ID.
    pub actor_id: Id,
    /// Deciding operator display name.
    pub actor_display_name: Option<String>,
    /// When decided (Unix ms).
    pub decided_ms: u64,
    /// When ended/withdrawn/replaced (Unix ms).
    pub ended_ms: u64,
}

/// One explicit `app.update_exceptions` row covering a device (`WU-107`, `MT-291`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitExceptionInput {
    /// Exception identifier.
    pub id: Id,
    /// Update key (`kb:<n>` or `update:<id>`).
    pub key: UpdateKey,
    /// Cascade level (`tenant`, `site`, or `device`).
    pub level: PolicyLevel,
    /// Target UUID string (`None` for `tenant`).
    pub target_id: Option<String>,
    /// Operator reason.
    pub reason: String,
    /// Recording operator ID.
    pub actor_id: Id,
    /// Recording operator display name.
    pub actor_display_name: Option<String>,
    /// When recorded (Unix ms).
    pub recorded_ms: u64,
    /// Whether this exception closed missing rows (`WU-112` item 3).
    pub closes_missing: bool,
}

/// Complete inputs to evaluate one device's patch compliance, latency, exceptions, and pending-reboot status
/// (`MT-293` to `MT-296`).
#[derive(Debug, Clone)]
pub struct DevicePatchEvalInput<'a> {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning tenant name.
    pub tenant_name: String,
    /// Current site ID.
    pub site_id: Id,
    /// Current site name.
    pub site_name: String,
    /// Device ID.
    pub device_id: Id,
    /// Endpoint hostname.
    pub hostname: Option<String>,
    /// Update ring.
    pub ring: DeviceRing,
    /// Live connected flag.
    pub connected: bool,
    /// Last seen timestamp (Unix ms).
    pub last_seen_ms: Option<u64>,
    /// Enrollment timestamp (Unix ms).
    pub enrolled_ms: u64,
    /// Revocation timestamp, if revoked.
    pub revoked_ms: Option<u64>,
    /// Confirmed agent removal timestamp, if removed.
    pub agent_removed_ms: Option<u64>,
    /// OS family column on `app.devices` (fallback when `inventory.os` is absent).
    pub device_os_family: Option<OsFamily>,
    /// Latest `os` inventory payload, if stored and readable.
    pub os_inventory: Option<&'a OsInventory>,
    /// Latest `readiness.esu` inventory payload, if stored and readable.
    pub esu_readiness: Option<&'a EsuReadiness>,
    /// Effective `scan_interval_hours` from compiled `windows_update` policy (default `22`, `WU-53`).
    pub scan_interval_hours: u64,
    /// Effective `restart_policy` from compiled `windows_update` policy (`None` if none compiled/readable).
    pub restart_policy: Option<PatchRestartPolicy>,
    /// Latest parsed `patch.report`, if present and readable.
    pub report: Option<&'a PatchReport>,
    /// Server receipt time of latest `patch.report`.
    pub report_received_at_ms: Option<u64>,
    /// First server receipt time of `report.snapshot` (`WU-25`).
    pub snapshot_received_at_ms: Option<u64>,
    /// `true` when `device_patch_reports` exists for this device but failed to parse (`MT-293` item 4).
    pub unreadable_report: bool,
    /// Stored `app.device_patch_evidence` rows for this device (empty triggers cold-start fallback if snapshot exists).
    pub evidence_rows: &'a [EvidenceRowInput],
    /// Open `app.device_patch_outcomes` rows for this device.
    pub open_outcomes: &'a [OpenOutcomeInput],
    /// Heartbeat pending-reboot signal, if active.
    pub heartbeat_pending_reboot: Option<&'a HeartbeatPendingRebootInput>,
    /// Explicit `app.update_exceptions` rows covering this device.
    pub explicit_exceptions: &'a [ExplicitExceptionInput],
    /// Active global + tenant `update_decisions` rows covering this device.
    pub active_decisions: &'a [ActiveDecisionInput],
    /// Historical global + tenant `hold`/`decline` rows covering this device.
    pub historical_holds: &'a [HistoricalHoldInput],
    /// Tenant latency targets (`WU-106`, `Q-125`).
    pub targets: PatchLatencyTargets,
    /// Server evaluation timestamp (Unix ms).
    pub eval_now_ms: u64,
}

/// Lightweight inputs for evaluating pending-reboot status alone (`/pending-reboots`, `MT-293` item 1, `MT-295`).
#[derive(Debug, Clone)]
pub struct PendingRebootEvalInput<'a> {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning tenant name.
    pub tenant_name: String,
    /// Current site ID.
    pub site_id: Id,
    /// Current site name.
    pub site_name: String,
    /// Device ID.
    pub device_id: Id,
    /// Endpoint hostname.
    pub hostname: Option<String>,
    /// Update ring.
    pub ring: DeviceRing,
    /// Live connected flag.
    pub connected: bool,
    /// Last seen timestamp (Unix ms).
    pub last_seen_ms: Option<u64>,
    /// Effective `restart_policy` from compiled `windows_update` policy (`None` if none compiled/readable).
    pub restart_policy: Option<PatchRestartPolicy>,
    /// Latest `os` inventory payload, if stored and readable (strictly for `AL-15` reasons when `required == true`).
    pub os_inventory: Option<&'a OsInventory>,
    /// Latest parsed `patch.report`, if present and readable.
    pub report: Option<&'a PatchReport>,
    /// Server receipt time of latest `patch.report`.
    pub report_received_at_ms: Option<u64>,
    /// Open `restart_pending` outcomes from `app.device_patch_outcomes` (already filtered or unfiltered; in-scope checked if evidence given).
    pub open_restart_outcomes: &'a [OpenOutcomeInput],
    /// Heartbeat pending-reboot signal, if active.
    pub heartbeat_pending_reboot: Option<&'a HeartbeatPendingRebootInput>,
}

/// Complete pure evaluation result for one device (`MT-293`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDevicePatch {
    /// Summary/drilldown device row (`MT-294`, `MT-296`).
    pub row: PatchComplianceDeviceRow,
    /// Rolling 12-month latency breakdown by severity for this device.
    pub latency_by_severity: PatchLatencyBySeverity,
    /// Grouped per-`UpdateID` history entries (missing first, then newest timestamp DESC, `update_id` ASC).
    pub updates: Vec<DevicePatchHistoryEntry>,
    /// Deduplicated applicable exceptions & non-voided holds/declines for this device.
    pub exceptions: Vec<PatchExceptionRef>,
    /// Pending-reboot row if this device currently has a pending reboot (`WU-110`, `MT-295`).
    pub pending_reboot: Option<PendingRebootDeviceRow>,
}

/// Normalizes an endpoint [`Moment`] to server time for pending-reboot `since_ms` (`MT-295`).
///
/// - `ServerEstimate` -> `moment.at_ms.min(received_at_ms)`
/// - `DeviceWallClock` when `collected.time_source == DeviceWallClock` ->
///   `(received_at_ms + moment.at_ms).saturating_sub(collected.at_ms).min(received_at_ms)`
/// - `DeviceWallClock` when `collected.time_source != DeviceWallClock` -> `None` (cross-clock invalid)
#[must_use]
pub const fn normalize_moment_ms(moment: Moment, collected: Moment, received_at_ms: u64) -> Option<u64> {
    match (moment.time_source, collected.time_source) {
        (InventoryTimeSource::ServerEstimate, _) => {
            if moment.at_ms <= received_at_ms {
                Some(moment.at_ms)
            } else {
                Some(received_at_ms)
            }
        }
        (InventoryTimeSource::DeviceWallClock, InventoryTimeSource::DeviceWallClock) => {
            let shifted = received_at_ms.saturating_add(moment.at_ms).saturating_sub(collected.at_ms);
            if shifted <= received_at_ms { Some(shifted) } else { Some(received_at_ms) }
        }
        (InventoryTimeSource::DeviceWallClock, InventoryTimeSource::ServerEstimate) => None,
    }
}

/// Deterministic sort key for pending-reboot devices (`WU-110`, `WU-157`, `MT-295`).
///
/// 1. `priority = 0` for `Some(RestartProblem::RestartNotObserved)` (`WU-157` MUST appear first)
/// 2. `priority = 1` for any other `Some(_)` restart problem
/// 3. `priority = 2` otherwise
/// 4. `since_ms.unwrap_or(u64::MAX)` ascending (oldest pending reboot first; unknown last)
/// 5. `device_id` ascending
#[must_use]
pub fn pending_reboot_sort_key(row: &PendingRebootDeviceRow) -> (u8, u64, &Id) {
    let priority = pending_reboot_priority(row.problem);
    (priority, row.since_ms.unwrap_or(u64::MAX), &row.device_id)
}

/// Priority tier (`0`, `1`, or `2`) for a pending-reboot device (`WU-110`, `WU-157`, `MT-295`).
#[must_use]
pub const fn pending_reboot_priority(problem: Option<RestartProblem>) -> u8 {
    match problem {
        Some(RestartProblem::RestartNotObserved) => 0,
        Some(_) => 1,
        None => 2,
    }
}

/// Synthesizes cold-start in-memory [`EvidenceRowInput`] entries from a device's latest [`PatchSnapshot`]
/// when `app.device_patch_evidence` has zero rows for that device (`MT-289` item 3, `MT-293` item 4).
#[must_use]
pub fn synthesize_cold_start_evidence(snapshot: &PatchSnapshot, snapshot_received_at_ms: u64) -> Vec<EvidenceRowInput> {
    snapshot
        .updates
        .iter()
        .map(|u| {
            let scope = is_in_scope(u.classification, u.severity, u.optional, u.beta);
            let release_evidence =
                validate_release_evidence(snapshot.source.kind, u.evidence, Some(snapshot_received_at_ms)).map(|ev| {
                    StoredReleaseEvidence { kind: StoredReleaseEvidenceKind::from_wire(ev.kind), at_ms: ev.at_ms }
                });
            EvidenceRowInput {
                update_id: u.identity.update_id().clone(),
                revision: u.identity.revision(),
                kb_numbers: u.kbs.numbers.clone(),
                kb_truncated: u.kbs.truncated,
                title: u.title.clone(),
                classification: u.classification,
                severity: u.severity,
                optional: u.optional,
                beta: u.beta,
                in_scope: scope,
                attention: u.attention,
                last_decision: Some(u.decision),
                first_offered_at_ms: Some(snapshot_received_at_ms),
                last_offered_at_ms: Some(snapshot_received_at_ms),
                currently_offered: true,
                release_evidence,
                state: if scope { PatchEvidenceState::Missing } else { PatchEvidenceState::OutOfScope },
                verified_at_ms: None,
                verified_time_source: None,
                verified_received_at_ms: None,
                verified_by_operation: None,
                verified_policy_sha256: None,
                closed_at_ms: None,
                closed_by_update_id: None,
                closed_by_revision: None,
                closed_exception_id: None,
                reopened_at_ms: None,
                updated_at_ms: snapshot_received_at_ms,
            }
        })
        .collect()
}

/// Extracts sorted deduplicated `inventory.os.pending_reboot.reasons` strictly when `status IN (Ok, Partial)`
/// AND `value.required == true` (`AL-15` parity, `MT-295`).
fn extract_os_pending_reboot_reasons(os_inv: Option<&OsInventory>) -> Vec<PendingRebootReason> {
    let Some(os) = os_inv else { return Vec::new() };
    if !matches!(os.pending_reboot.status, ObservationStatus::Ok | ObservationStatus::Partial) {
        return Vec::new();
    }
    let Some(pending) = &os.pending_reboot.value else { return Vec::new() };
    if !pending.required {
        return Vec::new();
    }
    let mut reasons = pending.reasons.clone();
    reasons.sort();
    reasons.dedup();
    reasons
}

/// Evaluates Microsoft servicing and commercial ESU for one device (`WU-101`, `WU-102`, `MT-293` item 3).
fn evaluate_device_servicing(
    device_os_family: Option<OsFamily>,
    os_inventory: Option<&OsInventory>,
    esu_readiness: Option<&EsuReadiness>,
    eval_now_ms: u64,
) -> (ServicingStatus, PatchServicingInfo) {
    let assessment = match os_inventory {
        Some(os) => evaluate_servicing(
            &ServicingInput {
                os_family: os.os.family,
                os_name: &os.os.name,
                build: &os.os.build,
                display_version: os.os.display_version.as_deref(),
                edition: &os.os.edition,
                esu: esu_readiness,
            },
            eval_now_ms,
        ),
        None => {
            let reason = match device_os_family {
                Some(fam) if fam != OsFamily::Windows => UnknownServicingReason::NonWindows,
                _ => UnknownServicingReason::UnknownEdition,
            };
            crate::servicing::ServicingAssessment {
                status: ServicingStatus::UnknownServicing(reason),
                matched_row: None,
                coverage_ends_exclusive_ms: None,
                matched_esu_year: None,
            }
        }
    };

    let (api_status, esu_year, esu_current_program_year, esu_observed_status, esu_observed_year, unknown_reason) =
        match assessment.status {
            ServicingStatus::Serviced => (
                PatchServicingStatus::Serviced,
                None,
                None,
                esu_readiness.map(|e| e.status),
                esu_readiness.and_then(|e| e.licensed_year),
                None,
            ),
            ServicingStatus::EsuCovered { year } => (
                PatchServicingStatus::EsuCovered,
                Some(year),
                Some(year),
                esu_readiness.map(|e| e.status),
                esu_readiness.and_then(|e| e.licensed_year),
                None,
            ),
            ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded) => (
                PatchServicingStatus::OutOfServicing,
                None,
                None,
                esu_readiness.map(|e| e.status),
                esu_readiness.and_then(|e| e.licensed_year),
                None,
            ),
            ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered {
                current_esu_year,
                observed_status,
                observed_year,
            }) => (PatchServicingStatus::OutOfServicing, None, current_esu_year, observed_status, observed_year, None),
            ServicingStatus::UnknownServicing(reason) => (
                PatchServicingStatus::UnknownServicing,
                None,
                None,
                esu_readiness.map(|e| e.status),
                esu_readiness.and_then(|e| e.licensed_year),
                Some(to_api_unknown_servicing(reason)),
            ),
        };

    // `WU-102` / `MT-293` item 3: caveat applies during Years 1-3 (`2025-10-15`..=`2028-10-10` PT) for any
    // Win10 `22H2` (`19045`) device classified `out_of_servicing` (Home, Pro, Enterprise, Education).
    let is_win10_22h2 =
        assessment.matched_row.is_some_and(|row| row.product == WindowsProduct::Windows10 && row.build == 19_045);
    let consumer_esu_caveat = is_win10_22h2
        && api_status == PatchServicingStatus::OutOfServicing
        && active_windows_10_esu_year(eval_now_ms).is_some();

    let servicing_end_date = assessment.matched_row.map(|row| {
        format!("{:04}-{:02}-{:02}", row.servicing_end.year, row.servicing_end.month, row.servicing_end.day)
    });

    let info = PatchServicingInfo {
        status: api_status,
        product: assessment.matched_row.map(|row| row.product.as_str().to_owned()),
        edition_group: assessment.matched_row.map(|row| row.edition_group.as_str().to_owned()),
        version: assessment.matched_row.map(|row| row.version.to_owned()),
        build: os_inventory.map(|os| os.os.build.clone()),
        servicing_end_date,
        coverage_ends_exclusive_ms: assessment.coverage_ends_exclusive_ms,
        esu_year,
        esu_current_program_year,
        esu_observed_status,
        esu_observed_year,
        consumer_esu_caveat,
        unknown_reason,
    };
    (assessment.status, info)
}

fn ring_str(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

/// One folded non-voided active decision chain for a single key (`WU-61`, `WU-62`, `WU-123`).
struct FoldedKeyChain {
    key: UpdateKey,
    /// Ordered from narrowest to widest: the winning decision followed by `otherwise` wider decisions.
    levels: Vec<(UpdateDecision, ActiveDecisionInput)>,
}

impl FoldedKeyChain {
    /// Returns the first `Hold` or `Decline` that speaks for `(revision, release_ms)` under `WU-62`, if any.
    fn speaking_stop(&self, revision: u32, release_ms: Option<u64>) -> Option<&ActiveDecisionInput> {
        for (decision, input) in &self.levels {
            match decision {
                UpdateDecision::Hold | UpdateDecision::Decline => return Some(input),
                UpdateDecision::Approve(ApprovalLimit::ThroughRevision(last)) => {
                    if revision <= *last {
                        return None;
                    }
                }
                UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(last)) => {
                    if release_ms.is_some_and(|at| at <= *last) {
                        return None;
                    }
                }
            }
        }
        None
    }
}

fn fold_active_decisions_for_device(
    tenant_id: &Id,
    device_id: &Id,
    ring: DeviceRing,
    active_decisions: &[ActiveDecisionInput],
) -> Vec<FoldedKeyChain> {
    if active_decisions.is_empty() {
        return Vec::new();
    }
    let mut by_id: BTreeMap<&Id, &ActiveDecisionInput> = BTreeMap::new();
    let mut layers = Vec::with_capacity(active_decisions.len());
    for d in active_decisions {
        by_id.insert(&d.id, d);
        let target = match d.level {
            PolicyLevel::Global | PolicyLevel::Builtin => None,
            PolicyLevel::Tenant => Some(tenant_id.as_str().to_owned()),
            _ => d.target_id.clone(),
        };
        let source = DecisionSource {
            level: d.level,
            target,
            tag_priority: d.tag_priority,
            decision_id: d.id.clone(),
            decision_version: d.version,
        };
        layers.push(DecisionLayer {
            key: d.key.clone(),
            source,
            decision: ScalarOverride { value: d.decision, locked: d.locked },
        });
    }

    let Ok(folded) = fold_decisions_unbounded(device_id, ring_str(ring), &layers) else {
        return Vec::new();
    };

    let mut chains = Vec::with_capacity(folded.len());
    for (key_str, merged) in folded {
        let Ok(key) = UpdateKey::parse(&key_str) else { continue };
        let mut levels = Vec::new();
        if let Some(val) = merged.merged.value.as_known()
            && let Some(orig) = by_id.get(&merged.merged.source.decision_id)
        {
            levels.push((*val, (*orig).clone()));
        }
        for wider in &merged.otherwise {
            if let Some(val) = wider.value.as_known()
                && let Some(orig) = by_id.get(&wider.source.decision_id)
            {
                levels.push((*val, (*orig).clone()));
            }
        }
        if !levels.is_empty() {
            chains.push(FoldedKeyChain { key, levels });
        }
    }
    chains
}

fn key_matches_update(key: &UpdateKey, update_id: &Id, kb_numbers: &[u32]) -> bool {
    match key {
        UpdateKey::Update(id) => id == update_id,
        UpdateKey::Kb(kb) => kb_numbers.contains(kb),
    }
}

fn active_decision_to_ref(d: &ActiveDecisionInput) -> Option<PatchExceptionRef> {
    let source = match d.decision {
        UpdateDecision::Hold => PatchExceptionSource::Hold,
        UpdateDecision::Decline => PatchExceptionSource::Decline,
        UpdateDecision::Approve(_) => return None,
    };
    Some(PatchExceptionRef {
        id: d.id.clone(),
        source,
        key: d.key.to_string(),
        level: d.level,
        target_id: d.target_id.clone(),
        reason: d.reason.clone(),
        actor_id: d.actor_id.clone(),
        actor_display_name: d.actor_display_name.clone(),
        recorded_ms: d.decided_ms,
        active: true,
        ended_ms: None,
        closes_missing: false,
    })
}

fn explicit_exception_to_ref(e: &ExplicitExceptionInput) -> PatchExceptionRef {
    PatchExceptionRef {
        id: e.id.clone(),
        source: PatchExceptionSource::Exception,
        key: e.key.to_string(),
        level: e.level,
        target_id: e.target_id.clone(),
        reason: e.reason.clone(),
        actor_id: e.actor_id.clone(),
        actor_display_name: e.actor_display_name.clone(),
        recorded_ms: e.recorded_ms,
        active: true,
        ended_ms: None,
        closes_missing: e.closes_missing,
    }
}

fn historical_hold_to_ref(h: &HistoricalHoldInput) -> PatchExceptionRef {
    PatchExceptionRef {
        id: h.id.clone(),
        source: h.source,
        key: h.key.to_string(),
        level: h.level,
        target_id: h.target_id.clone(),
        reason: h.reason.clone(),
        actor_id: h.actor_id.clone(),
        actor_display_name: h.actor_display_name.clone(),
        recorded_ms: h.decided_ms,
        active: false,
        ended_ms: Some(h.ended_ms),
        closes_missing: false,
    }
}

fn push_latency_bucket(
    by_sev: &mut PatchLatencyBySeverity,
    severity: Option<PatchSeverity>,
    bucket: LatencyBucket,
    has_exception: bool,
) {
    let apply = |counts: &mut PatchLatencyCounts| {
        match bucket {
            LatencyBucket::Met { .. } => counts.met = counts.met.saturating_add(1),
            LatencyBucket::Missed { .. } => {
                counts.missed = counts.missed.saturating_add(1);
                if has_exception {
                    counts.missed_with_exception = counts.missed_with_exception.saturating_add(1);
                }
            }
            LatencyBucket::NotDue { .. } => counts.not_due = counts.not_due.saturating_add(1),
            LatencyBucket::Outside(_) => counts.outside = counts.outside.saturating_add(1),
        }
        counts.share_basis_points = PatchLatencyCounts::compute_share(counts.met, counts.missed);
    };
    apply(&mut by_sev.overall);
    match severity {
        Some(PatchSeverity::Critical) => apply(&mut by_sev.critical),
        Some(PatchSeverity::Important) => apply(&mut by_sev.important),
        Some(PatchSeverity::Moderate) => apply(&mut by_sev.moderate),
        Some(PatchSeverity::Low) => apply(&mut by_sev.low),
        None => apply(&mut by_sev.not_rated),
    }
}

/// Evaluates whether a device belongs in the pending-reboots view and computes its normalized row (`MT-295`).
#[must_use]
pub fn evaluate_device_pending_reboot(input: &PendingRebootEvalInput<'_>) -> Option<PendingRebootDeviceRow> {
    let reported_by_heartbeat = input.heartbeat_pending_reboot.is_some();
    let patch_needed = input.report.and_then(|r| match r.restart {
        RestartReport::Needed(needed) => Some(needed),
        RestartReport::None | RestartReport::Unknown => None,
    });
    let has_open_restart_outcome = input.open_restart_outcomes.iter().any(|o| o.state == OutcomeState::RestartPending);
    let reported_by_patch_report = patch_needed.is_some() || has_open_restart_outcome;

    if !reported_by_heartbeat && !reported_by_patch_report {
        return None;
    }

    // Clock-normalized `since_ms` (`MT-295`).
    let mut candidate_since: Vec<u64> = Vec::new();
    let mut patch_since_unusable = false;
    if let (Some(needed), Some(report), Some(received_ms)) = (patch_needed, input.report, input.report_received_at_ms) {
        match normalize_moment_ms(needed.since, report.collected, received_ms) {
            Some(ms) => candidate_since.push(ms),
            None => patch_since_unusable = true,
        }
    }
    if let Some(hb) = input.heartbeat_pending_reboot
        && let Some(ms) = hb.since_ms
    {
        candidate_since.push(ms);
    }
    for outcome in input.open_restart_outcomes.iter().filter(|o| o.state == OutcomeState::RestartPending) {
        let ms = match outcome.changed.time_source {
            InventoryTimeSource::ServerEstimate => outcome.changed.at_ms.min(outcome.first_received_at_ms),
            InventoryTimeSource::DeviceWallClock => outcome.first_received_at_ms,
        };
        candidate_since.push(ms);
    }
    let since_ms = candidate_since
        .into_iter()
        .min()
        .or_else(|| patch_since_unusable.then_some(input.report_received_at_ms).flatten());

    // Reasons (`AL-15` parity).
    let mut reasons: Vec<PendingRebootReason> = Vec::new();
    if let Some(hb) = input.heartbeat_pending_reboot {
        reasons.extend_from_slice(&hb.reasons);
    }
    reasons.extend(extract_os_pending_reboot_reasons(input.os_inventory));
    reasons.sort();
    reasons.dedup();

    // Cause (`MT-295`).
    let cause = if let Some(needed) = patch_needed {
        match needed.cause {
            RestartCause::Ownrmm => PendingRebootCause::Ownrmm,
            RestartCause::Operator => PendingRebootCause::Operator,
            RestartCause::Other => PendingRebootCause::Other,
        }
    } else if input
        .open_restart_outcomes
        .iter()
        .any(|o| o.state == OutcomeState::RestartPending && o.operation == OutcomeOperation::Install)
    {
        PendingRebootCause::Ownrmm
    } else if !reasons.is_empty() {
        PendingRebootCause::Other
    } else {
        PendingRebootCause::Unknown
    };

    let (wu75_state, problem, until_ms, snoozes_used, signed_in, away) = match patch_needed {
        Some(needed) => (
            needed.state,
            needed.problem,
            needed.until_ms,
            needed.snoozes_used,
            needed.people.map(|p| p.signed_in),
            needed.people.map(|p| p.away),
        ),
        None => (RestartState::Pending, None, None, 0, None, None),
    };

    Some(PendingRebootDeviceRow {
        tenant_id: input.tenant_id.clone(),
        tenant_name: input.tenant_name.clone(),
        site_id: input.site_id.clone(),
        site_name: input.site_name.clone(),
        device_id: input.device_id.clone(),
        hostname: input.hostname.clone(),
        ring: input.ring,
        connected: input.connected,
        last_seen_ms: input.last_seen_ms,
        reported_by_heartbeat,
        reported_by_patch_report,
        since_ms,
        cause,
        reasons,
        restart_policy: input.restart_policy,
        wu75_state,
        problem,
        until_ms,
        snoozes_used,
        signed_in,
        away,
    })
}

/// Evaluates one device's full patch compliance, 12-month latency, exceptions, and pending-reboot status (`MT-293`).
#[must_use]
pub fn evaluate_device_patch_compliance(input: &DevicePatchEvalInput<'_>) -> EvaluatedDevicePatch {
    let (servicing_status, servicing_info) =
        evaluate_device_servicing(input.device_os_family, input.os_inventory, input.esu_readiness, input.eval_now_ms);

    // Cold-start fallback (`MT-289` item 3, `MT-293` item 4).
    let synthesized: Vec<EvidenceRowInput>;
    let effective_evidence: &[EvidenceRowInput] = if input.evidence_rows.is_empty()
        && let Some(report) = input.report
        && let Some(snapshot) = &report.snapshot
        && let Some(snap_recv) = input.snapshot_received_at_ms
    {
        synthesized = synthesize_cold_start_evidence(snapshot, snap_recv);
        &synthesized
    } else {
        input.evidence_rows
    };

    // Index individual `(update_id, revision)` rows for `MT-293` item 6 open-outcome filtering.
    let mut rev_lookup: BTreeMap<(&Id, u32), &EvidenceRowInput> = BTreeMap::new();
    for ev in effective_evidence {
        rev_lookup.insert((&ev.update_id, ev.revision), ev);
    }

    // Filter open outcomes (`MT-293` item 6).
    let mut open_in_scope_outcomes: Vec<OutcomeState> = Vec::new();
    let mut open_restart_outcomes: Vec<OpenOutcomeInput> = Vec::new();
    for outcome in input.open_outcomes {
        let excluded = match rev_lookup.get(&(&outcome.update_id, outcome.revision)) {
            Some(ev) if !ev.in_scope => true,
            Some(ev)
                if matches!(
                    ev.state,
                    PatchEvidenceState::Verified
                        | PatchEvidenceState::Superseded
                        | PatchEvidenceState::NoLongerOffered
                        | PatchEvidenceState::ClosedByOperator
                ) =>
            {
                let closed_at = ev.verified_received_at_ms.or(ev.closed_at_ms);
                closed_at.is_some_and(|at| at >= outcome.last_received_at_ms)
            }
            _ => false,
        };
        if !excluded {
            open_in_scope_outcomes.push(outcome.state);
            if outcome.state == OutcomeState::RestartPending {
                open_restart_outcomes.push(outcome.clone());
            }
        }
    }

    // Fold active decisions covering this device (`WU-61`, `WU-62`, `WU-123`).
    let folded_chains =
        fold_active_decisions_for_device(&input.tenant_id, &input.device_id, input.ring, input.active_decisions);

    // Group evidence rows by `update_id` (`MT-293` item 5).
    let mut grouped: BTreeMap<Id, Vec<&EvidenceRowInput>> = BTreeMap::new();
    for ev in effective_evidence {
        grouped.entry(ev.update_id.clone()).or_default().push(ev);
    }

    let mut missing_facts: Vec<MissingUpdateFact> = Vec::new();
    let mut missing_past_target_count: u64 = 0;
    let mut latency_by_severity = PatchLatencyBySeverity::default();
    let mut history_entries: Vec<(bool, u64, DevicePatchHistoryEntry)> = Vec::with_capacity(grouped.len());
    let mut device_exceptions_map: BTreeMap<(PatchExceptionSource, Id), PatchExceptionRef> = BTreeMap::new();

    // Seed device-wide applicable explicit exceptions and non-voided active holds/declines (`MT-296`).
    for ex in input.explicit_exceptions {
        let r = explicit_exception_to_ref(ex);
        device_exceptions_map.insert((r.source, r.id.clone()), r);
    }
    for chain in &folded_chains {
        for (_, d) in &chain.levels {
            if let Some(r) = active_decision_to_ref(d) {
                device_exceptions_map.insert((r.source, r.id.clone()), r);
            }
        }
    }

    for (update_id, mut revs) in grouped {
        revs.sort_by_key(|r| r.revision);

        let in_scope_revs: Vec<&EvidenceRowInput> = revs.iter().copied().filter(|r| r.in_scope).collect();
        let active_revs: &[&EvidenceRowInput] = if in_scope_revs.is_empty() { &revs } else { &in_scope_revs };
        let any_in_scope = !in_scope_revs.is_empty();

        // Best release evidence across ALL revisions of this `update_id` (`WU-105`, `MT-293` item 5).
        let mut best_release: Option<StoredReleaseEvidence> = None;
        for r in &revs {
            best_release = select_best_release_evidence(best_release, r.release_evidence);
        }

        // KB union across all revisions.
        let mut kb_set: BTreeSet<u32> = BTreeSet::new();
        let mut kb_truncated = false;
        for r in &revs {
            kb_set.extend(r.kb_numbers.iter().copied());
            kb_truncated |= r.kb_truncated;
        }
        let kb_numbers: Vec<u32> = kb_set.into_iter().collect();

        // Effective collapsed state (`MT-293` item 5):
        // Missing > Verified > Superseded > ClosedByOperator > NoLongerOffered > OutOfScope.
        let effective_state = if !any_in_scope {
            PatchEvidenceState::OutOfScope
        } else if active_revs.iter().any(|r| r.state == PatchEvidenceState::Missing) {
            PatchEvidenceState::Missing
        } else if active_revs.iter().any(|r| r.state == PatchEvidenceState::Verified) {
            PatchEvidenceState::Verified
        } else if active_revs.iter().any(|r| r.state == PatchEvidenceState::Superseded) {
            PatchEvidenceState::Superseded
        } else if active_revs.iter().any(|r| r.state == PatchEvidenceState::ClosedByOperator) {
            PatchEvidenceState::ClosedByOperator
        } else {
            PatchEvidenceState::NoLongerOffered
        };

        // Metadata selection (`MT-293` item 5): prevent Step-C synthetic `'unknown'` rows from clobbering
        // snapshot metadata while failing closed if any missing revision has `Unknown` classification.
        let meta_rev: &EvidenceRowInput = active_revs
            .iter()
            .rev()
            .copied()
            .find(|r| r.first_offered_at_ms.is_some() || r.classification != Classification::Unknown)
            .or_else(|| active_revs.last().copied())
            .unwrap_or(revs[revs.len() - 1]);

        let classification = if effective_state == PatchEvidenceState::Missing
            && active_revs
                .iter()
                .any(|r| r.state == PatchEvidenceState::Missing && r.classification == Classification::Unknown)
        {
            Classification::Unknown
        } else {
            meta_rev.classification
        };
        let severity = meta_rev.severity;
        let optional = meta_rev.optional;
        let beta = meta_rev.beta;
        let title = meta_rev.title.clone();
        let currently_offered = active_revs.iter().any(|r| r.currently_offered);
        let first_offered_at_ms = revs.iter().filter_map(|r| r.first_offered_at_ms).min();
        let last_offered_at_ms = revs.iter().filter_map(|r| r.last_offered_at_ms).max();
        let last_decision = active_revs.iter().rev().find_map(|r| r.last_decision);
        let attention = active_revs.iter().rev().find_map(|r| r.attention);

        // Verification fields (`MT-293` item 5): earliest verified revision; fail closed to `verified_received_at_ms`
        // when `verified_time_source == DeviceWallClock`.
        let effective_verified_ms_of = |r: &EvidenceRowInput| -> Option<u64> {
            match (r.verified_at_ms, r.verified_time_source, r.verified_received_at_ms) {
                (Some(at), Some(InventoryTimeSource::ServerEstimate), _) => Some(at),
                (Some(_), Some(InventoryTimeSource::DeviceWallClock), Some(recv)) => Some(recv),
                (Some(at), _, _) => Some(at),
                _ => None,
            }
        };

        let verified_source_rev: Option<&EvidenceRowInput> = match effective_state {
            PatchEvidenceState::Verified => active_revs
                .iter()
                .copied()
                .filter(|r| r.state == PatchEvidenceState::Verified && effective_verified_ms_of(r).is_some())
                .min_by_key(|r| (effective_verified_ms_of(r).unwrap_or(u64::MAX), r.revision)),
            PatchEvidenceState::Superseded => active_revs
                .iter()
                .copied()
                .filter(|r| r.state == PatchEvidenceState::Superseded && effective_verified_ms_of(r).is_some())
                .min_by_key(|r| (effective_verified_ms_of(r).unwrap_or(u64::MAX), r.revision)),
            _ => None,
        };

        let effective_verified_ms = verified_source_rev.and_then(effective_verified_ms_of);
        let verified_time_source = verified_source_rev.and_then(|r| r.verified_time_source);
        let verified_received_at_ms = verified_source_rev.and_then(|r| r.verified_received_at_ms);
        let verified_by_operation = verified_source_rev.and_then(|r| r.verified_by_operation);
        let verified_policy_sha256 = verified_source_rev.and_then(|r| r.verified_policy_sha256.clone());

        let closed_at_ms = match effective_state {
            PatchEvidenceState::ClosedByOperator => active_revs
                .iter()
                .filter(|r| r.state == PatchEvidenceState::ClosedByOperator)
                .filter_map(|r| r.closed_at_ms)
                .max(),
            PatchEvidenceState::NoLongerOffered => active_revs
                .iter()
                .filter(|r| r.state == PatchEvidenceState::NoLongerOffered)
                .filter_map(|r| r.closed_at_ms)
                .max(),
            PatchEvidenceState::Verified | PatchEvidenceState::Superseded => verified_source_rev
                .and_then(|r| r.closed_at_ms)
                .or_else(|| active_revs.iter().filter_map(|r| r.closed_at_ms).max()),
            PatchEvidenceState::Missing | PatchEvidenceState::OutOfScope => None,
        };
        let closed_by_rev = active_revs.iter().rev().find(|r| r.closed_by_update_id.is_some());
        let closed_by_update_id = closed_by_rev.and_then(|r| r.closed_by_update_id.clone());
        let closed_by_revision = closed_by_rev.and_then(|r| r.closed_by_revision);
        let closed_exception_id = active_revs.iter().rev().find_map(|r| r.closed_exception_id.clone());

        // Missing update tracking for `WU-104`.
        if effective_state == PatchEvidenceState::Missing {
            missing_facts.push(MissingUpdateFact { classification, severity, release_evidence: best_release });
            if let Some(ev) = best_release {
                let target_days =
                    input.targets.target_days_for(classification, severity).unwrap_or(BEHIND_FALLBACK_TARGET_DAYS);
                let due_ms = ev.at_ms.saturating_add((target_days as u64).saturating_mul(PATCH_DAY_MS));
                if input.eval_now_ms > due_ms {
                    missing_past_target_count = missing_past_target_count.saturating_add(1);
                }
            }
        }

        // Latency classification (`WU-105`, `WU-106`, `Q-125`).
        let latency_input = UpdateLatencyInput {
            classification,
            severity,
            optional,
            beta,
            state: effective_state,
            release_evidence: best_release,
            verified_at_ms: effective_verified_ms,
            closed_at_ms,
            device_enrolled_at_ms: input.enrolled_ms,
        };
        let bucket = classify_update_latency(&latency_input, input.targets, input.eval_now_ms);
        let target_days = if any_in_scope { input.targets.target_days_for(classification, severity) } else { None };
        let (api_bucket, outside_reason, due_ms, latency_days) = match bucket {
            LatencyBucket::Met { latency_days, due_ms, .. } => {
                (PatchLatencyBucket::Met, None, Some(due_ms), Some(latency_days))
            }
            LatencyBucket::Missed { latency_days, due_ms, .. } => {
                (PatchLatencyBucket::Missed, None, Some(due_ms), latency_days)
            }
            LatencyBucket::NotDue { due_ms } => (PatchLatencyBucket::NotDue, None, Some(due_ms), None),
            LatencyBucket::Outside(reason) => {
                (PatchLatencyBucket::Outside, Some(to_api_outside_reason(reason)), None, None)
            }
        };

        // Match `WU-107` exceptions, active holds/declines, and overlapping historical holds/declines (`MT-293` item 8).
        let mut matched_ex_map: BTreeMap<(PatchExceptionSource, Id), PatchExceptionRef> = BTreeMap::new();
        let closed_ex_ids: BTreeSet<&Id> = revs.iter().filter_map(|r| r.closed_exception_id.as_ref()).collect();
        for ex in input.explicit_exceptions {
            if key_matches_update(&ex.key, &update_id, &kb_numbers) || closed_ex_ids.contains(&ex.id) {
                let r = explicit_exception_to_ref(ex);
                matched_ex_map.insert((r.source, r.id.clone()), r);
            }
        }
        let release_ms = effective_release_ms(best_release);
        for chain in &folded_chains {
            if !key_matches_update(&chain.key, &update_id, &kb_numbers) {
                continue;
            }
            for rev in active_revs {
                if let Some(stopping) = chain.speaking_stop(rev.revision, release_ms)
                    && let Some(r) = active_decision_to_ref(stopping)
                {
                    matched_ex_map.insert((r.source, r.id.clone()), r);
                }
            }
        }
        let open_start = release_ms.or(first_offered_at_ms);
        let open_end = effective_verified_ms.or(closed_at_ms).unwrap_or(input.eval_now_ms);
        for hist in input.historical_holds {
            if !key_matches_update(&hist.key, &update_id, &kb_numbers) {
                continue;
            }
            let overlaps = match open_start {
                Some(start) => hist.decided_ms <= open_end && hist.ended_ms >= start,
                None => hist.decided_ms <= open_end,
            };
            if overlaps {
                let r = historical_hold_to_ref(hist);
                device_exceptions_map.entry((r.source, r.id.clone())).or_insert_with(|| r.clone());
                matched_ex_map.insert((r.source, r.id.clone()), r);
            }
        }

        let has_exception = !matched_ex_map.is_empty();
        if any_in_scope {
            push_latency_bucket(&mut latency_by_severity, severity, bucket, has_exception);
        }

        let mut matched_exceptions: Vec<PatchExceptionRef> = matched_ex_map.into_values().collect();
        matched_exceptions.sort_by(|a, b| b.recorded_ms.cmp(&a.recorded_ms).then_with(|| a.id.cmp(&b.id)));

        let revisions: Vec<PatchEvidenceRevisionInfo> = revs
            .iter()
            .map(|r| PatchEvidenceRevisionInfo {
                revision: r.revision,
                state: to_api_evidence_state(r.state),
                currently_offered: r.currently_offered,
                release_evidence_kind: r.release_evidence.map(|ev| to_api_evidence_kind(ev.kind)),
                release_evidence_ms: r.release_evidence.map(|ev| ev.at_ms),
                first_offered_at_ms: r.first_offered_at_ms,
                last_offered_at_ms: r.last_offered_at_ms,
                verified_at_ms: r.verified_at_ms,
                verified_time_source: r.verified_time_source,
                verified_received_at_ms: r.verified_received_at_ms,
                verified_by_operation: r.verified_by_operation,
                verified_policy_sha256: r.verified_policy_sha256.clone(),
                closed_at_ms: r.closed_at_ms,
                closed_by_update_id: r.closed_by_update_id.clone(),
                closed_by_revision: r.closed_by_revision,
                closed_exception_id: r.closed_exception_id.clone(),
                reopened_at_ms: r.reopened_at_ms,
            })
            .collect();

        let sort_ts = best_release
            .map(|e| e.at_ms)
            .or(last_offered_at_ms)
            .or(first_offered_at_ms)
            .or(effective_verified_ms)
            .or(closed_at_ms)
            .unwrap_or_else(|| revs.iter().map(|r| r.updated_at_ms).max().unwrap_or(0));

        let entry = DevicePatchHistoryEntry {
            update_id,
            revisions,
            kb_numbers,
            kb_truncated,
            title,
            classification,
            severity,
            optional,
            beta,
            in_scope: any_in_scope,
            state: to_api_evidence_state(effective_state),
            currently_offered,
            release_evidence_kind: best_release.map(|e| to_api_evidence_kind(e.kind)),
            release_evidence_ms: best_release.map(|e| e.at_ms),
            first_offered_at_ms,
            last_offered_at_ms,
            verified_at_ms: effective_verified_ms,
            verified_time_source,
            verified_received_at_ms,
            verified_by_operation,
            verified_policy_sha256,
            closed_at_ms,
            closed_by_update_id,
            closed_by_revision,
            closed_exception_id,
            latency_bucket: api_bucket,
            outside_reason,
            target_days,
            due_ms,
            latency_days,
            last_decision,
            decision_cause: None,
            attention,
            exceptions: matched_exceptions,
        };
        history_entries.push((effective_state == PatchEvidenceState::Missing, sort_ts, entry));
    }

    // Sort `MT-296` updates: missing first, then newest timestamp descending, then `update_id` ascending.
    history_entries
        .sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.update_id.cmp(&b.2.update_id)));
    let updates: Vec<DevicePatchHistoryEntry> = history_entries.into_iter().map(|(_, _, e)| e).collect();

    // Classify exact single `WU-104` device state (`MT-293` item 4).
    const UNREADABLE_SLICE: &[IncompleteReason] = &[IncompleteReason::Unreadable];
    let (has_snapshot, snapshot_current, snapshot_incomplete, snapshot_source, manager, restart) = if input
        .unreadable_report
    {
        (true, true, UNREADABLE_SLICE, SourceKind::Unknown, UpdateManager::Unknown, RestartReport::Unknown)
    } else if let Some(report) = input.report {
        match (&report.snapshot, input.snapshot_received_at_ms) {
            (Some(snap), Some(recv_ms)) => {
                let current = is_snapshot_current(snap.observed, recv_ms, input.eval_now_ms, input.scan_interval_hours);
                (true, current, snap.incomplete.as_slice(), snap.source.kind, report.manager, report.restart)
            }
            (Some(snap), None) => {
                // Fail closed to `stale` (line 3) when snapshot receipt timestamp is missing (`MT-293` item 4).
                (true, false, snap.incomplete.as_slice(), snap.source.kind, report.manager, report.restart)
            }
            (None, _) => (false, false, &[][..], report.source.kind, report.manager, report.restart),
        }
    } else {
        (false, false, &[][..], SourceKind::Unknown, UpdateManager::Unknown, RestartReport::None)
    };

    let wu104_state = classify_patch_device_state(&DevicePatchStateInput {
        servicing: servicing_status,
        has_snapshot,
        snapshot_current,
        snapshot_incomplete,
        snapshot_source,
        manager,
        restart,
        open_in_scope_outcomes: &open_in_scope_outcomes,
        missing_in_scope: &missing_facts,
        targets: input.targets,
        now_ms: input.eval_now_ms,
    });

    // Pending reboot (`MT-295`).
    let pending_reboot = evaluate_device_pending_reboot(&PendingRebootEvalInput {
        tenant_id: input.tenant_id.clone(),
        tenant_name: input.tenant_name.clone(),
        site_id: input.site_id.clone(),
        site_name: input.site_name.clone(),
        device_id: input.device_id.clone(),
        hostname: input.hostname.clone(),
        ring: input.ring,
        connected: input.connected,
        last_seen_ms: input.last_seen_ms,
        restart_policy: input.restart_policy,
        os_inventory: input.os_inventory,
        report: input.report,
        report_received_at_ms: input.report_received_at_ms,
        open_restart_outcomes: &open_restart_outcomes,
        heartbeat_pending_reboot: input.heartbeat_pending_reboot,
    });

    // Scan / attempt / control / windows / last_restart fields (`MT-293` item 7).
    let (
        last_complete_scan_observed_ms,
        last_complete_scan_time_source,
        last_complete_scan_received_ms,
        last_snapshot_observed_ms,
        last_snapshot_received_ms,
        snapshot_incomplete_vec,
        latest_attempt,
        source,
        report_manager,
        control,
        control_held_reason,
        next_window,
        missed_window,
        last_restart,
        restart_state,
        restart_problem,
    ) = if let Some(report) = input.report {
        let (lc_obs, lc_src, lc_recv, ls_obs, ls_recv, inc, src) = match &report.snapshot {
            Some(snap) => {
                let lc = snap.last_complete;
                let lc_recv = if snap.incomplete.is_empty() { input.snapshot_received_at_ms } else { None };
                (
                    lc.map(|m| m.at_ms),
                    lc.map(|m| m.time_source),
                    lc_recv,
                    Some(snap.observed.at_ms),
                    input.snapshot_received_at_ms,
                    snap.incomplete.clone(),
                    Some(snap.source.kind),
                )
            }
            None => (None, None, None, None, None, Vec::new(), Some(report.source.kind)),
        };
        let (ctrl, held) = match report.control {
            PatchControl::Observe => (Some(PatchControlState::Observe), None),
            PatchControl::Enforce => (Some(PatchControlState::Enforce), None),
            PatchControl::Held(reason) => (Some(PatchControlState::Held), Some(reason)),
        };
        let (r_state, r_prob) = match report.restart {
            RestartReport::None => (Some(RestartState::None), None),
            RestartReport::Unknown => (Some(RestartState::Unknown), None),
            RestartReport::Needed(n) => (Some(n.state), n.problem),
        };
        (
            lc_obs,
            lc_src,
            lc_recv,
            ls_obs,
            ls_recv,
            inc,
            report.attempt.as_ref().map(|a| DeviceScanAttempt {
                trigger: a.trigger,
                finished_ms: a.finished.at_ms,
                result: a.result,
                hresult: a.hresult,
            }),
            src,
            Some(report.manager),
            ctrl,
            held,
            report.next_window.map(|w| DeviceUpdateWindow { start_ms: w.start_ms, end_ms: w.end_ms }),
            report.missed_window.map(|w| DeviceUpdateWindow { start_ms: w.start_ms, end_ms: w.end_ms }),
            report.last_restart.map(|lr| LastRestartInfo {
                kind: lr.kind.as_str().to_owned(),
                asked_ms: lr.asked.at_ms,
                result: lr.result.as_str().to_owned(),
                started_again: lr.started_again,
            }),
            r_state,
            r_prob,
        )
    } else {
        (None, None, None, None, None, Vec::new(), None, None, None, None, None, None, None, None, None, None)
    };

    let row = PatchComplianceDeviceRow {
        tenant_id: input.tenant_id.clone(),
        tenant_name: input.tenant_name.clone(),
        site_id: input.site_id.clone(),
        site_name: input.site_name.clone(),
        device_id: input.device_id.clone(),
        hostname: input.hostname.clone(),
        ring: input.ring,
        connected: input.connected,
        last_seen_ms: input.last_seen_ms,
        enrolled_ms: input.enrolled_ms,
        revoked_ms: input.revoked_ms,
        agent_removed_ms: input.agent_removed_ms,
        state: to_api_device_state(wu104_state),
        servicing: servicing_info,
        unreadable_report: input.unreadable_report,
        last_complete_scan_observed_ms,
        last_complete_scan_time_source,
        last_complete_scan_received_ms,
        last_snapshot_observed_ms,
        last_snapshot_received_ms,
        snapshot_current,
        snapshot_incomplete: snapshot_incomplete_vec,
        latest_attempt,
        source,
        manager: report_manager,
        control,
        control_held_reason,
        restart_policy: input.restart_policy,
        next_window,
        missed_window,
        last_restart,
        missing_count: u64::try_from(missing_facts.len()).unwrap_or(u64::MAX),
        missing_past_target_count,
        restart_pending: pending_reboot.is_some(),
        restart_state,
        restart_problem,
        latency: latency_by_severity.overall,
    };

    let mut exceptions: Vec<PatchExceptionRef> = device_exceptions_map.into_values().collect();
    exceptions.sort_by(|a, b| b.recorded_ms.cmp(&a.recorded_ms).then_with(|| a.id.cmp(&b.id)));

    EvaluatedDevicePatch { row, latency_by_severity, updates, exceptions, pending_reboot }
}

/// Site metadata registered into [`PatchSummaryAccumulator`] so 0-device active sites stay listed (`MT-294`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummarySiteMeta {
    /// Owning tenant ID.
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Owning tenant's `policy_revision`.
    pub policy_revision: u64,
    /// Site ID.
    pub site_id: Id,
    /// Site display name.
    pub site_name: String,
}

type SiteKey = (String, Id, String, Id);
type RollupBucket = (u64, PatchStateCounts, PatchServicingCounts, PatchLatencyCounts);

/// Accumulates evaluated devices across one or more tenants into an exact [`PatchComplianceSummaryResponse`] (`MT-294`).
#[derive(Debug, Clone)]
pub struct PatchSummaryAccumulator {
    totals: PatchStateCounts,
    servicing: PatchServicingCounts,
    latency: PatchLatencyBySeverity,
    rings: [PatchRingRollup; 3],
    /// Keyed by `(tenant_name, tenant_id, site_name, site_id)` for canonical ordering.
    sites: BTreeMap<SiteKey, RollupBucket>,
    /// Tenant revisions for tenants with 0 sites (if any).
    tenants_meta: BTreeMap<(String, Id), u64>,
    sites_cap: usize,
}

impl PatchSummaryAccumulator {
    /// Creates an empty accumulator with `sites_cap` (`patch_compliance_summary_sites_max = 2,000`).
    #[must_use]
    pub fn new(sites_cap: usize) -> Self {
        Self {
            totals: PatchStateCounts::default(),
            servicing: PatchServicingCounts::default(),
            latency: PatchLatencyBySeverity::default(),
            rings: [
                PatchRingRollup {
                    ring: DeviceRing::Canary,
                    counts: PatchStateCounts::default(),
                    servicing: PatchServicingCounts::default(),
                    latency: PatchLatencyCounts::default(),
                },
                PatchRingRollup {
                    ring: DeviceRing::Standard,
                    counts: PatchStateCounts::default(),
                    servicing: PatchServicingCounts::default(),
                    latency: PatchLatencyCounts::default(),
                },
                PatchRingRollup {
                    ring: DeviceRing::Critical,
                    counts: PatchStateCounts::default(),
                    servicing: PatchServicingCounts::default(),
                    latency: PatchLatencyCounts::default(),
                },
            ],
            sites: BTreeMap::new(),
            tenants_meta: BTreeMap::new(),
            sites_cap,
        }
    }

    /// Registers an active tenant (so even a 0-site tenant appears in `tenants`).
    pub fn register_tenant(&mut self, tenant_id: Id, tenant_name: String, policy_revision: u64) {
        self.tenants_meta.insert((tenant_name, tenant_id), policy_revision);
    }

    /// Registers an active site in scope so 0-device sites stay listed deterministically (`MT-294`).
    pub fn register_site(&mut self, meta: SummarySiteMeta) {
        self.tenants_meta.insert((meta.tenant_name.clone(), meta.tenant_id.clone()), meta.policy_revision);
        self.sites.entry((meta.tenant_name, meta.tenant_id, meta.site_name, meta.site_id)).or_insert((
            meta.policy_revision,
            PatchStateCounts::default(),
            PatchServicingCounts::default(),
            PatchLatencyCounts::default(),
        ));
    }

    /// Records one matching device into `totals`, `servicing`, `latency`, `rings`, and its site/tenant rollup.
    pub fn push_device(&mut self, policy_revision: u64, eval: &EvaluatedDevicePatch) {
        let row = &eval.row;
        self.totals.push(row.state);
        self.servicing.push(row.servicing.status);
        self.latency.add_assign(eval.latency_by_severity);

        let ring_idx = match row.ring {
            DeviceRing::Canary => 0,
            DeviceRing::Standard => 1,
            DeviceRing::Critical => 2,
        };
        self.rings[ring_idx].counts.push(row.state);
        self.rings[ring_idx].servicing.push(row.servicing.status);
        self.rings[ring_idx].latency.add_assign(row.latency);

        self.tenants_meta.insert((row.tenant_name.clone(), row.tenant_id.clone()), policy_revision);
        let site_entry = self
            .sites
            .entry((row.tenant_name.clone(), row.tenant_id.clone(), row.site_name.clone(), row.site_id.clone()))
            .or_insert((
                policy_revision,
                PatchStateCounts::default(),
                PatchServicingCounts::default(),
                PatchLatencyCounts::default(),
            ));
        site_entry.1.push(row.state);
        site_entry.2.push(row.servicing.status);
        site_entry.3.add_assign(row.latency);
    }

    /// Produces the final [`PatchComplianceSummaryResponse`].
    #[must_use]
    pub fn finish(
        self,
        evaluated_at_ms: u64,
        global_policy_version: u64,
        single_tenant_policy_revision: Option<u64>,
    ) -> PatchComplianceSummaryResponse {
        let sites_truncated = self.sites.len() > self.sites_cap;
        let mut tenant_map: BTreeMap<(String, Id), RollupBucket> = BTreeMap::new();
        // Seed registered 0-site tenants only when `!sites_truncated` (matching `MT-127.2`).
        if !sites_truncated {
            for ((tname, tid), rev) in self.tenants_meta {
                tenant_map.insert(
                    (tname, tid),
                    (rev, PatchStateCounts::default(), PatchServicingCounts::default(), PatchLatencyCounts::default()),
                );
            }
        }

        let mut sites = Vec::with_capacity(self.sites.len().min(self.sites_cap));
        for ((tenant_name, tenant_id, site_name, site_id), (rev, counts, servicing, latency)) in
            self.sites.into_iter().take(self.sites_cap)
        {
            let t_entry = tenant_map.entry((tenant_name.clone(), tenant_id.clone())).or_insert((
                rev,
                PatchStateCounts::default(),
                PatchServicingCounts::default(),
                PatchLatencyCounts::default(),
            ));
            t_entry.1.add_assign(counts);
            t_entry.2.add_assign(servicing);
            t_entry.3.add_assign(latency);
            sites.push(PatchSiteRollup { tenant_id, tenant_name, site_id, site_name, counts, servicing, latency });
        }

        let tenants = tenant_map
            .into_iter()
            .map(|((tenant_name, tenant_id), (policy_revision, counts, servicing, latency))| PatchTenantRollup {
                tenant_id,
                tenant_name,
                policy_revision,
                counts,
                servicing,
                latency,
            })
            .collect();

        PatchComplianceSummaryResponse {
            evaluated_at_ms,
            lifecycle_table_version: LIFECYCLE_TABLE_VERSION.to_owned(),
            global_policy_version,
            policy_revision: single_tenant_policy_revision,
            totals: self.totals,
            servicing: self.servicing,
            latency: self.latency,
            tenants,
            sites,
            sites_truncated,
            rings: self.rings.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownrmm_proto::inventory::{Observed, PendingReboot};
    use ownrmm_proto::patch::{PatchRestart, PatchSource, ScanAttempt, ScanResult, ScanTrigger};

    fn id(byte: u8) -> Id {
        Id::from_bytes([byte; 16])
    }

    #[test]
    fn mt_293_multi_revision_collapses_without_double_counting_and_preserves_metadata_and_wall_clock_fail_closed() {
        const DAY: u64 = PATCH_DAY_MS;
        let enrolled_ms = 1_760_000_000_000; // ~2025-10-09
        let rel_ms = enrolled_ms + DAY;
        let eval_now_ms = enrolled_ms + 40 * DAY;
        let u1 = id(0x11);
        let u2 = id(0x22);

        // u1: rev 200 offered with security_updates/critical + published at rel_ms (closed superseded by rev 201),
        //     rev 201 created via Step-C synthetic 'unknown' verified at rel_ms + 3d (ServerEstimate) -> MET ONCE (not twice!)
        // u2: verified with DeviceWallClock claiming rel_ms + 1d, but server received at rel_ms + 20d (> 14d target) -> MISSED!
        let evidence = vec![
            EvidenceRowInput {
                update_id: u1.clone(),
                revision: 200,
                kb_numbers: vec![5000100],
                kb_truncated: false,
                title: "Cumulative Security Update".to_owned(),
                classification: Classification::SecurityUpdates,
                severity: Some(PatchSeverity::Critical),
                optional: false,
                beta: false,
                in_scope: true,
                attention: None,
                last_decision: Some(PatchDecision::Eligible),
                first_offered_at_ms: Some(rel_ms + 1000),
                last_offered_at_ms: Some(rel_ms + 2000),
                currently_offered: false,
                release_evidence: Some(StoredReleaseEvidence {
                    kind: StoredReleaseEvidenceKind::Published,
                    at_ms: rel_ms,
                }),
                state: PatchEvidenceState::Superseded,
                verified_at_ms: Some(rel_ms + 3 * DAY),
                verified_time_source: Some(InventoryTimeSource::ServerEstimate),
                verified_received_at_ms: Some(rel_ms + 3 * DAY + 500),
                verified_by_operation: Some(OutcomeOperation::Install),
                verified_policy_sha256: None,
                closed_at_ms: Some(rel_ms + 3 * DAY + 500),
                closed_by_update_id: Some(u1.clone()),
                closed_by_revision: Some(201),
                closed_exception_id: None,
                reopened_at_ms: None,
                updated_at_ms: rel_ms + 3 * DAY + 500,
            },
            EvidenceRowInput {
                update_id: u1.clone(),
                revision: 201,
                kb_numbers: vec![],
                kb_truncated: false,
                title: String::new(),
                classification: Classification::Unknown,
                severity: None,
                optional: false,
                beta: false,
                in_scope: true,
                attention: None,
                last_decision: None,
                first_offered_at_ms: None,
                last_offered_at_ms: None,
                currently_offered: false,
                release_evidence: Some(StoredReleaseEvidence {
                    kind: StoredReleaseEvidenceKind::Published,
                    at_ms: rel_ms,
                }),
                state: PatchEvidenceState::Verified,
                verified_at_ms: Some(rel_ms + 3 * DAY),
                verified_time_source: Some(InventoryTimeSource::ServerEstimate),
                verified_received_at_ms: Some(rel_ms + 3 * DAY + 500),
                verified_by_operation: Some(OutcomeOperation::Install),
                verified_policy_sha256: None,
                closed_at_ms: Some(rel_ms + 3 * DAY + 500),
                closed_by_update_id: None,
                closed_by_revision: None,
                closed_exception_id: None,
                reopened_at_ms: None,
                updated_at_ms: rel_ms + 3 * DAY + 500,
            },
            EvidenceRowInput {
                update_id: u2.clone(),
                revision: 100,
                kb_numbers: vec![5000200],
                kb_truncated: false,
                title: "Skewed Clock Update".to_owned(),
                classification: Classification::SecurityUpdates,
                severity: Some(PatchSeverity::Critical),
                optional: false,
                beta: false,
                in_scope: true,
                attention: None,
                last_decision: Some(PatchDecision::Eligible),
                first_offered_at_ms: Some(rel_ms + 1000),
                last_offered_at_ms: Some(rel_ms + 2000),
                currently_offered: false,
                release_evidence: Some(StoredReleaseEvidence {
                    kind: StoredReleaseEvidenceKind::Published,
                    at_ms: rel_ms,
                }),
                state: PatchEvidenceState::Verified,
                verified_at_ms: Some(rel_ms + DAY), // skewed CMOS clock claims 1 day
                verified_time_source: Some(InventoryTimeSource::DeviceWallClock),
                verified_received_at_ms: Some(rel_ms + 20 * DAY), // actually received 20 days late (> 14d)
                verified_by_operation: Some(OutcomeOperation::Observed),
                verified_policy_sha256: None,
                closed_at_ms: Some(rel_ms + 20 * DAY),
                closed_by_update_id: None,
                closed_by_revision: None,
                closed_exception_id: None,
                reopened_at_ms: None,
                updated_at_ms: rel_ms + 20 * DAY,
            },
        ];

        let eval = evaluate_device_patch_compliance(&DevicePatchEvalInput {
            tenant_id: id(1),
            tenant_name: "Acme".to_owned(),
            site_id: id(2),
            site_name: "HQ".to_owned(),
            device_id: id(3),
            hostname: Some("WKSTN-01".to_owned()),
            ring: DeviceRing::Standard,
            connected: true,
            last_seen_ms: Some(eval_now_ms),
            enrolled_ms,
            revoked_ms: None,
            agent_removed_ms: None,
            device_os_family: Some(OsFamily::Windows),
            os_inventory: None,
            esu_readiness: None,
            scan_interval_hours: 22,
            restart_policy: Some(PatchRestartPolicy::Notify),
            report: None,
            report_received_at_ms: None,
            snapshot_received_at_ms: None,
            unreadable_report: false,
            evidence_rows: &evidence,
            open_outcomes: &[],
            heartbeat_pending_reboot: None,
            explicit_exceptions: &[],
            active_decisions: &[],
            historical_holds: &[],
            targets: PatchLatencyTargets::default(),
            eval_now_ms,
        });

        assert_eq!(eval.updates.len(), 2, "two UpdateIDs, never 3 rows");
        let e1 = eval.updates.iter().find(|e| e.update_id == u1).expect("u1");
        assert_eq!(e1.revisions.len(), 2);
        assert_eq!(e1.classification, Classification::SecurityUpdates, "Step-C unknown must not clobber metadata");
        assert_eq!(e1.severity, Some(PatchSeverity::Critical));
        assert_eq!(e1.kb_numbers, vec![5000100]);
        assert_eq!(e1.latency_bucket, PatchLatencyBucket::Met);
        assert_eq!(e1.latency_days, Some(3));

        let e2 = eval.updates.iter().find(|e| e.update_id == u2).expect("u2");
        assert_eq!(e2.latency_bucket, PatchLatencyBucket::Missed, "DeviceWallClock must fail closed to received_at");
        assert_eq!(e2.latency_days, Some(20));

        assert_eq!(eval.latency_by_severity.overall.met, 1);
        assert_eq!(eval.latency_by_severity.overall.missed, 1);
        assert_eq!(eval.latency_by_severity.overall.share_basis_points, Some(5_000));
    }

    #[test]
    fn mt_295_wu_110_wu_157_pending_reboot_sorting_and_wall_clock_normalization() {
        let now = 1_800_000_000_000u64;
        // DeviceWallClock skewed 10 years into the past, collected at skewed_now = 1_000_000_000, since 1h earlier.
        let collected_wall = Moment { at_ms: 1_000_000_000, time_source: InventoryTimeSource::DeviceWallClock };
        let since_wall = Moment { at_ms: 1_000_000_000 - 3_600_000, time_source: InventoryTimeSource::DeviceWallClock };
        assert_eq!(normalize_moment_ms(since_wall, collected_wall, now), Some(now - 3_600_000));

        // Cross-clock mismatch fails closed to `None`.
        let collected_srv = Moment { at_ms: now, time_source: InventoryTimeSource::ServerEstimate };
        assert_eq!(normalize_moment_ms(since_wall, collected_srv, now), None);

        // `restart_not_observed` sorts strictly first even if newer than another pending reboot.
        let r_not_obs = PendingRebootDeviceRow {
            tenant_id: id(1),
            tenant_name: "A".to_owned(),
            site_id: id(2),
            site_name: "S".to_owned(),
            device_id: id(0xff),
            hostname: None,
            ring: DeviceRing::Standard,
            connected: true,
            last_seen_ms: Some(now),
            reported_by_heartbeat: false,
            reported_by_patch_report: true,
            since_ms: Some(now - 60_000),
            cause: PendingRebootCause::Ownrmm,
            reasons: Vec::new(),
            restart_policy: Some(PatchRestartPolicy::Notify),
            wu75_state: RestartState::Pending,
            problem: Some(RestartProblem::RestartNotObserved),
            until_ms: None,
            snoozes_used: 0,
            signed_in: None,
            away: None,
        };
        let r_normal_old = PendingRebootDeviceRow {
            device_id: id(0x01),
            since_ms: Some(now - 86_400_000),
            problem: None,
            ..r_not_obs.clone()
        };
        let r_other_prob = PendingRebootDeviceRow {
            device_id: id(0x50),
            since_ms: Some(now - 10_000),
            problem: Some(RestartProblem::SessionAway),
            ..r_not_obs.clone()
        };
        let mut rows = [r_normal_old, r_other_prob, r_not_obs];
        rows.sort_by(|a, b| pending_reboot_sort_key(a).cmp(&pending_reboot_sort_key(b)));
        assert_eq!(rows[0].problem, Some(RestartProblem::RestartNotObserved));
        assert_eq!(rows[1].problem, Some(RestartProblem::SessionAway));
        assert_eq!(rows[2].problem, None);

        // Verify `evaluate_device_pending_reboot` merges patch report + heartbeat min(since_ms) and OS reasons.
        let report = PatchReport {
            report_id: id(9),
            sequence: 1,
            collected: collected_srv,
            policy_sha256: None,
            control: PatchControl::Enforce,
            manager: UpdateManager::None,
            source: PatchSource { kind: SourceKind::WindowsUpdate, service_id: None },
            automatic_updates: ownrmm_proto::patch::AutomaticUpdates::Held,
            hold: None,
            blocked: None,
            unknown_settings: Vec::new(),
            attempt: Some(ScanAttempt {
                trigger: ScanTrigger::Schedule,
                started: collected_srv,
                finished: collected_srv,
                result: ScanResult::Succeeded,
                source: PatchSource { kind: SourceKind::WindowsUpdate, service_id: None },
                hresult: None,
            }),
            snapshot: None,
            outcomes: Vec::new(),
            restart: RestartReport::Needed(PatchRestart {
                state: RestartState::Pending,
                cause: RestartCause::Ownrmm,
                since: Moment { at_ms: now - 1_000, time_source: InventoryTimeSource::ServerEstimate },
                until_ms: None,
                snoozes_used: 2,
                problem: Some(RestartProblem::RestartNotObserved),
                people: None,
            }),
            next_window: None,
            missed_window: None,
            restarts_left: None,
            last_restart: None,
            raised_settings: Vec::new(),
        };
        let hb = HeartbeatPendingRebootInput {
            since_ms: Some(now - 50_000),
            reasons: vec![PendingRebootReason::WindowsUpdate],
        };
        let os_inv = OsInventory {
            hostname: "PC".to_owned(),
            os: ownrmm_proto::inventory::OsDetail {
                family: OsFamily::Windows,
                name: "Windows 11 Pro".to_owned(),
                version: "10.0".to_owned(),
                display_version: Some("24H2".to_owned()),
                build: "26100".to_owned(),
                ubr: None,
                edition: "Professional".to_owned(),
                arch: ownrmm_proto::encoding::Arch::X86_64,
            },
            activation: Observed::unavailable(None),
            join: Observed::unavailable(None),
            boot_time_ms: Observed::unavailable(None),
            pending_reboot: Observed::ok(PendingReboot { required: true, reasons: vec![PendingRebootReason::Cbs] }),
            timezone: ownrmm_proto::channel::Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
            capabilities: BTreeMap::new(),
        };
        let pr = evaluate_device_pending_reboot(&PendingRebootEvalInput {
            tenant_id: id(1),
            tenant_name: "A".to_owned(),
            site_id: id(2),
            site_name: "S".to_owned(),
            device_id: id(3),
            hostname: Some("PC".to_owned()),
            ring: DeviceRing::Canary,
            connected: true,
            last_seen_ms: Some(now),
            restart_policy: Some(PatchRestartPolicy::WindowOnly),
            os_inventory: Some(&os_inv),
            report: Some(&report),
            report_received_at_ms: Some(now),
            open_restart_outcomes: &[],
            heartbeat_pending_reboot: Some(&hb),
        })
        .expect("pending reboot");
        assert!(pr.reported_by_heartbeat && pr.reported_by_patch_report);
        assert_eq!(pr.since_ms, Some(now - 50_000), "takes min(patch_since, heartbeat_since)");
        assert_eq!(pr.reasons, vec![PendingRebootReason::Cbs, PendingRebootReason::WindowsUpdate]);
        assert_eq!(pr.snoozes_used, 2);
        assert_eq!(pr.problem, Some(RestartProblem::RestartNotObserved));
    }

    #[test]
    fn wu_107_mt_296_tenant_level_hold_folds_with_tenant_id_target() {
        let now = 1_780_000_000_000;
        let tenant_id = id(10);
        let device_id = id(30);
        let dec_id = id(40);
        let actor_id = id(50);
        let hold = ActiveDecisionInput {
            id: dec_id.clone(),
            key: UpdateKey::parse("kb:5050002").expect("key"),
            decision: UpdateDecision::Hold,
            locked: false,
            level: PolicyLevel::Tenant,
            target_id: None,
            tag_priority: None,
            version: 1,
            reason: "Tenant hold".to_owned(),
            actor_id,
            actor_display_name: Some("Admin".to_owned()),
            decided_ms: now - 1_000,
        };
        let chains = fold_active_decisions_for_device(&tenant_id, &device_id, DeviceRing::Standard, &[hold]);
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].levels.len(), 1);
        assert_eq!(chains[0].levels[0].0, UpdateDecision::Hold);
        assert_eq!(chains[0].levels[0].1.id, dec_id);
    }
}
