//! What the server keeps of a device's `patch.report` (`docs/spec/multi-tenancy.md`, `MT-158`, `MT-289`,
//! `MT-290`; `docs/spec/protocol.md`, `PR-193`; `docs/spec/patching.md`, `WU-48`, `WU-50`, `WU-100`, `WU-103`,
//! `WU-105`, `WU-106`, `WU-108`, `WU-112`).
//!
//! Three tables under `Place::DevicePatch`: the latest report, each outcome an agent has reported, and the
//! rolling-year per-revision scan evidence (`app.device_patch_evidence`). All three change in the transaction
//! whose commit lets the server answer `accepted`, so nothing is confirmed that is not kept.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ownrmm_proto::encoding::{Id, Sha256Hex, sha256};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{
    AttentionReason, Classification, EvidenceKind, Moment, OutcomeOperation, OutcomeState, PatchDecision, PatchOutcome,
    PatchReport, PatchSeverity, RestartReport, SourceKind, UpdateIdentity, UpdateManager, is_in_scope,
    validate_release_evidence,
};
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Most outcomes kept for one device (`MT-158`, item 5 amended by `P3.3a`).
pub const PATCH_OUTCOMES_PER_DEVICE: u32 = 8_192;

/// Most per-revision evidence rows kept for one device (`MT-289`, item 4).
pub const PATCH_EVIDENCE_PER_DEVICE: u32 = 4_096;

/// Rolling-year retention horizon in milliseconds (`400 * 24` hours, `WU-108`).
const EVIDENCE_RETENTION_MS: i64 = 400 * 86_400_000;

/// Largest stored report that is read back, well above what one frame can carry.
const MAX_STORED_REPORT_BYTES: usize = 1024 * 1024;

/// Input to [`TenantTx::commit_patch_report`].
#[derive(Debug, Clone, Copy)]
pub struct CommitPatchReportInput<'a> {
    /// Identifier for the report's row, if the device has none yet (`MT-12`).
    pub row_id: &'a Id,
    /// Identifiers for the rows of outcomes that are new, one for each outcome of the report.
    pub outcome_row_ids: &'a [Id],
    /// The device that sent it, from its connection.
    pub device_id: &'a Id,
    /// The report, as its reader accepted it.
    pub report: &'a PatchReport,
    /// The server's clock.
    pub received_at_ms: u64,
}

/// What became of a report (`PR-193`, `PR-174`, `MT-289`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitPatchReportOutcome {
    /// Everything it says is stored, once the transaction commits.
    Accepted {
        /// How many outcomes named another update than the stored one, and were passed over (`MT-158`, item 4).
        passed_over: usize,
        /// How many non-offered `missing` evidence rows were evicted by the hard `4,096` DoS ceiling (`MT-289`, item 4).
        missing_evicted: usize,
    },
    /// It is the stored report. Nothing was written.
    Duplicate,
    /// A newer one is stored. Nothing was written.
    Stale {
        /// The stored sequence.
        accepted_sequence: u64,
        /// The stored report.
        accepted_report_id: Id,
    },
    /// The device is gone or revoked.
    DeviceRevoked,
    /// The device's agent was removed (`PR-186`).
    DeviceAgentRemoved,
}

/// The latest report of one device (`app.device_patch_reports`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPatchReport {
    /// The report. Its `outcomes` are empty: they have rows of their own.
    pub report: PatchReport,
    /// When the server received it.
    pub received_at_ms: u64,
    /// When the server first received the snapshot in it (`WU-25`).
    pub snapshot_received_at_ms: Option<u64>,
}

/// One stored outcome (`app.device_patch_outcomes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPatchOutcome {
    /// The outcome, as last reported.
    pub outcome: PatchOutcome,
    /// When the server first received it.
    pub first_received_at_ms: u64,
    /// When a report last named it.
    pub last_received_at_ms: u64,
}

/// Stored release evidence kind on `app.device_patch_evidence` (`WU-48`, `WU-105`, `MT-289`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoredEvidenceReleaseKind {
    /// Managed WSUS deployment date (`server_deployed`, never a release date for `WU-105`/`WU-106`).
    ServerDeployed,
    /// Earliest WUA `LastDeploymentChangeTime` from Microsoft/Windows Update (`published`).
    Published,
    /// Authoritative Microsoft release date (`microsoft_dated`).
    MicrosoftDated,
}

impl StoredEvidenceReleaseKind {
    /// Canonical database string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerDeployed => "server_deployed",
            Self::Published => "published",
            Self::MicrosoftDated => "microsoft_dated",
        }
    }

    /// Parses a stored kind string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "server_deployed" => Some(Self::ServerDeployed),
            "published" => Some(Self::Published),
            "microsoft_dated" => Some(Self::MicrosoftDated),
            _ => None,
        }
    }

    const fn from_wire(kind: EvidenceKind) -> Self {
        match kind {
            EvidenceKind::Published => Self::Published,
            EvidenceKind::ServerDeployed => Self::ServerDeployed,
        }
    }

    const fn precedence(self) -> u8 {
        match self {
            Self::ServerDeployed => 1,
            Self::Published => 2,
            Self::MicrosoftDated => 3,
        }
    }
}

/// Lifecycle state of one row in `app.device_patch_evidence` (`WU-112`, `MT-289`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoredPatchEvidenceState {
    /// In-scope update currently missing on the device.
    Missing,
    /// Verified installed (`install` or `observed`).
    Verified,
    /// Superseded by a newer revision or superseding verified update (`WU-112` item 1).
    Superseded,
    /// Closed by a clean complete Windows/Microsoft Update scan (`WU-112` item 2).
    NoLongerOffered,
    /// Closed by an operator exception (`WU-112` item 3).
    ClosedByOperator,
    /// Out of compliance scope (`WU-103`).
    OutOfScope,
}

impl StoredPatchEvidenceState {
    /// Canonical database string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Verified => "verified",
            Self::Superseded => "superseded",
            Self::NoLongerOffered => "no_longer_offered",
            Self::ClosedByOperator => "closed_by_operator",
            Self::OutOfScope => "out_of_scope",
        }
    }

    /// Parses a stored state string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "missing" => Some(Self::Missing),
            "verified" => Some(Self::Verified),
            "superseded" => Some(Self::Superseded),
            "no_longer_offered" => Some(Self::NoLongerOffered),
            "closed_by_operator" => Some(Self::ClosedByOperator),
            "out_of_scope" => Some(Self::OutOfScope),
            _ => None,
        }
    }
}

/// One stored per-revision scan evidence row (`app.device_patch_evidence`, `MT-289`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPatchEvidence {
    /// Row identifier.
    pub id: Id,
    /// Device identifier.
    pub device_id: Id,
    /// Update identity (`UpdateID` + revision).
    pub identity: UpdateIdentity,
    /// Ascending unique KB numbers (`0..=16`).
    pub kb_numbers: Vec<u32>,
    /// Whether valid KB numbers were truncated at 16.
    pub kb_truncated: bool,
    /// Sanitized untrusted title (≤ 200 bytes).
    pub title: String,
    /// Update classification.
    pub classification: Classification,
    /// Optional MSRC severity rating.
    pub severity: Option<PatchSeverity>,
    /// Whether optional.
    pub optional: bool,
    /// Whether beta.
    pub beta: bool,
    /// Whether in scope for compliance (`WU-103`).
    pub in_scope: bool,
    /// Superseded `UpdateID`s reported for this update.
    pub supersedes: Vec<Id>,
    /// Optional attention reason (`WU-42`).
    pub attention: Option<AttentionReason>,
    /// Last reported agent decision (`WU-63`).
    pub last_decision: Option<PatchDecision>,
    /// First server receipt time when offered, if ever seen in a snapshot.
    pub first_offered_at_ms: Option<u64>,
    /// Latest server receipt time when offered.
    pub last_offered_at_ms: Option<u64>,
    /// Whether present in the device's latest snapshot.
    pub currently_offered: bool,
    /// Best release evidence `(kind, at_ms)`, or `None` if unknown.
    pub release_evidence: Option<(StoredEvidenceReleaseKind, u64)>,
    /// Current lifecycle state (`WU-112`).
    pub state: StoredPatchEvidenceState,
    /// Observation time of the verifying scan (for `Verified` or successor-`Superseded`).
    pub verified: Option<Moment>,
    /// Server receipt time of the verifying report.
    pub verified_received_at_ms: Option<u64>,
    /// Operation that verified it (`Install` or `Observed`).
    pub verified_by_operation: Option<OutcomeOperation>,
    /// Compiled policy SHA-256 that authorized an `Install` verification (`PR-213`).
    pub verified_policy_sha256: Option<Sha256Hex>,
    /// Server timestamp when the row closed.
    pub closed_at_ms: Option<u64>,
    /// Superseding update identity when closed via `WU-112` item 1.
    pub closed_by: Option<UpdateIdentity>,
    /// Closing exception ID when closed via `WU-112` item 3.
    pub closed_exception_id: Option<Id>,
    /// Last server timestamp when a previously closed row reopened.
    pub reopened_at_ms: Option<u64>,
    /// Last server update timestamp.
    pub updated_at_ms: u64,
}

/// Tenant patch latency targets stored on `app.tenant_settings` (`WU-106`, `Q-125`, `MT-290`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredPatchLatencyTargets {
    /// Target days (`1..=365`) for `critical` and unrated `security_updates`/`critical_updates`, or `None`.
    pub critical_days: Option<u16>,
    /// Target days (`1..=365`) for `important`, or `None`.
    pub important_days: Option<u16>,
    /// Target days (`1..=365`) for `moderate`, or `None`.
    pub moderate_days: Option<u16>,
    /// Target days (`1..=365`) for `low`, or `None`.
    pub low_days: Option<u16>,
    /// Target days (`1..=365`) for other unrated updates, or `None`.
    pub not_rated_days: Option<u16>,
}

impl Default for StoredPatchLatencyTargets {
    fn default() -> Self {
        Self {
            critical_days: Some(14),
            important_days: Some(30),
            moderate_days: None,
            low_days: None,
            not_rated_days: None,
        }
    }
}

impl StoredPatchLatencyTargets {
    /// Returns `true` iff every non-`None` value lies in `1..=365` (`WU-106`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        const fn ok(v: Option<u16>) -> bool {
            match v {
                None => true,
                Some(d) => d >= 1 && d <= 365,
            }
        }
        ok(self.critical_days)
            && ok(self.important_days)
            && ok(self.moderate_days)
            && ok(self.low_days)
            && ok(self.not_rated_days)
    }
}

/// Outcome of [`TenantTx::set_patch_latency_targets`] (`MT-290`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetPatchLatencyTargets {
    /// At least one target changed and `app.tenant_settings` was updated.
    Updated {
        /// Prior targets.
        before: StoredPatchLatencyTargets,
        /// New targets.
        after: StoredPatchLatencyTargets,
    },
    /// Every target already matched; no `UPDATE` was executed (`MT-72`).
    Unchanged(StoredPatchLatencyTargets),
    /// The tenant has no `app.tenant_settings` row (`404`, `MT-290`).
    NotFound,
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

/// Deterministic UUID for an `app.device_patch_evidence` row keyed by `(tenant, device, update_id, revision)`
/// so PostgreSQL never generates an `id` (`MT-12`).
fn evidence_row_uuid(tenant: Uuid, device: Uuid, update_id: Uuid, revision: i32) -> Uuid {
    let mut input = Vec::with_capacity(80);
    input.extend_from_slice(b"ownrmm.v1.patch_evidence\0");
    input.extend_from_slice(tenant.as_bytes());
    input.extend_from_slice(device.as_bytes());
    input.extend_from_slice(update_id.as_bytes());
    input.extend_from_slice(&revision.to_be_bytes());
    let digest = sha256(&input);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 4 / variant bits so every derived UUID has standard shape.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

const fn choose_best_evidence(
    a: Option<(StoredEvidenceReleaseKind, i64)>,
    b: Option<(StoredEvidenceReleaseKind, i64)>,
) -> Option<(StoredEvidenceReleaseKind, i64)> {
    match (a, b) {
        (None, other) | (other, None) => other,
        (Some((ka, ta)), Some((kb, tb))) => {
            let pa = ka.precedence();
            let pb = kb.precedence();
            if pa > pb {
                Some((ka, ta))
            } else if pb > pa {
                Some((kb, tb))
            } else if ta <= tb {
                Some((ka, ta))
            } else {
                Some((kb, tb))
            }
        }
    }
}

/// The report as it is stored: what its writer makes of it, without the outcomes.
fn stored_form(report: &PatchReport) -> Result<String, Error> {
    let value = report.to_value().map_err(|_| invalid("patch.report failed validation"))?;
    let Value::Object(mut members) = value else { return Err(invalid("patch.report is not an object")) };
    members.remove("outcomes");
    String::from_utf8(json::to_canonical(&Value::Object(members))).map_err(|_| invalid("patch.report is not UTF-8"))
}

pub(crate) fn read_stored(text: &str) -> Result<PatchReport, Error> {
    let value = json::parse(text.as_bytes(), MAX_STORED_REPORT_BYTES)
        .map_err(|_| invalid("a stored patch report does not parse"))?;
    let Value::Object(mut members) = value else { return Err(invalid("a stored patch report is not an object")) };
    members.insert("outcomes".to_owned(), Value::Array(Vec::new()));
    PatchReport::from_value(Value::Object(members)).map_err(|_| invalid("a stored patch report is not valid"))
}

fn moment(at_ms: i64, source: &str) -> Result<Moment, Error> {
    let time_source = InventoryTimeSource::parse(source).ok_or_else(|| invalid("a stored time source is unknown"))?;
    Ok(Moment { at_ms: convert::unsigned(at_ms)?, time_source })
}

fn opt_target_days(raw: Option<i32>) -> Result<Option<u16>, Error> {
    raw.map(|v| u16::try_from(v).map_err(|_| invalid("a stored patch target is out of range"))).transpose()
}

/// Metadata returned for each kept outcome stored by Step A.
struct KeptOutcome<'a> {
    outcome: &'a PatchOutcome,
    update_id: Uuid,
    revision: i32,
    /// `true` iff this outcome row was newly inserted or transitioned from a non-`verified` state to `verified`.
    newly_verified: bool,
    /// `true` iff this outcome row was newly inserted or transitioned from a non-`superseded` state to `superseded`.
    newly_superseded: bool,
}

/// Compact representation of a verified row used for `WU-112` item 1 closure.
#[derive(Clone)]
struct VerifierRow {
    update_id: Uuid,
    revision: i32,
    verified_at_ms: i64,
    verified_time_source: String,
    verified_received_at_ms: i64,
    verified_by_operation: String,
    verified_policy_sha256: Option<Vec<u8>>,
}

/// Compact representation of a missing non-offered row eligible for `WU-112` item 1 closure.
struct MissingCandidate {
    id: Uuid,
    update_id: Uuid,
    revision: i32,
    reopened_at_ms: Option<i64>,
}

/// Computes strongly connected components via iterative Tarjan's algorithm and returns `node -> scc_id`.
///
/// Edges whose endpoints share an `scc_id` (including self-loops) belong to a cycle and are discarded per `WU-50`.
fn tarjan_scc(adj: &BTreeMap<Uuid, BTreeSet<Uuid>>) -> BTreeMap<Uuid, usize> {
    let mut nodes: BTreeSet<Uuid> = BTreeSet::new();
    for (&u, vs) in adj {
        nodes.insert(u);
        for &v in vs {
            nodes.insert(v);
        }
    }

    let mut index_counter: usize = 0;
    let mut scc_counter: usize = 0;
    let mut indices: BTreeMap<Uuid, usize> = BTreeMap::new();
    let mut lowlink: BTreeMap<Uuid, usize> = BTreeMap::new();
    let mut on_stack: BTreeSet<Uuid> = BTreeSet::new();
    let mut tarjan_stack: Vec<Uuid> = Vec::new();
    let mut scc_of: BTreeMap<Uuid, usize> = BTreeMap::new();

    for start in nodes {
        if indices.contains_key(&start) {
            continue;
        }
        // Call frame: (node, neighbors_vec, next_neighbor_idx)
        let mut call_stack: Vec<(Uuid, Vec<Uuid>, usize)> = Vec::new();
        let neighbors = adj.get(&start).map(|s| s.iter().copied().collect::<Vec<_>>()).unwrap_or_default();
        indices.insert(start, index_counter);
        lowlink.insert(start, index_counter);
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack.insert(start);
        call_stack.push((start, neighbors, 0));

        while let Some((v, neighs, idx)) = call_stack.last_mut() {
            let v = *v;
            if *idx < neighs.len() {
                let w = neighs[*idx];
                *idx += 1;
                if let std::collections::btree_map::Entry::Vacant(e) = indices.entry(w) {
                    let w_neighs = adj.get(&w).map(|s| s.iter().copied().collect::<Vec<_>>()).unwrap_or_default();
                    e.insert(index_counter);
                    lowlink.insert(w, index_counter);
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack.insert(w);
                    call_stack.push((w, w_neighs, 0));
                } else if on_stack.contains(&w) {
                    let w_idx = indices.get(&w).copied().unwrap_or(usize::MAX);
                    if let Some(v_low) = lowlink.get_mut(&v)
                        && w_idx < *v_low
                    {
                        *v_low = w_idx;
                    }
                }
            } else {
                let v_low = lowlink.get(&v).copied().unwrap_or(0);
                let v_idx = indices.get(&v).copied().unwrap_or(0);
                if v_low == v_idx {
                    let this_scc = scc_counter;
                    scc_counter += 1;
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack.remove(&w);
                        scc_of.insert(w, this_scc);
                        if w == v {
                            break;
                        }
                    }
                }
                call_stack.pop();
                if let Some((parent, _, _)) = call_stack.last() {
                    let parent = *parent;
                    if let Some(p_low) = lowlink.get_mut(&parent)
                        && v_low < *p_low
                    {
                        *p_low = v_low;
                    }
                }
            }
        }
    }
    scc_of
}

/// Computes reachable `UpdateID`s from `start` over the cycle-filtered supersession graph (excluding `start`).
fn bfs_reachable(start: Uuid, acyclic: &BTreeMap<Uuid, Vec<Uuid>>) -> BTreeSet<Uuid> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Some(first_hop) = acyclic.get(&start) {
        for &next in first_hop {
            if next != start && visited.insert(next) {
                queue.push_back(next);
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = acyclic.get(&cur) {
            for &next in nexts {
                if next != start && visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    visited
}

impl TenantTx {
    /// Stores a `patch.report`, its outcomes, and rolling-year per-revision scan evidence (`PR-193`, `MT-158`,
    /// `MT-289`). The caller holds the tenant's row, shared, and has found the tenant not archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] for a report its own writer refuses or a wrong number of
    /// row identifiers, or a database error.
    pub async fn commit_patch_report(
        &mut self,
        input: &CommitPatchReportInput<'_>,
    ) -> Result<CommitPatchReportOutcome, Error> {
        let report = input.report;
        if input.outcome_row_ids.len() != report.outcomes.len() {
            return Err(invalid("outcome_row_ids must match report.outcomes"));
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let document = stored_form(report)?;
        let device = convert::uuid(input.device_id)?;
        let row_id = convert::uuid(input.row_id)?;
        let report_id = convert::uuid(&report.report_id)?;
        let sequence = convert::ms(report.sequence)?;
        let collected = convert::ms(report.collected.at_ms)?;
        let received = convert::ms(input.received_at_ms)?;

        // Place 11: one report of a device at a time.
        self.held.take(Place::Device, device, Hold::Exclusive)?;
        let state = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!", agent_removed_at IS NOT NULL AS "removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        match state {
            Some(state) if state.revoked => return Ok(CommitPatchReportOutcome::DeviceRevoked),
            None => return Ok(CommitPatchReportOutcome::DeviceRevoked),
            Some(state) if state.removed => return Ok(CommitPatchReportOutcome::DeviceAgentRemoved),
            Some(_) => {}
        }

        // Place 13: the device's patch rows (`device_patch_reports`, `device_patch_outcomes`, `device_patch_evidence`).
        self.held.take(Place::DevicePatch, device, Hold::Exclusive)?;
        let stored = sqlx::query!(
            r#"SELECT report_id,
                      sequence,
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms,
                      report::text AS "report!"
               FROM app.device_patch_reports
               WHERE tenant_id = $1 AND device_id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let mut snapshot_received = report.snapshot.as_ref().map(|_| received);
        let mut snapshot_is_new = report.snapshot.is_some();
        if let Some(stored) = stored {
            let stored_id = convert::id(stored.report_id);
            if sequence == stored.sequence && report.report_id == stored_id {
                return Ok(CommitPatchReportOutcome::Duplicate);
            }
            if sequence <= stored.sequence {
                return Ok(CommitPatchReportOutcome::Stale {
                    accepted_sequence: convert::unsigned(stored.sequence)?,
                    accepted_report_id: stored_id,
                });
            }
            if let (Some(new), Some(first_received)) = (&report.snapshot, stored.snapshot_received_ms) {
                // A stored document that this version cannot read is no reason to refuse the device's news.
                let old = read_stored(&stored.report).ok().and_then(|old| old.snapshot);
                if old.is_some_and(|old| old.observed == new.observed && old.source == new.source) {
                    snapshot_received = Some(first_received);
                    snapshot_is_new = false;
                }
            }
        }

        // Rolling-upgrade cold-start seed (`MT-289` item 3): when a repeated snapshot arrives for a device
        // whose report was written by a pre-0047 server and has zero evidence rows yet, seed from the snapshot.
        let cold_start_seed = if !snapshot_is_new && report.snapshot.is_some() {
            !sqlx::query_scalar!(
                r#"SELECT EXISTS (
                       SELECT 1 FROM app.device_patch_evidence WHERE tenant_id = $1 AND device_id = $2
                   ) AS "has_any!""#,
                self.tenant,
                device,
            )
            .fetch_one(&mut *self.tx)
            .await?
        } else {
            false
        };

        // Step A: store outcomes without running cap eviction yet (Step F runs eviction after evidence upsert).
        let (kept_outcomes, passed_over) =
            self.store_patch_outcomes_raw(device, input.outcome_row_ids, &report.outcomes, received).await?;

        // Pre-compute same-report verified set requiring identical time_source (`MT-158` item 8, `MT-289` item 3).
        let same_report_verified: BTreeSet<(Uuid, i32)> = if let Some(snapshot) = &report.snapshot {
            kept_outcomes
                .iter()
                .filter(|k| {
                    k.newly_verified
                        && k.outcome.state == OutcomeState::Verified
                        && matches!(k.outcome.operation, OutcomeOperation::Install | OutcomeOperation::Observed)
                        && k.outcome.changed.time_source == snapshot.observed.time_source
                        && k.outcome.changed.at_ms >= snapshot.observed.at_ms
                })
                .map(|k| (k.update_id, k.revision))
                .collect()
        } else {
            BTreeSet::new()
        };

        // Step B: snapshot upsert when `snapshot_is_new || cold_start_seed`.
        let mut dropped_missing_offer = false;
        let mut offered_identities: BTreeSet<(Uuid, i32)> = BTreeSet::new();
        if let Some(snapshot) = &report.snapshot {
            for u in &snapshot.updates {
                let uid = convert::uuid(u.identity.update_id())?;
                let rev = i32::try_from(u.identity.revision()).map_err(|_| invalid("a revision is out of range"))?;
                offered_identities.insert((uid, rev));
            }
            if snapshot_is_new || cold_start_seed {
                let offer_received = if cold_start_seed { snapshot_received.unwrap_or(received) } else { received };
                dropped_missing_offer = self
                    .upsert_snapshot_evidence(
                        device,
                        snapshot,
                        offer_received,
                        received,
                        input.received_at_ms,
                        snapshot_is_new,
                        &same_report_verified,
                    )
                    .await?;
            }
        }

        // Step C: outcome transitions on `app.device_patch_evidence`.
        let any_verified = self
            .apply_outcome_evidence(
                device,
                &kept_outcomes,
                received,
                &offered_identities,
                &same_report_verified,
                snapshot_is_new || cold_start_seed,
            )
            .await?;

        // Step D: supersedence & newer-revision closure (`WU-50`, `WU-112` item 1, `WU-105`).
        if any_verified || dropped_missing_offer {
            self.apply_supersedence_closure(device, received).await?;
        }

        // Step E: clean-scan closure (`WU-112` item 2).
        if snapshot_is_new && let Some(snapshot) = &report.snapshot {
            let has_in_scope =
                snapshot.updates.iter().any(|u| is_in_scope(u.classification, u.severity, u.optional, u.beta));
            if snapshot.incomplete.is_empty()
                && matches!(snapshot.source.kind, SourceKind::WindowsUpdate | SourceKind::MicrosoftUpdate)
                && !has_in_scope
                && matches!(report.restart, RestartReport::None)
                && matches!(report.manager, UpdateManager::None | UpdateManager::SourceOnly)
            {
                sqlx::query!(
                    "UPDATE app.device_patch_evidence
                     SET state = 'no_longer_offered',
                         closed_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         updated_at = greatest(
                             updated_at,
                             'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                         )
                     WHERE tenant_id = $1 AND device_id = $2 AND state = 'missing'",
                    self.tenant,
                    device,
                    received,
                )
                .execute(&mut *self.tx)
                .await?;
            }
        }

        // Step F: bounded cap evictions (outcomes first using freshly updated in_scope rows, then evidence).
        self.evict_excess_patch_outcomes(device).await?;
        let missing_evicted = self.evict_excess_patch_evidence(device, received).await?;

        // Persist `raised_settings` onto `app.devices` (already locked exclusively at place 11; `MT-282` item 2, `PR-275`).
        let raised_json: Option<String> = if report.raised_settings.is_empty() {
            None
        } else {
            let arr = Value::Array(report.raised_settings.iter().cloned().map(Value::Str).collect());
            Some(
                String::from_utf8(json::to_canonical(&arr))
                    .map_err(|_| invalid("raised_settings JSON is not UTF-8"))?,
            )
        };
        sqlx::query!(
            "UPDATE app.devices SET patch_raised_settings = $3::text::jsonb WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device,
            raised_json,
        )
        .execute(&mut *self.tx)
        .await?;

        sqlx::query!(
            r#"INSERT INTO app.device_patch_reports
                   (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at,
                    snapshot_received_at, report)
               VALUES ($1, $2, $3, $4, $5,
                       timezone('UTC', 'epoch'::timestamp
                           + make_interval(days => ($6::bigint / 86400000)::integer)
                           + ($6::bigint % 86400000) * interval '1 millisecond'),
                       $7,
                       'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                       $10::text::jsonb)
               ON CONFLICT (tenant_id, device_id) DO UPDATE
               SET report_id = EXCLUDED.report_id,
                   sequence = EXCLUDED.sequence,
                   collected_at = EXCLUDED.collected_at,
                   time_source = EXCLUDED.time_source,
                   received_at = EXCLUDED.received_at,
                   snapshot_received_at = EXCLUDED.snapshot_received_at,
                   report = EXCLUDED.report"#,
            row_id,
            self.tenant,
            device,
            report_id,
            sequence,
            collected,
            report.collected.time_source.as_str(),
            received,
            snapshot_received,
            document,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(CommitPatchReportOutcome::Accepted { passed_over, missing_evicted })
    }

    /// Step A: stores outcomes without running cap eviction yet, returning kept outcomes and contradiction count.
    async fn store_patch_outcomes_raw<'a>(
        &mut self,
        device: Uuid,
        row_ids: &[Id],
        outcomes: &'a [PatchOutcome],
        received: i64,
    ) -> Result<(Vec<KeptOutcome<'a>>, usize), Error> {
        if outcomes.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let outcome_uuids: Vec<Uuid> =
            outcomes.iter().map(|o| convert::uuid(&o.outcome_id)).collect::<Result<Vec<_>, _>>()?;
        let prior_rows = sqlx::query!(
            "SELECT outcome_id, state
             FROM app.device_patch_outcomes
             WHERE tenant_id = $1 AND device_id = $2 AND outcome_id = ANY($3)",
            self.tenant,
            device,
            &outcome_uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut prior_state: BTreeMap<Uuid, String> = prior_rows.into_iter().map(|r| (r.outcome_id, r.state)).collect();

        let mut kept = Vec::with_capacity(outcomes.len());
        let mut passed_over = 0;
        for (row_id, outcome) in row_ids.iter().zip(outcomes) {
            let revision =
                i32::try_from(outcome.identity.revision()).map_err(|_| invalid("a revision is out of range"))?;
            let update_id = convert::uuid(outcome.identity.update_id())?;
            let outcome_uuid = convert::uuid(&outcome.outcome_id)?;
            let was_state = prior_state.get(&outcome_uuid).map(String::as_str);

            let stored = sqlx::query_scalar!(
                r#"INSERT INTO app.device_patch_outcomes AS o
                       (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state,
                        started_at, started_source, changed_at, changed_source, licence_accepted, hresult,
                        first_received_at, last_received_at, policy_sha256)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                           timezone('UTC', 'epoch'::timestamp
                               + make_interval(days => ($9::bigint / 86400000)::integer)
                               + ($9::bigint % 86400000) * interval '1 millisecond'),
                           $10,
                           timezone('UTC', 'epoch'::timestamp
                               + make_interval(days => ($11::bigint / 86400000)::integer)
                               + ($11::bigint % 86400000) * interval '1 millisecond'),
                           $12, $13, $14,
                           'epoch'::timestamptz + $15::bigint * interval '1 millisecond',
                           'epoch'::timestamptz + $15::bigint * interval '1 millisecond', $16)
                   ON CONFLICT (tenant_id, device_id, outcome_id) DO UPDATE
                   SET state = CASE WHEN o.state = 'verified' THEN o.state ELSE EXCLUDED.state END,
                       started_at = CASE WHEN o.state = 'verified' THEN o.started_at ELSE EXCLUDED.started_at END,
                       started_source =
                           CASE WHEN o.state = 'verified' THEN o.started_source ELSE EXCLUDED.started_source END,
                       changed_at = CASE WHEN o.state = 'verified' THEN o.changed_at ELSE EXCLUDED.changed_at END,
                       changed_source =
                           CASE WHEN o.state = 'verified' THEN o.changed_source ELSE EXCLUDED.changed_source END,
                       licence_accepted =
                           CASE WHEN o.state = 'verified' THEN o.licence_accepted ELSE EXCLUDED.licence_accepted END,
                       hresult = CASE WHEN o.state = 'verified' THEN o.hresult ELSE EXCLUDED.hresult END,
                       last_received_at = greatest(o.last_received_at, EXCLUDED.last_received_at),
                       policy_sha256 = coalesce(o.policy_sha256, EXCLUDED.policy_sha256)
                   WHERE o.operation = EXCLUDED.operation
                     AND o.update_id = EXCLUDED.update_id
                     AND o.revision = EXCLUDED.revision
                   RETURNING id"#,
                convert::uuid(row_id)?,
                self.tenant,
                device,
                outcome_uuid,
                outcome.operation.as_str(),
                update_id,
                revision,
                outcome.state.as_str(),
                convert::ms(outcome.started.at_ms)?,
                outcome.started.time_source.as_str(),
                convert::ms(outcome.changed.at_ms)?,
                outcome.changed.time_source.as_str(),
                outcome.licence_accepted,
                outcome.hresult.map(i64::from),
                received,
                outcome.policy_sha256.as_ref().map(|sha256| &sha256.0[..]),
            )
            .fetch_optional(&mut *self.tx)
            .await?;

            if stored.is_some() {
                let newly_verified = outcome.state == OutcomeState::Verified && was_state != Some("verified");
                let newly_superseded = outcome.state == OutcomeState::Superseded && was_state != Some("superseded");
                prior_state.insert(outcome_uuid, outcome.state.as_str().to_owned());
                kept.push(KeptOutcome { outcome, update_id, revision, newly_verified, newly_superseded });
            } else {
                passed_over += 1;
            }
        }
        Ok((kept, passed_over))
    }

    /// Reads the best existing `microsoft_dated` or `published` release evidence across all revisions of
    /// `(tenant_id, device_id, update_id)` (`WU-105`, `MT-289` item 1).
    async fn sibling_release_evidence(
        &mut self,
        device: Uuid,
        update_id: Uuid,
    ) -> Result<Option<(StoredEvidenceReleaseKind, i64)>, Error> {
        let row = sqlx::query!(
            r#"SELECT release_evidence_kind,
                      round(extract(epoch FROM release_evidence_at) * 1000)::bigint AS release_evidence_ms
               FROM app.device_patch_evidence
               WHERE tenant_id = $1 AND device_id = $2 AND update_id = $3
                 AND release_evidence_kind IN ('microsoft_dated', 'published')
               ORDER BY CASE release_evidence_kind WHEN 'microsoft_dated' THEN 1 ELSE 2 END,
                        release_evidence_at ASC
               LIMIT 1"#,
            self.tenant,
            device,
            update_id,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let Some(kind_str) = row.release_evidence_kind else { return Ok(None) };
        let Some(ms) = row.release_evidence_ms else { return Ok(None) };
        let kind = StoredEvidenceReleaseKind::parse(&kind_str)
            .ok_or_else(|| invalid("a stored release evidence kind is unknown"))?;
        Ok(Some((kind, ms)))
    }

    /// Propagates an earlier `microsoft_dated` or `published` release timestamp to sibling revisions of the same
    /// `update_id` on this device so cross-revision latency is order-independent (`WU-105`).
    async fn tighten_sibling_release_evidence(
        &mut self,
        device: Uuid,
        update_id: Uuid,
        kind: StoredEvidenceReleaseKind,
        at_ms: i64,
    ) -> Result<(), Error> {
        if !matches!(kind, StoredEvidenceReleaseKind::MicrosoftDated | StoredEvidenceReleaseKind::Published) {
            return Ok(());
        }
        let kind_str = kind.as_str();
        let rank: i32 = i32::from(kind.precedence());
        sqlx::query!(
            "UPDATE app.device_patch_evidence
             SET release_evidence_kind = $4,
                 release_evidence_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND device_id = $2 AND update_id = $3
               AND (
                   (CASE release_evidence_kind
                        WHEN 'microsoft_dated' THEN 3
                        WHEN 'published' THEN 2
                        WHEN 'server_deployed' THEN 1
                        ELSE 0
                    END) < $6
                   OR (
                       release_evidence_kind = $4
                       AND release_evidence_at > 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                   )
               )",
            self.tenant,
            device,
            update_id,
            kind_str,
            at_ms,
            rank,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Step B: upserts offered updates from a new (or cold-start) snapshot into `app.device_patch_evidence`.
    /// Returns `true` if any existing `state = 'missing'` row transitioned from `currently_offered = true` to `false`.
    #[expect(clippy::too_many_arguments, reason = "internal step helper sharing precomputed report context")]
    async fn upsert_snapshot_evidence(
        &mut self,
        device: Uuid,
        snapshot: &ownrmm_proto::patch::PatchSnapshot,
        offer_received: i64,
        received: i64,
        received_u64: u64,
        allow_reopen: bool,
        same_report_verified: &BTreeSet<(Uuid, i32)>,
    ) -> Result<bool, Error> {
        // Clear `currently_offered` only on currently-offered rows absent from the new snapshot (`MT-289`).
        let current_rows = sqlx::query!(
            "SELECT id, update_id, revision, state
             FROM app.device_patch_evidence
             WHERE tenant_id = $1 AND device_id = $2 AND currently_offered = true",
            self.tenant,
            device,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let new_keys: BTreeSet<(Uuid, i32)> = snapshot
            .updates
            .iter()
            .map(|u| {
                Ok((
                    convert::uuid(u.identity.update_id())?,
                    i32::try_from(u.identity.revision()).map_err(|_| invalid("a revision is out of range"))?,
                ))
            })
            .collect::<Result<BTreeSet<_>, Error>>()?;

        let mut to_clear: Vec<Uuid> = Vec::new();
        let mut dropped_missing = false;
        for row in current_rows {
            if !new_keys.contains(&(row.update_id, row.revision)) {
                if row.state == "missing" {
                    dropped_missing = true;
                }
                to_clear.push(row.id);
            }
        }
        if !to_clear.is_empty() {
            sqlx::query!(
                "UPDATE app.device_patch_evidence
                 SET currently_offered = false,
                     updated_at = greatest(updated_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                 WHERE tenant_id = $1 AND device_id = $2 AND id = ANY($4) AND currently_offered = true",
                self.tenant,
                device,
                received,
                &to_clear,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        for update in &snapshot.updates {
            let update_id = convert::uuid(update.identity.update_id())?;
            let revision =
                i32::try_from(update.identity.revision()).map_err(|_| invalid("a revision is out of range"))?;
            let row_uuid = evidence_row_uuid(self.tenant, device, update_id, revision);
            let kb_numbers: Vec<i64> = update.kbs.numbers.iter().map(|n| i64::from(*n)).collect();
            let supersedes: Vec<Uuid> = update.supersedes.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
            let in_scope = is_in_scope(update.classification, update.severity, update.optional, update.beta);

            // Validate release evidence per WU-48 item 4 and inherit earliest across revisions per WU-105.
            let validated_wire = validate_release_evidence(snapshot.source.kind, update.evidence, Some(received_u64))
                .map(|ev| -> Result<(StoredEvidenceReleaseKind, i64), Error> {
                    Ok((StoredEvidenceReleaseKind::from_wire(ev.kind), convert::ms(ev.at_ms)?))
                })
                .transpose()?;
            let sibling_best = self.sibling_release_evidence(device, update_id).await?;
            let combined_ev = choose_best_evidence(sibling_best, validated_wire);
            let ev_kind = combined_ev.map(|(k, _)| k.as_str());
            let ev_ms = combined_ev.map(|(_, ms)| ms);
            let ev_rank: i32 = combined_ev.map_or(0, |(k, _)| i32::from(k.precedence()));

            let suppress_reopen = !allow_reopen || same_report_verified.contains(&(update_id, revision));
            let initial_state = if in_scope { "missing" } else { "out_of_scope" };

            sqlx::query!(
                r#"INSERT INTO app.device_patch_evidence AS e
                       (id, tenant_id, device_id, update_id, revision, kb_numbers, kb_truncated, title,
                        classification, severity, optional, beta, in_scope, supersedes, attention, last_decision,
                        first_offered_at, last_offered_at, currently_offered, release_evidence_kind,
                        release_evidence_at, state, updated_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                           $9, $10, $11, $12, $13, $14, $15, $16,
                           'epoch'::timestamptz + $17::bigint * interval '1 millisecond',
                           'epoch'::timestamptz + $18::bigint * interval '1 millisecond',
                           true, $19,
                           'epoch'::timestamptz + $20::bigint * interval '1 millisecond',
                           $21,
                           'epoch'::timestamptz + $18::bigint * interval '1 millisecond')
                   ON CONFLICT (tenant_id, device_id, update_id, revision) DO UPDATE
                   SET kb_numbers = EXCLUDED.kb_numbers,
                       kb_truncated = EXCLUDED.kb_truncated,
                       title = EXCLUDED.title,
                       classification = EXCLUDED.classification,
                       severity = EXCLUDED.severity,
                       optional = EXCLUDED.optional,
                       beta = EXCLUDED.beta,
                       in_scope = EXCLUDED.in_scope,
                       supersedes = EXCLUDED.supersedes,
                       attention = EXCLUDED.attention,
                       last_decision = EXCLUDED.last_decision,
                       first_offered_at = coalesce(
                           least(e.first_offered_at, EXCLUDED.first_offered_at),
                           EXCLUDED.first_offered_at
                       ),
                       last_offered_at = coalesce(
                           greatest(e.last_offered_at, EXCLUDED.last_offered_at),
                           EXCLUDED.last_offered_at
                       ),
                       release_evidence_kind = CASE
                           WHEN $22 > (CASE e.release_evidence_kind
                                           WHEN 'microsoft_dated' THEN 3
                                           WHEN 'published' THEN 2
                                           WHEN 'server_deployed' THEN 1
                                           ELSE 0
                                       END)
                               THEN EXCLUDED.release_evidence_kind
                           ELSE e.release_evidence_kind
                       END,
                       release_evidence_at = CASE
                           WHEN $22 > (CASE e.release_evidence_kind
                                           WHEN 'microsoft_dated' THEN 3
                                           WHEN 'published' THEN 2
                                           WHEN 'server_deployed' THEN 1
                                           ELSE 0
                                       END)
                               THEN EXCLUDED.release_evidence_at
                           WHEN $22 = (CASE e.release_evidence_kind
                                           WHEN 'microsoft_dated' THEN 3
                                           WHEN 'published' THEN 2
                                           WHEN 'server_deployed' THEN 1
                                           ELSE 0
                                       END) AND EXCLUDED.release_evidence_at IS NOT NULL
                               THEN least(e.release_evidence_at, EXCLUDED.release_evidence_at)
                           ELSE e.release_evidence_at
                       END,
                       currently_offered = CASE
                           WHEN NOT EXCLUDED.in_scope THEN true
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN false
                           ELSE true
                       END,
                       state = CASE
                           WHEN NOT EXCLUDED.in_scope THEN 'out_of_scope'
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.state
                           ELSE 'missing'
                       END,
                       reopened_at = CASE
                           WHEN EXCLUDED.in_scope
                                AND NOT $23
                                AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN greatest(
                                   coalesce(e.reopened_at, EXCLUDED.updated_at),
                                   EXCLUDED.updated_at
                               )
                           ELSE e.reopened_at
                       END,
                       closed_at = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.closed_at
                           ELSE NULL
                       END,
                       closed_by_update_id = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.closed_by_update_id
                           ELSE NULL
                       END,
                       closed_by_revision = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.closed_by_revision
                           ELSE NULL
                       END,
                       closed_exception_id = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.closed_exception_id
                           ELSE NULL
                       END,
                       verified_at = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.verified_at
                           ELSE NULL
                       END,
                       verified_time_source = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.verified_time_source
                           ELSE NULL
                       END,
                       verified_received_at = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.verified_received_at
                           ELSE NULL
                       END,
                       verified_by_operation = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.verified_by_operation
                           ELSE NULL
                       END,
                       verified_policy_sha256 = CASE
                           WHEN NOT EXCLUDED.in_scope THEN NULL
                           WHEN $23 AND e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                               THEN e.verified_policy_sha256
                           ELSE NULL
                       END,
                       updated_at = greatest(e.updated_at, EXCLUDED.updated_at)"#,
                row_uuid,
                self.tenant,
                device,
                update_id,
                revision,
                &kb_numbers,
                update.kbs.truncated,
                update.title,
                update.classification.as_str(),
                update.severity.map(PatchSeverity::as_str),
                update.optional,
                update.beta,
                in_scope,
                &supersedes,
                update.attention.map(AttentionReason::as_str),
                update.decision.as_str(),
                offer_received,
                received,
                ev_kind,
                ev_ms,
                initial_state,
                ev_rank,
                suppress_reopen,
            )
            .execute(&mut *self.tx)
            .await?;

            if let Some((kind, ms)) = combined_ev {
                self.tighten_sibling_release_evidence(device, update_id, kind, ms).await?;
            }
        }

        Ok(dropped_missing)
    }

    /// Step C: applies verified and superseded outcomes to `app.device_patch_evidence`.
    /// Returns `true` if any row is newly verified in this step.
    async fn apply_outcome_evidence(
        &mut self,
        device: Uuid,
        kept: &[KeptOutcome<'_>],
        received: i64,
        offered_identities: &BTreeSet<(Uuid, i32)>,
        same_report_verified: &BTreeSet<(Uuid, i32)>,
        snapshot_applied: bool,
    ) -> Result<bool, Error> {
        let mut any_verified = false;
        for item in kept {
            let outcome = item.outcome;
            match outcome.state {
                OutcomeState::Verified
                    if matches!(outcome.operation, OutcomeOperation::Install | OutcomeOperation::Observed) =>
                {
                    let key = (item.update_id, item.revision);
                    // Same-report guard: if the current snapshot offers this update and the outcome did not
                    // prove it happened at/after the snapshot on the same clock, do NOT overwrite Step B.
                    if snapshot_applied && offered_identities.contains(&key) && !same_report_verified.contains(&key) {
                        continue;
                    }

                    // Check existing row to protect reopened rows against replayed old `outcome_id`s (`MT-289`).
                    let existing = sqlx::query!(
                        "SELECT state, currently_offered, reopened_at IS NOT NULL AS \"was_reopened!\"
                         FROM app.device_patch_evidence
                         WHERE tenant_id = $1 AND device_id = $2 AND update_id = $3 AND revision = $4",
                        self.tenant,
                        device,
                        item.update_id,
                        item.revision,
                    )
                    .fetch_optional(&mut *self.tx)
                    .await?;

                    if let Some(ex) = &existing {
                        if !item.newly_verified && ex.state == "missing" && ex.was_reopened {
                            continue;
                        }
                        if ex.currently_offered && !same_report_verified.contains(&key) {
                            continue;
                        }
                    }

                    let sibling_best = self.sibling_release_evidence(device, item.update_id).await?;
                    let ev_kind = sibling_best.map(|(k, _)| k.as_str());
                    let ev_ms = sibling_best.map(|(_, ms)| ms);
                    let row_uuid = evidence_row_uuid(self.tenant, device, item.update_id, item.revision);
                    let changed_ms = convert::ms(outcome.changed.at_ms)?;
                    let policy_sha = outcome.policy_sha256.as_ref().map(|h| &h.0[..]);

                    sqlx::query!(
                        r#"INSERT INTO app.device_patch_evidence AS e
                               (id, tenant_id, device_id, update_id, revision, classification, in_scope,
                                currently_offered, release_evidence_kind, release_evidence_at, state,
                                verified_at, verified_time_source, verified_received_at, verified_by_operation,
                                verified_policy_sha256, closed_at, updated_at)
                           VALUES ($1, $2, $3, $4, $5, 'unknown', true,
                                   false, $6, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond', 'verified',
                                   timezone('UTC', 'epoch'::timestamp
                                       + make_interval(days => ($8::bigint / 86400000)::integer)
                                       + ($8::bigint % 86400000) * interval '1 millisecond'),
                                   $9,
                                   'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
                                   $11, $12,
                                   'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
                                   'epoch'::timestamptz + $10::bigint * interval '1 millisecond')
                           ON CONFLICT (tenant_id, device_id, update_id, revision) DO UPDATE
                           SET currently_offered = false,
                               state = 'verified',
                               verified_at = CASE WHEN e.state = 'verified' THEN e.verified_at ELSE EXCLUDED.verified_at END,
                               verified_time_source = CASE
                                   WHEN e.state = 'verified' THEN e.verified_time_source
                                   ELSE EXCLUDED.verified_time_source
                               END,
                               verified_received_at = CASE
                                   WHEN e.state = 'verified' THEN e.verified_received_at
                                   ELSE EXCLUDED.verified_received_at
                               END,
                               verified_by_operation = CASE
                                   WHEN e.state = 'verified' THEN e.verified_by_operation
                                   ELSE EXCLUDED.verified_by_operation
                               END,
                               verified_policy_sha256 = CASE
                                   WHEN e.state = 'verified' AND e.verified_by_operation = 'install'
                                       THEN coalesce(e.verified_policy_sha256, EXCLUDED.verified_policy_sha256)
                                   WHEN e.state = 'verified' THEN NULL
                                   ELSE EXCLUDED.verified_policy_sha256
                               END,
                               closed_at = CASE
                                   WHEN e.state = 'verified' THEN e.closed_at
                                   ELSE coalesce(e.closed_at, EXCLUDED.closed_at)
                               END,
                               closed_by_update_id = NULL,
                               closed_by_revision = NULL,
                               closed_exception_id = NULL,
                               updated_at = greatest(e.updated_at, EXCLUDED.updated_at)"#,
                        row_uuid,
                        self.tenant,
                        device,
                        item.update_id,
                        item.revision,
                        ev_kind,
                        ev_ms,
                        changed_ms,
                        outcome.changed.time_source.as_str(),
                        received,
                        outcome.operation.as_str(),
                        policy_sha,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                    any_verified = true;
                }
                OutcomeState::Superseded => {
                    sqlx::query!(
                        "UPDATE app.device_patch_evidence
                         SET state = 'superseded',
                             closed_at = coalesce(
                                 closed_at,
                                 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                             ),
                             updated_at = greatest(
                                 updated_at,
                                 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                             )
                         WHERE tenant_id = $1 AND device_id = $2 AND update_id = $3 AND revision = $4
                           AND state = 'missing' AND currently_offered = false
                           AND ($6 OR reopened_at IS NULL)",
                        self.tenant,
                        device,
                        item.update_id,
                        item.revision,
                        received,
                        item.newly_superseded,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                }
                _ => {}
            }
        }
        Ok(any_verified)
    }

    /// Step D: closes missing non-offered rows superseded by any verified newer revision or verified successor
    /// (`WU-50`, `WU-112` item 1, `WU-105`, `MT-289` item 3).
    async fn apply_supersedence_closure(&mut self, device: Uuid, received: i64) -> Result<(), Error> {
        let rows = sqlx::query!(
            r#"SELECT id, update_id, revision, state, currently_offered, supersedes,
                      round(extract(epoch FROM verified_at) * 1000)::bigint AS verified_at_ms,
                      verified_time_source,
                      round(extract(epoch FROM verified_received_at) * 1000)::bigint AS verified_received_at_ms,
                      verified_by_operation,
                      verified_policy_sha256,
                      round(extract(epoch FROM reopened_at) * 1000)::bigint AS reopened_at_ms
               FROM app.device_patch_evidence
               WHERE tenant_id = $1 AND device_id = $2
                 AND (
                     (state = 'missing' AND currently_offered = false)
                     OR state = 'verified'
                     OR cardinality(supersedes) > 0
                 )"#,
            self.tenant,
            device,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut missing: Vec<MissingCandidate> = Vec::new();
        let mut verifiers: Vec<VerifierRow> = Vec::new();
        let mut adj: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();

        for row in rows {
            if !row.supersedes.is_empty() {
                let entry = adj.entry(row.update_id).or_default();
                for s in row.supersedes {
                    entry.insert(s);
                }
            }
            if row.state == "missing" && !row.currently_offered {
                missing.push(MissingCandidate {
                    id: row.id,
                    update_id: row.update_id,
                    revision: row.revision,
                    reopened_at_ms: row.reopened_at_ms,
                });
            } else if row.state == "verified"
                && let (Some(v_at), Some(v_src), Some(v_recv), Some(v_op)) = (
                    row.verified_at_ms,
                    row.verified_time_source,
                    row.verified_received_at_ms,
                    row.verified_by_operation,
                )
            {
                verifiers.push(VerifierRow {
                    update_id: row.update_id,
                    revision: row.revision,
                    verified_at_ms: v_at,
                    verified_time_source: v_src,
                    verified_received_at_ms: v_recv,
                    verified_by_operation: v_op,
                    verified_policy_sha256: row.verified_policy_sha256,
                });
            }
        }

        if missing.is_empty() || verifiers.is_empty() {
            return Ok(());
        }

        // Deterministic winner order: earliest verified_at_ms, then update_id, then revision.
        verifiers.sort_by(|a, b| {
            (a.verified_at_ms, a.update_id, a.revision).cmp(&(b.verified_at_ms, b.update_id, b.revision))
        });

        // WU-50: remove every edge whose endpoints lie in the same strongly connected component (cycles/self-loops).
        let scc_of = tarjan_scc(&adj);
        let mut acyclic: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
        for (&u, vs) in &adj {
            let su = scc_of.get(&u).copied();
            let filtered: Vec<Uuid> = vs.iter().copied().filter(|&v| u != v && su != scc_of.get(&v).copied()).collect();
            if !filtered.is_empty() {
                acyclic.insert(u, filtered);
            }
        }

        let mut reachable_cache: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for target in &missing {
            let mut winner: Option<&VerifierRow> = None;
            for v in &verifiers {
                if target.reopened_at_ms.is_some_and(|reopened| v.verified_received_at_ms < reopened) {
                    continue;
                }
                let covers = if v.update_id == target.update_id {
                    v.revision > target.revision
                } else {
                    let reachable =
                        reachable_cache.entry(v.update_id).or_insert_with(|| bfs_reachable(v.update_id, &acyclic));
                    reachable.contains(&target.update_id)
                };
                if covers {
                    winner = Some(v);
                    break;
                }
            }

            if let Some(v) = winner {
                sqlx::query!(
                    "UPDATE app.device_patch_evidence
                     SET state = 'superseded',
                         closed_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         closed_by_update_id = $4,
                         closed_by_revision = $5,
                         verified_at = timezone('UTC', 'epoch'::timestamp
                             + make_interval(days => ($6::bigint / 86400000)::integer)
                             + ($6::bigint % 86400000) * interval '1 millisecond'),
                         verified_time_source = $7,
                         verified_received_at = 'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                         verified_by_operation = $9,
                         verified_policy_sha256 = $10,
                         updated_at = greatest(
                             updated_at,
                             'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                         )
                     WHERE tenant_id = $1 AND id = $2 AND state = 'missing' AND currently_offered = false",
                    self.tenant,
                    target.id,
                    received,
                    v.update_id,
                    v.revision,
                    v.verified_at_ms,
                    v.verified_time_source,
                    v.verified_received_at_ms,
                    v.verified_by_operation,
                    v.verified_policy_sha256.as_deref(),
                )
                .execute(&mut *self.tx)
                .await?;
            }
        }
        Ok(())
    }

    /// Step F.1: 4-tier priority cap eviction on `app.device_patch_outcomes` (`MT-158` item 5 amended).
    async fn evict_excess_patch_outcomes(&mut self, device: Uuid) -> Result<(), Error> {
        sqlx::query!(
            "DELETE FROM app.device_patch_outcomes
             WHERE tenant_id = $1 AND device_id = $2 AND outcome_id IN (
                 SELECT o.outcome_id
                 FROM app.device_patch_outcomes AS o
                 WHERE o.tenant_id = $1 AND o.device_id = $2
                 ORDER BY
                     CASE
                         WHEN o.operation = 'install' THEN 3
                         WHEN o.operation = 'observed' AND EXISTS (
                             SELECT 1 FROM app.device_patch_evidence AS e
                             WHERE e.tenant_id = o.tenant_id
                               AND e.device_id = o.device_id
                               AND e.update_id = o.update_id
                               AND e.revision = o.revision
                               AND e.in_scope = true
                         ) THEN 2
                         WHEN o.operation = 'download' THEN 1
                         ELSE 0
                     END DESC,
                     o.first_received_at DESC,
                     o.outcome_id DESC
                 OFFSET $3
             )",
            self.tenant,
            device,
            i64::from(PATCH_OUTCOMES_PER_DEVICE),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Step F.2: 5-tier hard cap eviction on `app.device_patch_evidence` (`MT-289` item 4).
    /// Returns how many `state = 'missing'` rows were evicted (0 on every honest machine).
    async fn evict_excess_patch_evidence(&mut self, device: Uuid, received: i64) -> Result<usize, Error> {
        let cutoff_400d = received.saturating_sub(EVIDENCE_RETENTION_MS);
        let evicted_missing = sqlx::query_scalar!(
            r#"WITH victim AS (
                   SELECT e.id
                   FROM app.device_patch_evidence AS e
                   WHERE e.tenant_id = $1 AND e.device_id = $2
                   ORDER BY
                       CASE
                           WHEN e.currently_offered THEN 5
                           WHEN e.state = 'missing' THEN 4
                           WHEN e.state = 'out_of_scope' THEN 0
                           WHEN e.first_offered_at IS NULL AND e.verified_by_operation = 'observed' THEN 1
                           WHEN coalesce(e.closed_at, e.updated_at) <=
                                    ('epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                                AND NOT EXISTS (
                                    SELECT 1 FROM app.device_patch_evidence AS sib
                                    WHERE sib.tenant_id = e.tenant_id
                                      AND sib.device_id = e.device_id
                                      AND sib.update_id = e.update_id
                                      AND sib.state = 'missing'
                                ) THEN 2
                           ELSE 3
                       END DESC,
                       coalesce(e.closed_at, e.last_offered_at, e.updated_at) DESC,
                       e.id DESC
                   OFFSET $4
               ),
               deleted AS (
                   DELETE FROM app.device_patch_evidence AS e
                   USING victim
                   WHERE e.tenant_id = $1 AND e.device_id = $2 AND e.id = victim.id
                   RETURNING e.state
               )
               SELECT count(*) FILTER (WHERE state = 'missing') AS "missing_count!"
               FROM deleted"#,
            self.tenant,
            device,
            cutoff_400d,
            i64::from(PATCH_EVIDENCE_PER_DEVICE),
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(usize::try_from(evicted_missing).unwrap_or(0))
    }

    /// The latest report of a device, or `None` if it never sent one (`WU-104`, `never_scanned`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored document that does not read back.
    pub async fn device_patch_report(&mut self, device_id: &Id) -> Result<Option<StoredPatchReport>, Error> {
        let row = sqlx::query!(
            r#"SELECT report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!",
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms
               FROM app.device_patch_reports
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(StoredPatchReport {
                report: read_stored(&row.report)?,
                received_at_ms: convert::unsigned(row.received_ms)?,
                snapshot_received_at_ms: row.snapshot_received_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
    }

    /// The outcomes of a device in the order they were first received, at most `limit` after the first `skip`.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value this version does not know.
    pub async fn device_patch_outcomes(
        &mut self,
        device_id: &Id,
        skip: u32,
        limit: u32,
    ) -> Result<Vec<StoredPatchOutcome>, Error> {
        let rows = sqlx::query!(
            r#"SELECT outcome_id, operation, update_id, revision, state, started_source, changed_source,
                      licence_accepted, hresult, policy_sha256,
                      round(extract(epoch FROM started_at) * 1000)::bigint AS "started_ms!",
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!",
                      round(extract(epoch FROM first_received_at) * 1000)::bigint AS "first_received_ms!",
                      round(extract(epoch FROM last_received_at) * 1000)::bigint AS "last_received_ms!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1 AND device_id = $2
               ORDER BY first_received_at, outcome_id
               OFFSET $3 LIMIT $4"#,
            self.tenant,
            convert::uuid(device_id)?,
            i64::from(skip),
            i64::from(limit.min(PATCH_OUTCOMES_PER_DEVICE)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let revision = u32::try_from(row.revision).map_err(|_| invalid("a stored revision is negative"))?;
                Ok(StoredPatchOutcome {
                    outcome: PatchOutcome {
                        outcome_id: convert::id(row.outcome_id),
                        operation: OutcomeOperation::parse(&row.operation)
                            .ok_or_else(|| invalid("a stored operation is unknown"))?,
                        identity: UpdateIdentity::new(convert::id(row.update_id), revision)
                            .map_err(|_| invalid("a stored revision is out of range"))?,
                        state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("a stored state is unknown"))?,
                        started: moment(row.started_ms, &row.started_source)?,
                        changed: moment(row.changed_ms, &row.changed_source)?,
                        licence_accepted: row.licence_accepted,
                        hresult: row
                            .hresult
                            .map(|code| u32::try_from(code).map_err(|_| invalid("a stored HRESULT is out of range")))
                            .transpose()?,
                        policy_sha256: row
                            .policy_sha256
                            .map(|hash| {
                                hash.try_into()
                                    .map(Sha256Hex)
                                    .map_err(|_| invalid("a stored policy hash is not 32 bytes"))
                            })
                            .transpose()?,
                    },
                    first_received_at_ms: convert::unsigned(row.first_received_ms)?,
                    last_received_at_ms: convert::unsigned(row.last_received_ms)?,
                })
            })
            .collect()
    }

    /// Reads per-revision rolling-year scan evidence for one device (`MT-289`, ordered by `update_id, revision`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for an unreadable stored value.
    pub async fn device_patch_evidence(&mut self, device_id: &Id) -> Result<Vec<StoredPatchEvidence>, Error> {
        let rows = sqlx::query!(
            r#"SELECT id, device_id, update_id, revision, kb_numbers, kb_truncated, title, classification,
                      severity, optional, beta, in_scope, supersedes, attention, last_decision,
                      round(extract(epoch FROM first_offered_at) * 1000)::bigint AS first_offered_ms,
                      round(extract(epoch FROM last_offered_at) * 1000)::bigint AS last_offered_ms,
                      currently_offered, release_evidence_kind,
                      round(extract(epoch FROM release_evidence_at) * 1000)::bigint AS release_evidence_ms,
                      state,
                      round(extract(epoch FROM verified_at) * 1000)::bigint AS verified_ms,
                      verified_time_source,
                      round(extract(epoch FROM verified_received_at) * 1000)::bigint AS verified_received_ms,
                      verified_by_operation, verified_policy_sha256,
                      round(extract(epoch FROM closed_at) * 1000)::bigint AS closed_ms,
                      closed_by_update_id, closed_by_revision, closed_exception_id,
                      round(extract(epoch FROM reopened_at) * 1000)::bigint AS reopened_ms,
                      round(extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.device_patch_evidence
               WHERE tenant_id = $1 AND device_id = $2
               ORDER BY update_id, revision"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        rows.into_iter()
            .map(|row| {
                let revision = u32::try_from(row.revision).map_err(|_| invalid("a stored revision is negative"))?;
                let kb_numbers = row
                    .kb_numbers
                    .into_iter()
                    .map(|n| u32::try_from(n).map_err(|_| invalid("a stored KB number is out of range")))
                    .collect::<Result<Vec<_>, _>>()?;
                let release_evidence = match (row.release_evidence_kind, row.release_evidence_ms) {
                    (Some(k), Some(ms)) => Some((
                        StoredEvidenceReleaseKind::parse(&k)
                            .ok_or_else(|| invalid("a stored release evidence kind is unknown"))?,
                        convert::unsigned(ms)?,
                    )),
                    (None, None) => None,
                    _ => return Err(invalid("inconsistent stored release evidence")),
                };
                let verified = match (row.verified_ms, row.verified_time_source) {
                    (Some(ms), Some(src)) => Some(moment(ms, &src)?),
                    (None, None) => None,
                    _ => return Err(invalid("inconsistent stored verified moment")),
                };
                let closed_by = match (row.closed_by_update_id, row.closed_by_revision) {
                    (Some(uid), Some(rev)) => Some(
                        UpdateIdentity::new(
                            convert::id(uid),
                            u32::try_from(rev).map_err(|_| invalid("a stored closed_by_revision is negative"))?,
                        )
                        .map_err(|_| invalid("a stored closed_by_revision is out of range"))?,
                    ),
                    (None, None) => None,
                    _ => return Err(invalid("inconsistent stored closed_by identity")),
                };
                Ok(StoredPatchEvidence {
                    id: convert::id(row.id),
                    device_id: convert::id(row.device_id),
                    identity: UpdateIdentity::new(convert::id(row.update_id), revision)
                        .map_err(|_| invalid("a stored revision is out of range"))?,
                    kb_numbers,
                    kb_truncated: row.kb_truncated,
                    title: row.title,
                    classification: Classification::parse(&row.classification)
                        .ok_or_else(|| invalid("a stored classification is unknown"))?,
                    severity: row
                        .severity
                        .map(|s| PatchSeverity::parse(&s).ok_or_else(|| invalid("a stored severity is unknown")))
                        .transpose()?,
                    optional: row.optional,
                    beta: row.beta,
                    in_scope: row.in_scope,
                    supersedes: row.supersedes.into_iter().map(convert::id).collect(),
                    attention: row
                        .attention
                        .map(|s| AttentionReason::parse(&s).ok_or_else(|| invalid("a stored attention is unknown")))
                        .transpose()?,
                    last_decision: row
                        .last_decision
                        .map(|s| PatchDecision::parse(&s).ok_or_else(|| invalid("a stored decision is unknown")))
                        .transpose()?,
                    first_offered_at_ms: row.first_offered_ms.map(convert::unsigned).transpose()?,
                    last_offered_at_ms: row.last_offered_ms.map(convert::unsigned).transpose()?,
                    currently_offered: row.currently_offered,
                    release_evidence,
                    state: StoredPatchEvidenceState::parse(&row.state)
                        .ok_or_else(|| invalid("a stored patch evidence state is unknown"))?,
                    verified,
                    verified_received_at_ms: row.verified_received_ms.map(convert::unsigned).transpose()?,
                    verified_by_operation: row
                        .verified_by_operation
                        .map(|s| {
                            OutcomeOperation::parse(&s)
                                .ok_or_else(|| invalid("a stored verified_by_operation is unknown"))
                        })
                        .transpose()?,
                    verified_policy_sha256: row
                        .verified_policy_sha256
                        .map(|h| {
                            h.try_into().map(Sha256Hex).map_err(|_| invalid("a stored policy hash is not 32 bytes"))
                        })
                        .transpose()?,
                    closed_at_ms: row.closed_ms.map(convert::unsigned).transpose()?,
                    closed_by,
                    closed_exception_id: row.closed_exception_id.map(convert::id),
                    reopened_at_ms: row.reopened_ms.map(convert::unsigned).transpose()?,
                    updated_at_ms: convert::unsigned(row.updated_ms)?,
                })
            })
            .collect()
    }

    /// Reads this tenant's patch latency targets, falling back to built-in defaults (`14`, `30`, `None`, `None`, `None`)
    /// if the `tenant_settings` row is absent (`WU-106`, `MT-290`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for an out-of-range stored column.
    pub async fn patch_latency_targets(&mut self) -> Result<StoredPatchLatencyTargets, Error> {
        let row = sqlx::query!(
            "SELECT patch_target_critical_days,
                    patch_target_important_days,
                    patch_target_moderate_days,
                    patch_target_low_days,
                    patch_target_not_rated_days
             FROM app.tenant_settings
             WHERE tenant_id = $1 AND id = $1",
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(StoredPatchLatencyTargets::default()) };
        Ok(StoredPatchLatencyTargets {
            critical_days: opt_target_days(row.patch_target_critical_days)?,
            important_days: opt_target_days(row.patch_target_important_days)?,
            moderate_days: opt_target_days(row.patch_target_moderate_days)?,
            low_days: opt_target_days(row.patch_target_low_days)?,
            not_rated_days: opt_target_days(row.patch_target_not_rated_days)?,
        })
    }

    /// Updates this tenant's patch latency targets under `Place::Tenant` shared (8) -> `Place::TenantSettings`
    /// exclusive (13) (`MT-290`, `MT-95`). Skips the `UPDATE` when nothing changes (`MT-72`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] for targets outside `1..=365`, or a database error.
    pub async fn set_patch_latency_targets(
        &mut self,
        after: StoredPatchLatencyTargets,
        now_ms: u64,
    ) -> Result<SetPatchLatencyTargets, Error> {
        if !after.is_valid() {
            return Err(invalid("patch latency targets must be between 1 and 365 days"));
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;

        let row = sqlx::query!(
            "SELECT patch_target_critical_days,
                    patch_target_important_days,
                    patch_target_moderate_days,
                    patch_target_low_days,
                    patch_target_not_rated_days
             FROM app.tenant_settings
             WHERE tenant_id = $1 AND id = $1
             FOR NO KEY UPDATE",
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(SetPatchLatencyTargets::NotFound) };
        let before = StoredPatchLatencyTargets {
            critical_days: opt_target_days(row.patch_target_critical_days)?,
            important_days: opt_target_days(row.patch_target_important_days)?,
            moderate_days: opt_target_days(row.patch_target_moderate_days)?,
            low_days: opt_target_days(row.patch_target_low_days)?,
            not_rated_days: opt_target_days(row.patch_target_not_rated_days)?,
        };
        if before == after {
            return Ok(SetPatchLatencyTargets::Unchanged(before));
        }

        let now = convert::ms(now_ms)?;
        sqlx::query!(
            "UPDATE app.tenant_settings
             SET patch_target_critical_days = $2,
                 patch_target_important_days = $3,
                 patch_target_moderate_days = $4,
                 patch_target_low_days = $5,
                 patch_target_not_rated_days = $6,
                 updated_at = 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $1",
            self.tenant,
            after.critical_days.map(i32::from),
            after.important_days.map(i32::from),
            after.moderate_days.map(i32::from),
            after.low_days.map(i32::from),
            after.not_rated_days.map(i32::from),
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(SetPatchLatencyTargets::Updated { before, after })
    }
}
