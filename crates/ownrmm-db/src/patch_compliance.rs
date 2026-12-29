//! Single-snapshot tenant queries for patch compliance rollups, device drilldown, pending reboots, and
//! per-device rolling-year patch history (`P3.3b`, `P3.3c`; `docs/spec/multi-tenancy.md`, `MT-293` to
//! `MT-297`; `docs/spec/patching.md`, `WU-21` to `WU-180`).
//!
//! Every method runs inside the caller's single `REPEATABLE READ, READ ONLY` [`TenantTx`] snapshot,
//! projects only compact scalars from `app.compiled_policies` for tenant-wide queries (`MT-23`), looks up
//! `app.operators.display_name` strictly for referenced actors without exposing emails or disabled status
//! (`MT-87`), and uses the partial indexes added by migration `0048`.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::api::{DevicePatchOutcomeInfo, DeviceRing, PatchExceptionSource, PatchRestartPolicy};
use ownrmm_proto::encoding::{Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::{
    EsuReadiness, InventorySection, InventorySectionData, InventoryTimeSource, OsInventory, PendingRebootReason,
    decode_stored_section,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{
    AttentionReason, Classification, Moment, OutcomeOperation, OutcomeState, PatchDecision, PatchSeverity,
    UpdateIdentity,
};
use ownrmm_proto::policy::{ApprovalLimit, PolicyLevel, RestartPolicy, UpdateDecision, UpdateKey};
use sqlx::types::Uuid;

use crate::convert;
use crate::devices::parse_os_family;
use crate::error::{Error, ErrorKind};
use crate::patch::{
    StoredEvidenceReleaseKind, StoredPatchEvidence, StoredPatchEvidenceState, StoredPatchLatencyTargets,
    StoredPatchReport, read_stored,
};
use crate::policy::parse_ring;
use crate::scope::TenantTx;

/// Minimal compiled policy document loaded for a single device (`MT-296`, `WU-64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCompiledPolicyDoc {
    /// Compiled policy SHA-256.
    pub sha256: [u8; 32],
    /// Canonical JSON document bytes.
    pub document: Vec<u8>,
}

/// Default page size for patch compliance device and pending-reboot lists (`MT-294`, `MT-295`, `MT-297`).
pub const PATCH_COMPLIANCE_PAGE: u32 = 100;

/// Maximum page size (`limit`) for patch compliance device and pending-reboot lists (`MT-297`).
pub const PATCH_COMPLIANCE_PAGE_MAX: u32 = 200;

/// Maximum site rollup rows returned in one patch compliance summary (`MT-294`, `MT-297`).
pub const PATCH_COMPLIANCE_SUMMARY_SITES_MAX: usize = 2_000;

/// Maximum active tenants evaluated by an unscoped `super_admin` fleet patch-compliance query (`MT-294`, `MT-297`).
pub const PATCH_COMPLIANCE_MAX_TENANTS: usize = 500;

/// Maximum recent outcomes returned by `GET .../devices/{device_id}/patch-history` (`MT-296`, `MT-297`).
pub const PATCH_HISTORY_OUTCOMES_MAX: u32 = 200;

/// One site inside a tenant patch compliance snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSite {
    /// Site identifier.
    pub id: Id,
    /// Site display name.
    pub name: String,
}

/// One device's core metadata inside a patch compliance or pending-reboots snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDevice {
    /// Device identifier.
    pub id: Id,
    /// Owning site identifier.
    pub site_id: Id,
    /// Endpoint hostname, if known.
    pub hostname: Option<String>,
    /// OS family column on `app.devices`.
    pub os_family: Option<OsFamily>,
    /// Update ring.
    pub ring: DeviceRing,
    /// Live connected flag (`connected AND presence_epoch = current`).
    pub connected: bool,
    /// Enrollment timestamp (Unix ms).
    pub enrolled_ms: u64,
    /// Last seen timestamp (Unix ms).
    pub last_seen_ms: Option<u64>,
    /// Revocation timestamp, if revoked.
    pub revoked_ms: Option<u64>,
    /// Confirmed agent removal timestamp, if removed.
    pub agent_removed_ms: Option<u64>,
}

/// Scalar `windows_update` policy settings projected from `app.compiled_policies` without transferring blobs (`MT-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectedPatchPolicy {
    /// Effective `scan_interval_hours` (`4..=24`, default `22`).
    pub scan_interval_hours: u64,
    /// Effective `restart_policy`, if the `windows_update` family is compiled and readable.
    pub restart_policy: Option<PatchRestartPolicy>,
}

/// Stored `device_patch_reports` row parsed safely without aborting the tenant snapshot (`MT-293` item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotPatchReport {
    /// Parsed cleanly.
    Readable(Box<StoredPatchReport>),
    /// Stored row failed to decode (device becomes `unverified` unless `out_of_servicing`).
    Unreadable,
}

/// One open outcome from `app.device_patch_outcomes` (`state IN (unknown, installed_unverified, unresolved, restart_pending)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOpenOutcome {
    /// Device identifier.
    pub device_id: Id,
    /// Update identifier.
    pub update_id: Id,
    /// Revision number.
    pub revision: u32,
    /// Operation (`install`, `observed`, `download`).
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

/// One active heartbeat `pending_reboot` row from `app.monitor_states` (`MT-295`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHeartbeatPendingReboot {
    /// Device identifier.
    pub device_id: Id,
    /// Earliest known server-clock timestamp (`coalesce(first_fail_at, last_reopened_at, opened_at, last_observed_at)`).
    pub since_ms: Option<u64>,
    /// Optional sorted pending-reboot reasons extracted from `monitor_states.last_detail`.
    pub reasons: Vec<PendingRebootReason>,
}

/// One active global or tenant `update_decisions` row (`MT-293` item 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotActiveDecision {
    /// Decision identifier.
    pub id: Id,
    /// Cascade level (`global`, `tenant`, `site`, `ring`, `tag`, `device`).
    pub level: PolicyLevel,
    /// Target identifier or ring name (`None` for `global` / `tenant`).
    pub target_id: Option<String>,
    /// Update key (`kb:<n>` or `update:<id>`).
    pub key: UpdateKey,
    /// Decision (`Approve`, `Hold`, or `Decline`).
    pub decision: UpdateDecision,
    /// Whether locked.
    pub locked: bool,
    /// Decision version.
    pub version: u64,
    /// Operator reason.
    pub reason: String,
    /// Deciding operator ID.
    pub actor_id: Id,
    /// When decided (Unix ms).
    pub decided_ms: u64,
}

/// One historical global or tenant `hold` / `decline` decision (`MT-293` item 8(c)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHistoricalHold {
    /// Decision identifier.
    pub id: Id,
    /// Cascade level.
    pub level: PolicyLevel,
    /// Target identifier or ring name (`None` for `global` / `tenant`).
    pub target_id: Option<String>,
    /// Update key.
    pub key: UpdateKey,
    /// `Hold` or `Decline`.
    pub source: PatchExceptionSource,
    /// Operator reason.
    pub reason: String,
    /// Deciding operator ID.
    pub actor_id: Id,
    /// When decided (Unix ms).
    pub decided_ms: u64,
    /// When ended (Unix ms).
    pub ended_ms: u64,
}

/// One explicit `app.update_exceptions` row (`MT-293` item 8(a)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotException {
    /// Exception identifier.
    pub id: Id,
    /// Cascade level (`tenant`, `site`, `device`).
    pub level: PolicyLevel,
    /// Target UUID string (`None` for `tenant`).
    pub target_id: Option<String>,
    /// Update key.
    pub key: UpdateKey,
    /// Operator reason.
    pub reason: String,
    /// Recording operator ID.
    pub actor_id: Id,
    /// When recorded (Unix ms).
    pub recorded_ms: u64,
    /// Whether this exception closed missing rows (`WU-112` item 3).
    pub closes_missing: bool,
}

/// Complete single-snapshot tenant dataset for patch compliance summary, drilldown, and `P3.3c` exports (`MT-293`).
#[derive(Debug, Clone)]
pub struct TenantPatchComplianceSnapshot {
    /// Tenant identifier.
    pub tenant_id: Id,
    /// Tenant display name.
    pub tenant_name: String,
    /// Whether the tenant is archived.
    pub tenant_archived: bool,
    /// Tenant `policy_revision` on this snapshot (`WU-109`).
    pub policy_revision: u64,
    /// Platform `global_policy_version` on this snapshot (`WU-109`).
    pub global_policy_version: u64,
    /// Tenant latency targets in force.
    pub targets: StoredPatchLatencyTargets,
    /// Active sites in scope (`ORDER BY name ASC, id ASC`).
    pub sites: Vec<SnapshotSite>,
    /// Scoped devices (`ORDER BY id ASC`).
    pub devices: Vec<SnapshotDevice>,
    /// Latest `os` inventory per device (readable rows only).
    pub os_inventory: BTreeMap<Id, OsInventory>,
    /// Latest `readiness.esu` inventory per device (readable rows only).
    pub esu_readiness: BTreeMap<Id, EsuReadiness>,
    /// Projected scalar `windows_update` settings per device (never raw 256 KiB blobs).
    pub policies: BTreeMap<Id, ProjectedPatchPolicy>,
    /// Latest `device_patch_reports` per device.
    pub reports: BTreeMap<Id, SnapshotPatchReport>,
    /// Open outcomes (`unknown`, `installed_unverified`, `unresolved`, `restart_pending`) grouped by device.
    pub open_outcomes: BTreeMap<Id, Vec<SnapshotOpenOutcome>>,
    /// Stored `device_patch_evidence` rows grouped by device.
    pub evidence: BTreeMap<Id, Vec<StoredPatchEvidence>>,
    /// Active heartbeat pending-reboot monitors keyed by device.
    pub heartbeat_pending_reboots: BTreeMap<Id, SnapshotHeartbeatPendingReboot>,
    /// Device tag memberships `(tag_id, tag_priority)` keyed by device.
    pub device_tags: BTreeMap<Id, Vec<(Id, i32)>>,
    /// Active tenant + global `update_decisions`.
    pub active_decisions: Vec<SnapshotActiveDecision>,
    /// Historical tenant + global `hold`/`decline` decisions.
    pub historical_holds: Vec<SnapshotHistoricalHold>,
    /// Explicit tenant `update_exceptions`.
    pub exceptions: Vec<SnapshotException>,
    /// Operator `display_name`s strictly for actors referenced above (`MT-87`).
    pub operator_names: BTreeMap<Id, String>,
}

/// Lightweight single-snapshot dataset for `/pending-reboots` (`MT-293` item 1, `MT-295`).
#[derive(Debug, Clone)]
pub struct TenantPendingRebootsSnapshot {
    /// Tenant identifier.
    pub tenant_id: Id,
    /// Tenant display name.
    pub tenant_name: String,
    /// Site names keyed by `site_id`.
    pub sites: BTreeMap<Id, String>,
    /// Scoped devices (`ORDER BY id ASC`).
    pub devices: Vec<SnapshotDevice>,
    /// Latest `os` inventory per device (strictly for `AL-15` reasons).
    pub os_inventory: BTreeMap<Id, OsInventory>,
    /// Projected `restart_policy` per device.
    pub policies: BTreeMap<Id, ProjectedPatchPolicy>,
    /// Latest readable `device_patch_reports` per device.
    pub reports: BTreeMap<Id, StoredPatchReport>,
    /// Open `restart_pending` outcomes filtered by `MT-293` item 6, grouped by device.
    pub open_restart_outcomes: BTreeMap<Id, Vec<SnapshotOpenOutcome>>,
    /// Active heartbeat pending-reboot monitors keyed by device.
    pub heartbeat_pending_reboots: BTreeMap<Id, SnapshotHeartbeatPendingReboot>,
}

/// Single-device snapshot for `GET .../devices/{device_id}/patch-history` (`MT-296`).
#[derive(Debug, Clone)]
pub struct DevicePatchHistorySnapshot {
    /// Tenant identifier.
    pub tenant_id: Id,
    /// Tenant display name.
    pub tenant_name: String,
    /// Site display name.
    pub site_name: String,
    /// Tenant `policy_revision` on this snapshot.
    pub policy_revision: u64,
    /// Platform `global_policy_version` on this snapshot.
    pub global_policy_version: u64,
    /// Tenant latency targets in force.
    pub targets: StoredPatchLatencyTargets,
    /// The target device (active, revoked, or agent-removed).
    pub device: SnapshotDevice,
    /// Latest `os` inventory, if present and readable.
    pub os_inventory: Option<OsInventory>,
    /// Latest `readiness.esu` inventory, if present and readable.
    pub esu_readiness: Option<EsuReadiness>,
    /// Full compiled policy document (for `WU-64` cause explanation on single device).
    pub compiled_policy: Option<DeviceCompiledPolicyDoc>,
    /// Projected scalar `windows_update` settings for this device.
    pub projected_policy: Option<ProjectedPatchPolicy>,
    /// Latest `device_patch_reports`, if present.
    pub report: Option<SnapshotPatchReport>,
    /// Open outcomes for `WU-104` lines 4 and 6.
    pub open_outcomes: Vec<SnapshotOpenOutcome>,
    /// All stored `device_patch_evidence` rows for this device.
    pub evidence: Vec<StoredPatchEvidence>,
    /// Active heartbeat pending-reboot monitor for this device, if failing.
    pub heartbeat_pending_reboot: Option<SnapshotHeartbeatPendingReboot>,
    /// Device's tag memberships `(tag_id, tag_priority)`.
    pub device_tags: Vec<(Id, i32)>,
    /// Active tenant + global decisions covering this device.
    pub active_decisions: Vec<SnapshotActiveDecision>,
    /// Historical tenant + global holds/declines covering this device.
    pub historical_holds: Vec<SnapshotHistoricalHold>,
    /// Explicit tenant exceptions covering this device.
    pub exceptions: Vec<SnapshotException>,
    /// Operator `display_name`s strictly for actors referenced above (`MT-87`).
    pub operator_names: BTreeMap<Id, String>,
    /// Bounded most-recent outcomes (`<= outcomes_limit`, newest first).
    pub recent_outcomes: Vec<DevicePatchOutcomeInfo>,
    /// Total stored outcomes for this device.
    pub outcomes_total: u64,
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

fn parse_policy_level(text: &str) -> Result<PolicyLevel, Error> {
    match text {
        "global" => Ok(PolicyLevel::Global),
        "tenant" => Ok(PolicyLevel::Tenant),
        "site" => Ok(PolicyLevel::Site),
        "ring" => Ok(PolicyLevel::Ring),
        "tag" => Ok(PolicyLevel::Tag),
        "device" => Ok(PolicyLevel::Device),
        _ => Err(invalid("stored policy level is unknown")),
    }
}

fn parse_projected_policy(scan_hours_text: Option<&str>, restart_policy_text: Option<&str>) -> ProjectedPatchPolicy {
    let scan_interval_hours =
        scan_hours_text.and_then(|s| s.parse::<u64>().ok()).filter(|h| (4..=24).contains(h)).unwrap_or(22);
    let restart_policy = restart_policy_text.and_then(|s| RestartPolicy::parse(s).ok()).map(|p| match p {
        RestartPolicy::Suppress => PatchRestartPolicy::Suppress,
        RestartPolicy::Notify => PatchRestartPolicy::Notify,
        RestartPolicy::WindowOnly => PatchRestartPolicy::WindowOnly,
    });
    ProjectedPatchPolicy { scan_interval_hours, restart_policy }
}

fn parse_monitor_reasons(detail_json: &str) -> Vec<PendingRebootReason> {
    let Ok(Value::Object(obj)) = json::parse(detail_json.as_bytes(), 16 * 1024) else {
        return Vec::new();
    };
    let Some(Value::Array(items)) = obj.get("reasons") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if let Value::Str(text) = item
            && let Ok(reason) = json::from_value::<PendingRebootReason>(Value::Str(text.clone()))
        {
            out.push(reason);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn parse_update_decision(
    decision: &str,
    through_revision: Option<i32>,
    released_through_ms: Option<i64>,
) -> Result<UpdateDecision, Error> {
    match decision {
        "approve" => match (through_revision, released_through_ms) {
            (Some(rev), None) => Ok(UpdateDecision::Approve(ApprovalLimit::ThroughRevision(
                u32::try_from(rev).map_err(|_| invalid("stored through_revision is negative"))?,
            ))),
            (None, Some(ms)) => Ok(UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(convert::unsigned(ms)?))),
            _ => Err(invalid("stored approval limit is inconsistent")),
        },
        "hold" => Ok(UpdateDecision::Hold),
        "decline" => Ok(UpdateDecision::Decline),
        _ => Err(invalid("stored update decision is unknown")),
    }
}

fn parse_moment(at_ms: i64, source: &str) -> Result<Moment, Error> {
    let time_source = InventoryTimeSource::parse(source).ok_or_else(|| invalid("stored time source is unknown"))?;
    Ok(Moment { at_ms: convert::unsigned(at_ms)?, time_source })
}

#[allow(clippy::too_many_arguments)]
fn build_stored_evidence(
    id: Uuid,
    device_id: Uuid,
    update_id: Uuid,
    revision: i32,
    kb_numbers: Vec<i64>,
    kb_truncated: bool,
    title: String,
    classification: &str,
    severity: Option<&str>,
    optional: bool,
    beta: bool,
    in_scope: bool,
    supersedes: Vec<Uuid>,
    attention: Option<&str>,
    last_decision: Option<&str>,
    first_offered_ms: Option<i64>,
    last_offered_ms: Option<i64>,
    currently_offered: bool,
    release_evidence_kind: Option<&str>,
    release_evidence_ms: Option<i64>,
    state: &str,
    verified_ms: Option<i64>,
    verified_time_source: Option<&str>,
    verified_received_ms: Option<i64>,
    verified_by_operation: Option<&str>,
    verified_policy_sha256: Option<Vec<u8>>,
    closed_ms: Option<i64>,
    closed_by_update_id: Option<Uuid>,
    closed_by_revision: Option<i32>,
    closed_exception_id: Option<Uuid>,
    reopened_ms: Option<i64>,
    updated_ms: i64,
) -> Result<StoredPatchEvidence, Error> {
    let rev = u32::try_from(revision).map_err(|_| invalid("stored revision is negative"))?;
    let kbs = kb_numbers
        .into_iter()
        .map(|n| u32::try_from(n).map_err(|_| invalid("stored KB number is out of range")))
        .collect::<Result<Vec<_>, _>>()?;
    let release_evidence = match (release_evidence_kind, release_evidence_ms) {
        (Some(k), Some(ms)) => Some((
            StoredEvidenceReleaseKind::parse(k).ok_or_else(|| invalid("stored release_evidence_kind is unknown"))?,
            convert::unsigned(ms)?,
        )),
        (None, None) => None,
        _ => return Err(invalid("inconsistent stored release evidence")),
    };
    let verified = match (verified_ms, verified_time_source) {
        (Some(ms), Some(src)) => Some(parse_moment(ms, src)?),
        (None, None) => None,
        _ => return Err(invalid("inconsistent stored verified moment")),
    };
    let closed_by = match (closed_by_update_id, closed_by_revision) {
        (Some(uid), Some(r)) => Some(
            UpdateIdentity::new(
                convert::id(uid),
                u32::try_from(r).map_err(|_| invalid("stored closed_by_revision is negative"))?,
            )
            .map_err(|_| invalid("stored closed_by_revision is out of range"))?,
        ),
        (None, None) => None,
        _ => return Err(invalid("inconsistent stored closed_by identity")),
    };
    Ok(StoredPatchEvidence {
        id: convert::id(id),
        device_id: convert::id(device_id),
        identity: UpdateIdentity::new(convert::id(update_id), rev)
            .map_err(|_| invalid("stored revision is out of range"))?,
        kb_numbers: kbs,
        kb_truncated,
        title,
        classification: Classification::parse(classification)
            .ok_or_else(|| invalid("stored classification is unknown"))?,
        severity: severity
            .map(|s| PatchSeverity::parse(s).ok_or_else(|| invalid("stored severity is unknown")))
            .transpose()?,
        optional,
        beta,
        in_scope,
        supersedes: supersedes.into_iter().map(convert::id).collect(),
        attention: attention
            .map(|s| AttentionReason::parse(s).ok_or_else(|| invalid("stored attention is unknown")))
            .transpose()?,
        last_decision: last_decision
            .map(|s| PatchDecision::parse(s).ok_or_else(|| invalid("stored decision is unknown")))
            .transpose()?,
        first_offered_at_ms: first_offered_ms.map(convert::unsigned).transpose()?,
        last_offered_at_ms: last_offered_ms.map(convert::unsigned).transpose()?,
        currently_offered,
        release_evidence,
        state: StoredPatchEvidenceState::parse(state)
            .ok_or_else(|| invalid("stored patch evidence state is unknown"))?,
        verified,
        verified_received_at_ms: verified_received_ms.map(convert::unsigned).transpose()?,
        verified_by_operation: verified_by_operation
            .map(|s| OutcomeOperation::parse(s).ok_or_else(|| invalid("stored verified_by_operation is unknown")))
            .transpose()?,
        verified_policy_sha256: verified_policy_sha256
            .map(|h| h.try_into().map(Sha256Hex).map_err(|_| invalid("stored policy hash is not 32 bytes")))
            .transpose()?,
        closed_at_ms: closed_ms.map(convert::unsigned).transpose()?,
        closed_by,
        closed_exception_id: closed_exception_id.map(convert::id),
        reopened_at_ms: reopened_ms.map(convert::unsigned).transpose()?,
        updated_at_ms: convert::unsigned(updated_ms)?,
    })
}

impl TenantTx {
    async fn fetch_operator_display_names(
        &mut self,
        actor_ids: &BTreeSet<Uuid>,
    ) -> Result<BTreeMap<Id, String>, Error> {
        if actor_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let ids: Vec<Uuid> = actor_ids.iter().copied().collect();
        let rows = sqlx::query!(
            r#"SELECT id, display_name
               FROM app.operators
               WHERE id = ANY($1::uuid[])"#,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows.into_iter().map(|r| (convert::id(r.id), r.display_name)).collect())
    }

    async fn load_global_decisions_and_holds(
        &mut self,
        actor_ids: &mut BTreeSet<Uuid>,
    ) -> Result<(Vec<SnapshotActiveDecision>, Vec<SnapshotHistoricalHold>), Error> {
        let g_dec = sqlx::query!(
            r#"SELECT id, update_key, decision, through_revision, released_through_ms, locked, reason,
                      version, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!"
               FROM app.global_update_decisions"#
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut active = Vec::with_capacity(g_dec.len());
        for row in g_dec {
            actor_ids.insert(row.decided_by);
            active.push(SnapshotActiveDecision {
                id: convert::id(row.id),
                level: PolicyLevel::Global,
                target_id: None,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                decision: parse_update_decision(&row.decision, row.through_revision, row.released_through_ms)?,
                locked: row.locked,
                version: convert::unsigned(row.version)?,
                reason: row.reason,
                actor_id: convert::id(row.decided_by),
                decided_ms: convert::unsigned(row.decided_ms)?,
            });
        }

        let g_hist = sqlx::query!(
            r#"SELECT id, update_key, decision, reason, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!",
                      round(extract(epoch FROM ended_at) * 1000)::bigint AS "ended_ms!"
               FROM app.global_update_decision_history
               WHERE decision IN ('hold', 'decline')"#
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut holds = Vec::with_capacity(g_hist.len());
        for row in g_hist {
            actor_ids.insert(row.decided_by);
            let source = match row.decision.as_str() {
                "hold" => PatchExceptionSource::Hold,
                "decline" => PatchExceptionSource::Decline,
                _ => return Err(invalid("stored historical decision is unexpected")),
            };
            holds.push(SnapshotHistoricalHold {
                id: convert::id(row.id),
                level: PolicyLevel::Global,
                target_id: None,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                source,
                reason: row.reason,
                actor_id: convert::id(row.decided_by),
                decided_ms: convert::unsigned(row.decided_ms)?,
                ended_ms: convert::unsigned(row.ended_ms)?,
            });
        }

        Ok((active, holds))
    }

    /// Loads one complete tenant patch compliance snapshot on this `REPEATABLE READ, READ ONLY` transaction
    /// (`MT-293`, `MT-294`, `WU-109`). Returns `Ok(None)` if the tenant does not exist or `site_id` does not
    /// belong to this tenant.
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn load_patch_compliance_snapshot(
        &mut self,
        site_id: Option<&Id>,
        include_inactive: bool,
    ) -> Result<Option<TenantPatchComplianceSnapshot>, Error> {
        let Some(tenant_row) = sqlx::query!(
            r#"SELECT t.id, t.name, t.archived_at IS NOT NULL AS "archived!", t.policy_revision,
                      ps.global_policy_version, ps.presence_epoch
               FROM app.tenants AS t
               CROSS JOIN app.platform_state AS ps
               WHERE t.id = $1 AND ps.singleton"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        let site_uuid = site_id.map(convert::uuid).transpose()?;
        let site_rows = sqlx::query!(
            "SELECT id, name
             FROM app.sites
             WHERE tenant_id = $1
               AND ($2::uuid IS NULL OR id = $2)
             ORDER BY name ASC, id ASC",
            self.tenant,
            site_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        if site_uuid.is_some() && site_rows.is_empty() {
            return Ok(None);
        }
        let sites: Vec<SnapshotSite> =
            site_rows.into_iter().map(|r| SnapshotSite { id: convert::id(r.id), name: r.name }).collect();

        let targets = self.patch_latency_targets().await?;

        let device_rows = sqlx::query!(
            r#"SELECT id, site_id, hostname, os_family, ring,
                      (connected AND presence_epoch = $4) AS "live_connected!",
                      round(extract(epoch FROM enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      round(extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms,
                      round(extract(epoch FROM revoked_at) * 1000)::bigint AS revoked_ms,
                      round(extract(epoch FROM agent_removed_at) * 1000)::bigint AS agent_removed_ms
               FROM app.devices
               WHERE tenant_id = $1
                 AND ($2::uuid IS NULL OR site_id = $2)
                 AND ($3::boolean OR (revoked_at IS NULL AND agent_removed_at IS NULL))
               ORDER BY id ASC"#,
            self.tenant,
            site_uuid,
            include_inactive,
            tenant_row.presence_epoch,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut devices = Vec::with_capacity(device_rows.len());
        let mut device_id_set: BTreeSet<Uuid> = BTreeSet::new();
        for row in device_rows {
            device_id_set.insert(row.id);
            devices.push(SnapshotDevice {
                id: convert::id(row.id),
                site_id: convert::id(row.site_id),
                hostname: row.hostname,
                os_family: row.os_family.as_deref().map(parse_os_family).transpose()?,
                ring: parse_ring(&row.ring)?,
                connected: row.live_connected,
                enrolled_ms: convert::unsigned(row.enrolled_ms)?,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
                agent_removed_ms: row.agent_removed_ms.map(convert::unsigned).transpose()?,
            });
        }

        if devices.is_empty() {
            return Ok(Some(TenantPatchComplianceSnapshot {
                tenant_id: convert::id(tenant_row.id),
                tenant_name: tenant_row.name,
                tenant_archived: tenant_row.archived,
                policy_revision: convert::unsigned(tenant_row.policy_revision)?,
                global_policy_version: convert::unsigned(tenant_row.global_policy_version)?,
                targets,
                sites,
                devices,
                os_inventory: BTreeMap::new(),
                esu_readiness: BTreeMap::new(),
                policies: BTreeMap::new(),
                reports: BTreeMap::new(),
                open_outcomes: BTreeMap::new(),
                evidence: BTreeMap::new(),
                heartbeat_pending_reboots: BTreeMap::new(),
                device_tags: BTreeMap::new(),
                active_decisions: Vec::new(),
                historical_holds: Vec::new(),
                exceptions: Vec::new(),
                operator_names: BTreeMap::new(),
            }));
        }

        // Inventory (`os` + `readiness`) using partial index `device_inventory_current_tenant_patch_sections`.
        let inv_rows = sqlx::query!(
            r#"SELECT device_id, section, payload::text AS "payload!"
               FROM app.device_inventory_current
               WHERE tenant_id = $1 AND section IN ('os', 'readiness')"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut os_inventory = BTreeMap::new();
        let mut esu_readiness = BTreeMap::new();
        for row in inv_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            let Some(section) = InventorySection::parse(&row.section) else { continue };
            let Ok(data) = decode_stored_section(section, row.payload.as_bytes()) else { continue };
            match data {
                InventorySectionData::Os(os) => {
                    os_inventory.insert(convert::id(row.device_id), *os);
                }
                InventorySectionData::Readiness(readiness) => {
                    esu_readiness.insert(convert::id(row.device_id), readiness.esu);
                }
                _ => {}
            }
        }

        // Projected scalar settings from `app.compiled_policies` (zero 256 KiB blob transfers, `MT-23`).
        let pol_rows = sqlx::query!(
            r#"SELECT device_id,
                      CASE
                          WHEN pg_input_is_valid(convert_from(document, 'UTF8'), 'jsonb')
                          THEN convert_from(document, 'UTF8')::jsonb #>> '{families,windows_update,settings,scan_interval_hours,value}'
                          ELSE NULL
                      END AS scan_interval_hours_text,
                      CASE
                          WHEN pg_input_is_valid(convert_from(document, 'UTF8'), 'jsonb')
                          THEN convert_from(document, 'UTF8')::jsonb #>> '{families,windows_update,settings,restart_policy,value}'
                          ELSE NULL
                      END AS restart_policy_text
               FROM app.compiled_policies
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut policies = BTreeMap::new();
        for row in pol_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            policies.insert(
                convert::id(row.device_id),
                parse_projected_policy(row.scan_interval_hours_text.as_deref(), row.restart_policy_text.as_deref()),
            );
        }

        // Latest `device_patch_reports`.
        let rep_rows = sqlx::query!(
            r#"SELECT device_id,
                      report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!",
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms
               FROM app.device_patch_reports
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut reports = BTreeMap::new();
        for row in rep_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            let dev_id = convert::id(row.device_id);
            match read_stored(&row.report) {
                Ok(report) => {
                    reports.insert(
                        dev_id,
                        SnapshotPatchReport::Readable(Box::new(StoredPatchReport {
                            report,
                            received_at_ms: convert::unsigned(row.received_ms)?,
                            snapshot_received_at_ms: row.snapshot_received_ms.map(convert::unsigned).transpose()?,
                        })),
                    );
                }
                Err(_) => {
                    reports.insert(dev_id, SnapshotPatchReport::Unreadable);
                }
            }
        }

        // Open `device_patch_outcomes` using partial index `device_patch_outcomes_tenant_open`.
        let open_rows = sqlx::query!(
            r#"SELECT device_id, update_id, revision, operation, state,
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!",
                      changed_source,
                      round(extract(epoch FROM first_received_at) * 1000)::bigint AS "first_received_ms!",
                      round(extract(epoch FROM last_received_at) * 1000)::bigint AS "last_received_ms!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1
                 AND state IN ('unknown', 'installed_unverified', 'unresolved', 'restart_pending')"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut open_outcomes: BTreeMap<Id, Vec<SnapshotOpenOutcome>> = BTreeMap::new();
        for row in open_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            let dev_id = convert::id(row.device_id);
            let outcome = SnapshotOpenOutcome {
                device_id: dev_id.clone(),
                update_id: convert::id(row.update_id),
                revision: u32::try_from(row.revision).map_err(|_| invalid("stored revision is negative"))?,
                operation: OutcomeOperation::parse(&row.operation)
                    .ok_or_else(|| invalid("stored operation is unknown"))?,
                state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("stored state is unknown"))?,
                changed: parse_moment(row.changed_ms, &row.changed_source)?,
                first_received_at_ms: convert::unsigned(row.first_received_ms)?,
                last_received_at_ms: convert::unsigned(row.last_received_ms)?,
            };
            open_outcomes.entry(dev_id).or_default().push(outcome);
        }

        // `device_patch_evidence`.
        let ev_rows = sqlx::query!(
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
               WHERE tenant_id = $1
               ORDER BY device_id, update_id, revision"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut evidence: BTreeMap<Id, Vec<StoredPatchEvidence>> = BTreeMap::new();
        for row in ev_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            let dev_id = convert::id(row.device_id);
            let built = build_stored_evidence(
                row.id,
                row.device_id,
                row.update_id,
                row.revision,
                row.kb_numbers,
                row.kb_truncated,
                row.title,
                &row.classification,
                row.severity.as_deref(),
                row.optional,
                row.beta,
                row.in_scope,
                row.supersedes,
                row.attention.as_deref(),
                row.last_decision.as_deref(),
                row.first_offered_ms,
                row.last_offered_ms,
                row.currently_offered,
                row.release_evidence_kind.as_deref(),
                row.release_evidence_ms,
                &row.state,
                row.verified_ms,
                row.verified_time_source.as_deref(),
                row.verified_received_ms,
                row.verified_by_operation.as_deref(),
                row.verified_policy_sha256,
                row.closed_ms,
                row.closed_by_update_id,
                row.closed_by_revision,
                row.closed_exception_id,
                row.reopened_ms,
                row.updated_ms,
            )?;
            evidence.entry(dev_id).or_default().push(built);
        }

        // Active heartbeat `pending_reboot` monitors using partial index `monitor_states_tenant_pending_reboot`.
        let hb_rows = sqlx::query!(
            r#"SELECT m.device_id,
                      round(extract(epoch FROM coalesce(m.first_fail_at, a.last_reopened_at, a.opened_at, m.last_observed_at)) * 1000)::bigint AS since_ms,
                      m.last_detail::text AS "detail!"
               FROM app.monitor_states AS m
               LEFT JOIN app.alerts AS a
                 ON a.tenant_id = m.tenant_id AND a.id = m.alert_id
               WHERE m.tenant_id = $1
                 AND m.kind = 'pending_reboot'
                 AND m.last_sample_failing IS TRUE"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut heartbeat_pending_reboots = BTreeMap::new();
        for row in hb_rows {
            let Some(dev_uuid) = row.device_id else { continue };
            if !device_id_set.contains(&dev_uuid) {
                continue;
            }
            let dev_id = convert::id(dev_uuid);
            heartbeat_pending_reboots.insert(
                dev_id.clone(),
                SnapshotHeartbeatPendingReboot {
                    device_id: dev_id,
                    since_ms: row.since_ms.map(convert::unsigned).transpose()?,
                    reasons: parse_monitor_reasons(&row.detail),
                },
            );
        }

        // Device tags with priorities.
        let tag_rows = sqlx::query!(
            "SELECT dt.device_id, dt.tag_id, t.priority
             FROM app.device_tags AS dt
             JOIN app.tags AS t ON t.tenant_id = dt.tenant_id AND t.id = dt.tag_id
             WHERE dt.tenant_id = $1",
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut device_tags: BTreeMap<Id, Vec<(Id, i32)>> = BTreeMap::new();
        for row in tag_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            device_tags.entry(convert::id(row.device_id)).or_default().push((convert::id(row.tag_id), row.priority));
        }

        // Active decisions, historical holds/declines, and explicit exceptions (tenant + global on same snapshot).
        let mut actor_ids = BTreeSet::new();
        let (mut active_decisions, mut historical_holds) = self.load_global_decisions_and_holds(&mut actor_ids).await?;

        let t_dec = sqlx::query!(
            r#"SELECT id, level, site_id, ring, tag_id, device_id, update_key, decision,
                      through_revision, released_through_ms, locked, reason, version, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!"
               FROM app.update_decisions
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in t_dec {
            actor_ids.insert(row.decided_by);
            let level = parse_policy_level(&row.level)?;
            let target_id = match level {
                PolicyLevel::Site => row.site_id.map(|u| convert::id(u).as_str().to_owned()),
                PolicyLevel::Ring => row.ring,
                PolicyLevel::Tag => row.tag_id.map(|u| convert::id(u).as_str().to_owned()),
                PolicyLevel::Device => row.device_id.map(|u| convert::id(u).as_str().to_owned()),
                _ => None,
            };
            active_decisions.push(SnapshotActiveDecision {
                id: convert::id(row.id),
                level,
                target_id,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                decision: parse_update_decision(&row.decision, row.through_revision, row.released_through_ms)?,
                locked: row.locked,
                version: convert::unsigned(row.version)?,
                reason: row.reason,
                actor_id: convert::id(row.decided_by),
                decided_ms: convert::unsigned(row.decided_ms)?,
            });
        }

        let t_hist = sqlx::query!(
            r#"SELECT id, level, target, update_key, decision, reason, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!",
                      round(extract(epoch FROM ended_at) * 1000)::bigint AS "ended_ms!"
               FROM app.update_decision_history
               WHERE tenant_id = $1
                 AND decision IN ('hold', 'decline')"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in t_hist {
            actor_ids.insert(row.decided_by);
            let source = match row.decision.as_str() {
                "hold" => PatchExceptionSource::Hold,
                "decline" => PatchExceptionSource::Decline,
                _ => return Err(invalid("stored historical decision is unexpected")),
            };
            historical_holds.push(SnapshotHistoricalHold {
                id: convert::id(row.id),
                level: parse_policy_level(&row.level)?,
                target_id: row.target,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                source,
                reason: row.reason,
                actor_id: convert::id(row.decided_by),
                decided_ms: convert::unsigned(row.decided_ms)?,
                ended_ms: convert::unsigned(row.ended_ms)?,
            });
        }

        let ex_rows = sqlx::query!(
            r#"SELECT id, level, target, update_key, reason, recorded_by, closes_missing,
                      round(extract(epoch FROM recorded_at) * 1000)::bigint AS "recorded_ms!"
               FROM app.update_exceptions
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut exceptions = Vec::with_capacity(ex_rows.len());
        for row in ex_rows {
            actor_ids.insert(row.recorded_by);
            exceptions.push(SnapshotException {
                id: convert::id(row.id),
                level: parse_policy_level(&row.level)?,
                target_id: row.target,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                reason: row.reason,
                actor_id: convert::id(row.recorded_by),
                recorded_ms: convert::unsigned(row.recorded_ms)?,
                closes_missing: row.closes_missing,
            });
        }

        let operator_names = self.fetch_operator_display_names(&actor_ids).await?;

        Ok(Some(TenantPatchComplianceSnapshot {
            tenant_id: convert::id(tenant_row.id),
            tenant_name: tenant_row.name,
            tenant_archived: tenant_row.archived,
            policy_revision: convert::unsigned(tenant_row.policy_revision)?,
            global_policy_version: convert::unsigned(tenant_row.global_policy_version)?,
            targets,
            sites,
            devices,
            os_inventory,
            esu_readiness,
            policies,
            reports,
            open_outcomes,
            evidence,
            heartbeat_pending_reboots,
            device_tags,
            active_decisions,
            historical_holds,
            exceptions,
            operator_names,
        }))
    }

    /// Loads a lightweight single-snapshot pending-reboots dataset (`MT-293` item 1, `MT-295`).
    /// Skips `device_patch_evidence`, decisions, exceptions, tags, operators, and `readiness` inventory.
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn load_pending_reboots_snapshot(
        &mut self,
        site_id: Option<&Id>,
        include_inactive: bool,
    ) -> Result<Option<TenantPendingRebootsSnapshot>, Error> {
        let Some(tenant_row) = sqlx::query!(
            r#"SELECT t.id, t.name, ps.presence_epoch
               FROM app.tenants AS t
               CROSS JOIN app.platform_state AS ps
               WHERE t.id = $1 AND ps.singleton"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        let site_uuid = site_id.map(convert::uuid).transpose()?;
        let site_rows = sqlx::query!(
            "SELECT id, name
             FROM app.sites
             WHERE tenant_id = $1
               AND ($2::uuid IS NULL OR id = $2)",
            self.tenant,
            site_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        if site_uuid.is_some() && site_rows.is_empty() {
            return Ok(None);
        }
        let sites: BTreeMap<Id, String> = site_rows.into_iter().map(|r| (convert::id(r.id), r.name)).collect();

        let device_rows = sqlx::query!(
            r#"SELECT id, site_id, hostname, os_family, ring,
                      (connected AND presence_epoch = $4) AS "live_connected!",
                      round(extract(epoch FROM enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      round(extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms,
                      round(extract(epoch FROM revoked_at) * 1000)::bigint AS revoked_ms,
                      round(extract(epoch FROM agent_removed_at) * 1000)::bigint AS agent_removed_ms
               FROM app.devices
               WHERE tenant_id = $1
                 AND ($2::uuid IS NULL OR site_id = $2)
                 AND ($3::boolean OR (revoked_at IS NULL AND agent_removed_at IS NULL))
               ORDER BY id ASC"#,
            self.tenant,
            site_uuid,
            include_inactive,
            tenant_row.presence_epoch,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut devices = Vec::with_capacity(device_rows.len());
        let mut device_id_set = BTreeSet::new();
        for row in device_rows {
            device_id_set.insert(row.id);
            devices.push(SnapshotDevice {
                id: convert::id(row.id),
                site_id: convert::id(row.site_id),
                hostname: row.hostname,
                os_family: row.os_family.as_deref().map(parse_os_family).transpose()?,
                ring: parse_ring(&row.ring)?,
                connected: row.live_connected,
                enrolled_ms: convert::unsigned(row.enrolled_ms)?,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
                agent_removed_ms: row.agent_removed_ms.map(convert::unsigned).transpose()?,
            });
        }

        if devices.is_empty() {
            return Ok(Some(TenantPendingRebootsSnapshot {
                tenant_id: convert::id(tenant_row.id),
                tenant_name: tenant_row.name,
                sites,
                devices,
                os_inventory: BTreeMap::new(),
                policies: BTreeMap::new(),
                reports: BTreeMap::new(),
                open_restart_outcomes: BTreeMap::new(),
                heartbeat_pending_reboots: BTreeMap::new(),
            }));
        }

        let hb_rows = sqlx::query!(
            r#"SELECT m.device_id,
                      round(extract(epoch FROM coalesce(m.first_fail_at, a.last_reopened_at, a.opened_at, m.last_observed_at)) * 1000)::bigint AS since_ms,
                      m.last_detail::text AS "detail!"
               FROM app.monitor_states AS m
               LEFT JOIN app.alerts AS a
                 ON a.tenant_id = m.tenant_id AND a.id = m.alert_id
               WHERE m.tenant_id = $1
                 AND m.kind = 'pending_reboot'
                 AND m.last_sample_failing IS TRUE"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut heartbeat_pending_reboots = BTreeMap::new();
        for row in hb_rows {
            let Some(dev_uuid) = row.device_id else { continue };
            if !device_id_set.contains(&dev_uuid) {
                continue;
            }
            let dev_id = convert::id(dev_uuid);
            heartbeat_pending_reboots.insert(
                dev_id.clone(),
                SnapshotHeartbeatPendingReboot {
                    device_id: dev_id,
                    since_ms: row.since_ms.map(convert::unsigned).transpose()?,
                    reasons: parse_monitor_reasons(&row.detail),
                },
            );
        }

        // Open `restart_pending` outcomes, excluding rows that `device_patch_evidence` marks out-of-scope or
        // already closed at/after `last_received_at` (`MT-293` item 6).
        let open_rows = sqlx::query!(
            r#"SELECT o.device_id, o.update_id, o.revision, o.operation, o.state,
                      round(extract(epoch FROM o.changed_at) * 1000)::bigint AS "changed_ms!",
                      o.changed_source,
                      round(extract(epoch FROM o.first_received_at) * 1000)::bigint AS "first_received_ms!",
                      round(extract(epoch FROM o.last_received_at) * 1000)::bigint AS "last_received_ms!"
               FROM app.device_patch_outcomes AS o
               LEFT JOIN app.device_patch_evidence AS e
                 ON e.tenant_id = o.tenant_id
                AND e.device_id = o.device_id
                AND e.update_id = o.update_id
                AND e.revision = o.revision
               WHERE o.tenant_id = $1
                 AND o.state = 'restart_pending'
                 AND (
                     e.id IS NULL
                     OR (
                         e.in_scope
                         AND NOT (
                             e.state IN ('verified', 'superseded', 'no_longer_offered', 'closed_by_operator')
                             AND coalesce(e.verified_received_at, e.closed_at) >= o.last_received_at
                         )
                     )
                 )"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut open_restart_outcomes: BTreeMap<Id, Vec<SnapshotOpenOutcome>> = BTreeMap::new();
        for row in open_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            let dev_id = convert::id(row.device_id);
            open_restart_outcomes.entry(dev_id.clone()).or_default().push(SnapshotOpenOutcome {
                device_id: dev_id,
                update_id: convert::id(row.update_id),
                revision: u32::try_from(row.revision).map_err(|_| invalid("stored revision is negative"))?,
                operation: OutcomeOperation::parse(&row.operation)
                    .ok_or_else(|| invalid("stored operation is unknown"))?,
                state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("stored state is unknown"))?,
                changed: parse_moment(row.changed_ms, &row.changed_source)?,
                first_received_at_ms: convert::unsigned(row.first_received_ms)?,
                last_received_at_ms: convert::unsigned(row.last_received_ms)?,
            });
        }

        let rep_rows = sqlx::query!(
            r#"SELECT device_id,
                      report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!",
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms
               FROM app.device_patch_reports
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut reports = BTreeMap::new();
        for row in rep_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            if let Ok(report) = read_stored(&row.report) {
                reports.insert(
                    convert::id(row.device_id),
                    StoredPatchReport {
                        report,
                        received_at_ms: convert::unsigned(row.received_ms)?,
                        snapshot_received_at_ms: row.snapshot_received_ms.map(convert::unsigned).transpose()?,
                    },
                );
            }
        }

        let pol_rows = sqlx::query!(
            r#"SELECT device_id,
                      CASE
                          WHEN pg_input_is_valid(convert_from(document, 'UTF8'), 'jsonb')
                          THEN convert_from(document, 'UTF8')::jsonb #>> '{families,windows_update,settings,scan_interval_hours,value}'
                          ELSE NULL
                      END AS scan_interval_hours_text,
                      CASE
                          WHEN pg_input_is_valid(convert_from(document, 'UTF8'), 'jsonb')
                          THEN convert_from(document, 'UTF8')::jsonb #>> '{families,windows_update,settings,restart_policy,value}'
                          ELSE NULL
                      END AS restart_policy_text
               FROM app.compiled_policies
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut policies = BTreeMap::new();
        for row in pol_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            policies.insert(
                convert::id(row.device_id),
                parse_projected_policy(row.scan_interval_hours_text.as_deref(), row.restart_policy_text.as_deref()),
            );
        }

        let inv_rows = sqlx::query!(
            r#"SELECT device_id, payload::text AS "payload!"
               FROM app.device_inventory_current
               WHERE tenant_id = $1 AND section = 'os'"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut os_inventory = BTreeMap::new();
        for row in inv_rows {
            if !device_id_set.contains(&row.device_id) {
                continue;
            }
            if let Ok(InventorySectionData::Os(os)) =
                decode_stored_section(InventorySection::Os, row.payload.as_bytes())
            {
                os_inventory.insert(convert::id(row.device_id), *os);
            }
        }

        Ok(Some(TenantPendingRebootsSnapshot {
            tenant_id: convert::id(tenant_row.id),
            tenant_name: tenant_row.name,
            sites,
            devices,
            os_inventory,
            policies,
            reports,
            open_restart_outcomes,
            heartbeat_pending_reboots,
        }))
    }

    /// Loads one device's complete rolling-year patch history on this single `REPEATABLE READ, READ ONLY`
    /// snapshot (`MT-296`). Works on active, revoked, and agent-removed devices alike.
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn load_device_patch_history_snapshot(
        &mut self,
        device_id: &Id,
        outcomes_limit: u32,
    ) -> Result<Option<DevicePatchHistorySnapshot>, Error> {
        let dev_uuid = convert::uuid(device_id)?;
        let Some(head) = sqlx::query!(
            r#"SELECT t.id AS tenant_id, t.name AS tenant_name, t.policy_revision,
                      ps.global_policy_version, ps.presence_epoch,
                      s.name AS site_name,
                      d.id AS device_id, d.site_id, d.hostname, d.os_family, d.ring,
                      (d.connected AND d.presence_epoch = ps.presence_epoch) AS "live_connected!",
                      round(extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      round(extract(epoch FROM d.last_seen_at) * 1000)::bigint AS last_seen_ms,
                      round(extract(epoch FROM d.revoked_at) * 1000)::bigint AS revoked_ms,
                      round(extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS agent_removed_ms
               FROM app.devices AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
               CROSS JOIN app.platform_state AS ps
               WHERE d.tenant_id = $1 AND d.id = $2 AND ps.singleton"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        let device = SnapshotDevice {
            id: convert::id(head.device_id),
            site_id: convert::id(head.site_id),
            hostname: head.hostname,
            os_family: head.os_family.as_deref().map(parse_os_family).transpose()?,
            ring: parse_ring(&head.ring)?,
            connected: head.live_connected,
            enrolled_ms: convert::unsigned(head.enrolled_ms)?,
            last_seen_ms: head.last_seen_ms.map(convert::unsigned).transpose()?,
            revoked_ms: head.revoked_ms.map(convert::unsigned).transpose()?,
            agent_removed_ms: head.agent_removed_ms.map(convert::unsigned).transpose()?,
        };
        let targets = self.patch_latency_targets().await?;

        let inv_rows = sqlx::query!(
            r#"SELECT section, payload::text AS "payload!"
               FROM app.device_inventory_current
               WHERE tenant_id = $1 AND device_id = $2 AND section IN ('os', 'readiness')"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut os_inventory = None;
        let mut esu_readiness = None;
        for row in inv_rows {
            let Some(section) = InventorySection::parse(&row.section) else { continue };
            let Ok(data) = decode_stored_section(section, row.payload.as_bytes()) else { continue };
            match data {
                InventorySectionData::Os(os) => os_inventory = Some(*os),
                InventorySectionData::Readiness(r) => esu_readiness = Some(r.esu),
                _ => {}
            }
        }

        // Single device: load compiled policy document (for `WU-64` cause explanation) + scalar projection.
        let compiled_row = sqlx::query!(
            r#"SELECT sha256, document,
                      CASE
                          WHEN pg_input_is_valid(convert_from(document, 'UTF8'), 'jsonb')
                          THEN convert_from(document, 'UTF8')::jsonb #>> '{families,windows_update,settings,scan_interval_hours,value}'
                          ELSE NULL
                      END AS scan_interval_hours_text,
                      CASE
                          WHEN pg_input_is_valid(convert_from(document, 'UTF8'), 'jsonb')
                          THEN convert_from(document, 'UTF8')::jsonb #>> '{families,windows_update,settings,restart_policy,value}'
                          ELSE NULL
                      END AS restart_policy_text
               FROM app.compiled_policies
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let (compiled_policy, projected_policy) = match compiled_row {
            Some(row) => {
                let projected =
                    parse_projected_policy(row.scan_interval_hours_text.as_deref(), row.restart_policy_text.as_deref());
                let sha256: [u8; 32] =
                    row.sha256.try_into().map_err(|_| invalid("compiled policy sha256 is not 32 bytes"))?;
                (Some(DeviceCompiledPolicyDoc { sha256, document: row.document }), Some(projected))
            }
            None => (None, None),
        };

        let report = match sqlx::query!(
            r#"SELECT report::text AS "report!",
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!",
                      round(extract(epoch FROM snapshot_received_at) * 1000)::bigint AS snapshot_received_ms
               FROM app.device_patch_reports
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        {
            Some(row) => match read_stored(&row.report) {
                Ok(parsed) => Some(SnapshotPatchReport::Readable(Box::new(StoredPatchReport {
                    report: parsed,
                    received_at_ms: convert::unsigned(row.received_ms)?,
                    snapshot_received_at_ms: row.snapshot_received_ms.map(convert::unsigned).transpose()?,
                }))),
                Err(_) => Some(SnapshotPatchReport::Unreadable),
            },
            None => None,
        };

        let open_rows = sqlx::query!(
            r#"SELECT update_id, revision, operation, state,
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!",
                      changed_source,
                      round(extract(epoch FROM first_received_at) * 1000)::bigint AS "first_received_ms!",
                      round(extract(epoch FROM last_received_at) * 1000)::bigint AS "last_received_ms!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1
                 AND device_id = $2
                 AND state IN ('unknown', 'installed_unverified', 'unresolved', 'restart_pending')"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut open_outcomes = Vec::with_capacity(open_rows.len());
        for row in open_rows {
            open_outcomes.push(SnapshotOpenOutcome {
                device_id: device.id.clone(),
                update_id: convert::id(row.update_id),
                revision: u32::try_from(row.revision).map_err(|_| invalid("stored revision is negative"))?,
                operation: OutcomeOperation::parse(&row.operation)
                    .ok_or_else(|| invalid("stored operation is unknown"))?,
                state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("stored state is unknown"))?,
                changed: parse_moment(row.changed_ms, &row.changed_source)?,
                first_received_at_ms: convert::unsigned(row.first_received_ms)?,
                last_received_at_ms: convert::unsigned(row.last_received_ms)?,
            });
        }

        let evidence = self.device_patch_evidence(device_id).await?;

        let heartbeat_pending_reboot = sqlx::query!(
            r#"SELECT round(extract(epoch FROM coalesce(m.first_fail_at, a.last_reopened_at, a.opened_at, m.last_observed_at)) * 1000)::bigint AS since_ms,
                      m.last_detail::text AS "detail!"
               FROM app.monitor_states AS m
               LEFT JOIN app.alerts AS a
                 ON a.tenant_id = m.tenant_id AND a.id = m.alert_id
               WHERE m.tenant_id = $1
                 AND m.device_id = $2
                 AND m.kind = 'pending_reboot'
                 AND m.last_sample_failing IS TRUE"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .map(|row| -> Result<SnapshotHeartbeatPendingReboot, Error> {
            Ok(SnapshotHeartbeatPendingReboot {
                device_id: device.id.clone(),
                since_ms: row.since_ms.map(convert::unsigned).transpose()?,
                reasons: parse_monitor_reasons(&row.detail),
            })
        })
        .transpose()?;

        let tag_rows = sqlx::query!(
            "SELECT dt.tag_id, t.priority
             FROM app.device_tags AS dt
             JOIN app.tags AS t ON t.tenant_id = dt.tenant_id AND t.id = dt.tag_id
             WHERE dt.tenant_id = $1 AND dt.device_id = $2",
            self.tenant,
            dev_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let tag_uuids: Vec<Uuid> = tag_rows.iter().map(|r| r.tag_id).collect();
        let tag_strings: Vec<String> = tag_rows.iter().map(|r| convert::id(r.tag_id).as_str().to_owned()).collect();
        let device_tags: Vec<(Id, i32)> = tag_rows.into_iter().map(|r| (convert::id(r.tag_id), r.priority)).collect();

        let mut actor_ids = BTreeSet::new();
        let (mut active_decisions, mut historical_holds) = self.load_global_decisions_and_holds(&mut actor_ids).await?;

        let ring_text = head.ring.as_str();
        let site_str = device.site_id.as_str().to_owned();
        let dev_str = device.id.as_str().to_owned();

        let t_dec = sqlx::query!(
            r#"SELECT id, level, site_id, ring, tag_id, device_id, update_key, decision,
                      through_revision, released_through_ms, locked, reason, version, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!"
               FROM app.update_decisions
               WHERE tenant_id = $1
                 AND (
                     level = 'tenant'
                     OR (level = 'site' AND site_id = $2)
                     OR (level = 'ring' AND ring = $3)
                     OR (level = 'tag' AND tag_id = ANY($4::uuid[]))
                     OR (level = 'device' AND device_id = $5)
                 )"#,
            self.tenant,
            head.site_id,
            ring_text,
            &tag_uuids,
            dev_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in t_dec {
            actor_ids.insert(row.decided_by);
            let level = parse_policy_level(&row.level)?;
            let target_id = match level {
                PolicyLevel::Site => row.site_id.map(|u| convert::id(u).as_str().to_owned()),
                PolicyLevel::Ring => row.ring,
                PolicyLevel::Tag => row.tag_id.map(|u| convert::id(u).as_str().to_owned()),
                PolicyLevel::Device => row.device_id.map(|u| convert::id(u).as_str().to_owned()),
                _ => None,
            };
            active_decisions.push(SnapshotActiveDecision {
                id: convert::id(row.id),
                level,
                target_id,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                decision: parse_update_decision(&row.decision, row.through_revision, row.released_through_ms)?,
                locked: row.locked,
                version: convert::unsigned(row.version)?,
                reason: row.reason,
                actor_id: convert::id(row.decided_by),
                decided_ms: convert::unsigned(row.decided_ms)?,
            });
        }

        let t_hist = sqlx::query!(
            r#"SELECT id, level, target, update_key, decision, reason, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!",
                      round(extract(epoch FROM ended_at) * 1000)::bigint AS "ended_ms!"
               FROM app.update_decision_history
               WHERE tenant_id = $1
                 AND decision IN ('hold', 'decline')
                 AND (
                     level = 'tenant'
                     OR (level = 'site' AND target = $2)
                     OR (level = 'ring' AND target = $3)
                     OR (level = 'tag' AND target = ANY($4::text[]))
                     OR (level = 'device' AND target = $5)
                 )"#,
            self.tenant,
            site_str,
            ring_text,
            &tag_strings,
            dev_str,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in t_hist {
            actor_ids.insert(row.decided_by);
            let source = match row.decision.as_str() {
                "hold" => PatchExceptionSource::Hold,
                "decline" => PatchExceptionSource::Decline,
                _ => return Err(invalid("stored historical decision is unexpected")),
            };
            historical_holds.push(SnapshotHistoricalHold {
                id: convert::id(row.id),
                level: parse_policy_level(&row.level)?,
                target_id: row.target,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                source,
                reason: row.reason,
                actor_id: convert::id(row.decided_by),
                decided_ms: convert::unsigned(row.decided_ms)?,
                ended_ms: convert::unsigned(row.ended_ms)?,
            });
        }

        let ex_rows = sqlx::query!(
            r#"SELECT id, level, target, update_key, reason, recorded_by, closes_missing,
                      round(extract(epoch FROM recorded_at) * 1000)::bigint AS "recorded_ms!"
               FROM app.update_exceptions
               WHERE tenant_id = $1
                 AND (
                     level = 'tenant'
                     OR (level = 'site' AND target = $2)
                     OR (level = 'device' AND target = $3)
                 )"#,
            self.tenant,
            site_str,
            dev_str,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut exceptions = Vec::with_capacity(ex_rows.len());
        for row in ex_rows {
            actor_ids.insert(row.recorded_by);
            exceptions.push(SnapshotException {
                id: convert::id(row.id),
                level: parse_policy_level(&row.level)?,
                target_id: row.target,
                key: UpdateKey::parse(&row.update_key).map_err(|_| invalid("stored update_key is invalid"))?,
                reason: row.reason,
                actor_id: convert::id(row.recorded_by),
                recorded_ms: convert::unsigned(row.recorded_ms)?,
                closes_missing: row.closes_missing,
            });
        }

        let operator_names = self.fetch_operator_display_names(&actor_ids).await?;

        let outcomes_total = sqlx::query_scalar!(
            r#"SELECT count(*)::bigint AS "count!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            dev_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let outcomes_total = convert::unsigned(outcomes_total)?;

        let capped_limit = i64::from(outcomes_limit.clamp(1, PATCH_HISTORY_OUTCOMES_MAX));
        let recent_rows = sqlx::query!(
            r#"SELECT outcome_id, operation, update_id, revision, state, started_source, changed_source,
                      licence_accepted, hresult, policy_sha256,
                      round(extract(epoch FROM started_at) * 1000)::bigint AS "started_ms!",
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!",
                      round(extract(epoch FROM first_received_at) * 1000)::bigint AS "first_received_ms!",
                      round(extract(epoch FROM last_received_at) * 1000)::bigint AS "last_received_ms!"
               FROM app.device_patch_outcomes
               WHERE tenant_id = $1 AND device_id = $2
               ORDER BY first_received_at DESC, outcome_id DESC
               LIMIT $3"#,
            self.tenant,
            dev_uuid,
            capped_limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut recent_outcomes = Vec::with_capacity(recent_rows.len());
        for row in recent_rows {
            let started = parse_moment(row.started_ms, &row.started_source)?;
            let changed = parse_moment(row.changed_ms, &row.changed_source)?;
            recent_outcomes.push(DevicePatchOutcomeInfo {
                outcome_id: convert::id(row.outcome_id),
                operation: OutcomeOperation::parse(&row.operation)
                    .ok_or_else(|| invalid("stored operation is unknown"))?,
                update_id: convert::id(row.update_id),
                revision: u32::try_from(row.revision).map_err(|_| invalid("stored revision is negative"))?,
                state: OutcomeState::parse(&row.state).ok_or_else(|| invalid("stored state is unknown"))?,
                started_ms: started.at_ms,
                started_time_source: started.time_source,
                changed_ms: changed.at_ms,
                changed_time_source: changed.time_source,
                licence_accepted: row.licence_accepted,
                hresult: row
                    .hresult
                    .map(|c| u32::try_from(c).map_err(|_| invalid("stored HRESULT is out of range")))
                    .transpose()?,
                policy_sha256: row
                    .policy_sha256
                    .map(|h| {
                        let arr: [u8; 32] = h.try_into().map_err(|_| invalid("stored policy hash is not 32 bytes"))?;
                        Ok::<_, Error>(Sha256Hex(arr).to_string())
                    })
                    .transpose()?,
                first_received_at_ms: convert::unsigned(row.first_received_ms)?,
                last_received_at_ms: convert::unsigned(row.last_received_ms)?,
            });
        }

        Ok(Some(DevicePatchHistorySnapshot {
            tenant_id: convert::id(head.tenant_id),
            tenant_name: head.tenant_name,
            site_name: head.site_name,
            policy_revision: convert::unsigned(head.policy_revision)?,
            global_policy_version: convert::unsigned(head.global_policy_version)?,
            targets,
            device,
            os_inventory,
            esu_readiness,
            compiled_policy,
            projected_policy,
            report,
            open_outcomes,
            evidence,
            heartbeat_pending_reboot,
            device_tags,
            active_decisions,
            historical_holds,
            exceptions,
            operator_names,
            recent_outcomes,
            outcomes_total,
        }))
    }
}
