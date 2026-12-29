//! Tenant-scoped Defender compliance matrix queries and shared row types (`P2.5`;
//! `docs/spec/multi-tenancy.md`, `MT-127` to `MT-129`; `docs/spec/defender-baseline.md`, `DF-56`, `DF-65`).
//!
//! All queries are literal SQL checked by `sqlx`, scoped strictly by `tenant_id` inside [`TenantTx`], and
//! read only pre-aggregated columns on `app.device_policy_reports` and `app.compiled_policies` for summary
//! and device-list pages (never scanning `app.compliance` for fleet rollups).

use ownrmm_proto::api::{
    ComplianceRollupCounts, ComplianceStaleReason, ComplianceStatus, ComplianceUnknownReason, DeviceRing, Df56Counts,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy::DEFENDER_FAMILY;
use ownrmm_proto::policy_report::{ComplianceState, DefenderRunningMode, PolicyOwner};

use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::policy::{StoredComplianceSetting, StoredPolicyReport, parse_ring};
use crate::scope::TenantTx;

/// Default page size for compliance matrix device listings (`MT-129`).
pub const COMPLIANCE_PAGE: u32 = 100;

/// Maximum page size for compliance matrix device listings (`MT-129`).
pub const COMPLIANCE_PAGE_MAX: u32 = 200;

/// Maximum site rollup rows returned in one compliance matrix summary (`MT-129`).
pub const COMPLIANCE_SUMMARY_SITES_MAX: usize = 2_000;

/// Maximum differing Defender `app.compliance` rows loaded for one export (`MT-303` item 2).
pub const EXPORT_DEFENDER_DIFFS_MAX: usize = 250_000;

/// Lean differing-setting projection used by Defender compliance exports (`MT-300` item 3, `MT-303` item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderExportDiffRow {
    /// Device identifier.
    pub device_id: Id,
    /// Canonical Defender setting name.
    pub setting: String,
    /// `DF-56` state (never `compliant` or `not_applicable`).
    pub state: ComplianceState,
    /// Controlling authority (`DF-39`, iff `state == ManagedElsewhere`).
    pub owner: Option<PolicyOwner>,
    /// Machine-readable reason, if any.
    pub reason: Option<String>,
}

/// Complete single-snapshot tenant Defender compliance export dataset (`MT-300` item 3, `MT-303` item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDefenderExportSnapshot {
    /// Tenant identifier.
    pub tenant_id: Id,
    /// Tenant display name.
    pub tenant_name: String,
    /// Whether the tenant is archived.
    pub tenant_archived: bool,
    /// Tenant `policy_revision` on this snapshot (`WU-109`).
    pub policy_revision: u64,
    /// Platform `global_policy_version` on this snapshot.
    pub global_policy_version: u64,
    /// Platform `builtin_policy_version` on this snapshot.
    pub builtin_policy_version: u64,
    /// Scoped site display name if `site_id` filter was supplied.
    pub filtered_site_name: Option<String>,
    /// All scoped device rows ordered by `device_id ASC`.
    pub devices: Vec<ComplianceDeviceRow>,
    /// Lean differing-setting rows for devices with `differing_count > 0`, ordered `(device_id ASC, setting ASC)`.
    pub diffs: Vec<DefenderExportDiffRow>,
}

/// Outcome of [`TenantTx::load_defender_export_snapshot`] (`MT-299`, `MT-303` item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantDefenderExportLoad {
    /// Snapshot loaded within row and diff budgets.
    Loaded(TenantDefenderExportSnapshot),
    /// Explicit `site_id` does not belong to this tenant (`404`).
    NotFound,
    /// Matching device count exceeded `remaining_row_budget` (exact count returned, never truncated).
    TooManyRows {
        /// Exact matching device count in this tenant.
        total_matching: usize,
    },
    /// Total differing settings exceeded `remaining_diff_budget` (prevents unbounded RAM/byte blowup).
    TooManyDiffs {
        /// Total differing settings summed across matching devices in this tenant.
        total_diffs: usize,
    },
}

/// Filter criteria for Defender compliance matrix device pages (`MT-127`, `MT-128`).
#[derive(Debug, Clone, Default)]
pub struct ComplianceDevicesQuery<'a> {
    /// Server evaluation wall-clock timestamp (ms).
    pub now_ms: u64,
    /// Optional site filter.
    pub site_id: Option<&'a Id>,
    /// Optional 6-bucket status filter.
    pub status: Option<ComplianceStatus>,
    /// Optional `DF-56` state drilldown filter.
    pub df56_state: Option<ComplianceState>,
    /// Optional `DF-39` controlling authority filter.
    pub owner: Option<PolicyOwner>,
    /// Optional case-insensitive literal hostname substring (`1..=64` UTF-8 bytes).
    pub query: Option<&'a str>,
    /// Keyset cursor (`device_id > after`).
    pub after: Option<&'a Id>,
    /// Maximum device rows to return (`1..=200`).
    pub limit: u32,
}

/// One site-level rollup row returned by compliance matrix summary queries (`MT-127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceSiteRollupRow {
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Site identifier.
    pub site_id: Id,
    /// Site display name.
    pub site_name: String,
    /// Six-bucket and current `DF-56` device counts for this site.
    pub counts: ComplianceRollupCounts,
}

/// Aggregated summary rows for one tenant (or fleet) compliance matrix request (`MT-127`, `MT-129`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceSummaryRows {
    /// Exact rollup counts across all devices matching `(tenant_id, site_id)`.
    pub totals: ComplianceRollupCounts,
    /// Per-site rollups (at most [`COMPLIANCE_SUMMARY_SITES_MAX`]).
    pub sites: Vec<ComplianceSiteRollupRow>,
    /// `true` when more than [`COMPLIANCE_SUMMARY_SITES_MAX`] sites matched (`totals` stays exact).
    pub sites_truncated: bool,
}

/// One device row returned by compliance matrix queries (`DF-65`, `MT-127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceDeviceRow {
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Device's current site identifier.
    pub site_id: Id,
    /// Device's current site display name.
    pub site_name: String,
    /// Device identifier.
    pub device_id: Id,
    /// Endpoint-reported hostname, if known.
    pub hostname: Option<String>,
    /// Device ring.
    pub ring: DeviceRing,
    /// Whether the device channel is connected right now (`MT-40`).
    pub connected: bool,
    /// Server timestamp of last heartbeat/activity (ms).
    pub last_seen_ms: Option<u64>,
    /// Revocation timestamp (ms), if revoked.
    pub revoked_ms: Option<u64>,
    /// Computed 6-bucket compliance status (`DF-65`).
    pub status: ComplianceStatus,
    /// Stale reason iff `status == ComplianceStatus::Stale`.
    pub stale_reason: Option<ComplianceStaleReason>,
    /// Unknown reason iff `status == ComplianceStatus::Unknown`.
    pub unknown_reason: Option<ComplianceUnknownReason>,
    /// Effective `drift_interval_minutes` (`15..=60`, default `30`).
    pub drift_interval_minutes: u16,
    /// Server receipt timestamp (ms) of latest Defender `policy.report`.
    pub received_ms: Option<u64>,
    /// Agent observation timestamp (ms) of latest Defender `policy.report` (`None` if missing or pre-epoch).
    pub collected_ms: Option<u64>,
    /// Agent time source for `collected_ms`.
    pub time_source: Option<InventoryTimeSource>,
    /// Whether `report.policy_sha256 == compiled_policies.sha256` (both non-null).
    pub policy_sha256_matches: bool,
    /// Defender running mode extracted from `summary`.
    pub running_mode: Option<DefenderRunningMode>,
    /// `IsTamperProtected` extracted from `summary`.
    pub tamper_protected: Option<bool>,
    /// `TamperProtectionSource` extracted from `summary`.
    pub tamper_protection_source: Option<String>,
    /// Signature age in whole UTC hours extracted from `summary`.
    pub signature_age_hours: Option<u64>,
    /// Whether signatures were never updated extracted from `summary`.
    pub signature_never_updated: bool,
    /// Per-`DF-56`-state setting counts from the latest report.
    pub df56_counts: Df56Counts,
    /// Sorted distinct `DF-39` authorities present on the latest report.
    pub owners: Vec<PolicyOwner>,
    /// Count of settings with `state NOT IN ('compliant', 'not_applicable')`.
    pub differing_count: u64,
}

/// One differing / non-compliant setting row fetched for a page of devices (`MT-127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceDiffRow {
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Device identifier.
    pub device_id: Id,
    /// Canonical Defender setting name.
    pub setting: String,
    /// `DF-56` state (never `compliant` or `not_applicable`).
    pub state: ComplianceState,
    /// Machine-readable reason, if any.
    pub reason: Option<String>,
    /// Controlling authority (`DF-39`, iff `state == ManagedElsewhere`).
    pub owner: Option<PolicyOwner>,
    /// Desired value JSON text, if any.
    pub desired_json: Option<String>,
    /// Actual value JSON text, if any.
    pub actual_json: Option<String>,
    /// Unmet dependency codes.
    pub unmet_dependencies: Vec<String>,
}

/// Full per-device Defender compliance detail loaded on one snapshot (`MT-128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceComplianceDetailRow {
    /// Owning tenant identifier.
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Device's current site identifier.
    pub site_id: Id,
    /// Device's current site display name.
    pub site_name: String,
    /// Device identifier.
    pub device_id: Id,
    /// Endpoint-reported hostname, if known.
    pub hostname: Option<String>,
    /// Device ring.
    pub ring: DeviceRing,
    /// Whether the device channel is connected right now (`MT-40`).
    pub connected: bool,
    /// Server timestamp of last heartbeat/activity (ms).
    pub last_seen_ms: Option<u64>,
    /// Revocation timestamp (ms), if revoked.
    pub revoked_ms: Option<u64>,
    /// Compiled policy SHA-256, if compiled.
    pub compiled_policy_sha256: Option<[u8; 32]>,
    /// Effective `drift_interval_minutes` (`15..=60`, default `30`).
    pub drift_interval_minutes: u16,
    /// Latest Defender report metadata, if any.
    pub report: Option<StoredPolicyReport>,
    /// Pre-aggregated report metrics (`None` if no report exists).
    pub report_metrics: Option<StoredReportRollupMetrics>,
    /// All stored `DF-56` compliance rows ordered by `setting ASC`.
    pub settings: Vec<StoredComplianceSetting>,
}

/// Stored pre-aggregated columns on `app.device_policy_reports` (`MT-127.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReportRollupMetrics {
    /// Exact signed observation timestamp (ms, may be negative on pre-epoch rows for `DF-65`).
    pub collected_at_ms_signed: i64,
    /// Total settings in the latest report.
    pub settings_total: u32,
    /// Per-`DF-56`-state counts.
    pub df56_counts: Df56Counts,
    /// Whether any `not_enforced` row had a blocking/missing/unrecognized reason.
    pub has_blocking_not_enforced: bool,
    /// Whether any `not_enforced` row had reason `"observation_only"`.
    pub has_observation_only: bool,
    /// Sorted distinct `DF-39` authorities.
    pub owners: Vec<PolicyOwner>,
    /// Count of settings with `state NOT IN ('compliant', 'not_applicable')`.
    pub differing_count: u64,
}

pub(crate) fn parse_unmet_deps_json(raw: &str) -> Result<Vec<String>, Error> {
    let wrapped = format!("{{\"d\":{raw}}}");
    let parsed = json::parse(wrapped.as_bytes(), 16 * 1024)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored unmet_dependencies is invalid JSON"))?;
    let mut out = Vec::new();
    if let Value::Object(mut obj) = parsed
        && let Some(Value::Array(items)) = obj.remove("d")
    {
        for item in items {
            if let Value::Str(dep) = item {
                out.push(dep);
            } else {
                return Err(Error::new(ErrorKind::Invalid, "stored unmet_dependency is not a string"));
            }
        }
    }
    Ok(out)
}

pub(crate) fn parse_owners(raw: &[String]) -> Result<Vec<PolicyOwner>, Error> {
    raw.iter()
        .map(|s| PolicyOwner::parse(s).ok_or_else(|| Error::new(ErrorKind::Invalid, "stored owner is invalid")))
        .collect()
}

pub(crate) fn parse_non_negative_u64(value: i64) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored compliance count is negative"))
}

pub(crate) fn parse_non_negative_i32_u64(value: i32) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored compliance count is negative"))
}

pub(crate) fn parse_drift_minutes(value: i32) -> Result<u16, Error> {
    let v =
        u16::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "stored drift_interval_minutes invalid"))?;
    if !(15..=60).contains(&v) {
        return Err(Error::new(ErrorKind::Invalid, "stored drift_interval_minutes out of range"));
    }
    Ok(v)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rollup_counts(
    total_devices: i64,
    compliant: i64,
    drifting: i64,
    failing: i64,
    not_applicable: i64,
    stale: i64,
    unknown: i64,
    df56_not_applicable: i64,
    df56_not_enforced: i64,
    df56_defender_off: i64,
    df56_managed_elsewhere: i64,
    df56_not_auditable: i64,
    df56_error: i64,
    df56_compliant: i64,
    df56_repaired: i64,
    df56_drift: i64,
) -> Result<ComplianceRollupCounts, Error> {
    Ok(ComplianceRollupCounts {
        total_devices: parse_non_negative_u64(total_devices)?,
        compliant: parse_non_negative_u64(compliant)?,
        drifting: parse_non_negative_u64(drifting)?,
        failing: parse_non_negative_u64(failing)?,
        not_applicable: parse_non_negative_u64(not_applicable)?,
        stale: parse_non_negative_u64(stale)?,
        unknown: parse_non_negative_u64(unknown)?,
        df56: Df56Counts {
            not_applicable: parse_non_negative_u64(df56_not_applicable)?,
            not_enforced: parse_non_negative_u64(df56_not_enforced)?,
            defender_off: parse_non_negative_u64(df56_defender_off)?,
            managed_elsewhere: parse_non_negative_u64(df56_managed_elsewhere)?,
            not_auditable: parse_non_negative_u64(df56_not_auditable)?,
            error: parse_non_negative_u64(df56_error)?,
            compliant: parse_non_negative_u64(df56_compliant)?,
            repaired: parse_non_negative_u64(df56_repaired)?,
            drift: parse_non_negative_u64(df56_drift)?,
        },
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_df56_counts_i32(
    not_applicable: i32,
    not_enforced: i32,
    defender_off: i32,
    managed_elsewhere: i32,
    not_auditable: i32,
    error: i32,
    compliant: i32,
    repaired: i32,
    drift: i32,
) -> Result<Df56Counts, Error> {
    Ok(Df56Counts {
        not_applicable: parse_non_negative_i32_u64(not_applicable)?,
        not_enforced: parse_non_negative_i32_u64(not_enforced)?,
        defender_off: parse_non_negative_i32_u64(defender_off)?,
        managed_elsewhere: parse_non_negative_i32_u64(managed_elsewhere)?,
        not_auditable: parse_non_negative_i32_u64(not_auditable)?,
        error: parse_non_negative_i32_u64(error)?,
        compliant: parse_non_negative_i32_u64(compliant)?,
        repaired: parse_non_negative_i32_u64(repaired)?,
        drift: parse_non_negative_i32_u64(drift)?,
    })
}

impl TenantTx {
    /// Tenant-scoped Defender compliance summary (`MT-127`, `MT-128`, `DF-65`).
    ///
    /// Returns `Ok(None)` when `site_id` is supplied and does not exist in this tenant. Never scans
    /// `app.compliance`.
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn defender_compliance_summary(
        &mut self,
        now_ms: u64,
        site_id: Option<&Id>,
        include_revoked: bool,
    ) -> Result<Option<ComplianceSummaryRows>, Error> {
        let site_uuid = site_id.map(convert::uuid).transpose()?;
        if let Some(sid) = site_uuid {
            let exists = sqlx::query_scalar!(
                r#"SELECT EXISTS(SELECT 1 FROM app.sites WHERE tenant_id = $1 AND id = $2) AS "exists!""#,
                self.tenant,
                sid,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            if !exists {
                return Ok(None);
            }
        }

        let now_i64 = convert::ms(now_ms)?;

        let total_row = sqlx::query!(
            r#"WITH now_ts AS (
                   SELECT timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($2::bigint / 86400000)::integer)
                           + ($2::bigint % 86400000) * interval '1 millisecond'
                   ) AS p_now
               )
               SELECT count(*)::bigint AS "total_devices!",
                      count(*) FILTER (WHERE dev.status = 'compliant')::bigint AS "compliant!",
                      count(*) FILTER (WHERE dev.status = 'drifting')::bigint AS "drifting!",
                      count(*) FILTER (WHERE dev.status = 'failing')::bigint AS "failing!",
                      count(*) FILTER (WHERE dev.status = 'not_applicable')::bigint AS "not_applicable!",
                      count(*) FILTER (WHERE dev.status = 'stale')::bigint AS "stale!",
                      count(*) FILTER (WHERE dev.status = 'unknown')::bigint AS "unknown!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_not_applicable > 0)::bigint AS "df56_not_applicable!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_not_enforced > 0)::bigint AS "df56_not_enforced!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_defender_off > 0)::bigint AS "df56_defender_off!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_managed_elsewhere > 0)::bigint AS "df56_managed_elsewhere!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_not_auditable > 0)::bigint AS "df56_not_auditable!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_error > 0)::bigint AS "df56_error!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_compliant > 0)::bigint AS "df56_compliant!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_repaired > 0)::bigint AS "df56_repaired!",
                      count(*) FILTER (WHERE dev.is_fresh AND dev.cnt_drift > 0)::bigint AS "df56_drift!"
               FROM (
                   SELECT
                       CASE
                           WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'unknown'
                           WHEN r.received_at > n.p_now
                             OR n.p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                             OR r.time_source <> 'server_estimate'
                             OR r.collected_at < 'epoch'::timestamptz
                             OR r.collected_at > n.p_now + interval '5 minutes'
                             OR r.collected_at > r.received_at + interval '5 minutes'
                             OR (r.collected_at <= n.p_now
                                 AND n.p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                             OR r.collected_offline
                             OR cp.sha256 IS NULL
                             OR r.policy_sha256 IS DISTINCT FROM cp.sha256
                               THEN 'stale'
                           WHEN r.cnt_defender_off > 0
                             OR r.cnt_error > 0
                             OR r.cnt_not_auditable > 0
                             OR r.cnt_managed_elsewhere > 0
                             OR r.has_blocking_not_enforced
                               THEN 'failing'
                           WHEN r.cnt_drift > 0 OR r.cnt_repaired > 0 THEN 'drifting'
                           WHEN r.has_observation_only OR r.cnt_compliant = 0 THEN 'not_applicable'
                           ELSE 'compliant'
                       END AS status,
                       (
                           r.device_id IS NOT NULL
                           AND r.policy_sha256 IS NOT NULL
                           AND r.settings_total > 0
                           AND r.received_at <= n.p_now
                           AND n.p_now - r.received_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                           AND r.time_source = 'server_estimate'
                           AND r.collected_at >= 'epoch'::timestamptz
                           AND r.collected_at <= n.p_now + interval '5 minutes'
                           AND r.collected_at <= r.received_at + interval '5 minutes'
                           AND (r.collected_at > n.p_now
                                OR n.p_now - r.collected_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                           AND NOT r.collected_offline
                           AND cp.sha256 IS NOT NULL
                           AND r.policy_sha256 = cp.sha256
                       ) AS is_fresh,
                       coalesce(r.cnt_not_applicable, 0) AS cnt_not_applicable,
                       coalesce(r.cnt_not_enforced, 0) AS cnt_not_enforced,
                       coalesce(r.cnt_defender_off, 0) AS cnt_defender_off,
                       coalesce(r.cnt_managed_elsewhere, 0) AS cnt_managed_elsewhere,
                       coalesce(r.cnt_not_auditable, 0) AS cnt_not_auditable,
                       coalesce(r.cnt_error, 0) AS cnt_error,
                       coalesce(r.cnt_compliant, 0) AS cnt_compliant,
                       coalesce(r.cnt_repaired, 0) AS cnt_repaired,
                       coalesce(r.cnt_drift, 0) AS cnt_drift
                   FROM app.devices AS d
                   CROSS JOIN now_ts AS n
                   LEFT JOIN app.compiled_policies AS cp
                          ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
                   LEFT JOIN app.device_policy_reports AS r
                          ON r.tenant_id = d.tenant_id AND r.device_id = d.id AND r.family = 'defender'
                   WHERE d.tenant_id = $1
                     AND ($4::boolean OR d.revoked_at IS NULL)
                     AND ($3::uuid IS NULL OR d.site_id = $3)
               ) AS dev"#,
            self.tenant,
            now_i64,
            site_uuid,
            include_revoked,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let totals = build_rollup_counts(
            total_row.total_devices,
            total_row.compliant,
            total_row.drifting,
            total_row.failing,
            total_row.not_applicable,
            total_row.stale,
            total_row.unknown,
            total_row.df56_not_applicable,
            total_row.df56_not_enforced,
            total_row.df56_defender_off,
            total_row.df56_managed_elsewhere,
            total_row.df56_not_auditable,
            total_row.df56_error,
            total_row.df56_compliant,
            total_row.df56_repaired,
            total_row.df56_drift,
        )?;

        let site_rows = sqlx::query!(
            r#"WITH now_ts AS (
                   SELECT timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($2::bigint / 86400000)::integer)
                           + ($2::bigint % 86400000) * interval '1 millisecond'
                   ) AS p_now
               )
               SELECT s.tenant_id AS "tenant_id!",
                      t.name AS "tenant_name!",
                      s.id AS "site_id!",
                      s.name AS "site_name!",
                      count(d.id)::bigint AS "total_devices!",
                      count(d.id) FILTER (WHERE dev.status = 'compliant')::bigint AS "compliant!",
                      count(d.id) FILTER (WHERE dev.status = 'drifting')::bigint AS "drifting!",
                      count(d.id) FILTER (WHERE dev.status = 'failing')::bigint AS "failing!",
                      count(d.id) FILTER (WHERE dev.status = 'not_applicable')::bigint AS "not_applicable!",
                      count(d.id) FILTER (WHERE dev.status = 'stale')::bigint AS "stale!",
                      count(d.id) FILTER (WHERE dev.status = 'unknown')::bigint AS "unknown!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_not_applicable > 0)::bigint AS "df56_not_applicable!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_not_enforced > 0)::bigint AS "df56_not_enforced!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_defender_off > 0)::bigint AS "df56_defender_off!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_managed_elsewhere > 0)::bigint AS "df56_managed_elsewhere!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_not_auditable > 0)::bigint AS "df56_not_auditable!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_error > 0)::bigint AS "df56_error!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_compliant > 0)::bigint AS "df56_compliant!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_repaired > 0)::bigint AS "df56_repaired!",
                      count(d.id) FILTER (WHERE dev.is_fresh AND dev.cnt_drift > 0)::bigint AS "df56_drift!"
               FROM app.tenants AS t
               JOIN app.sites AS s ON s.tenant_id = t.id
               CROSS JOIN now_ts AS n
               LEFT JOIN app.devices AS d
                      ON d.tenant_id = s.tenant_id
                     AND d.site_id = s.id
                     AND ($4::boolean OR d.revoked_at IS NULL)
               LEFT JOIN app.compiled_policies AS cp
                      ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
               LEFT JOIN app.device_policy_reports AS r
                      ON r.tenant_id = d.tenant_id AND r.device_id = d.id AND r.family = 'defender'
               LEFT JOIN LATERAL (
                   SELECT
                       CASE
                           WHEN d.id IS NULL THEN NULL
                           WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'unknown'
                           WHEN r.received_at > n.p_now
                             OR n.p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                             OR r.time_source <> 'server_estimate'
                             OR r.collected_at < 'epoch'::timestamptz
                             OR r.collected_at > n.p_now + interval '5 minutes'
                             OR r.collected_at > r.received_at + interval '5 minutes'
                             OR (r.collected_at <= n.p_now
                                 AND n.p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                             OR r.collected_offline
                             OR cp.sha256 IS NULL
                             OR r.policy_sha256 IS DISTINCT FROM cp.sha256
                               THEN 'stale'
                           WHEN r.cnt_defender_off > 0
                             OR r.cnt_error > 0
                             OR r.cnt_not_auditable > 0
                             OR r.cnt_managed_elsewhere > 0
                             OR r.has_blocking_not_enforced
                               THEN 'failing'
                           WHEN r.cnt_drift > 0 OR r.cnt_repaired > 0 THEN 'drifting'
                           WHEN r.has_observation_only OR r.cnt_compliant = 0 THEN 'not_applicable'
                           ELSE 'compliant'
                       END AS status,
                       (
                           d.id IS NOT NULL
                           AND r.device_id IS NOT NULL
                           AND r.policy_sha256 IS NOT NULL
                           AND r.settings_total > 0
                           AND r.received_at <= n.p_now
                           AND n.p_now - r.received_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                           AND r.time_source = 'server_estimate'
                           AND r.collected_at >= 'epoch'::timestamptz
                           AND r.collected_at <= n.p_now + interval '5 minutes'
                           AND r.collected_at <= r.received_at + interval '5 minutes'
                           AND (r.collected_at > n.p_now
                                OR n.p_now - r.collected_at < make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                           AND NOT r.collected_offline
                           AND cp.sha256 IS NOT NULL
                           AND r.policy_sha256 = cp.sha256
                       ) AS is_fresh,
                       coalesce(r.cnt_not_applicable, 0) AS cnt_not_applicable,
                       coalesce(r.cnt_not_enforced, 0) AS cnt_not_enforced,
                       coalesce(r.cnt_defender_off, 0) AS cnt_defender_off,
                       coalesce(r.cnt_managed_elsewhere, 0) AS cnt_managed_elsewhere,
                       coalesce(r.cnt_not_auditable, 0) AS cnt_not_auditable,
                       coalesce(r.cnt_error, 0) AS cnt_error,
                       coalesce(r.cnt_compliant, 0) AS cnt_compliant,
                       coalesce(r.cnt_repaired, 0) AS cnt_repaired,
                       coalesce(r.cnt_drift, 0) AS cnt_drift
               ) AS dev ON true
               WHERE t.id = $1
                 AND s.tenant_id = $1
                 AND ($3::uuid IS NULL OR s.id = $3)
               GROUP BY s.tenant_id, t.name, s.id, s.name
               ORDER BY s.name ASC, s.id ASC
               LIMIT 2001"#,
            self.tenant,
            now_i64,
            site_uuid,
            include_revoked,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let sites_truncated = site_rows.len() > COMPLIANCE_SUMMARY_SITES_MAX;
        let mut sites = Vec::with_capacity(site_rows.len().min(COMPLIANCE_SUMMARY_SITES_MAX));
        for row in site_rows.into_iter().take(COMPLIANCE_SUMMARY_SITES_MAX) {
            sites.push(ComplianceSiteRollupRow {
                tenant_id: convert::id(row.tenant_id),
                tenant_name: row.tenant_name,
                site_id: convert::id(row.site_id),
                site_name: row.site_name,
                counts: build_rollup_counts(
                    row.total_devices,
                    row.compliant,
                    row.drifting,
                    row.failing,
                    row.not_applicable,
                    row.stale,
                    row.unknown,
                    row.df56_not_applicable,
                    row.df56_not_enforced,
                    row.df56_defender_off,
                    row.df56_managed_elsewhere,
                    row.df56_not_auditable,
                    row.df56_error,
                    row.df56_compliant,
                    row.df56_repaired,
                    row.df56_drift,
                )?,
            });
        }

        Ok(Some(ComplianceSummaryRows { totals, sites, sites_truncated }))
    }

    /// Tenant-scoped paginated Defender compliance device slice (`MT-127`, `MT-128`, `DF-65`).
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn defender_compliance_devices(
        &mut self,
        query: &ComplianceDevicesQuery<'_>,
        include_revoked: bool,
    ) -> Result<Vec<ComplianceDeviceRow>, Error> {
        let now_i64 = convert::ms(query.now_ms)?;
        let site_uuid = query.site_id.map(convert::uuid).transpose()?;
        let after_uuid = query.after.map(convert::uuid).transpose()?;
        let status_str = query.status.map(ComplianceStatus::as_str);
        let df56_str = query.df56_state.map(ComplianceState::as_str);
        let owner_str = query.owner.map(PolicyOwner::as_str);
        let limit = i64::from(query.limit.clamp(1, COMPLIANCE_PAGE_MAX));

        let rows = sqlx::query!(
            r#"WITH now_ts AS (
                   SELECT timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($2::bigint / 86400000)::integer)
                           + ($2::bigint % 86400000) * interval '1 millisecond'
                   ) AS p_now
               )
               SELECT rows.tenant_id AS "tenant_id!",
                      rows.tenant_name AS "tenant_name!",
                      rows.site_id AS "site_id!",
                      rows.site_name AS "site_name!",
                      rows.device_id AS "device_id!",
                      rows.hostname,
                      rows.ring AS "ring!",
                      rows.connected AS "connected!",
                      (extract(epoch FROM rows.last_seen_at) * 1000)::bigint AS last_seen_ms,
                      (extract(epoch FROM rows.revoked_at) * 1000)::bigint AS revoked_ms,
                      rows.status AS "status!",
                      rows.stale_reason,
                      rows.unknown_reason,
                      rows.drift_interval_minutes AS "drift_interval_minutes!",
                      (extract(epoch FROM rows.collected_at) * 1000)::bigint AS collected_ms,
                      (extract(epoch FROM rows.received_at) * 1000)::bigint AS received_ms,
                      rows.time_source AS "time_source?",
                      rows.policy_sha256_matches AS "policy_sha256_matches!",
                      rows.running_mode,
                      rows.tamper_protected,
                      rows.tamper_protection_source,
                      rows.signature_age_hours,
                      rows.signature_never_updated AS "signature_never_updated!",
                      rows.cnt_not_applicable AS "cnt_not_applicable!",
                      rows.cnt_not_enforced AS "cnt_not_enforced!",
                      rows.cnt_defender_off AS "cnt_defender_off!",
                      rows.cnt_managed_elsewhere AS "cnt_managed_elsewhere!",
                      rows.cnt_not_auditable AS "cnt_not_auditable!",
                      rows.cnt_error AS "cnt_error!",
                      rows.cnt_compliant AS "cnt_compliant!",
                      rows.cnt_repaired AS "cnt_repaired!",
                      rows.cnt_drift AS "cnt_drift!",
                      rows.owners AS "owners!",
                      rows.differing_count AS "differing_count!"
               FROM (
                   SELECT d.tenant_id,
                          t.name AS tenant_name,
                          d.site_id,
                          s.name AS site_name,
                          d.id AS device_id,
                          d.hostname,
                          d.ring,
                          (d.connected AND d.presence_epoch = ps.presence_epoch) AS connected,
                          d.last_seen_at,
                          d.revoked_at,
                          cls.status,
                          cls.stale_reason,
                          cls.unknown_reason,
                          coalesce(cp.drift_interval_minutes, 30) AS drift_interval_minutes,
                          r.collected_at,
                          r.received_at,
                          r.time_source,
                          (cp.sha256 IS NOT NULL AND r.policy_sha256 IS NOT NULL AND r.policy_sha256 = cp.sha256) AS policy_sha256_matches,
                          CASE WHEN jsonb_typeof(r.summary -> 'running_mode') = 'string'
                               THEN r.summary ->> 'running_mode' ELSE NULL END AS running_mode,
                          CASE WHEN jsonb_typeof(r.summary -> 'tamper_protected') = 'boolean'
                               THEN (r.summary ->> 'tamper_protected')::boolean ELSE NULL END AS tamper_protected,
                          CASE WHEN jsonb_typeof(r.summary -> 'tamper_protection_source') = 'string'
                               THEN r.summary ->> 'tamper_protection_source' ELSE NULL END AS tamper_protection_source,
                          CASE WHEN jsonb_typeof(r.summary -> 'signature_age_hours') = 'number'
                                AND (r.summary ->> 'signature_age_hours') ~ '^[0-9]{1,15}$'
                               THEN (r.summary ->> 'signature_age_hours')::bigint ELSE NULL END AS signature_age_hours,
                          CASE WHEN jsonb_typeof(r.summary -> 'signature_never_updated') = 'boolean'
                               THEN (r.summary ->> 'signature_never_updated')::boolean ELSE false END AS signature_never_updated,
                          coalesce(r.cnt_not_applicable, 0) AS cnt_not_applicable,
                          coalesce(r.cnt_not_enforced, 0) AS cnt_not_enforced,
                          coalesce(r.cnt_defender_off, 0) AS cnt_defender_off,
                          coalesce(r.cnt_managed_elsewhere, 0) AS cnt_managed_elsewhere,
                          coalesce(r.cnt_not_auditable, 0) AS cnt_not_auditable,
                          coalesce(r.cnt_error, 0) AS cnt_error,
                          coalesce(r.cnt_compliant, 0) AS cnt_compliant,
                          coalesce(r.cnt_repaired, 0) AS cnt_repaired,
                          coalesce(r.cnt_drift, 0) AS cnt_drift,
                          coalesce(r.owners, '{}'::text[]) AS owners,
                          coalesce(r.differing_count, 0) AS differing_count
                   FROM app.devices AS d
                   JOIN app.tenants AS t ON t.id = d.tenant_id
                   JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
                   CROSS JOIN app.platform_state AS ps
                   CROSS JOIN now_ts AS n
                   LEFT JOIN app.compiled_policies AS cp
                          ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
                   LEFT JOIN app.device_policy_reports AS r
                          ON r.tenant_id = d.tenant_id AND r.device_id = d.id AND r.family = 'defender'
                   CROSS JOIN LATERAL (
                       SELECT
                           CASE
                               WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'unknown'
                               WHEN r.received_at > n.p_now
                                 OR n.p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                                 OR r.time_source <> 'server_estimate'
                                 OR r.collected_at < 'epoch'::timestamptz
                                 OR r.collected_at > n.p_now + interval '5 minutes'
                                 OR r.collected_at > r.received_at + interval '5 minutes'
                                 OR (r.collected_at <= n.p_now
                                     AND n.p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132))
                                 OR r.collected_offline
                                 OR cp.sha256 IS NULL
                                 OR r.policy_sha256 IS DISTINCT FROM cp.sha256
                                   THEN 'stale'
                               WHEN r.cnt_defender_off > 0
                                 OR r.cnt_error > 0
                                 OR r.cnt_not_auditable > 0
                                 OR r.cnt_managed_elsewhere > 0
                                 OR r.has_blocking_not_enforced
                                   THEN 'failing'
                               WHEN r.cnt_drift > 0 OR r.cnt_repaired > 0 THEN 'drifting'
                               WHEN r.has_observation_only OR r.cnt_compliant = 0 THEN 'not_applicable'
                               ELSE 'compliant'
                           END AS status,
                           CASE
                               WHEN r.device_id IS NULL OR r.policy_sha256 IS NULL OR r.settings_total = 0 THEN NULL
                               WHEN r.received_at > n.p_now
                                 OR n.p_now - r.received_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                                   THEN 'receipt_expired'
                               WHEN r.time_source <> 'server_estimate'
                                 OR r.collected_at < 'epoch'::timestamptz
                                 OR r.collected_at > n.p_now + interval '5 minutes'
                                 OR r.collected_at > r.received_at + interval '5 minutes'
                                   THEN 'ambiguous_observation_time'
                               WHEN r.collected_at <= n.p_now
                                 AND n.p_now - r.collected_at >= make_interval(secs => coalesce(cp.drift_interval_minutes, 30) * 132)
                                   THEN 'observation_expired'
                               WHEN r.collected_offline
                                   THEN 'offline_buffered'
                               WHEN cp.sha256 IS NULL OR r.policy_sha256 IS DISTINCT FROM cp.sha256
                                   THEN 'policy_superseded'
                               ELSE NULL
                           END AS stale_reason,
                           CASE
                               WHEN r.device_id IS NULL THEN 'never_reported'
                               WHEN r.policy_sha256 IS NULL OR r.settings_total = 0 THEN 'no_policy_applied'
                               ELSE NULL
                           END AS unknown_reason
                   ) AS cls
                   WHERE d.tenant_id = $1
                     AND ($10::boolean OR d.revoked_at IS NULL)
                     AND ($3::uuid IS NULL OR d.site_id = $3)
                     AND ($8::uuid IS NULL OR d.id > $8)
                     AND ($7::text IS NULL OR (d.hostname IS NOT NULL AND strpos(lower(d.hostname), lower($7)) > 0))
               ) AS rows
               WHERE ($4::text IS NULL OR rows.status = $4)
                 AND (
                     $5::text IS NULL
                     OR (
                         ($4::text IS NULL AND rows.status NOT IN ('stale', 'unknown')
                          OR $4::text = 'stale' AND rows.status = 'stale'
                          OR $4::text IN ('compliant', 'drifting', 'failing', 'not_applicable'))
                         AND (
                             ($5::text = 'not_applicable' AND rows.cnt_not_applicable > 0)
                             OR ($5::text = 'not_enforced' AND rows.cnt_not_enforced > 0)
                             OR ($5::text = 'defender_off' AND rows.cnt_defender_off > 0)
                             OR ($5::text = 'managed_elsewhere' AND rows.cnt_managed_elsewhere > 0)
                             OR ($5::text = 'not_auditable' AND rows.cnt_not_auditable > 0)
                             OR ($5::text = 'error' AND rows.cnt_error > 0)
                             OR ($5::text = 'compliant' AND rows.cnt_compliant > 0)
                             OR ($5::text = 'repaired' AND rows.cnt_repaired > 0)
                             OR ($5::text = 'drift' AND rows.cnt_drift > 0)
                         )
                     )
                 )
                 AND (
                     $6::text IS NULL
                     OR (
                         ($4::text IS NULL AND rows.status NOT IN ('stale', 'unknown')
                          OR $4::text = 'stale' AND rows.status = 'stale'
                          OR $4::text IN ('compliant', 'drifting', 'failing', 'not_applicable'))
                         AND $6::text = ANY(rows.owners)
                     )
                 )
               ORDER BY rows.device_id ASC
               LIMIT $9"#,
            self.tenant,
            now_i64,
            site_uuid,
            status_str,
            df56_str,
            owner_str,
            query.query,
            after_uuid,
            limit,
            include_revoked,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let status = ComplianceStatus::parse(&row.status)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "computed compliance status is invalid"))?;
            let stale_reason = row
                .stale_reason
                .as_deref()
                .map(|s| {
                    ComplianceStaleReason::parse(s)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "computed stale_reason is invalid"))
                })
                .transpose()?;
            let unknown_reason = row
                .unknown_reason
                .as_deref()
                .map(|s| {
                    ComplianceUnknownReason::parse(s)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "computed unknown_reason is invalid"))
                })
                .transpose()?;
            let time_source = row
                .time_source
                .as_deref()
                .map(|s| {
                    InventoryTimeSource::parse(s)
                        .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored time_source is invalid"))
                })
                .transpose()?;
            let running_mode = row.running_mode.as_deref().and_then(DefenderRunningMode::parse);
            let signature_age_hours = row.signature_age_hours.and_then(|v| u64::try_from(v).ok());

            out.push(ComplianceDeviceRow {
                tenant_id: convert::id(row.tenant_id),
                tenant_name: row.tenant_name,
                site_id: convert::id(row.site_id),
                site_name: row.site_name,
                device_id: convert::id(row.device_id),
                hostname: row.hostname,
                ring: parse_ring(&row.ring)?,
                connected: row.connected,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
                status,
                stale_reason,
                unknown_reason,
                drift_interval_minutes: parse_drift_minutes(row.drift_interval_minutes)?,
                received_ms: row.received_ms.and_then(|v| u64::try_from(v).ok()),
                collected_ms: row.collected_ms.and_then(|v| u64::try_from(v).ok()),
                time_source,
                policy_sha256_matches: row.policy_sha256_matches,
                running_mode,
                tamper_protected: row.tamper_protected,
                tamper_protection_source: row.tamper_protection_source,
                signature_age_hours,
                signature_never_updated: row.signature_never_updated,
                df56_counts: build_df56_counts_i32(
                    row.cnt_not_applicable,
                    row.cnt_not_enforced,
                    row.cnt_defender_off,
                    row.cnt_managed_elsewhere,
                    row.cnt_not_auditable,
                    row.cnt_error,
                    row.cnt_compliant,
                    row.cnt_repaired,
                    row.cnt_drift,
                )?,
                owners: parse_owners(&row.owners)?,
                differing_count: parse_non_negative_i32_u64(row.differing_count)?,
            });
        }
        Ok(out)
    }

    /// Fetches differing Defender `app.compliance` rows (`state NOT IN ('compliant', 'not_applicable')`) for at
    /// most `200` devices of this tenant via the partial index `compliance_tenant_device_differing` (`MT-127`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when `device_ids.len() > 200`, or a database/decoding error.
    pub async fn defender_compliance_diffs(
        &mut self,
        device_ids: &[Id],
        include_revoked: bool,
    ) -> Result<Vec<ComplianceDiffRow>, Error> {
        if device_ids.is_empty() {
            return Ok(Vec::new());
        }
        if device_ids.len() > usize::try_from(COMPLIANCE_PAGE_MAX).unwrap_or(200) {
            return Err(Error::new(ErrorKind::Invalid, "compliance diffs request exceeds page bound"));
        }
        let uuids = device_ids.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT c.tenant_id AS "tenant_id!",
                      c.device_id AS "device_id!",
                      c.setting AS "setting!",
                      c.state AS "state!",
                      c.reason,
                      c.owner,
                      c.desired::text AS "desired_json?",
                      c.actual::text AS "actual_json?",
                      c.unmet_dependencies::text AS "unmet_deps_json!"
               FROM app.devices AS d
               JOIN app.compliance AS c
                 ON c.tenant_id = d.tenant_id
                AND c.device_id = d.id
                AND c.family = 'defender'
                AND c.state NOT IN ('compliant', 'not_applicable')
               WHERE d.tenant_id = $1
                 AND d.id = ANY($2::uuid[])
                 AND ($3::boolean OR d.revoked_at IS NULL)
               ORDER BY c.device_id ASC, c.setting ASC
               LIMIT 51200"#,
            self.tenant,
            &uuids,
            include_revoked,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let state = ComplianceState::parse(&row.state)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored compliance state is invalid"))?;
            let owner = row
                .owner
                .as_deref()
                .map(|o| PolicyOwner::parse(o).ok_or_else(|| Error::new(ErrorKind::Invalid, "stored owner is invalid")))
                .transpose()?;
            out.push(ComplianceDiffRow {
                tenant_id: convert::id(row.tenant_id),
                device_id: convert::id(row.device_id),
                setting: row.setting,
                state,
                reason: row.reason,
                owner,
                desired_json: row.desired_json,
                actual_json: row.actual_json,
                unmet_dependencies: parse_unmet_deps_json(&row.unmet_deps_json)?,
            });
        }
        Ok(out)
    }

    /// Loads complete Defender compliance detail for one device of this tenant (active or revoked; `MT-128`).
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn device_defender_compliance_detail(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<DeviceComplianceDetailRow>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let Some(head) = sqlx::query!(
            r#"SELECT d.tenant_id AS "tenant_id!",
                      t.name AS "tenant_name!",
                      d.site_id AS "site_id!",
                      s.name AS "site_name!",
                      d.hostname,
                      d.ring AS "ring!",
                      (d.connected AND d.presence_epoch = ps.presence_epoch) AS "connected!",
                      (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS last_seen_ms,
                      (extract(epoch FROM d.revoked_at) * 1000)::bigint AS revoked_ms,
                      cp.sha256 AS "compiled_sha256?",
                      coalesce(cp.drift_interval_minutes, 30) AS "drift_interval_minutes!"
               FROM app.devices AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
               CROSS JOIN app.platform_state AS ps
               LEFT JOIN app.compiled_policies AS cp
                      ON cp.tenant_id = d.tenant_id AND cp.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        let rep_row = sqlx::query!(
            r#"SELECT id,
                      report_id,
                      sequence,
                      schema_version,
                      policy_sha256,
                      summary::text AS "summary_json!",
                      (extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms!",
                      time_source,
                      collected_offline,
                      (extract(epoch FROM received_at) * 1000)::bigint AS "received_at_ms!",
                      settings_total,
                      cnt_not_applicable,
                      cnt_not_enforced,
                      cnt_defender_off,
                      cnt_managed_elsewhere,
                      cnt_not_auditable,
                      cnt_error,
                      cnt_compliant,
                      cnt_repaired,
                      cnt_drift,
                      has_blocking_not_enforced,
                      has_observation_only,
                      owners,
                      differing_count
               FROM app.device_policy_reports
               WHERE tenant_id = $1 AND device_id = $2 AND family = $3"#,
            self.tenant,
            device_uuid,
            DEFENDER_FAMILY,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let (report, report_metrics) = match rep_row {
            None => (None, None),
            Some(row) => {
                let time_source = InventoryTimeSource::parse(&row.time_source)
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored time_source is invalid"))?;
                let report = StoredPolicyReport {
                    id: convert::id(row.id),
                    device_id: device_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    report_id: convert::id(row.report_id),
                    sequence: convert::unsigned(row.sequence)?,
                    schema_version: row.schema_version,
                    policy_sha256: row.policy_sha256.as_deref().map(convert::bytes32).transpose()?,
                    summary_json: row.summary_json,
                    collected_at_ms: u64::try_from(row.collected_at_ms).unwrap_or(0),
                    time_source,
                    collected_offline: row.collected_offline,
                    received_at_ms: convert::unsigned(row.received_at_ms)?,
                };
                let metrics = StoredReportRollupMetrics {
                    collected_at_ms_signed: row.collected_at_ms,
                    settings_total: u32::try_from(row.settings_total)
                        .map_err(|_| Error::new(ErrorKind::Invalid, "stored settings_total is negative"))?,
                    df56_counts: build_df56_counts_i32(
                        row.cnt_not_applicable,
                        row.cnt_not_enforced,
                        row.cnt_defender_off,
                        row.cnt_managed_elsewhere,
                        row.cnt_not_auditable,
                        row.cnt_error,
                        row.cnt_compliant,
                        row.cnt_repaired,
                        row.cnt_drift,
                    )?,
                    has_blocking_not_enforced: row.has_blocking_not_enforced,
                    has_observation_only: row.has_observation_only,
                    owners: parse_owners(&row.owners)?,
                    differing_count: parse_non_negative_i32_u64(row.differing_count)?,
                };
                (Some(report), Some(metrics))
            }
        };

        let settings = self.device_compliance(device_id, DEFENDER_FAMILY).await?;

        Ok(Some(DeviceComplianceDetailRow {
            tenant_id: convert::id(head.tenant_id),
            tenant_name: head.tenant_name,
            site_id: convert::id(head.site_id),
            site_name: head.site_name,
            device_id: device_id.clone(),
            hostname: head.hostname,
            ring: parse_ring(&head.ring)?,
            connected: head.connected,
            last_seen_ms: head.last_seen_ms.map(convert::unsigned).transpose()?,
            revoked_ms: head.revoked_ms.map(convert::unsigned).transpose()?,
            compiled_policy_sha256: head.compiled_sha256.as_deref().map(convert::bytes32).transpose()?,
            drift_interval_minutes: parse_drift_minutes(head.drift_interval_minutes)?,
            report,
            report_metrics,
            settings,
        }))
    }

    /// Loads one tenant's Defender compliance export dataset inside the caller's single
    /// `REPEATABLE READ, READ ONLY` snapshot (`MT-298`, `MT-299`, `MT-300` item 3, `MT-303` item 2).
    ///
    /// Reuses [`Self::defender_compliance_devices`] in 200-device keyset chunks so classification and
    /// `DF-65.3` filtering are identical to `GET .../compliance/defender`, never buffering excess rows
    /// past `remaining_row_budget` and projecting only `(device_id, setting, state, owner, reason)` from
    /// `app.compliance` in 500-device chunks.
    ///
    /// # Errors
    ///
    /// A database or decoding error.
    pub async fn load_defender_export_snapshot(
        &mut self,
        query: &ComplianceDevicesQuery<'_>,
        include_revoked: bool,
        remaining_row_budget: usize,
        remaining_diff_budget: usize,
    ) -> Result<TenantDefenderExportLoad, Error> {
        let head = sqlx::query!(
            r#"SELECT t.id AS "tenant_id!",
                      t.name AS "tenant_name!",
                      (t.archived_at IS NOT NULL) AS "archived!",
                      t.policy_revision AS "policy_revision!",
                      ps.global_policy_version AS "global_policy_version!",
                      ps.builtin_policy_version AS "builtin_policy_version!"
               FROM app.tenants AS t
               CROSS JOIN app.platform_state AS ps
               WHERE t.id = $1 AND ps.singleton"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(head) = head else {
            return Ok(TenantDefenderExportLoad::NotFound);
        };

        let filtered_site_name = if let Some(sid) = query.site_id {
            let site_uuid = convert::uuid(sid)?;
            let name = sqlx::query_scalar!(
                r#"SELECT name AS "name!" FROM app.sites WHERE tenant_id = $1 AND id = $2"#,
                self.tenant,
                site_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            let Some(name) = name else {
                return Ok(TenantDefenderExportLoad::NotFound);
            };
            Some(name)
        } else {
            None
        };

        let mut devices: Vec<ComplianceDeviceRow> = Vec::new();
        let mut total_matching = 0usize;
        let mut total_diffs = 0usize;
        let mut overflowed_rows = false;
        let mut cursor: Option<Id> = None;

        loop {
            let chunk_query = ComplianceDevicesQuery {
                now_ms: query.now_ms,
                site_id: query.site_id,
                status: query.status,
                df56_state: query.df56_state,
                owner: query.owner,
                query: query.query,
                after: cursor.as_ref(),
                limit: COMPLIANCE_PAGE_MAX,
            };
            let chunk = self.defender_compliance_devices(&chunk_query, include_revoked).await?;
            let count = chunk.len();
            if count == 0 {
                break;
            }
            cursor = chunk.last().map(|d| d.device_id.clone());
            total_matching = total_matching.saturating_add(count);
            if !overflowed_rows {
                if total_matching > remaining_row_budget {
                    overflowed_rows = true;
                    devices.clear();
                    devices.shrink_to_fit();
                } else {
                    for row in &chunk {
                        total_diffs =
                            total_diffs.saturating_add(usize::try_from(row.differing_count).unwrap_or(usize::MAX));
                    }
                    devices.extend(chunk);
                }
            }
            if count < usize::try_from(COMPLIANCE_PAGE_MAX).unwrap_or(200) {
                break;
            }
        }

        if overflowed_rows {
            return Ok(TenantDefenderExportLoad::TooManyRows { total_matching });
        }
        if total_diffs > remaining_diff_budget {
            return Ok(TenantDefenderExportLoad::TooManyDiffs { total_diffs });
        }

        let diff_device_uuids: Vec<sqlx::types::Uuid> = devices
            .iter()
            .filter(|d| d.differing_count > 0)
            .map(|d| convert::uuid(&d.device_id))
            .collect::<Result<Vec<_>, _>>()?;

        let mut diffs = Vec::with_capacity(total_diffs.min(4096));
        for batch in diff_device_uuids.chunks(500) {
            let rows = sqlx::query!(
                r#"SELECT c.device_id AS "device_id!",
                          c.setting AS "setting!",
                          c.state AS "state!",
                          c.owner,
                          c.reason
                   FROM app.devices AS d
                   JOIN app.compliance AS c
                     ON c.tenant_id = d.tenant_id
                    AND c.device_id = d.id
                    AND c.family = 'defender'
                    AND c.state NOT IN ('compliant', 'not_applicable')
                   WHERE d.tenant_id = $1
                     AND d.id = ANY($2::uuid[])
                     AND ($3::boolean OR d.revoked_at IS NULL)
                   ORDER BY c.device_id ASC, c.setting ASC"#,
                self.tenant,
                batch,
                include_revoked,
            )
            .fetch_all(&mut *self.tx)
            .await?;

            for row in rows {
                let state = ComplianceState::parse(&row.state)
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "stored compliance state is invalid"))?;
                let owner = row
                    .owner
                    .as_deref()
                    .map(|o| {
                        PolicyOwner::parse(o).ok_or_else(|| Error::new(ErrorKind::Invalid, "stored owner is invalid"))
                    })
                    .transpose()?;
                diffs.push(DefenderExportDiffRow {
                    device_id: convert::id(row.device_id),
                    setting: row.setting,
                    state,
                    owner,
                    reason: row.reason,
                });
            }
        }

        Ok(TenantDefenderExportLoad::Loaded(TenantDefenderExportSnapshot {
            tenant_id: convert::id(head.tenant_id),
            tenant_name: head.tenant_name,
            tenant_archived: head.archived,
            policy_revision: convert::unsigned(head.policy_revision)?,
            global_policy_version: convert::unsigned(head.global_policy_version)?,
            builtin_policy_version: convert::unsigned(head.builtin_policy_version)?,
            filtered_site_name,
            devices,
            diffs,
        }))
    }
}
