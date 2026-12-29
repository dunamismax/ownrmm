//! Operator API types for patch compliance rollups, device drilldown, fleet pending reboots, and
//! per-device rolling-year patch history (`docs/spec/multi-tenancy.md`, `MT-293` to `MT-296`;
//! `docs/spec/patching.md`, `WU-21`, `WU-25`, `WU-64`, `WU-70`, `WU-75`, `WU-100` to `WU-112`, `WU-157`).

use serde::{Deserialize, Serialize};

use super::{
    DeviceRing, DeviceScanAttempt, DeviceUpdateWindow, LastRestartInfo, PatchLatencyTargetsResponse, UpdateCause,
};
use crate::encoding::Id;
use crate::inventory::{EsuStatus, InventoryTimeSource, PendingRebootReason};
#[cfg(any(test, feature = "typescript"))]
use crate::patch::RestartCause;
use crate::patch::{
    AttentionReason, Classification, HeldReason, IncompleteReason, OutcomeOperation, OutcomeState, PatchControlState,
    PatchDecision, PatchSeverity, RestartProblem, RestartState, SourceKind, UpdateManager,
};
use crate::policy::PolicyLevel;

macro_rules! declared {
    ($($kind:ident),+ $(,)?) => {
        /// The declaration of each type here, for `web/src/lib/api/types.ts`.
        #[cfg(any(test, feature = "typescript"))]
        pub(super) fn declarations(config: &ts_rs::Config) -> Vec<String> {
            use ts_rs::TS as _;
            vec![$($kind::decl(config)),+]
        }
    };
}

declared!(
    UpdateManager,
    PatchControlState,
    HeldReason,
    RestartState,
    RestartCause,
    RestartProblem,
    PatchDeviceState,
    PatchServicingStatus,
    PatchUnknownServicingReason,
    PatchStoredEvidenceKind,
    PatchEvidenceLifecycleState,
    PatchLatencyBucket,
    PatchLatencyOutsideReason,
    PatchRestartPolicy,
    PendingRebootCause,
    PatchExceptionSource,
    PatchStateCounts,
    PatchServicingCounts,
    PatchLatencyCounts,
    PatchLatencyBySeverity,
    PatchTenantRollup,
    PatchSiteRollup,
    PatchRingRollup,
    PatchComplianceSummaryResponse,
    PatchServicingInfo,
    PatchComplianceDeviceRow,
    PatchComplianceDevicesResponse,
    PendingRebootDeviceRow,
    PendingRebootsResponse,
    PatchExceptionRef,
    PatchEvidenceRevisionInfo,
    DevicePatchHistoryEntry,
    DevicePatchOutcomeInfo,
    DevicePatchHistoryResponse,
);

/// One of the 8 mutually exclusive device patch states (`WU-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchDeviceState {
    /// Past end of applicable Microsoft servicing (or Win10 22H2 without active commercial ESU).
    OutOfServicing,
    /// Server has no scan snapshot for this device.
    NeverScanned,
    /// Snapshot is past its `WU-25` freshness threshold.
    Stale,
    /// Incomplete/unreadable snapshot, unknown servicing, unverified source/manager, uncertain open outcome,
    /// or missing update without release evidence or with unknown classification.
    Unverified,
    /// At least one in-scope update is missing past its target (`WU-104` line 5).
    Behind,
    /// An in-scope update waits for a restart, or the latest patch report says one is needed (`WU-104` line 6).
    RestartPending,
    /// At least one in-scope update is missing and still inside its target.
    Waiting,
    /// Serviced (or ESU-covered), fresh complete Microsoft/Windows Update scan, zero missing in-scope updates.
    Current,
}

impl PatchDeviceState {
    /// All 8 states in `WU-104` precedence order.
    pub const ALL: &'static [Self] = &[
        Self::OutOfServicing,
        Self::NeverScanned,
        Self::Stale,
        Self::Unverified,
        Self::Behind,
        Self::RestartPending,
        Self::Waiting,
        Self::Current,
    ];

    /// Canonical snake_case wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutOfServicing => "out_of_servicing",
            Self::NeverScanned => "never_scanned",
            Self::Stale => "stale",
            Self::Unverified => "unverified",
            Self::Behind => "behind",
            Self::RestartPending => "restart_pending",
            Self::Waiting => "waiting",
            Self::Current => "current",
        }
    }

    /// Parses a query/wire state string strictly.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == text)
    }
}

/// Four-bucket Microsoft servicing and commercial ESU classification (`WU-101`, `WU-102`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchServicingStatus {
    /// Serviced under standard/mainstream/extended Microsoft lifecycle.
    Serviced,
    /// Windows 10 `22H2` serviced under verified active commercial ESU for the current ESU year (`WU-102`).
    EsuCovered,
    /// Past the end of applicable Microsoft servicing (never shown as `current`, `WU-104`).
    OutOfServicing,
    /// Release could not be matched to a verified Microsoft lifecycle row (never assumed serviced, `WU-101`).
    UnknownServicing,
}

impl PatchServicingStatus {
    /// All 4 servicing statuses.
    pub const ALL: &'static [Self] = &[Self::Serviced, Self::EsuCovered, Self::OutOfServicing, Self::UnknownServicing];

    /// Canonical snake_case wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Serviced => "serviced",
            Self::EsuCovered => "esu_covered",
            Self::OutOfServicing => "out_of_servicing",
            Self::UnknownServicing => "unknown_servicing",
        }
    }

    /// Parses a query/wire servicing status strictly.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == text)
    }
}

/// Why a device's servicing status could not be established (`WU-101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchUnknownServicingReason {
    /// Not a Windows machine.
    NonWindows,
    /// Missing or unrecognized Windows `EditionID`.
    UnknownEdition,
    /// Missing or non-numeric OS build string.
    UnknownBuild,
    /// Reported product name, edition, `display_version`, and build contradict each other.
    ContradictoryMetadata,
    /// Valid edition and build, but no verified Microsoft lifecycle row matches.
    UnmatchedRelease,
}

/// Stored release evidence kind on `app.device_patch_evidence` (`WU-48`, `WU-100`, `WU-105`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchStoredEvidenceKind {
    /// Authoritative Microsoft release date.
    MicrosoftDated,
    /// Earliest WUA `LastDeploymentChangeTime` from Microsoft/Windows Update.
    Published,
    /// Managed WSUS deployment time (never a release date for `WU-105`/`WU-106`; `WU-104` line 5 only).
    ServerDeployed,
}

/// Lifecycle state of a stored update evidence row (`WU-112`, `MT-289`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchEvidenceLifecycleState {
    /// In-scope update currently missing on the device.
    Missing,
    /// Installed and verified by a scan (`install` or `observed`).
    Verified,
    /// Closed by a newer verified revision or superseding verified update (`WU-112` item 1).
    Superseded,
    /// Closed by a clean complete Windows/Microsoft Update scan (`WU-112` item 2).
    NoLongerOffered,
    /// Closed by an operator exception (`WU-112` item 3).
    ClosedByOperator,
    /// Outside compliance scope (`WU-103`).
    OutOfScope,
}

/// `WU-106` latency classification bucket for one update on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchLatencyBucket {
    /// Verified at or before `release + target_days`.
    Met,
    /// Verified late, still missing past target, or closed (`no_longer_offered`/`closed_by_operator`) past target.
    Missed,
    /// Still missing and inside its target.
    NotDue,
    /// Kept outside verified targets (`met / (met + missed)`) while remaining visible (`WU-106`).
    Outside,
}

/// Why an update falls into [`PatchLatencyBucket::Outside`] (`WU-106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchLatencyOutsideReason {
    /// Not an in-scope compliance update (`WU-103`).
    OutOfScope,
    /// No authoritative release date (`microsoft_dated` or `published`; `server_deployed` and `None` stay outside).
    NoReleaseDate,
    /// Released outside the rolling 365-day compliance window.
    OutsideRollingWindow,
    /// Tenant configured no latency target for this severity/classification.
    NoTarget,
    /// Released before the device was enrolled (`WU-106`).
    ReleasedBeforeEnrollment,
    /// Closed as `no_longer_offered` or `closed_by_operator` before its target deadline (`WU-106`, `WU-112`).
    ClosedBeforeTarget,
    /// Closed as `superseded` without a verified successor install timestamp.
    SupersededWithoutVerifiedTime,
}

/// Effective restart policy from the device's compiled `windows_update` policy (`WU-74`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchRestartPolicy {
    /// Never restart by policy.
    Suppress,
    /// Notify signed-in users with snoozes, then restart.
    Notify,
    /// Only restart inside an open maintenance window.
    WindowOnly,
}

/// Who caused a pending reboot (`WU-74`, `WU-110`, `MT-295`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PendingRebootCause {
    /// An update OwnRMM installed or is about to install.
    Ownrmm,
    /// An operator's restart request (`WU-93`).
    Operator,
    /// Something outside OwnRMM (Windows/other installer).
    Other,
    /// Reported pending reboot without a known cause.
    Unknown,
}

/// Source of a `WU-107` exception entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PatchExceptionSource {
    /// Explicit row in `app.update_exceptions`.
    Exception,
    /// Active or historical `hold` update decision (`WU-107`).
    Hold,
    /// Active or historical `decline` update decision (`WU-107`).
    Decline,
}

/// Exact 8-state `WU-104` device counts summing strictly to `total_devices`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchStateCounts {
    /// Total scoped devices (always equals the sum of all 8 states).
    pub total_devices: u64,
    /// Line 1: `out_of_servicing`.
    pub out_of_servicing: u64,
    /// Line 2: `never_scanned`.
    pub never_scanned: u64,
    /// Line 3: `stale`.
    pub stale: u64,
    /// Line 4: `unverified`.
    pub unverified: u64,
    /// Line 5: `behind`.
    pub behind: u64,
    /// Line 6: `restart_pending`.
    pub restart_pending: u64,
    /// Line 7: `waiting`.
    pub waiting: u64,
    /// Line 8: `current`.
    pub current: u64,
}

impl PatchStateCounts {
    /// Increments the count for `state` and `total_devices`.
    pub const fn push(&mut self, state: PatchDeviceState) {
        self.total_devices = self.total_devices.saturating_add(1);
        match state {
            PatchDeviceState::OutOfServicing => self.out_of_servicing = self.out_of_servicing.saturating_add(1),
            PatchDeviceState::NeverScanned => self.never_scanned = self.never_scanned.saturating_add(1),
            PatchDeviceState::Stale => self.stale = self.stale.saturating_add(1),
            PatchDeviceState::Unverified => self.unverified = self.unverified.saturating_add(1),
            PatchDeviceState::Behind => self.behind = self.behind.saturating_add(1),
            PatchDeviceState::RestartPending => self.restart_pending = self.restart_pending.saturating_add(1),
            PatchDeviceState::Waiting => self.waiting = self.waiting.saturating_add(1),
            PatchDeviceState::Current => self.current = self.current.saturating_add(1),
        }
    }

    /// Adds another rollup into `self`.
    pub const fn add_assign(&mut self, other: Self) {
        self.total_devices = self.total_devices.saturating_add(other.total_devices);
        self.out_of_servicing = self.out_of_servicing.saturating_add(other.out_of_servicing);
        self.never_scanned = self.never_scanned.saturating_add(other.never_scanned);
        self.stale = self.stale.saturating_add(other.stale);
        self.unverified = self.unverified.saturating_add(other.unverified);
        self.behind = self.behind.saturating_add(other.behind);
        self.restart_pending = self.restart_pending.saturating_add(other.restart_pending);
        self.waiting = self.waiting.saturating_add(other.waiting);
        self.current = self.current.saturating_add(other.current);
    }
}

/// Four-bucket Microsoft servicing/ESU device counts summing strictly to `total_devices` (`WU-101`, `WU-102`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchServicingCounts {
    /// Devices within standard/mainstream/extended lifecycle.
    pub serviced: u64,
    /// Windows 10 `22H2` devices with verified commercial ESU coverage for the current year.
    pub esu_covered: u64,
    /// Devices past the end of applicable Microsoft servicing.
    pub out_of_servicing: u64,
    /// Devices whose OS/edition/build could not be matched to a verified lifecycle row.
    pub unknown_servicing: u64,
}

impl PatchServicingCounts {
    /// Increments the count for `status`.
    pub const fn push(&mut self, status: PatchServicingStatus) {
        match status {
            PatchServicingStatus::Serviced => self.serviced = self.serviced.saturating_add(1),
            PatchServicingStatus::EsuCovered => self.esu_covered = self.esu_covered.saturating_add(1),
            PatchServicingStatus::OutOfServicing => self.out_of_servicing = self.out_of_servicing.saturating_add(1),
            PatchServicingStatus::UnknownServicing => {
                self.unknown_servicing = self.unknown_servicing.saturating_add(1);
            }
        }
    }

    /// Adds another servicing summary into `self`.
    pub const fn add_assign(&mut self, other: Self) {
        self.serviced = self.serviced.saturating_add(other.serviced);
        self.esu_covered = self.esu_covered.saturating_add(other.esu_covered);
        self.out_of_servicing = self.out_of_servicing.saturating_add(other.out_of_servicing);
        self.unknown_servicing = self.unknown_servicing.saturating_add(other.unknown_servicing);
    }
}

/// Rolling 12-month `WU-106` / `WU-107` patch latency counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchLatencyCounts {
    /// Updates verified at or before target deadline.
    pub met: u64,
    /// Updates verified late, still missing past target, or closed past target.
    pub missed: u64,
    /// Updates still missing and inside target.
    pub not_due: u64,
    /// Updates kept outside verified targets (no date, no target, pre-enrollment, closed before target, etc.).
    pub outside: u64,
    /// Subset of `missed` updates covered by at least one exception or hold/decline (`WU-107`).
    pub missed_with_exception: u64,
    /// Exact compliance share in basis points (`0..=10_000` where `10_000 = 100.00%`), or `null` ("no data",
    /// never 100%) when `met + missed == 0` (`WU-106`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub share_basis_points: Option<u32>,
}

impl PatchLatencyCounts {
    /// Computes `share_basis_points` from `met` and `missed` (`None` when `met + missed == 0`).
    #[must_use]
    pub const fn compute_share(met: u64, missed: u64) -> Option<u32> {
        let denom = met.saturating_add(missed);
        if denom == 0 {
            return None;
        }
        Some((((met as u128) * 10_000) / (denom as u128)) as u32)
    }

    /// Adds another latency summary into `self` and recomputes `share_basis_points`.
    pub const fn add_assign(&mut self, other: Self) {
        self.met = self.met.saturating_add(other.met);
        self.missed = self.missed.saturating_add(other.missed);
        self.not_due = self.not_due.saturating_add(other.not_due);
        self.outside = self.outside.saturating_add(other.outside);
        self.missed_with_exception = self.missed_with_exception.saturating_add(other.missed_with_exception);
        self.share_basis_points = Self::compute_share(self.met, self.missed);
    }
}

/// Rolling 12-month patch latency breakdown across all five MSRC severity buckets plus overall total (`WU-106`, `Q-125`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchLatencyBySeverity {
    /// Exact sum of the five severity buckets below.
    pub overall: PatchLatencyCounts,
    /// Updates with `severity == critical`.
    pub critical: PatchLatencyCounts,
    /// Updates with `severity == important`.
    pub important: PatchLatencyCounts,
    /// Updates with `severity == moderate`.
    pub moderate: PatchLatencyCounts,
    /// Updates with `severity == low`.
    pub low: PatchLatencyCounts,
    /// Updates with `severity == None` (including unrated `security_updates`/`critical_updates` judged against
    /// `critical_days` per `Q-125`).
    pub not_rated: PatchLatencyCounts,
}

impl PatchLatencyBySeverity {
    /// Adds another breakdown into `self`.
    pub const fn add_assign(&mut self, other: Self) {
        self.overall.add_assign(other.overall);
        self.critical.add_assign(other.critical);
        self.important.add_assign(other.important);
        self.moderate.add_assign(other.moderate);
        self.low.add_assign(other.low);
        self.not_rated.add_assign(other.not_rated);
    }
}

/// Per-tenant patch compliance rollup row (`MT-294`, `WU-109`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchTenantRollup {
    /// Tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Tenant display name.
    pub tenant_name: String,
    /// Tenant's `policy_revision` on the evaluated snapshot (`WU-109`).
    pub policy_revision: u64,
    /// Eight-state `WU-104` device counts.
    pub counts: PatchStateCounts,
    /// Four-bucket servicing/ESU device counts.
    pub servicing: PatchServicingCounts,
    /// Rolling 12-month overall latency summary.
    pub latency: PatchLatencyCounts,
}

/// Per-site patch compliance rollup row (`MT-294`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchSiteRollup {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Site display name.
    pub site_name: String,
    /// Eight-state `WU-104` device counts.
    pub counts: PatchStateCounts,
    /// Four-bucket servicing/ESU device counts.
    pub servicing: PatchServicingCounts,
    /// Rolling 12-month overall latency summary.
    pub latency: PatchLatencyCounts,
}

/// Per-ring patch compliance rollup row (`MT-294`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchRingRollup {
    /// Update ring (`canary`, `standard`, or `critical`).
    pub ring: DeviceRing,
    /// Eight-state `WU-104` device counts.
    pub counts: PatchStateCounts,
    /// Four-bucket servicing/ESU device counts.
    pub servicing: PatchServicingCounts,
    /// Rolling 12-month overall latency summary.
    pub latency: PatchLatencyCounts,
}

/// Response body of `GET /api/v1/patch-compliance/summary` and
/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/summary` (`MT-294`, `WU-101`–`WU-107`, `WU-109`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchComplianceSummaryResponse {
    /// Server evaluation timestamp in Unix milliseconds.
    pub evaluated_at_ms: u64,
    /// Embedded Microsoft lifecycle table version (`WU-101`).
    pub lifecycle_table_version: String,
    /// Platform global policy version on the evaluated snapshot (`WU-109`).
    pub global_policy_version: u64,
    /// Tenant's `policy_revision` on tenant-scoped summary (`null` on fleet summary where each tenant row carries it).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub policy_revision: Option<u64>,
    /// Exact 8-state `WU-104` totals across all scoped devices.
    pub totals: PatchStateCounts,
    /// Exact 4-bucket servicing/ESU totals across all scoped devices.
    pub servicing: PatchServicingCounts,
    /// Exact 12-month rolling latency summary by severity across all scoped devices.
    pub latency: PatchLatencyBySeverity,
    /// Per-tenant rollups ordered by `(tenant_name, tenant_id)`.
    pub tenants: Vec<PatchTenantRollup>,
    /// Per-site rollups ordered by `(tenant_name, tenant_id, site_name, site_id)` (capped at 2,000).
    pub sites: Vec<PatchSiteRollup>,
    /// `true` when more than 2,000 sites matched (`totals`, `servicing`, `latency`, and `rings` remain exact).
    pub sites_truncated: bool,
    /// Per-ring rollups in fixed order: `canary`, `standard`, `critical`.
    pub rings: Vec<PatchRingRollup>,
}

/// Microsoft servicing and commercial ESU evaluation for one device (`WU-101`, `WU-102`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchServicingInfo {
    /// Four-bucket servicing status.
    pub status: PatchServicingStatus,
    /// Matched Windows product family (`windows_10`, `windows_11`, `windows_server`), if matched.
    pub product: Option<String>,
    /// Matched edition group (`home`, `pro`, `enterprise`, `education`, `ltsc`, `iot_ltsc`, `server`), if matched.
    pub edition_group: Option<String>,
    /// Matched Windows release version label (e.g. `22H2`, `2021`, `24H2`), if matched.
    pub version: Option<String>,
    /// Reported OS build string, if available.
    pub build: Option<String>,
    /// Inclusive last calendar day of standard Microsoft updates in Pacific Time (`YYYY-MM-DD`), if matched.
    pub servicing_end_date: Option<String>,
    /// Exclusive Unix-ms timestamp when current coverage (standard or ESU) ends, if matched.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub coverage_ends_exclusive_ms: Option<u64>,
    /// Active commercial ESU year (`1..=3`) when `status == esu_covered`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub esu_year: Option<u8>,
    /// Current commercial ESU program year (`1..=3`) when Win10 `22H2` is eligible and out of servicing.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub esu_current_program_year: Option<u8>,
    /// ESU licence status observed in `readiness.esu` (`IN-11`), if inventory exists.
    pub esu_observed_status: Option<EsuStatus>,
    /// ESU licence year observed in `readiness.esu` (`IN-11`), if present.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub esu_observed_year: Option<u8>,
    /// `true` during the Win10 `22H2` ESU window (`2025-10-15`..=`2028-10-10` PT) when a Win10 `22H2` device
    /// is `out_of_servicing`: reminds operators that `IN-11` detects commercial ESU licences only (`WU-102`).
    pub consumer_esu_caveat: bool,
    /// Reason why servicing is unknown when `status == unknown_servicing`.
    pub unknown_reason: Option<PatchUnknownServicingReason>,
}

/// One device's patch compliance summary row (`MT-293`, `MT-294`, `MT-296`, `WU-21`, `WU-70`, `WU-104`, `WU-111`, `WU-180`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchComplianceDeviceRow {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Current site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Current site display name.
    pub site_name: String,
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Untrusted endpoint hostname, if known.
    pub hostname: Option<String>,
    /// Effective update ring.
    pub ring: DeviceRing,
    /// Whether the device channel is connected right now.
    pub connected: bool,
    /// Last seen timestamp in Unix ms.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_seen_ms: Option<u64>,
    /// Device enrollment timestamp in Unix ms.
    pub enrolled_ms: u64,
    /// Device revocation timestamp in Unix ms, if revoked.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub revoked_ms: Option<u64>,
    /// Confirmed agent removal timestamp in Unix ms, if removed.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub agent_removed_ms: Option<u64>,
    /// Exact single `WU-104` compliance state.
    pub state: PatchDeviceState,
    /// Microsoft servicing and commercial ESU status (`WU-101`, `WU-102`).
    pub servicing: PatchServicingInfo,
    /// `true` when the device's stored `device_patch_reports` row failed to parse (`MT-293` item 4).
    pub unreadable_report: bool,
    /// Observation timestamp of the last complete scan (`snapshot.last_complete`, `WU-22`, `WU-111`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_complete_scan_observed_ms: Option<u64>,
    /// Clock source of `last_complete_scan_observed_ms`.
    pub last_complete_scan_time_source: Option<InventoryTimeSource>,
    /// Server receipt time of the latest snapshot when it is complete (`snapshot.incomplete.is_empty()`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_complete_scan_received_ms: Option<u64>,
    /// Observation time of the latest snapshot (complete or incomplete).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_snapshot_observed_ms: Option<u64>,
    /// First server receipt time of the latest snapshot (`WU-25`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_snapshot_received_ms: Option<u64>,
    /// Whether the latest snapshot is current under `WU-25`.
    pub snapshot_current: bool,
    /// Reasons why the latest snapshot is incomplete (empty when complete).
    pub snapshot_incomplete: Vec<IncompleteReason>,
    /// Latest scan attempt and its outcome/error (`WU-21`).
    pub latest_attempt: Option<DeviceScanAttempt>,
    /// Update scan source (`snapshot.source.kind`, or `report.source.kind` if no snapshot).
    pub source: Option<SourceKind>,
    /// Update manager detected on the machine (`WU-14`).
    pub manager: Option<UpdateManager>,
    /// Patch control state (`observe`, `enforce`, `held`).
    pub control: Option<PatchControlState>,
    /// Why control is held when `control == held`.
    pub control_held_reason: Option<HeldReason>,
    /// Effective restart policy from compiled `windows_update` policy, if compiled.
    pub restart_policy: Option<PatchRestartPolicy>,
    /// Next eligible maintenance window (`WU-70`).
    pub next_window: Option<DeviceUpdateWindow>,
    /// Latest missed maintenance window while an update was eligible (`WU-70`).
    pub missed_window: Option<DeviceUpdateWindow>,
    /// Last restart initiated by OwnRMM (`WU-180`).
    pub last_restart: Option<LastRestartInfo>,
    /// Count of distinct in-scope `UpdateID`s currently missing (`WU-112`).
    pub missing_count: u64,
    /// Count of missing in-scope `UpdateID`s with release evidence past their target (`WU-104` line 5).
    pub missing_past_target_count: u64,
    /// Whether the device has a pending reboot (by patch report, open `restart_pending` outcome, or heartbeat).
    pub restart_pending: bool,
    /// Latest `WU-75` restart state from `patch.report`.
    pub restart_state: Option<RestartState>,
    /// Latest restart problem from `patch.report`, if any.
    pub restart_problem: Option<RestartProblem>,
    /// Rolling 12-month patch latency summary for this device (`WU-106`, `WU-107`).
    pub latency: PatchLatencyCounts,
}

/// Paginated device drilldown response (`GET /api/v1/patch-compliance/devices` and
/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/devices`, `MT-294`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchComplianceDevicesResponse {
    /// Server evaluation timestamp in Unix ms.
    pub evaluated_at_ms: u64,
    /// Embedded Microsoft lifecycle table version (`WU-101`).
    pub lifecycle_table_version: String,
    /// Exact total number of matching devices across all pages (before `after`/`limit` pagination).
    pub total_matching: u64,
    /// Matching devices on this page, ordered by `device_id ASC`.
    pub devices: Vec<PatchComplianceDeviceRow>,
    /// Keyset cursor (`device_id`) for the next page, or `null` on the final page.
    pub next_cursor: Option<String>,
}

/// One device in the fleet-wide or tenant-scoped pending-reboots view (`WU-75`, `WU-110`, `WU-157`, `MT-295`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PendingRebootDeviceRow {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Current site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Current site display name.
    pub site_name: String,
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Untrusted endpoint hostname, if known.
    pub hostname: Option<String>,
    /// Effective update ring.
    pub ring: DeviceRing,
    /// Whether the device channel is connected right now.
    pub connected: bool,
    /// Last seen timestamp in Unix ms.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_seen_ms: Option<u64>,
    /// Whether heartbeat (`AL-15` `pending_reboot` monitor) currently indicates a pending reboot.
    pub reported_by_heartbeat: bool,
    /// Whether the patch report or an open `restart_pending` outcome indicates a pending reboot.
    pub reported_by_patch_report: bool,
    /// Clock-normalized earliest timestamp since the reboot has been pending (Unix ms), if known.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub since_ms: Option<u64>,
    /// Whether OwnRMM, an operator request, or something else caused the pending reboot.
    pub cause: PendingRebootCause,
    /// Sorted deduplicated pending-reboot reasons from OS inventory / monitor detail, when available.
    pub reasons: Vec<PendingRebootReason>,
    /// Effective restart policy from compiled `windows_update` policy, if compiled.
    pub restart_policy: Option<PatchRestartPolicy>,
    /// `WU-75` restart state (`pending` when reported by heartbeat or outcome alone).
    pub wu75_state: RestartState,
    /// Active restart problem (`restart_not_observed` sorts first per `WU-110` / `WU-157`).
    pub problem: Option<RestartProblem>,
    /// Notice or snooze deadline in Unix ms, when `noticing` or `snoozed`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub until_ms: Option<u64>,
    /// Number of snoozes used against the current restart need (`WU-80`).
    pub snoozes_used: u32,
    /// Signed-in session count when reported (`PR-303`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub signed_in: Option<u32>,
    /// Locked/disconnected session count when reported (`PR-303`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub away: Option<u32>,
}

/// Paginated pending-reboots response (`GET /api/v1/patch-compliance/pending-reboots` and
/// `GET /api/v1/tenants/{tenant_id}/patch-compliance/pending-reboots`, `MT-295`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PendingRebootsResponse {
    /// Server evaluation timestamp in Unix ms.
    pub evaluated_at_ms: u64,
    /// Exact total number of matching pending-reboot devices before `after`/`limit` pagination.
    pub total_matching: u64,
    /// Exact count of matching devices with `problem == restart_not_observed` (`WU-157`).
    pub restart_not_observed_count: u64,
    /// Matching devices on this page, ordered `restart_not_observed` first, other problems next, oldest `since_ms` first.
    pub devices: Vec<PendingRebootDeviceRow>,
    /// Composite keyset cursor (`<priority>.<since_ms_or_none>.<device_id>`) for the next page, or `null`.
    pub next_cursor: Option<String>,
}

/// One exception or active/historical hold/decline explaining why an update was late or absent (`WU-107`, `MT-293`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchExceptionRef {
    /// Identifier of the exception or decision row.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Whether this came from `update_exceptions`, a `hold`, or a `decline`.
    pub source: PatchExceptionSource,
    /// Canonical `kb:<number>` or `update:<UpdateID>` key.
    pub key: String,
    /// Cascade level (`global`, `tenant`, `site`, `ring`, `tag`, `device`).
    pub level: PolicyLevel,
    /// Target identifier or ring name (`null` for `global` or `tenant`).
    pub target_id: Option<String>,
    /// Operator's recorded reason.
    pub reason: String,
    /// Actor operator identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub actor_id: Id,
    /// Actor display name (never email or status, `MT-87`), if available.
    pub actor_display_name: Option<String>,
    /// Timestamp when the exception or decision was recorded (Unix ms).
    pub recorded_ms: u64,
    /// `true` for explicit exceptions and active decisions; `false` for withdrawn/replaced historical holds/declines.
    pub active: bool,
    /// When a historical hold/decline ended (Unix ms), or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub ended_ms: Option<u64>,
    /// `true` when this exception closed no-longer-offered missing update rows (`WU-112` item 3).
    pub closes_missing: bool,
}

/// One stored per-revision evidence row nested under a grouped `UpdateID` (`WU-100`, `MT-289`, `MT-296`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchEvidenceRevisionInfo {
    /// WUA revision number (`>= 0`).
    pub revision: u32,
    /// Lifecycle state of this revision.
    pub state: PatchEvidenceLifecycleState,
    /// Whether this revision is offered in the latest snapshot.
    pub currently_offered: bool,
    /// Best release evidence kind stored on this revision.
    pub release_evidence_kind: Option<PatchStoredEvidenceKind>,
    /// Best release evidence timestamp stored on this revision (Unix ms).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub release_evidence_ms: Option<u64>,
    /// First server receipt time when this revision was offered.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub first_offered_at_ms: Option<u64>,
    /// Latest server receipt time when this revision was offered.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_offered_at_ms: Option<u64>,
    /// Observation time of the scan that verified this revision (or its superseding successor).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub verified_at_ms: Option<u64>,
    /// Clock source of `verified_at_ms`.
    pub verified_time_source: Option<InventoryTimeSource>,
    /// Server receipt time of the verifying report.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub verified_received_at_ms: Option<u64>,
    /// Operation that verified it (`install` or `observed`).
    pub verified_by_operation: Option<OutcomeOperation>,
    /// Policy SHA-256 that authorized an `install` verification (`PR-213`).
    pub verified_policy_sha256: Option<String>,
    /// Server timestamp when this revision closed.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub closed_at_ms: Option<u64>,
    /// Superseding update ID when closed via `WU-112` item 1.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub closed_by_update_id: Option<Id>,
    /// Superseding update revision when closed via `WU-112` item 1.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub closed_by_revision: Option<u32>,
    /// Closing exception ID when closed via `WU-112` item 3.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub closed_exception_id: Option<Id>,
    /// Last server timestamp when a previously closed revision reopened.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub reopened_at_ms: Option<u64>,
}

/// One grouped `UpdateID` entry in a device's rolling-year patch history (`WU-100`, `WU-105`, `WU-107`, `WU-111`, `MT-296`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DevicePatchHistoryEntry {
    /// Update identifier (`UpdateID`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub update_id: Id,
    /// All stored revisions of this `UpdateID` on this device, ordered `revision ASC`.
    pub revisions: Vec<PatchEvidenceRevisionInfo>,
    /// Sorted deduplicated KB numbers across all revisions.
    pub kb_numbers: Vec<u32>,
    /// Whether any revision had truncated KB numbers (`> 16`).
    pub kb_truncated: bool,
    /// Untrusted endpoint update title (plain text only).
    pub title: String,
    /// Update classification (`WU-8`).
    pub classification: Classification,
    /// Optional MSRC severity rating (unrated security/critical updates stay `null` here per `WU-9` / `Q-125`).
    pub severity: Option<PatchSeverity>,
    /// Whether optional.
    pub optional: bool,
    /// Whether beta.
    pub beta: bool,
    /// Whether in scope for compliance (`WU-103`).
    pub in_scope: bool,
    /// Effective collapsed lifecycle state (`WU-112`, `MT-293` item 5).
    pub state: PatchEvidenceLifecycleState,
    /// Whether any revision is currently offered in the latest snapshot.
    pub currently_offered: bool,
    /// Best release evidence kind across all revisions (`WU-105`).
    pub release_evidence_kind: Option<PatchStoredEvidenceKind>,
    /// Best release evidence timestamp across all revisions (Unix ms).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub release_evidence_ms: Option<u64>,
    /// Earliest server receipt time offered across revisions.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub first_offered_at_ms: Option<u64>,
    /// Latest server receipt time offered across revisions.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub last_offered_at_ms: Option<u64>,
    /// Effective verified timestamp used for latency (`verified_at`, or `verified_received_at` if `device_wall_clock`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub verified_at_ms: Option<u64>,
    /// Clock source of the underlying verification timestamp.
    pub verified_time_source: Option<InventoryTimeSource>,
    /// Server receipt time of the verifying report.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub verified_received_at_ms: Option<u64>,
    /// Operation that verified it (`install` or `observed`).
    pub verified_by_operation: Option<OutcomeOperation>,
    /// Policy SHA-256 that authorized an `install` verification (`PR-213`).
    pub verified_policy_sha256: Option<String>,
    /// Server timestamp when this update closed.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub closed_at_ms: Option<u64>,
    /// Superseding update ID when closed via `WU-112` item 1.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub closed_by_update_id: Option<Id>,
    /// Superseding update revision when closed via `WU-112` item 1.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub closed_by_revision: Option<u32>,
    /// Closing exception ID when closed via `WU-112` item 3.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub closed_exception_id: Option<Id>,
    /// Rolling 12-month latency classification (`WU-105`, `WU-106`).
    pub latency_bucket: PatchLatencyBucket,
    /// Why `latency_bucket == outside`, if applicable.
    pub outside_reason: Option<PatchLatencyOutsideReason>,
    /// Effective tenant target in days for this update (`Q-125`), if configured.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub target_days: Option<u16>,
    /// Target deadline in Unix ms (`release_ms + target_days * 86_400_000`), if applicable.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub due_ms: Option<u64>,
    /// Elapsed days from release to verified install rounded up (`WU-105`), when verified.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub latency_days: Option<u32>,
    /// Latest agent decision reported for this update (`WU-63`).
    pub last_decision: Option<PatchDecision>,
    /// Policy/decision provenance (`WU-64`, populated for `currently_offered` updates when compiled policy matches).
    pub decision_cause: Option<UpdateCause>,
    /// Optional attention reason (`WU-42`).
    pub attention: Option<AttentionReason>,
    /// All matching exceptions and active/historical holds/declines (`WU-107`).
    pub exceptions: Vec<PatchExceptionRef>,
}

/// One stored outcome row in a device's recent patch attempts/outcomes (`MT-158`, `MT-296`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DevicePatchOutcomeInfo {
    /// Outcome identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub outcome_id: Id,
    /// Operation (`download`, `install`, or `observed`).
    pub operation: OutcomeOperation,
    /// Update identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub update_id: Id,
    /// Revision number.
    pub revision: u32,
    /// Outcome state.
    pub state: OutcomeState,
    /// When the operation started (endpoint moment).
    pub started_ms: u64,
    /// Clock source of `started_ms`.
    pub started_time_source: InventoryTimeSource,
    /// When the outcome last changed (endpoint moment).
    pub changed_ms: u64,
    /// Clock source of `changed_ms`.
    pub changed_time_source: InventoryTimeSource,
    /// Whether licence terms were accepted.
    pub licence_accepted: bool,
    /// Windows HRESULT error code, if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub hresult: Option<u32>,
    /// Policy SHA-256 that authorized this outcome (`PR-213`), if any.
    pub policy_sha256: Option<String>,
    /// First time the server received this outcome.
    pub first_received_at_ms: u64,
    /// Last time the server received this outcome.
    pub last_received_at_ms: u64,
}

/// Response body of `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/patch-history` (`MT-296`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DevicePatchHistoryResponse {
    /// Server evaluation timestamp in Unix ms.
    pub evaluated_at_ms: u64,
    /// Embedded Microsoft lifecycle table version (`WU-101`).
    pub lifecycle_table_version: String,
    /// Tenant's `policy_revision` on the evaluated snapshot (`WU-109`).
    pub policy_revision: u64,
    /// Platform global policy version on the evaluated snapshot (`WU-109`).
    pub global_policy_version: u64,
    /// Full `WU-111` device compliance/servicing/ESU summary (reconciling identically with `/devices`).
    pub device: PatchComplianceDeviceRow,
    /// Tenant latency targets in force (`WU-106`, `Q-125`).
    pub targets: PatchLatencyTargetsResponse,
    /// Rolling 12-month latency summary by severity for this device.
    pub latency_by_severity: PatchLatencyBySeverity,
    /// All stored rolling-year grouped `UpdateID` entries (missing first, then newest descending).
    pub updates: Vec<DevicePatchHistoryEntry>,
    /// All applicable tenant/site/device exceptions and active/relevant historical holds/declines for this device.
    pub exceptions: Vec<PatchExceptionRef>,
    /// Most recent patch outcomes (`<= 200`, newest `first_received_at` first).
    pub recent_outcomes: Vec<DevicePatchOutcomeInfo>,
    /// Total stored outcome count for this device.
    pub outcomes_total: u64,
    /// `true` when `outcomes_total > recent_outcomes.len()`.
    pub outcomes_truncated: bool,
}
