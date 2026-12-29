//! Pure Windows Update compliance, latency, and device-state evaluators
//! (`docs/spec/patching.md`, `WU-103` to `WU-107`, `WU-112`; `Q-125`).
//!
//! Zero I/O, zero system clock, integer arithmetic only. Shared by `P3.3a` storage tests, `P3.3b` dashboard
//! queries, and `P3.3c` frozen-scope exports so every view computes identical classifications and totals.

use ownrmm_proto::patch::{
    Classification, EvidenceKind, IncompleteReason, OutcomeState, PatchSeverity, RestartReport, SourceKind,
    UpdateManager, is_in_scope,
};

use crate::servicing::ServicingStatus;

/// Milliseconds in one exact 24-hour day (`WU-106`).
pub const PATCH_DAY_MS: u64 = 86_400_000;

/// Rolling compliance window in days (`WU-106`).
pub const PATCH_LATENCY_WINDOW_DAYS: u64 = 365;

/// Default latency target for `critical` (and unrated `security_updates`/`critical_updates`, `Q-125`).
pub const DEFAULT_CRITICAL_TARGET_DAYS: u16 = 14;

/// Default latency target for `important` updates (`WU-106`).
pub const DEFAULT_IMPORTANT_TARGET_DAYS: u16 = 30;

/// Fallback target in days used strictly by `WU-104` line 5 (`behind`) for untargeted missing updates.
pub const BEHIND_FALLBACK_TARGET_DAYS: u16 = 30;

/// Minimum allowed tenant latency target in days (`WU-106`).
pub const MIN_PATCH_TARGET_DAYS: u16 = 1;

/// Maximum allowed tenant latency target in days (`WU-106`).
pub const MAX_PATCH_TARGET_DAYS: u16 = 365;

/// Stored release evidence kind on `app.device_patch_evidence` (`WU-48`, `WU-100`, `WU-105`, `MT-289`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoredReleaseEvidenceKind {
    /// Time a managed WSUS server deployed the update (NOT a release date for `WU-105`/`WU-106`; used only
    /// in `WU-104` line 5 `behind`).
    ServerDeployed,
    /// Earliest `LastDeploymentChangeTime` from `windows_update` or `microsoft_update` (`WU-48`).
    Published,
    /// Authoritative Microsoft release date (`WU-105`).
    MicrosoftDated,
}

impl StoredReleaseEvidenceKind {
    /// Canonical database / wire string.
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

    /// Converts validated wire [`EvidenceKind`] into [`StoredReleaseEvidenceKind`].
    #[must_use]
    pub const fn from_wire(kind: EvidenceKind) -> Self {
        match kind {
            EvidenceKind::Published => Self::Published,
            EvidenceKind::ServerDeployed => Self::ServerDeployed,
        }
    }

    /// Precedence rank (`MicrosoftDated` > `Published` > `ServerDeployed`, `WU-105`, `MT-289`).
    #[must_use]
    pub const fn precedence(self) -> u8 {
        match self {
            Self::ServerDeployed => 1,
            Self::Published => 2,
            Self::MicrosoftDated => 3,
        }
    }

    /// Returns `true` if this evidence counts as an authoritative release date for `WU-105`/`WU-106`.
    #[must_use]
    pub const fn is_release_date(self) -> bool {
        matches!(self, Self::Published | Self::MicrosoftDated)
    }
}

/// One stored release evidence reading (`WU-100`, `WU-105`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredReleaseEvidence {
    /// What kind of timestamp this is.
    pub kind: StoredReleaseEvidenceKind,
    /// Unix timestamp in milliseconds.
    pub at_ms: u64,
}

/// Combines existing and incoming release evidence, keeping the higher precedence kind and the earliest
/// timestamp within equal precedence (`WU-100`, `WU-105`, `MT-289` item 1).
#[must_use]
pub const fn select_best_release_evidence(
    existing: Option<StoredReleaseEvidence>,
    incoming: Option<StoredReleaseEvidence>,
) -> Option<StoredReleaseEvidence> {
    match (existing, incoming) {
        (None, other) | (other, None) => other,
        (Some(a), Some(b)) => {
            let pa = a.kind.precedence();
            let pb = b.kind.precedence();
            if pa > pb {
                Some(a)
            } else if pb > pa {
                Some(b)
            } else if a.at_ms <= b.at_ms {
                Some(a)
            } else {
                Some(b)
            }
        }
    }
}

/// Returns the effective release timestamp for `WU-105`/`WU-106` (`None` for `ServerDeployed` or absent).
#[must_use]
pub const fn effective_release_ms(evidence: Option<StoredReleaseEvidence>) -> Option<u64> {
    match evidence {
        Some(ev) if ev.kind.is_release_date() => Some(ev.at_ms),
        _ => None,
    }
}

/// Tenant patch latency targets in days per severity (`WU-106`, `Q-125`, `MT-290`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchLatencyTargets {
    /// Target in days for `critical` updates (and unrated `security_updates`/`critical_updates`, `Q-125`).
    pub critical_days: Option<u16>,
    /// Target in days for `important` updates.
    pub important_days: Option<u16>,
    /// Target in days for `moderate` updates.
    pub moderate_days: Option<u16>,
    /// Target in days for `low` updates.
    pub low_days: Option<u16>,
    /// Target in days for other unrated updates.
    pub not_rated_days: Option<u16>,
}

impl Default for PatchLatencyTargets {
    fn default() -> Self {
        Self {
            critical_days: Some(DEFAULT_CRITICAL_TARGET_DAYS),
            important_days: Some(DEFAULT_IMPORTANT_TARGET_DAYS),
            moderate_days: None,
            low_days: None,
            not_rated_days: None,
        }
    }
}

impl PatchLatencyTargets {
    /// Returns `true` iff every set target lies in `1..=365` (`WU-106`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        const fn ok(v: Option<u16>) -> bool {
            match v {
                None => true,
                Some(d) => d >= MIN_PATCH_TARGET_DAYS && d <= MAX_PATCH_TARGET_DAYS,
            }
        }
        ok(self.critical_days)
            && ok(self.important_days)
            && ok(self.moderate_days)
            && ok(self.low_days)
            && ok(self.not_rated_days)
    }

    /// Returns the latency target in days for an update with `(classification, severity)` (`WU-106`, `Q-125`).
    ///
    /// Unrated updates whose classification is `security_updates` or `critical_updates` take `critical_days`
    /// while remaining labelled "not rated" (`WU-9`, `Q-125`).
    #[must_use]
    pub const fn target_days_for(self, classification: Classification, severity: Option<PatchSeverity>) -> Option<u16> {
        match severity {
            Some(PatchSeverity::Critical) => self.critical_days,
            Some(PatchSeverity::Important) => self.important_days,
            Some(PatchSeverity::Moderate) => self.moderate_days,
            Some(PatchSeverity::Low) => self.low_days,
            None => match classification {
                Classification::SecurityUpdates | Classification::CriticalUpdates => self.critical_days,
                _ => self.not_rated_days,
            },
        }
    }
}

/// Lifecycle state of one row in `app.device_patch_evidence` (`WU-112`, `MT-289`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatchEvidenceState {
    /// In-scope update currently missing on the device.
    Missing,
    /// Installed and verified by a scan (`install` or `observed`).
    Verified,
    /// Replaced by a newer verified revision or a superseding verified update (`WU-112` item 1).
    Superseded,
    /// Closed by a clean complete `windows_update`/`microsoft_update` scan with zero in-scope offers (`WU-112` item 2).
    NoLongerOffered,
    /// Closed by an operator exception (`WU-112` item 3).
    ClosedByOperator,
    /// Not in scope for compliance (`WU-103`).
    OutOfScope,
}

impl PatchEvidenceState {
    /// Canonical database / wire string.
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

/// Why an update falls into [`LatencyBucket::Outside`] (`WU-106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutsideReason {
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
    /// Closed as `superseded` without a known verifying successor install timestamp (e.g. standalone `superseded`
    /// outcome where no successor install scan timestamp was observed).
    SupersededWithoutVerifiedTime,
}

/// Classification of one update against the tenant's latency targets (`WU-105`, `WU-106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatencyBucket {
    /// Verified at or before `release_ms + target_days * 86_400_000`.
    Met {
        /// Elapsed milliseconds from release to verified install (`0` if verified before release clock).
        latency_ms: u64,
        /// Elapsed days rounded up (`WU-105`).
        latency_days: u32,
        /// Target deadline in Unix ms.
        due_ms: u64,
    },
    /// Verified after target, still missing after target, or closed (`no_longer_offered` / `closed_by_operator`)
    /// after target (`WU-106`, `WU-112`).
    Missed {
        /// Elapsed milliseconds if verified (or superseded by a verified install), `None` if still missing or closed without install.
        latency_ms: Option<u64>,
        /// Elapsed days rounded up if verified, `None` otherwise.
        latency_days: Option<u32>,
        /// Target deadline in Unix ms.
        due_ms: u64,
    },
    /// Still missing and inside its target (`report_now_ms <= due_ms`).
    NotDue {
        /// Target deadline in Unix ms.
        due_ms: u64,
    },
    /// Kept outside verified targets (`met / (met + missed)`) while remaining visible (`WU-106`).
    Outside(OutsideReason),
}

/// Inputs for classifying one update's latency against tenant targets (`WU-105`, `WU-106`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateLatencyInput {
    /// Update classification.
    pub classification: Classification,
    /// Optional MSRC severity.
    pub severity: Option<PatchSeverity>,
    /// Whether the update is optional.
    pub optional: bool,
    /// Whether the update is a beta.
    pub beta: bool,
    /// Current lifecycle state of the evidence row.
    pub state: PatchEvidenceState,
    /// Best release evidence across all revisions of this `UpdateID` on this device (`WU-105`).
    pub release_evidence: Option<StoredReleaseEvidence>,
    /// Observation time of the scan that verified this update (or its superseding successor, `WU-105`).
    pub verified_at_ms: Option<u64>,
    /// Server timestamp when the row closed (`no_longer_offered` / `closed_by_operator` / `superseded`).
    pub closed_at_ms: Option<u64>,
    /// When the device enrolled (`WU-106`).
    pub device_enrolled_at_ms: u64,
}

/// Converts an elapsed millisecond latency into days rounded up (`WU-105`).
///
/// `0 ms -> 0 days`, `1..=86_400_000 ms -> 1 day`, `86_400_001 ms -> 2 days`.
#[must_use]
pub const fn latency_days_rounded_up(latency_ms: u64) -> u32 {
    if latency_ms == 0 {
        return 0;
    }
    let days = latency_ms.saturating_add(PATCH_DAY_MS - 1) / PATCH_DAY_MS;
    if days > u32::MAX as u64 { u32::MAX } else { days as u32 }
}

/// Classifies one update for `WU-105` / `WU-106` latency reporting at `report_now_ms`.
///
/// Exceptions (`WU-107`) NEVER turn `Missed` into `Met` and NEVER exclude a missed update from `met / (met + missed)`.
#[must_use]
pub const fn classify_update_latency(
    input: &UpdateLatencyInput,
    targets: PatchLatencyTargets,
    report_now_ms: u64,
) -> LatencyBucket {
    if !is_in_scope(input.classification, input.severity, input.optional, input.beta)
        || matches!(input.state, PatchEvidenceState::OutOfScope)
    {
        return LatencyBucket::Outside(OutsideReason::OutOfScope);
    }

    let Some(release_ms) = effective_release_ms(input.release_evidence) else {
        return LatencyBucket::Outside(OutsideReason::NoReleaseDate);
    };

    let window_start_ms = report_now_ms.saturating_sub(PATCH_LATENCY_WINDOW_DAYS * PATCH_DAY_MS);
    if release_ms < window_start_ms || release_ms > report_now_ms {
        return LatencyBucket::Outside(OutsideReason::OutsideRollingWindow);
    }

    if release_ms < input.device_enrolled_at_ms {
        return LatencyBucket::Outside(OutsideReason::ReleasedBeforeEnrollment);
    }

    let Some(target_days) = targets.target_days_for(input.classification, input.severity) else {
        return LatencyBucket::Outside(OutsideReason::NoTarget);
    };

    let due_ms = release_ms.saturating_add((target_days as u64).saturating_mul(PATCH_DAY_MS));

    match input.state {
        PatchEvidenceState::Verified => {
            let Some(verified_ms) = input.verified_at_ms else {
                return LatencyBucket::Outside(OutsideReason::SupersededWithoutVerifiedTime);
            };
            let latency_ms = verified_ms.saturating_sub(release_ms);
            let latency_days = latency_days_rounded_up(latency_ms);
            if verified_ms <= due_ms {
                LatencyBucket::Met { latency_ms, latency_days, due_ms }
            } else {
                LatencyBucket::Missed { latency_ms: Some(latency_ms), latency_days: Some(latency_days), due_ms }
            }
        }
        PatchEvidenceState::Superseded => {
            if let Some(verified_ms) = input.verified_at_ms {
                let latency_ms = verified_ms.saturating_sub(release_ms);
                let latency_days = latency_days_rounded_up(latency_ms);
                if verified_ms <= due_ms {
                    LatencyBucket::Met { latency_ms, latency_days, due_ms }
                } else {
                    LatencyBucket::Missed { latency_ms: Some(latency_ms), latency_days: Some(latency_days), due_ms }
                }
            } else {
                LatencyBucket::Outside(OutsideReason::SupersededWithoutVerifiedTime)
            }
        }
        PatchEvidenceState::Missing => {
            if report_now_ms > due_ms {
                LatencyBucket::Missed { latency_ms: None, latency_days: None, due_ms }
            } else {
                LatencyBucket::NotDue { due_ms }
            }
        }
        PatchEvidenceState::NoLongerOffered | PatchEvidenceState::ClosedByOperator => {
            let closed_ms = match input.closed_at_ms {
                Some(ms) => ms,
                None => report_now_ms,
            };
            if closed_ms > due_ms {
                LatencyBucket::Missed { latency_ms: None, latency_days: None, due_ms }
            } else {
                LatencyBucket::Outside(OutsideReason::ClosedBeforeTarget)
            }
        }
        PatchEvidenceState::OutOfScope => LatencyBucket::Outside(OutsideReason::OutOfScope),
    }
}

/// Aggregated `WU-106` latency counts across a set of updates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LatencySummary {
    /// Updates verified at or before their target deadline.
    pub met: u64,
    /// Updates verified late, still missing past their target, or closed past their target.
    pub missed: u64,
    /// Updates still missing and inside their target.
    pub not_due: u64,
    /// Updates outside verified targets (no date, no target, pre-enrollment, closed before target, etc.).
    pub outside: u64,
    /// Count of `missed` updates that have at least one operator exception or hold/decline (`WU-107`).
    pub missed_with_exception: u64,
}

impl LatencySummary {
    /// Records one classified update into the summary (`WU-106`, `WU-107`).
    pub const fn push(&mut self, bucket: LatencyBucket, has_exception: bool) {
        match bucket {
            LatencyBucket::Met { .. } => self.met = self.met.saturating_add(1),
            LatencyBucket::Missed { .. } => {
                self.missed = self.missed.saturating_add(1);
                if has_exception {
                    self.missed_with_exception = self.missed_with_exception.saturating_add(1);
                }
            }
            LatencyBucket::NotDue { .. } => self.not_due = self.not_due.saturating_add(1),
            LatencyBucket::Outside(_) => self.outside = self.outside.saturating_add(1),
        }
    }

    /// Compliance share as exact basis points (`0..=10_000`, where `10_000` = 100.00%), or `None` when
    /// `met + missed == 0` ("no data", NEVER 100%, `WU-106`).
    #[must_use]
    pub const fn share_basis_points(&self) -> Option<u32> {
        let denom = self.met.saturating_add(self.missed);
        if denom == 0 {
            return None;
        }
        let bps = ((self.met as u128) * 10_000) / (denom as u128);
        Some(bps as u32)
    }
}

/// One of the 8 mutually exclusive device patch states (`WU-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DevicePatchState {
    /// Line 1: past end of applicable Microsoft servicing (or Win10 22H2 without active current-year ESU).
    OutOfServicing,
    /// Line 2: the server has no snapshot for this device.
    NeverScanned,
    /// Line 3: the snapshot is not current (`WU-25`).
    Stale,
    /// Line 4: incomplete snapshot, unknown servicing, unverified source/manager with nothing missing, open
    /// uncertain outcome, or missing update without release evidence or with unknown classification.
    Unverified,
    /// Line 5: at least one in-scope update is missing past its target (30-day fallback for untargeted;
    /// `server_deployed` allowed here alone).
    Behind,
    /// Line 6: an in-scope update waits for a restart, or the last report says a restart is needed.
    RestartPending,
    /// Line 7: an in-scope update is missing and still inside its target.
    Waiting,
    /// Line 8: none missing, serviced (or ESU-covered), complete fresh scan from Microsoft/Windows Update.
    Current,
}

impl DevicePatchState {
    /// Canonical snake_case name (`WU-104`).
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
}

/// Summary of one missing in-scope update for [`classify_patch_device_state`] (`WU-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingUpdateFact {
    /// Update classification (`Classification::Unknown` triggers `Unverified` in line 4).
    pub classification: Classification,
    /// Optional MSRC severity.
    pub severity: Option<PatchSeverity>,
    /// Release evidence (`None` triggers `Unverified` in line 4; `ServerDeployed` allowed in line 5 alone).
    pub release_evidence: Option<StoredReleaseEvidence>,
}

/// Inputs to [`classify_patch_device_state`] (`WU-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePatchStateInput<'a> {
    /// Servicing classification from [`crate::servicing::evaluate_servicing`].
    pub servicing: ServicingStatus,
    /// Whether the server has any snapshot for this device.
    pub has_snapshot: bool,
    /// Whether the latest snapshot is current (`crate::updates::is_snapshot_current`, `WU-25`).
    pub snapshot_current: bool,
    /// Snapshot incomplete reasons (`WU-22`).
    pub snapshot_incomplete: &'a [IncompleteReason],
    /// Source kind of the latest snapshot (`WU-13`).
    pub snapshot_source: SourceKind,
    /// Reported update manager (`WU-14`).
    pub manager: UpdateManager,
    /// Reported restart state (`WU-75`).
    pub restart: RestartReport,
    /// Open/uncertain outcome states for in-scope updates on this device (`WU-104` lines 4 & 6).
    pub open_in_scope_outcomes: &'a [OutcomeState],
    /// All currently missing in-scope updates (`WU-112`).
    pub missing_in_scope: &'a [MissingUpdateFact],
    /// Tenant latency targets (`WU-106`).
    pub targets: PatchLatencyTargets,
    /// Evaluation timestamp in Unix ms.
    pub now_ms: u64,
}

/// Computes the exact single [`DevicePatchState`] for one device (`WU-104`, lines 1 to 8).
#[must_use]
pub fn classify_patch_device_state(input: &DevicePatchStateInput<'_>) -> DevicePatchState {
    // Line 1: out of servicing.
    if matches!(input.servicing, ServicingStatus::OutOfServicing(_)) {
        return DevicePatchState::OutOfServicing;
    }

    // Line 2: never scanned.
    if !input.has_snapshot {
        return DevicePatchState::NeverScanned;
    }

    // Line 3: stale snapshot (`WU-25`).
    if !input.snapshot_current {
        return DevicePatchState::Stale;
    }

    // Line 4: unverified.
    let restart_needed = matches!(input.restart, RestartReport::Needed(_));
    let restart_unknown = matches!(input.restart, RestartReport::Unknown);
    let only_restart_incomplete = !input.snapshot_incomplete.is_empty()
        && input.snapshot_incomplete.iter().all(|r| *r == IncompleteReason::Restart);
    let snapshot_effectively_incomplete =
        !input.snapshot_incomplete.is_empty() && !(only_restart_incomplete && restart_needed);

    let servicing_unknown = matches!(input.servicing, ServicingStatus::UnknownServicing(_));
    let nothing_missing = input.missing_in_scope.is_empty();
    let unverified_source_or_manager =
        matches!(input.snapshot_source, SourceKind::Wsus | SourceKind::Other | SourceKind::Unknown)
            || matches!(input.manager, UpdateManager::Elsewhere | UpdateManager::Unknown);
    let has_uncertain_outcome = input
        .open_in_scope_outcomes
        .iter()
        .any(|s| matches!(s, OutcomeState::Unknown | OutcomeState::InstalledUnverified | OutcomeState::Unresolved));
    let has_unverified_missing = input
        .missing_in_scope
        .iter()
        .any(|m| m.release_evidence.is_none() || m.classification == Classification::Unknown);

    if snapshot_effectively_incomplete
        || restart_unknown
        || servicing_unknown
        || (nothing_missing && unverified_source_or_manager)
        || has_uncertain_outcome
        || has_unverified_missing
    {
        return DevicePatchState::Unverified;
    }

    // Line 5: behind (missing past target; 30-day fallback for untargeted; `server_deployed` allowed here alone).
    let is_behind = input.missing_in_scope.iter().any(|m| {
        let Some(ev) = m.release_evidence else {
            return false;
        };
        let target_days =
            input.targets.target_days_for(m.classification, m.severity).unwrap_or(BEHIND_FALLBACK_TARGET_DAYS);
        let due_ms = ev.at_ms.saturating_add((target_days as u64).saturating_mul(PATCH_DAY_MS));
        input.now_ms > due_ms
    });
    if is_behind {
        return DevicePatchState::Behind;
    }

    // Line 6: restart pending.
    let outcome_restart_pending = input.open_in_scope_outcomes.contains(&OutcomeState::RestartPending);
    if outcome_restart_pending || restart_needed {
        return DevicePatchState::RestartPending;
    }

    // Line 7: waiting (missing and inside target).
    if !nothing_missing {
        return DevicePatchState::Waiting;
    }

    // Line 8: current.
    DevicePatchState::Current
}
