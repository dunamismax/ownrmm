//! Scanning for Windows updates and reporting what a scan found (`docs/spec/patching.md`, sections 2 to 5 and 14;
//! `docs/spec/protocol.md`, `PR-191` to `PR-193`; `P3.1b`).
//!
//! What is in this file only looks. Downloading and installing is `work`, which does nothing without a permission
//! that a shipped agent cannot have (`WU-4`). Nothing hides or restarts anything, and nothing writes an update source
//! or a policy (`WU-12`).
//!
//! The operating system's side is a [`PatchBackend`], which works on a thread of its own and hands over raw
//! values. This module decides what they mean, so all of it is tested without Windows. A value that could not be
//! read never makes a machine look better than it is (`WU-37`).

mod hold;
pub(crate) mod journal;
mod plan;
mod request;
mod restart_side;
mod work;

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fmt;

use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::{
    AttentionReason, AutomaticUpdates, BlockedReason, Classification, Completion, EvidenceKind, HeldReason,
    IncompleteReason, MAX_PATCH_OUTCOMES, MAX_PATCH_UPDATES, MAX_SUPERSEDES, Moment, OfferedUpdate, OperationKind,
    OperationResultCode, OutcomeOperation, PatchAckStatus, PatchControl, PatchDecision, PatchOutcome,
    PatchRejectReason, PatchReport, PatchReportAck, PatchRestart, PatchSeverity, PatchSnapshot, PatchSource,
    ReleaseEvidence, RestartCause, RestartReport, RestartState, ScanAttempt, ScanResult, ScanTrigger, SearchFinding,
    SearchQuality, SourceKind, UpdateIdentity, UpdateManager, WARNING_RESTART_REQUIRED, Worker, WorkerAction,
    WorkerState, clean_title, collect_kbs, is_in_scope, telling_warning,
};

use crate::agent::ChannelSession;
use crate::clock::ServerTimeEstimator;
use crate::defender::{days_from_civil, days_in_month};
use crate::os::{AgentDriver, LogEvent, Storage, StorageError};
use crate::store::{StoreError, can_read, open_record, seal_record, write_atomic};
use crate::transport::TransportError;

use hold::{HoldFacts, SaidOf, UpdatingHold};
use journal::{Journal, MAX_UNREADABLE_ONLY_SCANS, Watched};
use work::{INHERITED_LOOK_MS, INHERITED_SCAN_MS, Rest, RunningWork};

pub use hold::{
    GroupPolicyValue, HOLD_LIMIT_MS, HeldValue, HoldEnd, HoldFault, HoldOrder, HoldRecord, HoldStore, HoldWish,
    RawHold, RawNet, Wrote, carry_out, remove_for_good,
};
pub use journal::{LastAsked, RestartNotes};
pub use journal::{MAX_INSTALL_TRIES, MAX_JOURNAL_ENTRIES, PATCH_JOURNAL_PATH};
pub use plan::PolicyInput;
pub use request::{InstallRequest, RequestInput};
pub use restart_side::{Hold, RestartJudgement, RestartNeed, RestartView};
pub use work::{
    OpenSlot, PatchInputs, PatchPermission, RawFault, RawItem, RawMachine, RawOperation, RawReady, RawWork, WorkOrder,
    WorkRequest, chosen_entry, lives_on_battery,
};

/// Whether this build acts on Windows Update policies, installs updates, holds Windows' own updating,
/// and restarts the machine by policy or by operator request (`WU-4`, `WU-147`, `WU-170`, `WU-179`).
///
/// Off in default builds until `P3.2d5`'s final commit enables the `windows-updates` feature by default.
/// Enabled in `ownrmm-agent-core` unit tests so the engines are tested directly; `ownrmm-agent` compiles
/// `ownrmm-agent-core` without `cfg(test)`, so the binary and its tests observe the Cargo feature directly.
pub const WINDOWS_UPDATES: bool = cfg!(any(test, feature = "windows-updates"));

/// The record of the report and the evidence (`WU-116`). The journal is another one.
pub const PATCH_STATE_PATH: &str = "patch_state.cache";

/// Most updates the backend reads from one search (`WU-22`).
pub const MAX_SEARCH_UPDATES: usize = 1_024;

const KIND_PATCH_STATE: &str = "patch_state.v1";
const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;
/// Most updates whose first release time is remembered.
const MAX_SEEN: usize = 2_048;
const MAX_INT_U64: u64 = MAX_INT.unsigned_abs();
const HOUR_MS: u64 = 3_600_000;
const MINUTE_MS: u64 = 60_000;
/// How long after its start the agent, awake, takes no search for the last word on what an update did at the last boot
/// (`WU-34`). Windows works on it after its services have started, and may restart once more to take it back.
const SETTLE_MS: u64 = HOUR_MS / 2;
/// A gap between two ticks after which the machine must have slept (`WU-18`).
const SLEEP_GAP_MS: u64 = 120_000;
/// How soon to look again for the end of what the worker does.
const POLL_WAKE_MS: u64 = 500;
/// How often a PC that is nobody's is looked at while there is something to give back.
const LOOK_WHILE_NOBODYS_MS: u64 = HOUR_MS / 4;
/// Longest time a look may take. It is a handful of local reads.
const LOOK_LIMIT_MS: u64 = HOUR_MS / 6;
/// How soon to look again for something to do while a policy allows it.
const ALLOWED_WAKE_MS: u64 = 5_000;
/// 2015-07-29, the day Windows 10 was released: no evidence can be older (`WU-48`).
const OLDEST_EVIDENCE_MS: u64 = 1_438_128_000_000;
/// How far ahead of the server's time evidence may be (`WU-48`).
const EVIDENCE_AHEAD_MS: u64 = 300_000;
/// `REGDB_E_CLASSNOTREG` and `ERROR_SERVICE_DISABLED`: there is nothing here that could scan (`WU-98`).
const UNAVAILABLE: [u32; 2] = [0x8004_0154, 0x8007_0422];
/// `daOptionalInstallation` (`WU-10`).
const DEPLOYMENT_OPTIONAL: i32 = 4;

/// How often the agent scans, looks and sends (`WU-18`, `WU-98`, `WU-116`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchTiming {
    /// Between two scans, before the random part of ±10%.
    pub scan_interval_ms: u64,
    /// The longest random wait before the first scan, and after a sleep.
    pub start_spread_ms: u64,
    /// Between two looks at the manager, the source and the need for a restart.
    pub look_interval_ms: u64,
    /// Between two new reports.
    pub report_interval_ms: u64,
    /// How long to wait for an answer before a report is sent again.
    pub ack_timeout_ms: u64,
}

impl Default for PatchTiming {
    fn default() -> Self {
        Self {
            scan_interval_ms: 22 * HOUR_MS,
            start_spread_ms: HOUR_MS / 2,
            look_interval_ms: HOUR_MS / 4,
            report_interval_ms: 60_000,
            ack_timeout_ms: 30_000,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// What the operating system hands over
// ---------------------------------------------------------------------------------------------------------

/// One registered update service (`WU-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUpdateService {
    /// `ServiceID`.
    pub service_id: String,
    /// `IsManaged`.
    pub managed: bool,
    /// `IsDefaultAUService`.
    pub default_au: bool,
}

/// One value under the policy keys of Windows Update (`WU-14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPolicyValue {
    /// `REG_DWORD`.
    Number(u32),
    /// `REG_SZ`.
    Text(String),
    /// Another type, or one that could not be read.
    Other,
}

/// The end of a pause that somebody set in Settings (`WU-22`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RawPause {
    /// There is no such value.
    #[default]
    Absent,
    /// The value, as Windows wrote it.
    Until(String),
    /// It could not be read.
    Unreadable,
}

/// What surrounds a search. `None` is always "could not be read".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawEnvironment {
    /// The registered services.
    pub services: Option<Vec<RawUpdateService>>,
    /// The values under both policy keys, by lowercase name. Empty if neither key exists.
    pub policy: Option<BTreeMap<String, RawPolicyValue>>,
    /// `IsDeviceRegisteredWithManagement`.
    pub mdm_registered: Option<bool>,
    /// Whether an MDM service set an update policy.
    pub mdm_policy: Option<bool>,
    /// Whether the Configuration Manager client is there.
    pub configuration_manager: Option<bool>,
    /// `ISystemInformation::RebootRequired`.
    pub restart_required: Option<bool>,
    /// Whether somebody paused updates.
    pub pause: RawPause,
    /// Which boot this is.
    pub boot: RawBoot,
    /// `IUpdateInstaller::IsBusy`, if it was asked for.
    pub busy: Option<bool>,
    /// Whether the PC is in a domain (`WU-166`).
    pub domain: Option<bool>,
    /// The hold on Windows' own updating (`WU-171`).
    pub hold: RawHold,
}

/// The identity of the present boot (`WU-114`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RawBoot {
    /// It could not be read.
    #[default]
    Unreadable,
    /// Nothing has named this boot yet, so everything that was named before is of an earlier one.
    Absent,
    /// This one.
    Is(Id),
}

/// One entry of a search result. `None` is always "could not be read" or "not there".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawUpdate {
    /// `Identity.UpdateID`.
    pub update_id: Option<String>,
    /// `Identity.RevisionNumber`.
    pub revision: Option<i32>,
    /// `KBArticleIDs`.
    pub kbs: Option<Vec<String>>,
    /// `Title`.
    pub title: String,
    /// `Categories[].CategoryID`.
    pub category_ids: Vec<String>,
    /// `MsrcSeverity`.
    pub severity: Option<String>,
    /// `BrowseOnly`.
    pub browse_only: Option<bool>,
    /// `DeploymentAction`.
    pub deployment_action: Option<i32>,
    /// `IsBeta`.
    pub beta: Option<bool>,
    /// `IsHidden`.
    pub hidden: Option<bool>,
    /// `IsDownloaded`.
    pub downloaded: Option<bool>,
    /// `EulaAccepted`.
    pub licence_accepted: Option<bool>,
    /// `InstallationBehavior.CanRequestUserInput`.
    pub can_request_input: Option<bool>,
    /// `MaxDownloadSize`.
    pub max_download_bytes: Option<u64>,
    /// `LastDeploymentChangeTime`, in milliseconds since 1970.
    pub changed_ms: Option<u64>,
    /// `SupersededUpdateIDs`.
    pub supersedes: Vec<String>,
    /// Reading `SupersededUpdateIDs` failed via COM (`WU-37`, `Q-227`).
    pub supersedes_unreadable: bool,
    /// `Type` is `utSoftware`.
    pub software: Option<bool>,
    /// `IsInstalled`.
    pub installed: Option<bool>,
    /// `IUpdate2::RebootRequired`: it needs a restart to finish.
    pub restart_required: Option<bool>,
    /// `RecommendedHardDiskSpace`, in megabytes.
    pub recommended_disk_mb: Option<u64>,
}

impl RawUpdate {
    fn optional(&self) -> bool {
        self.browse_only == Some(true) || self.deployment_action == Some(DEPLOYMENT_OPTIONAL)
    }

    /// Whether a property that decides about an install or about compliance is missing (`WU-37`).
    /// Whether it is in scope (`WU-103`).
    fn is_in_scope(&self) -> bool {
        let classification = Classification::from_category_ids(self.category_ids.iter().map(String::as_str));
        let severity = self.severity.as_deref().and_then(PatchSeverity::from_msrc);
        is_in_scope(classification, severity, self.optional(), self.beta != Some(false))
    }

    const fn unreadable(&self) -> bool {
        self.browse_only.is_none()
            || self.deployment_action.is_none()
            || self.beta.is_none()
            || self.hidden.is_none()
            || self.downloaded.is_none()
            || self.supersedes_unreadable
    }
}

/// A search that ended (`WU-20`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawSearch {
    /// `ResultCode`.
    pub code: i32,
    /// The HRESULT of each warning. `None` if they could not be read.
    pub warnings: Option<Vec<u32>>,
    /// The updates, at most [`MAX_SEARCH_UPDATES`]. One that could not be read at all is an empty entry.
    pub updates: Vec<RawUpdate>,
    /// How many the search returned.
    pub returned: u32,
}

/// Everything one scan brought back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawScan {
    /// The operation it belongs to (`WU-28`).
    pub number: u64,
    /// Read immediately before the search.
    pub before: RawEnvironment,
    /// Read immediately after it.
    pub after: RawEnvironment,
    /// The result, or the HRESULT of the call that failed, if a call gave one.
    pub search: Result<RawSearch, Option<u32>>,
    /// The searches for the revisions that were to be checked (`WU-34`). One that failed is missing.
    pub checks: Vec<(UpdateIdentity, RawSearch)>,
    /// What is installed. Read only if [`ScanRequest::wants_installed`] says so.
    pub installed: Option<RawSearch>,
}

/// A scan that the backend is to make.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanRequest {
    /// The operation's number (`WU-28`).
    pub number: u64,
    /// The revisions to search for one by one, after the search of `WU-19`: what became of them is open (`WU-34`).
    pub checks: Vec<UpdateIdentity>,
    /// The updates that earlier complete scans offered. If one is gone, somebody may have installed it (`WU-34`).
    pub watched: BTreeSet<UpdateIdentity>,
    /// What an installed update has replaced, as far as the agent knows. If one of these is on offer, that one may have been
    /// removed (`WU-50`).
    pub replaced: BTreeSet<Id>,
}

impl ScanRequest {
    /// Whether what is installed has to be read too, after the search of `WU-19` and those of `checks`.
    #[must_use]
    pub fn wants_installed(&self, search: &RawSearch, checks: &[(UpdateIdentity, RawSearch)]) -> bool {
        let offered: BTreeSet<_> = search.updates.iter().filter_map(identity).collect();
        // A search that is not whole denies nothing.
        let gone = is_whole(search) && !self.watched.is_subset(&offered);
        let is_back = offered.iter().any(|identity| self.replaced.contains(identity.update_id()));
        gone || is_back || checks.iter().any(|(_, answer)| answer.returned == 0)
    }
}

/// Whether a search settles what the machine has (`WU-28`): no doubt, no warning, and every update could be read. More
/// updates than one report can carry are no doubt here.
fn is_whole(search: &RawSearch) -> bool {
    let known = |update: &RawUpdate| identity(update).is_some() && !update.unreadable();
    search.code == 2
        && search.warnings.as_ref().is_some_and(Vec::is_empty)
        && usize::try_from(search.returned) == Ok(search.updates.len())
        && search.updates.iter().all(known)
}

/// Whether a scan qualifies as `unreadable_only` (`WU-28`, `WU-64`, `Q-227`):
/// code 2, zero warnings, not search-truncated at `MAX_SEARCH_UPDATES`, not paused before or after
/// (with unreadable pause counting as paused), zero entries dropped with a missing identity,
/// at least one readable update, and at least one unreadable entry (required property or `SupersededUpdateIDs`).
fn is_unreadable_only(search: &RawSearch, before: &RawEnvironment, after: &RawEnvironment, wall_ms: u64) -> bool {
    if search.code != 2
        || !search.warnings.as_ref().is_some_and(Vec::is_empty)
        || usize::try_from(search.returned) != Ok(search.updates.len())
        || is_paused(&before.pause, wall_ms)
        || is_paused(&after.pause, wall_ms)
    {
        return false;
    }
    let mut by_id: BTreeMap<UpdateIdentity, bool> = BTreeMap::new();
    for raw in &search.updates {
        let Some(id) = identity(raw) else { return false };
        by_id.entry(id).and_modify(|bad| *bad |= raw.unreadable()).or_insert_with(|| raw.unreadable());
    }
    by_id.values().any(|bad| !bad) && by_id.values().any(|bad| *bad)
}

/// Whether a classification belongs to the Windows quality-update group (`WU-64`, `Q-227`).
const fn is_quality_group(classification: Classification) -> bool {
    matches!(
        classification,
        Classification::SecurityUpdates
            | Classification::CriticalUpdates
            | Classification::UpdateRollups
            | Classification::Updates
    )
}

/// Whether two classifications share a supersession fallback group when `SupersededUpdateIDs` cannot be read (`Q-227`).
fn same_supersession_group(a: Classification, b: Classification) -> bool {
    a == b || (is_quality_group(a) && is_quality_group(b))
}

/// What the backend's thread has finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchEvent {
    /// A scan.
    Scan(Box<RawScan>),
    /// A look between scans.
    Look(Box<RawEnvironment>),
    /// A download or an install is prepared and waits for an order (`WU-117`).
    Ready(Box<RawReady>),
    /// A download or an install has ended.
    Worked(Box<RawWork>),
    /// The connection costs money now, and operation `.0` asked to be told (`WU-45`).
    Metered(u64),
    /// What is there of the hold after an order (`WU-161`).
    Hold(Box<RawHold>),
}

/// The operating system's update interface, on a thread of its own (`WU-26`). No method waits for it.
pub trait PatchBackend: fmt::Debug {
    /// Starts the search of `WU-19`, and after it those that `request` asks for (`WU-34`). `false` if the thread could
    /// not take it.
    fn start_scan(&mut self, request: ScanRequest) -> bool;

    /// Asks for that operation to be cancelled. A request, which may not be honoured (`WU-28`).
    fn request_abort(&mut self, number: u64);

    /// Starts a look at the environment, with or without `IsBusy`. `false` if the thread could not take it.
    fn start_look(&mut self, busy: bool) -> bool;

    /// Gives this boot a name if it has none (`WU-114`), and then looks as [`Self::start_look`] does. `false` if it cannot.
    fn name_boot(&mut self) -> bool {
        false
    }

    /// The same in the thread of the caller, without Windows Update, for when that hangs. It reads and writes the registry
    /// alone, and gives what the boot is called then.
    fn name_boot_apart(&mut self) -> RawBoot {
        RawBoot::Unreadable
    }

    /// Prepares a download or an install and starts nothing (`WU-117`). A backend that cannot do either, as every
    /// one in a shipped agent, answers `false`.
    fn start_work(&mut self, _request: WorkRequest) -> bool {
        false
    }

    /// Goes on with the prepared operation. `false` if it no longer can, and then nothing starts.
    fn go_on(&mut self, _order: WorkOrder) -> bool {
        false
    }

    /// Does something with the hold (`WU-161`), and answers with [`PatchEvent::Hold`]. `false` if the thread could not take
    /// it.
    fn start_hold(&mut self, _order: HoldOrder) -> bool {
        false
    }

    /// Gives up the prepared operation `number`.
    fn stand_down(&mut self, _number: u64) {}

    /// What has finished since the last call, oldest first.
    fn poll(&mut self) -> Option<PatchEvent>;

    /// Whether the thread ended without an answer to what it was doing. Said once; the next command gets a new one.
    fn thread_died(&mut self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------------------
// The source and the manager (WU-13, WU-14)
// ---------------------------------------------------------------------------------------------------------

/// Policy values that choose a source, a schedule, a notification or what is offered (`WU-14`, list 1).
const HARMLESS_POLICIES: &[&str] = &[
    "acceptTrustedPublisherCerts",
    "activeHoursEnd",
    "activeHoursMaxRange",
    "activeHoursStart",
    "allowAutoWindowsUpdateDownloadOverMeteredNetwork",
    "allowMUUpdateService",
    "allowOptionalContent",
    "allowTemporaryEnterpriseFeatureControl",
    "aUPowerManagement",
    "automaticMaintenanceEnabled",
    "autoRestartNotificationSchedule",
    "autoRestartRequiredNotificationDismissal",
    "detectionFrequency",
    "detectionFrequencyEnabled",
    "disableDualScan",
    "disableWUfBSafeguards",
    "doNotConnectToWindowsUpdateInternetLocations",
    "doNotEnforceEnterpriseTLSCertPinningForUpdateDetection",
    "doNotEnforceHTTPSForUpdateDetectionFromIntranetUpdateService",
    "elevateNonAdmins",
    "enableFeaturedSoftware",
    "excludeWUDriversInQualityUpdate",
    "fillEmptyContentUrls",
    "includeRecommendedUpdates",
    "maxPauseDaysEnabled",
    "noAUAsDefaultShutdownOption",
    "noAUShutdownOption",
    "noAutoRebootWithLoggedOnUsers",
    "noUpdateNotificationsDuringActiveHours",
    "rebootRelaunchTimeout",
    "rebootRelaunchTimeoutEnabled",
    "rebootWarningTimeout",
    "rebootWarningTimeoutEnabled",
    "rescheduleWaitTime",
    "rescheduleWaitTimeEnabled",
    "scheduledInstallDay",
    "scheduledInstallEveryWeek",
    "scheduledInstallFirstWeek",
    "scheduledInstallFourthWeek",
    "scheduledInstallSecondWeek",
    "scheduledInstallThirdWeek",
    "scheduledInstallTime",
    "scheduleImminentRestartWarning",
    "scheduleRestartWarning",
    "setActiveHours",
    "setActiveHoursMaxRange",
    "setAllowOptionalContent",
    "setAutoRestartNotificationConfig",
    "setAutoRestartNotificationDisable",
    "setAutoRestartRequiredNotificationDismissal",
    "setDisablePauseUXAccess",
    "setDisableUXWUAccess",
    "setMaxPauseDays",
    "setPolicyDrivenUpdateSourceForDriverUpdates",
    "setPolicyDrivenUpdateSourceForFeatureUpdates",
    "setPolicyDrivenUpdateSourceForOtherUpdates",
    "setPolicyDrivenUpdateSourceForQualityUpdates",
    "setProxyBehaviorForUpdateDetection",
    "setRestartWarningSchd",
    "setUpdateNotificationLevel",
    "targetGroup",
    "targetGroupEnabled",
    "updateNotificationLevel",
    "updateServiceUrlAlternate",
    "useUpdateClassPolicySource",
    "useWUServer",
    "wUServer",
    "wUStatusServer",
];

/// Policy values that install, restart, set a deadline, defer, pause or pin a release (`WU-14`, list 2).
const DECIDING_POLICIES: &[&str] = &[
    "alwaysAutoRebootAtScheduledTime",
    "alwaysAutoRebootAtScheduledTimeMinutes",
    "autoInstallMinorUpdates",
    "branchReadinessLevel",
    "productVersion",
    "setEDURestart",
    "targetReleaseVersion",
    "targetReleaseVersionInfo",
];

/// Beginnings of names that belong to the second list.
const DECIDING_PREFIXES: &[&str] = &[
    "autorestartdeadline",
    "configuredeadline",
    "deferfeatureupdates",
    "deferqualityupdates",
    "engagedrestart",
    "maintenancewindow",
    "managepreviewbuilds",
    "pausefeatureupdates",
    "pausequalityupdates",
    "setautorestartdeadline",
    "setcompliancedeadline",
    "setengagedrestart",
];

fn listed(list: &[&str], name: &str) -> bool {
    list.iter().any(|known| known.eq_ignore_ascii_case(name))
}

fn is_deciding(name: &str) -> bool {
    listed(DECIDING_POLICIES, name) || DECIDING_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

impl RawPolicyValue {
    /// Whether it is set: neither 0 nor empty. A value of another type counts, because it cannot be judged.
    fn is_set(&self) -> bool {
        match self {
            Self::Number(number) => *number != 0,
            Self::Text(text) => !text.trim().is_empty(),
            Self::Other => true,
        }
    }
}

/// Whether the policy names a managed server (`WU-13`, `WU-14`).
fn policy_names_a_server(policy: &BTreeMap<String, RawPolicyValue>) -> bool {
    policy.get("usewuserver") == Some(&RawPolicyValue::Number(1))
        && matches!(policy.get("wuserver"), Some(RawPolicyValue::Text(text)) if !text.trim().is_empty())
}

/// Who else decides about updates on this machine (`WU-14`).
#[must_use]
pub fn judge_manager(env: &RawEnvironment) -> UpdateManager {
    let elsewhere = [env.mdm_registered, env.mdm_policy, env.configuration_manager];
    if elsewhere.contains(&Some(true)) {
        return UpdateManager::Elsewhere;
    }
    let Some(policy) = &env.policy else { return UpdateManager::Unknown };
    // What the agent wrote itself is nobody else's (`WU-14`).
    let not_ours =
        |(name, value): (&String, &RawPolicyValue)| (!env.hold.is_ours(name)).then(|| (name.clone(), value.clone()));
    let policy: &BTreeMap<String, RawPolicyValue> = &policy.iter().filter_map(not_ours).collect();
    if policy.iter().any(|(name, value)| is_deciding(name) && value.is_set()) {
        return UpdateManager::Elsewhere;
    }
    let own = ["noautoupdate", "auoptions"];
    let strange = |(name, value): (&String, &RawPolicyValue)| {
        *value == RawPolicyValue::Other
            || !(own.contains(&name.as_str()) || is_deciding(name) || listed(HARMLESS_POLICIES, name))
    };
    if elsewhere.contains(&None) || policy.iter().any(strange) {
        return UpdateManager::Unknown;
    }
    let off = match policy.get("noautoupdate") {
        None | Some(RawPolicyValue::Number(0)) => false,
        Some(RawPolicyValue::Number(1)) => true,
        Some(_) => return UpdateManager::Unknown,
    };
    match policy.get("auoptions") {
        _ if off => return UpdateManager::SourceOnly,
        Some(RawPolicyValue::Number(1 | 2 | 3 | 7)) => return UpdateManager::SourceOnly,
        Some(RawPolicyValue::Number(4)) => return UpdateManager::Elsewhere,
        Some(_) => return UpdateManager::Unknown,
        None => {}
    }
    let managed = env.services.as_ref().map(|services| services.iter().any(|service| service.managed));
    match managed {
        _ if policy_names_a_server(policy) => UpdateManager::Elsewhere,
        Some(true) => UpdateManager::Elsewhere,
        Some(false) => UpdateManager::None,
        None => UpdateManager::Unknown,
    }
}

const UNKNOWN_SOURCE: PatchSource = PatchSource { kind: SourceKind::Unknown, service_id: None };

/// Where updates come from, as the services and the policy say now (`WU-13`).
#[must_use]
pub fn judge_source(env: &RawEnvironment) -> PatchSource {
    let (Some(services), Some(policy)) = (&env.services, &env.policy) else { return UNKNOWN_SOURCE };
    let mut defaults = services.iter().filter(|service| service.default_au);
    let (Some(default), None) = (defaults.next(), defaults.next()) else { return UNKNOWN_SOURCE };
    let managed = services.iter().any(|service| service.managed);
    if managed != policy_names_a_server(policy) {
        // Windows has not read its policy again since it changed.
        return UNKNOWN_SOURCE;
    }
    let service_id = Id::parse(&default.service_id.to_ascii_lowercase()).ok();
    let kind = if managed && !default.managed {
        SourceKind::Other
    } else if default.managed {
        SourceKind::Wsus
    } else {
        match service_id.as_ref().map(Id::as_str) {
            Some("7971f918-a847-4430-9279-4a52d1efe18d") => SourceKind::MicrosoftUpdate,
            Some("9482f4b4-e343-43b6-b170-9a65bc822c77") => SourceKind::WindowsUpdate,
            Some(_) => SourceKind::Other,
            None => return UNKNOWN_SOURCE,
        }
    };
    PatchSource { kind, service_id }
}

/// Reads `2026-12-29T14:00:00Z`, the form in which Settings writes the end of a pause.
fn parse_utc_ms(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = |from: usize, to: usize| -> Option<u32> {
        let part = text.get(from..to)?;
        if part.bytes().all(|byte| byte.is_ascii_digit()) { part.parse().ok() } else { None }
    };
    let marks = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':'), (19, b'Z')];
    if text.len() != 20 || marks.iter().any(|(at, mark)| text.as_bytes().get(*at) != Some(mark)) {
        return None;
    }
    let (year, month, day) = (i32::try_from(digits(0, 4)?).ok()?, digits(5, 7)?, digits(8, 10)?);
    let (hour, minute, second) = (digits(11, 13)?, digits(14, 16)?, digits(17, 19)?);
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = u64::try_from(days_from_civil(year, month, day)).ok()?;
    let seconds = u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second);
    days.checked_mul(86_400)?.checked_add(seconds)?.checked_mul(1_000)
}

/// Whether updates are paused. `now_ms` is the machine's own clock, by which Windows ends the pause.
fn is_paused(pause: &RawPause, now_ms: u64) -> bool {
    match pause {
        RawPause::Absent => false,
        RawPause::Until(text) if text.trim().is_empty() => false,
        RawPause::Until(text) => parse_utc_ms(text).is_none_or(|end| end > now_ms),
        RawPause::Unreadable => true,
    }
}

// ---------------------------------------------------------------------------------------------------------
// From a search to a snapshot (WU-19 to WU-23, WU-115)
// ---------------------------------------------------------------------------------------------------------

/// Which release time is remembered: each revision and source has its own (`WU-48`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SeenKey {
    identity: UpdateIdentity,
    kind: SourceKind,
    service_id: Option<Id>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    /// The first time that was read, as the source gave it.
    first_ms: Option<u64>,
    /// The number of the last scan that returned it.
    scan: u64,
}

/// Several entries of one identity, joined (`WU-115`).
struct Merged<'a> {
    chosen: &'a RawUpdate,
    title: String,
    optional: bool,
    downloaded: bool,
    beta: bool,
    hidden: bool,
    licence_open: bool,
    asks_user: bool,
    unreadable: bool,
    supersedes: BTreeSet<Id>,
    supersedes_unreadable: bool,
    software: bool,
    installed: Option<bool>,
    restart_required: Option<bool>,
}

/// Whether any entry says so. `None` if none does and one could not be read.
fn any(one: Option<bool>, other: Option<bool>) -> Option<bool> {
    match (one, other) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

impl<'a> Merged<'a> {
    fn new(raw: &'a RawUpdate) -> Self {
        let supersedes = raw.supersedes.iter().filter_map(|id| Id::parse(&id.to_ascii_lowercase()).ok()).collect();
        Self {
            chosen: raw,
            title: clean_title(&raw.title),
            optional: raw.optional(),
            downloaded: raw.downloaded == Some(true),
            beta: raw.beta == Some(true),
            hidden: raw.hidden == Some(true),
            licence_open: raw.licence_accepted != Some(true),
            asks_user: raw.can_request_input != Some(false),
            unreadable: raw.unreadable(),
            supersedes,
            supersedes_unreadable: raw.supersedes_unreadable,
            software: raw.software == Some(true),
            installed: raw.installed,
            restart_required: raw.restart_required,
        }
    }

    fn join(self, other: Self) -> Self {
        // No time counts as the latest, and an equal time leaves the choice to the title.
        let time = |merged: &Self| merged.chosen.changed_ms.unwrap_or(u64::MAX);
        let other_wins = match time(&other).cmp(&time(&self)) {
            std::cmp::Ordering::Equal => other.title < self.title,
            order => order.is_gt(),
        };
        let (chosen, title) = if other_wins { (other.chosen, other.title) } else { (self.chosen, self.title) };
        let mut supersedes = self.supersedes;
        supersedes.extend(other.supersedes);
        Self {
            chosen,
            title,
            optional: self.optional && other.optional,
            downloaded: self.downloaded && other.downloaded,
            beta: self.beta || other.beta,
            hidden: self.hidden || other.hidden,
            licence_open: self.licence_open || other.licence_open,
            asks_user: self.asks_user || other.asks_user,
            unreadable: self.unreadable || other.unreadable,
            supersedes,
            supersedes_unreadable: self.supersedes_unreadable || other.supersedes_unreadable,
            software: self.software && other.software,
            installed: any(self.installed, other.installed),
            restart_required: any(self.restart_required, other.restart_required),
        }
    }
}

/// Cuts a list to `keep` updates, those that are not optional first (`WU-22`).
fn cut(updates: &mut Vec<OfferedUpdate>, keep: usize) {
    if updates.len() > keep {
        updates.sort_by(|a, b| (a.optional, &a.identity).cmp(&(b.optional, &b.identity)));
        updates.truncate(keep);
        updates.sort_by(|a, b| a.identity.cmp(&b.identity));
    }
}

// ---------------------------------------------------------------------------------------------------------
// The record (WU-116)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct PatchState {
    next_sequence: u64,
    /// Whether the server has confirmed `report`.
    confirmed: bool,
    report: Option<PatchReport>,
    scans: u64,
    seen: BTreeMap<SeenKey, Seen>,
    /// The updates of the report's snapshot of which something could not be read (`WU-64`).
    unreadable: BTreeSet<UpdateIdentity>,
}

impl Default for PatchState {
    fn default() -> Self {
        Self {
            next_sequence: 1,
            confirmed: true,
            report: None,
            scans: 0,
            seen: BTreeMap::new(),
            unreadable: BTreeSet::new(),
        }
    }
}

fn number(value: u64) -> Value {
    Value::Int(i64::try_from(value.min(MAX_INT_U64)).unwrap_or(MAX_INT))
}

impl PatchState {
    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut members = BTreeMap::from([
            ("next_sequence".to_owned(), number(self.next_sequence)),
            ("confirmed".to_owned(), Value::Bool(self.confirmed)),
            ("scans".to_owned(), number(self.scans)),
        ]);
        if let Some(report) = &self.report {
            members.insert("report".to_owned(), report.to_value().map_err(|_| StoreError::EncodeFailed)?);
        }
        let seen = self.seen.iter().map(|(key, seen)| {
            Value::Array(vec![
                Value::Str(key.identity.update_id().as_str().to_owned()),
                number(u64::from(key.identity.revision())),
                Value::Str(key.kind.as_str().to_owned()),
                key.service_id.as_ref().map_or(Value::Null, |id| Value::Str(id.as_str().to_owned())),
                seen.first_ms.map_or(Value::Null, number),
                number(seen.scan),
            ])
        });
        members.insert("seen".to_owned(), Value::Array(seen.collect()));
        let unreadable = self.unreadable.iter().map(|identity| {
            let update_id = Value::Str(identity.update_id().as_str().to_owned());
            Value::Array(vec![update_id, number(u64::from(identity.revision()))])
        });
        // Also when it is empty: a record without it is from an agent that did not know the mark.
        members.insert("unreadable".to_owned(), Value::Array(unreadable.collect()));
        seal_record(KIND_PATCH_STATE, &json::to_canonical(&Value::Object(members)), MAX_STATE_BYTES)
    }

    fn decode(raw: &[u8]) -> Result<Self, StoreError> {
        let payload = open_record(KIND_PATCH_STATE, raw, MAX_STATE_BYTES, MAX_STATE_BYTES)?;
        let value = json::parse(&payload, MAX_STATE_BYTES).map_err(|_| StoreError::Corrupt)?;
        Self::read(value).ok_or(StoreError::Corrupt)
    }

    fn read(value: Value) -> Option<Self> {
        fn uint(value: &Value) -> Option<u64> {
            if let Value::Int(number) = value { u64::try_from(*number).ok() } else { None }
        }
        fn id(value: &Value) -> Option<Id> {
            if let Value::Str(text) = value { Id::parse(text).ok() } else { None }
        }
        let Value::Object(mut members) = value else { return None };
        let Some(Value::Bool(confirmed)) = members.remove("confirmed") else { return None };
        let Some(Value::Array(rows)) = members.remove("seen") else { return None };
        let mut seen = BTreeMap::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [update_id, revision, Value::Str(kind), service, first, scan] = row.as_slice() else { return None };
            let identity = UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()?;
            let service_id = if *service == Value::Null { None } else { Some(id(service)?) };
            let first_ms = if *first == Value::Null { None } else { Some(uint(first)?) };
            let key = SeenKey { identity, kind: SourceKind::parse(kind)?, service_id };
            seen.insert(key, Seen { first_ms, scan: uint(scan)? });
        }
        let report = members.remove("report").map(PatchReport::from_value).transpose().ok()?;
        let unreadable = match members.remove("unreadable") {
            Some(Value::Array(rows)) => rows
                .iter()
                .map(|row| {
                    let Value::Array(row) = row else { return None };
                    let [update_id, revision] = row.as_slice() else { return None };
                    UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()
                })
                .collect::<Option<_>>()?,
            Some(_) => return None,
            // An older agent held an update for no other reason.
            None => report
                .iter()
                .flat_map(|report: &PatchReport| report.snapshot.iter().flat_map(|snapshot| &snapshot.updates))
                .filter(|update| update.decision == PatchDecision::Held)
                .map(|update| update.identity.clone())
                .collect(),
        };
        Some(Self {
            next_sequence: uint(members.get("next_sequence")?).filter(|next| *next >= 1)?,
            confirmed,
            report,
            scans: uint(members.get("scans")?)?,
            seen,
            unreadable,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------------------------------------

/// The part of an authenticated connection that sending a report needs.
pub struct PatchSessionCtx<'a> {
    /// The operating system.
    pub driver: &'a dyn AgentDriver,
    /// The connection.
    pub session: &'a mut dyn ChannelSession,
    /// Its limits (`PR-140`).
    pub limits: &'a EffectiveLimits,
    /// The next frame's number.
    pub send_seq: &'a mut u64,
    /// The estimate of the server's time (`PR-53`).
    pub time_estimator: &'a ServerTimeEstimator,
    /// Whether both peers announced `patch.v1` (`PR-191`).
    pub has_patch: bool,
    /// The intervals.
    pub timing: PatchTiming,
}

impl fmt::Debug for PatchSessionCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PatchSessionCtx").field("has_patch", &self.has_patch).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunningScan {
    trigger: ScanTrigger,
    started: Moment,
    started_mono_ms: u64,
    limit_passed: bool,
    /// It began when Windows had had time to finish what it does after a boot.
    settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InFlight {
    frame_seq: u64,
    sent_mono_ms: u64,
}

/// Scans on schedule, keeps the last good list apart from the last attempt, and reports both.
#[derive(Debug)]
pub struct PatchEngine {
    state: PatchState,
    worker: Worker,
    running: Option<RunningScan>,
    looking: bool,
    /// When the look that runs began, by the clock that stops in sleep.
    look_began_ms: u64,
    /// That look has passed its limit. Nothing else can use the thread.
    look_hangs: bool,
    next_look_mono_ms: u64,
    /// When the next scan starts and why. `None` until the first tick.
    next_scan: Option<(u64, ScanTrigger)>,
    /// When the schedule wants one, which a retry never passes.
    next_regular_mono_ms: u64,
    /// Attempts in a row that did not succeed.
    failures: u32,
    last_tick_mono_ms: Option<u64>,
    in_flight: Option<InFlight>,
    last_new_report_mono_ms: Option<u64>,
    /// The report that `last_new_report_mono_ms` counts, so that a resend is not held back.
    last_sent_sequence: Option<u64>,
    paused_for_session: bool,

    journal: Journal,
    work: Option<RunningWork>,
    /// How long the machine has been awake since the agent started, as far as the ticks show (`WU-27`).
    awake_ms: u64,
    /// That is long enough for Windows to have finished what it does after a boot (`WU-34`).
    settled: bool,
    /// When that is, by the clock of `awake_ms`.
    settles_at_ms: Option<u64>,
    /// A complete scan has ended that began after that moment, so it says what became of earlier installs (`WU-83`).
    looked_after_boot: bool,
    /// An earlier scan saw something that only one after that time may settle.
    look_again: bool,
    next_inherited_look_ms: u64,
    next_inherited_scan_ms: u64,
    /// The last look found Windows not busy.
    inherited_is_quiet: bool,
    /// The policy and what it allows, as the last tick was told.
    allowed: Option<(Sha256Hex, BTreeSet<UpdateIdentity>)>,
    /// What stops the next update (`PR-192`).
    blocked: Option<BlockedReason>,
    /// Something has to be checked by a scan as soon as there is nothing else to do (`WU-34`).
    verify_due: bool,
    /// The last scan of this process was incomplete only because of a restart (`WU-41`).
    restart_only: bool,
    /// When that scan began.
    restart_scan_ms: u64,
    /// When the last scan began that says what the machine needs (`WU-18`).
    last_full_scan_ms: Option<u64>,
    /// The slot for which a scan was made, and the last one in which an install began.
    scanned_slot: Option<u64>,
    begun_slot: Option<u64>,
    /// Something else that waits for the machine has its turn until then (`WU-39`).
    turn_until_ms: u64,
    /// Offered, and not finished before the machine restarts.
    waiting_for_restart: BTreeSet<UpdateIdentity>,
    /// Downloaded since the last scan, and found missing since then.
    fetched: BTreeSet<UpdateIdentity>,
    evicted: BTreeSet<UpdateIdentity>,
    no_room: BTreeSet<UpdateIdentity>,
    failed_downloads: BTreeMap<UpdateIdentity, u8>,
    rests: BTreeMap<UpdateIdentity, Rest>,
    rest: Option<Rest>,
    metered_until_ms: u64,
    suspicion: Suspicion,
    /// The request that runs, and how far it has come (`WU-92`).
    asked: Option<request::Asked>,
    /// What the policy in force comes to (`WU-150`).
    plan: plan::Plan,
    /// When the last scan that the schedule counts from began.
    last_scan_mono_ms: Option<u64>,
    /// What passes between this engine and the restart (`WU-152`, `WU-154`).
    restart: restart_side::RestartSide,
    /// The hold on Windows' own updating (`WU-16`).
    hold: UpdatingHold,
    /// What the thread is doing about it.
    hold_order: Option<HoldOrder>,
    /// Somebody else was positively identified at the last look (`WU-166`).
    has_other_owner: bool,
    /// This program is still being tried (`WU-161`).
    is_candidate: bool,
}

/// Whether an outcome made the server refuse a report, and which (`PR-193`, item 3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Suspicion {
    /// None did.
    #[default]
    None,
    /// One of these may have. The next report carries none, to find out.
    Bare(Vec<Id>),
    /// One of these did. Each report carries one, the last first.
    Alone(Vec<Id>),
}

impl PatchEngine {
    /// Opens the record. One that is missing or damaged is lost as a whole (`WU-116`).
    #[must_use]
    pub fn open(driver: &dyn AgentDriver) -> Self {
        let state = match driver.storage().read_file(PATCH_STATE_PATH, MAX_STATE_BYTES) {
            Ok(raw) => PatchState::decode(&raw).unwrap_or_default(),
            Err(StorageError::NotFound) => PatchState::default(),
            Err(error) => {
                driver.log().record(LogEvent::StoreFailure { area: "patch", error });
                PatchState::default()
            }
        };
        let (mut journal, error) = Journal::open(driver.storage());
        if let Some(error) = error {
            driver.log().record(LogEvent::StoreFailure { area: "patch_journal", error });
        }
        let now = driver.mono_clock().now_ms();
        let changed = journal.on_start(moment(driver, &ServerTimeEstimator::new(), now));
        // `WU-31`: Windows may still work on what an earlier process asked for.
        let worker = if journal.installing_in().is_some() { Worker::inheriting(0) } else { Worker::new() };
        let mut engine = Self { journal, worker, ..Self::with_state(state) };
        if changed {
            engine.save_journal(driver);
        }
        engine
    }

    fn with_state(state: PatchState) -> Self {
        Self {
            state,
            worker: Worker::new(),
            running: None,
            looking: false,
            look_began_ms: 0,
            look_hangs: false,
            next_look_mono_ms: 0,
            next_scan: None,
            next_regular_mono_ms: 0,
            failures: 0,
            last_tick_mono_ms: None,
            in_flight: None,
            last_new_report_mono_ms: None,
            last_sent_sequence: None,
            paused_for_session: false,
            journal: Journal::default(),
            work: None,
            awake_ms: 0,
            settled: false,
            settles_at_ms: None,
            looked_after_boot: false,
            look_again: false,
            next_inherited_look_ms: 0,
            next_inherited_scan_ms: 0,
            inherited_is_quiet: false,
            allowed: None,
            blocked: None,
            verify_due: false,
            restart_only: false,
            restart_scan_ms: 0,
            last_full_scan_ms: None,
            scanned_slot: None,
            begun_slot: None,
            turn_until_ms: 0,
            waiting_for_restart: BTreeSet::new(),
            fetched: BTreeSet::new(),
            evicted: BTreeSet::new(),
            no_room: BTreeSet::new(),
            failed_downloads: BTreeMap::new(),
            rests: BTreeMap::new(),
            rest: None,
            metered_until_ms: 0,
            suspicion: Suspicion::None,
            asked: None,
            plan: plan::Plan::default(),
            last_scan_mono_ms: None,
            restart: restart_side::RestartSide::default(),
            hold: UpdatingHold::default(),
            hold_order: None,
            has_other_owner: false,
            is_candidate: false,
        }
    }

    /// Forgets everything about the device this agent was (`WU-116`). An operation that still runs keeps its
    /// number, so its completion is not taken for a later one, and its result is not reported to the new tenant.
    pub fn reset(&mut self, driver: &dyn AgentDriver) {
        let mut journal = std::mem::take(&mut self.journal);
        journal.forget_device();
        *self = Self {
            worker: self.worker.clone(),
            running: self.running.take(),
            looking: self.looking,
            look_began_ms: self.look_began_ms,
            look_hangs: self.look_hangs,
            work: self.orphaned_work(),
            awake_ms: self.awake_ms,
            settled: self.settled,
            settles_at_ms: self.settles_at_ms,
            looked_after_boot: self.looked_after_boot,
            // It belongs to the PC, and not to the tenant (`WU-171`).
            hold: std::mem::take(&mut self.hold),
            hold_order: self.hold_order,
            has_other_owner: self.has_other_owner,
            journal,
            ..Self::with_state(PatchState::default())
        };
        let _ = driver.storage().remove_file(PATCH_STATE_PATH);
        if self.journal.is_empty() {
            let _ = driver.storage().remove_file(PATCH_JOURNAL_PATH);
        } else {
            self.save_journal(driver);
        }
    }

    /// The latest report, whether or not the server has it.
    #[must_use]
    pub const fn report(&self) -> Option<&PatchReport> {
        self.state.report.as_ref()
    }

    /// Whether the server has confirmed the latest report.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        self.state.confirmed
    }

    /// Where the worker is (`WU-28`).
    #[must_use]
    pub const fn worker_state(&self) -> WorkerState {
        self.worker.state()
    }

    /// Lets a scan be due now, for a test.
    #[cfg(test)]
    pub(crate) fn rescan(&mut self) {
        self.next_scan = Some((0, ScanTrigger::Schedule));
    }

    /// Starts and finishes scans, looks, downloads and installs. Never waits, and works with or without a connection.
    pub fn tick(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        inputs: PatchInputs<'_>,
        now: u64,
    ) {
        if driver.patch_backend().is_none() {
            return;
        }
        let slept = self.attend(driver, estimator, timing, inputs, now);
        self.go_on(driver, estimator, timing, inputs, slept, now);
    }

    /// Takes what the thread has to say, and sees to its limits. Begins nothing. Says whether the machine slept.
    fn attend(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        inputs: PatchInputs<'_>,
        now: u64,
    ) -> bool {
        let passed = self.last_tick_mono_ms.map_or(0, |last| now.saturating_sub(last));
        let slept = passed > SLEEP_GAP_MS;
        self.last_tick_mono_ms = Some(now);
        // Also while the thread is busy or stuck for days (`WU-164`).
        self.hold.pass(driver.wall_clock().unix_ms(), now);
        if !slept {
            self.awake_ms = self.awake_ms.saturating_add(passed);
        }
        // Machines that boot together do not all scan at one moment (`WU-18`).
        let settles_at = *self
            .settles_at_ms
            .get_or_insert_with(|| SETTLE_MS + driver.rng().uniform_u64(0, timing.start_spread_ms / 3).unwrap_or(0));
        if !self.settled && self.awake_ms >= settles_at {
            self.settled = true;
            self.verify_due |= self.journal.has_crossed();
        }
        // Also for a scan that began before that moment and ended after it.
        if self.settled && std::mem::take(&mut self.look_again) {
            self.verify_due = true;
        }
        self.meet_permission(driver, estimator, inputs.permission, now);

        // The limit first, so that a completion which arrives with it is late (`WU-28`).
        match self.worker.tick(self.operation_clock(now)) {
            WorkerAction::Nothing => {}
            WorkerAction::RequestAbort if self.work.is_some() => self.work_limit_passed(driver, estimator, now),
            WorkerAction::RequestAbort => self.limit_passed(driver, estimator, timing, now),
            WorkerAction::ReportStuck => {
                driver.log().record(LogEvent::PatchScanStuck);
                self.refresh_control(driver, estimator, now);
            }
        }
        while let Some(event) = driver.patch_backend().and_then(PatchBackend::poll) {
            match event {
                PatchEvent::Scan(raw) => self.scan_ended(driver, estimator, timing, *raw, now),
                PatchEvent::Look(env) => {
                    self.looking = false;
                    self.look_hangs = false;
                    self.look_ended(driver, estimator, &env, now);
                }
                PatchEvent::Hold(raw) => {
                    self.looking = false;
                    self.look_hangs = false;
                    if let Some(order) = self.hold_order.take() {
                        self.hold.done(order, *raw, driver.wall_clock().unix_ms(), now);
                        if order == HoldOrder::Clear && self.hold.is_cleared() {
                            // `WU-165`: an install has brought it back. It is taken now, not at the next look that is due.
                            self.next_look_mono_ms = now;
                        }
                    }
                    self.refresh_control(driver, estimator, now);
                }
                PatchEvent::Ready(raw) => self.work_ready(driver, estimator, inputs, *raw, now),
                PatchEvent::Worked(raw) => self.work_ended(driver, estimator, *raw, now),
                PatchEvent::Metered(number) => self.metered(driver, estimator, number, now),
            }
        }
        if driver.patch_backend().is_some_and(PatchBackend::thread_died) {
            self.thread_died(driver, estimator, timing, now);
        }
        if self.looking && self.awake_ms.saturating_sub(self.look_began_ms) >= LOOK_LIMIT_MS {
            self.look_hung(driver, estimator, now);
        }
        // A cancel, the end of its time or a hang end a request also while something runs (`WU-143`).
        let _ = self.meet_request(driver, estimator, inputs.request, now);
        slept
    }

    /// Begins what is due: a look, a scan, a download or an install.
    fn go_on(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        inputs: PatchInputs<'_>,
        slept: bool,
        now: u64,
    ) {
        if self.worker.is_inheriting() && self.worker.current_number().is_none() {
            // `WU-31`: until it is known what came of an earlier process's install, only looks and scans.
            if self.looking {
                return;
            }
            // The scan first, or looks that are always due would keep it waiting.
            if self.inherited_is_quiet && now >= self.next_inherited_scan_ms {
                self.next_inherited_scan_ms = now.saturating_add(INHERITED_SCAN_MS);
                self.start_scan(driver, estimator, timing, ScanTrigger::Verify, now);
            } else if now >= self.next_inherited_look_ms {
                self.next_inherited_look_ms = now.saturating_add(INHERITED_LOOK_MS);
                self.start_look(driver, true);
            }
            return;
        }

        let (due, trigger) = match self.next_scan {
            // `WU-18`: a new process, or a scan that a sleep has missed, waits a random time.
            None => self.schedule_start(driver, timing, now),
            Some((due, _)) if slept && due <= now => self.schedule_start(driver, timing, now),
            Some(next) => next,
        };
        if self.looking || !matches!(self.worker.state(), WorkerState::Idle | WorkerState::RescanRequired) {
            return;
        }
        self.restart.has_scan_due = now >= due || self.verify_due;
        if self.restart.wants_look() {
            self.begin_restart_look(driver);
        } else if now >= self.next_look_mono_ms {
            self.next_look_mono_ms = now.saturating_add(timing.look_interval_ms);
            self.start_look(driver, false);
        } else if self.restart.hold == Hold::All && inputs.request.is_none() {
            // `WU-154`: a notice is on the screen, or the restart has waited long enough. What is due waits.
        } else if now >= due {
            self.start_scan(driver, estimator, timing, trigger, now);
        } else {
            self.work_on(driver, estimator, timing, inputs, now);
        }
    }

    fn start_look(&mut self, driver: &mut dyn AgentDriver, busy: bool) {
        self.looking = driver.patch_backend().is_some_and(|backend| backend.start_look(busy));
        self.look_began_ms = self.awake_ms;
    }

    /// A look neither ended nor can be cancelled. Its thread is lost to everything else, and the report says so. An
    /// earlier process's install still has to come to its end (`WU-31`).
    fn look_hung(&mut self, driver: &dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) {
        self.inherited_is_quiet = false;
        if self.worker.is_inheriting() {
            self.look_at_inherited(driver, None);
        }
        if !self.look_hangs {
            self.look_hangs = true;
            driver.log().record(LogEvent::PatchScanStuck);
            self.publish(driver, estimator, now);
        }
    }

    /// The backend's thread is gone, and with it whatever it was doing.
    fn thread_died(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        now: u64,
    ) {
        if self.looking {
            self.looking = false;
            self.look_hangs = false;
            if self.worker.is_inheriting() {
                self.look_at_inherited(driver, None);
            }
        }
        let env = RawEnvironment::default;
        if self.work.is_some() {
            self.work_vanished(driver, estimator, now);
        } else if let Some(number) = self.worker.current_number() {
            let raw =
                RawScan { number, before: env(), after: env(), search: Err(None), checks: Vec::new(), installed: None };
            self.scan_ended(driver, estimator, timing, raw, now);
        }
    }

    fn schedule_start(&mut self, driver: &dyn AgentDriver, timing: &PatchTiming, now: u64) -> (u64, ScanTrigger) {
        let wait = driver.rng().uniform_u64(0, timing.start_spread_ms).unwrap_or(timing.start_spread_ms);
        let next = (now.saturating_add(wait), ScanTrigger::Startup);
        self.next_scan = Some(next);
        next
    }

    fn start_scan(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        trigger: ScanTrigger,
        now: u64,
    ) {
        if trigger != ScanTrigger::Retry {
            self.last_scan_mono_ms = Some(now);
            self.next_regular_mono_ms = now.saturating_add(with_jitter(driver, timing.scan_interval_ms));
        }
        self.next_scan = Some((self.next_regular_mono_ms, ScanTrigger::Schedule));
        self.verify_due = false;
        let Ok(op) = self.worker.start(OperationKind::Scan, now) else { return };
        let started = moment(driver, estimator, now);
        let request = ScanRequest {
            number: op,
            checks: self.journal.to_check(),
            watched: self.journal.watched().keys().cloned().collect(),
            replaced: self.journal.verified_and_replaced().1,
        };
        if driver.patch_backend().is_some_and(|backend| backend.start_scan(request)) {
            self.running = Some(RunningScan {
                trigger,
                started,
                started_mono_ms: now,
                limit_passed: false,
                settled: self.settled,
            });
        } else {
            // The thread is gone. The attempt ends here, and the worker is free again.
            self.worker.completed(op, Completion::Scan { complete: false }, now);
            let env = RawEnvironment::default();
            let search = Err(None);
            let raw =
                RawScan { number: op, before: env.clone(), after: env, search, checks: Vec::new(), installed: None };
            let running =
                RunningScan { trigger, started, started_mono_ms: now, limit_passed: false, settled: self.settled };
            self.finish(driver, estimator, timing, running, raw, false, now);
        }
    }

    /// `WU-27`, `WU-29`: the attempt has ended for the report, whatever the operation still does.
    fn limit_passed(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        now: u64,
    ) {
        let number = self.worker.current_number();
        if let (Some(number), Some(backend)) = (number, driver.patch_backend()) {
            backend.request_abort(number);
        }
        // It says nothing about a restart, and the scan before it is no longer the last one (`WU-41`).
        self.restart_only = false;
        if self.blocked == Some(BlockedReason::RestartFirst) {
            self.blocked = Some(BlockedReason::RescanRequired);
        }
        // `WU-64`, `Q-227`: a timed-out scan resets the consecutive `unreadable_only` streak.
        if self.journal.unreadable_only_scans != 0 {
            self.journal.unreadable_only_scans = 0;
            self.save_journal(driver);
        }
        let Some(running) = &mut self.running else { return };
        running.limit_passed = true;
        let running = running.clone();
        let mut report = self.draft(driver, estimator, now);
        report.attempt = Some(ScanAttempt {
            trigger: running.trigger,
            started: running.started,
            finished: report.collected,
            result: ScanResult::TimedOut,
            source: report.source.clone(),
            hresult: None,
        });
        self.after_attempt(driver, timing, ScanResult::TimedOut, false, false, now);
        self.keep(driver, report);
    }

    fn scan_ended(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        raw: RawScan,
        now: u64,
    ) {
        if self.worker.current_number() != Some(raw.number) || self.worker.current_kind() != Some(OperationKind::Scan) {
            return;
        }
        if self.running.as_ref().is_some_and(|running| running.limit_passed) {
            // `WU-20`, `WU-64`: a late end changes nothing about the attempt, never updates `unreadable_only_scans`,
            // and never clears `rescan_required`. It may end `stuck`.
            let _ = self.worker.completed(raw.number, Completion::Scan { complete: false }, now);
            self.running = None;
            self.refresh_control(driver, estimator, now);
            return;
        }
        let wall_ms = driver.wall_clock().unix_ms();
        let whole = raw.search.as_ref().is_ok_and(is_whole);
        let unreadable_only =
            raw.search.as_ref().is_ok_and(|search| is_unreadable_only(search, &raw.before, &raw.after, wall_ms));
        let next_unreadable = if unreadable_only {
            self.journal.unreadable_only_scans.saturating_add(1).min(MAX_UNREADABLE_ONLY_SCANS)
        } else {
            0
        };
        let settles = whole || (unreadable_only && next_unreadable == MAX_UNREADABLE_ONLY_SCANS);
        if !self.worker.completed(raw.number, Completion::Scan { complete: settles }, now) {
            return;
        }
        let Some(running) = self.running.take() else { return };
        self.finish(driver, estimator, timing, running, raw, unreadable_only, now);
    }

    /// Turns a scan that ended in time into an attempt and, if it is good enough, a snapshot (`WU-20` to `WU-22`).
    #[expect(clippy::too_many_arguments, reason = "internal scan-completion handler")]
    fn finish(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        running: RunningScan,
        raw: RawScan,
        unreadable_only: bool,
        now: u64,
    ) {
        // `WU-64`, `Q-227`: track consecutive qualifying `unreadable_only` scans before `settle` reads the count.
        let before_unreadable = self.journal.unreadable_only_scans;
        self.journal.unreadable_only_scans = if unreadable_only {
            before_unreadable.saturating_add(1).min(MAX_UNREADABLE_ONLY_SCANS)
        } else if raw.search.as_ref().is_ok_and(|search| {
            SearchQuality::of(search.code, search.warnings.as_deref()) == SearchQuality::RestartWarning
        }) {
            if before_unreadable == MAX_UNREADABLE_ONLY_SCANS { before_unreadable } else { 0 }
        } else {
            0
        };
        if self.journal.unreadable_only_scans != before_unreadable {
            self.save_journal(driver);
        }
        self.meet_boot(driver, estimator, &raw.after, now);
        self.see_environment(driver, &raw.after);
        self.settle(driver, estimator, &raw, &running, unreadable_only, now);
        self.observe(driver, estimator, &raw, &running, now);
        self.close_inherited(driver);
        let (before, after) = (judge_source(&raw.before), judge_source(&raw.after));
        let source = if before == after { after } else { UNKNOWN_SOURCE };
        let mut report = self.draft(driver, estimator, now);
        self.apply_environment(&mut report, &raw.after);
        report.source = source.clone();

        let no_warnings = Vec::new();
        let (result, hresult) = match &raw.search {
            Err(hresult) => (ScanResult::Failed, *hresult),
            Ok(search) => {
                let warnings = search.warnings.as_ref().unwrap_or(&no_warnings);
                let result = match ScanResult::of_search(search.code, warnings, search.returned > 0) {
                    ScanResult::Succeeded if search.warnings.is_none() => ScanResult::Incomplete,
                    result => result,
                };
                (result, telling_warning(warnings))
            }
        };
        report.attempt = Some(ScanAttempt {
            trigger: running.trigger,
            started: running.started,
            finished: report.collected,
            result,
            source: source.clone(),
            hresult,
        });

        let mut only_restart = false;
        if let (true, Ok(search)) = (result.makes_snapshot(), &raw.search) {
            let paused = is_paused(&raw.after.pause, driver.wall_clock().unix_ms());
            let (snapshot, unreadable) =
                self.snapshot(search, &source, paused, running.started, report.collected.at_ms);
            self.learn(driver, search, raw.installed.as_ref().filter(|_| running.settled));
            only_restart = snapshot.incomplete == [IncompleteReason::Restart];
            let nothing_read = snapshot.updates.is_empty() && search.returned > 0;
            let partial = snapshot.incomplete.contains(&IncompleteReason::Source) || nothing_read;
            // `WU-21`: a partial answer does not replace a whole one.
            if !(partial && report.snapshot.as_ref().is_some_and(PatchSnapshot::is_complete)) {
                let last = report.snapshot.take().and_then(|old| old.last_complete);
                let last_complete = if snapshot.is_complete() { Some(snapshot.observed) } else { last };
                if result == ScanResult::Succeeded
                    && snapshot.is_complete()
                    && !snapshot.updates.iter().any(OfferedUpdate::is_in_scope)
                {
                    self.hold.nothing_is_missing();
                }
                report.snapshot = Some(PatchSnapshot { last_complete, ..snapshot });
                self.state.unreadable = unreadable;
            }
        }
        driver.log().record(LogEvent::PatchScanFinished {
            trigger: running.trigger.as_str(),
            result: result.as_str(),
            source: source.kind.as_str(),
            hresult,
        });
        let retry_unreadable = unreadable_only && self.journal.unreadable_only_scans < MAX_UNREADABLE_ONLY_SCANS;
        self.after_attempt(driver, timing, result, only_restart, retry_unreadable, now);
        report.control = self.control(&report);
        // At once: what an install has just earned must not be lost with this process (`WU-165`).
        self.meet_hold(driver, &raw.after, report.manager, now);
        self.say_hold(driver, &mut report);
        self.complete(&mut report, estimator.estimate_ms(now));
        self.keep(driver, report);
    }

    /// Takes what a scan that ended in time says about earlier installs, and about what may follow (`WU-34`, `WU-41`).
    fn settle(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        raw: &RawScan,
        running: &RunningScan,
        unreadable_only: bool,
        now: u64,
    ) {
        let at = moment(driver, estimator, now);
        let mut changed = false;
        self.look_again |= !running.settled && !raw.checks.is_empty();
        for (identity, own) in &raw.checks {
            if let Some((quality, finding)) = work::finding(identity, own, raw.installed.as_ref()) {
                let was_ours = self.journal.has_open_own_install(identity);
                changed |= self.journal.on_search(identity, quality, finding, running.settled, raw.after.boot.id(), at);
                // `WU-164`, 2: ours, verified just now, and in scope by what the search says of it.
                if was_ours
                    && finding == SearchFinding::Installed
                    && !self.journal.has_open_own_install(identity)
                    && own
                        .updates
                        .iter()
                        .filter(|raw| self::identity(raw).as_ref() == Some(identity))
                        .any(RawUpdate::is_in_scope)
                {
                    self.hold.has_installed();
                }
                let there = matches!(finding, SearchFinding::Installed | SearchFinding::ReplacedByInstalled);
                if quality == SearchQuality::Clean && there && !self.journal.has_open_install(identity) {
                    // An outcome says so already.
                    self.journal.stop_watching(identity);
                }
            }
        }
        if changed {
            self.save_journal(driver);
        }
        let Ok(search) = &raw.search else {
            self.restart_only = false;
            return;
        };
        self.restart_only = SearchQuality::of(search.code, search.warnings.as_deref()) == SearchQuality::RestartWarning;
        self.restart_scan_ms = running.started_mono_ms;
        let warns = match SearchQuality::of(search.code, search.warnings.as_deref()) {
            SearchQuality::RestartWarning => Some(true),
            SearchQuality::Clean => Some(false),
            SearchQuality::Unusable => None,
        };
        self.see_sign(driver, warns, None);
        let settles =
            is_whole(search) || (unreadable_only && self.journal.unreadable_only_scans == MAX_UNREADABLE_ONLY_SCANS);
        self.looked_after_boot |= running.settled && settles;
        if self.worker.state() == WorkerState::Idle && settles {
            self.last_full_scan_ms = Some(running.started_mono_ms);
            // Once it is too old, the same slot may have another one (`WU-18`).
            self.scanned_slot = None;
        }
        let waits = |update: &&RawUpdate| update.restart_required != Some(false);
        let waiting = search.updates.iter().filter(waits).filter_map(identity);
        if SearchQuality::of(search.code, search.warnings.as_deref()) == SearchQuality::Unusable {
            // What a partial answer does not name, it does not deny.
            self.waiting_for_restart.extend(waiting);
            return;
        }
        self.waiting_for_restart = waiting.collect();
        // The scan says what is there.
        self.fetched.clear();
        self.evicted.clear();
        let offered: BTreeSet<_> = search.updates.iter().filter_map(identity).collect();
        self.failed_downloads.retain(|identity, _| offered.contains(identity));
        self.journal.forget_tries(|identity| offered.contains(identity));
    }

    /// Follows up what a complete scan no longer offers, and writes down what somebody else installed (`WU-34`).
    fn observe(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        raw: &RawScan,
        running: &RunningScan,
        now: u64,
    ) {
        let Some(search) = raw.search.as_ref().ok().filter(|search| is_whole(search)) else { return };
        // While updates are paused the monthly ones are missing from every search (`WU-22`).
        let wall_ms = driver.wall_clock().unix_ms();
        if is_paused(&raw.before.pause, wall_ms) || is_paused(&raw.after.pause, wall_ms) {
            return;
        }
        let offered: BTreeSet<_> = search.updates.iter().filter_map(identity).collect();
        let changed = moment(driver, estimator, now);
        let before = self.journal.clone();
        let source = judge_source(&raw.after);
        let mut unsettled = Watched::new();
        for (gone, offered_by) in before.watched().iter().filter(|(identity, _)| !offered.contains(identity)) {
            let found = work::among_installed(gone, raw.installed.as_ref()).filter(|_| running.settled);
            self.look_again |= !running.settled;
            // An outcome that is open says by itself what becomes of the update.
            let Some(found) = found.filter(|_| !before.has_open_install(gone)) else {
                unsettled.insert(gone.clone(), offered_by.clone());
                continue;
            };
            let Some(state) = found else {
                // Nobody tried to install it, so there is no outcome. Another source may only not have it.
                if *offered_by != source {
                    unsettled.insert(gone.clone(), offered_by.clone());
                }
                continue;
            };
            let mut id = [0; 16];
            let outcome = |id| PatchOutcome {
                outcome_id: Id::from_bytes(id),
                operation: OutcomeOperation::Observed,
                identity: gone.clone(),
                state,
                started: running.started,
                changed,
                licence_accepted: false,
                hresult: None,
                policy_sha256: None,
            };
            if driver.rng().fill_bytes(&mut id).is_err() || !self.journal.observe(outcome(id)) {
                unsettled.insert(gone.clone(), offered_by.clone());
            }
        }
        if self.journal.watch(&offered, &source, unsettled) && !self.save_journal(driver) {
            // Not on disk, so not known. The next complete scan finds the same again.
            self.journal = before;
        }
    }

    /// Plans what follows an attempt (`WU-18`).
    fn after_attempt(
        &mut self,
        driver: &dyn AgentDriver,
        timing: &PatchTiming,
        result: ScanResult,
        only_restart: bool,
        retry_unreadable: bool,
        now: u64,
    ) {
        if !retry_unreadable && (result == ScanResult::Succeeded || (result == ScanResult::Incomplete && only_restart))
        {
            self.failures = 0;
            return;
        }
        let hours = 1_u64 << self.failures.min(3);
        // Never slower than the schedule, also when tests or a policy make that short.
        let wait = with_jitter(driver, (hours * HOUR_MS).min(timing.scan_interval_ms));
        self.failures = self.failures.saturating_add(1);
        let retry = now.saturating_add(wait);
        if retry < self.next_regular_mono_ms {
            self.next_scan = Some((retry, ScanTrigger::Retry));
        }
    }

    /// Builds a snapshot and remembers what was offered (`WU-22`, `WU-48`, `WU-115`).
    fn snapshot(
        &mut self,
        search: &RawSearch,
        source: &PatchSource,
        paused: bool,
        observed: Moment,
        server_now_ms: u64,
    ) -> (PatchSnapshot, BTreeSet<UpdateIdentity>) {
        let mut incomplete = BTreeSet::new();
        let mut merged: BTreeMap<UpdateIdentity, Merged<'_>> = BTreeMap::new();
        for raw in &search.updates {
            let Some(identity) = identity(raw) else {
                incomplete.insert(IncompleteReason::Unreadable);
                continue;
            };
            let entry = Merged::new(raw);
            match merged.entry(identity) {
                Entry::Vacant(slot) => {
                    slot.insert(entry);
                }
                Entry::Occupied(slot) => {
                    let (identity, earlier) = slot.remove_entry();
                    merged.insert(identity, earlier.join(entry));
                }
            }
        }

        self.state.scans = self.state.scans.saturating_add(1);
        for (identity, update) in &merged {
            let key = SeenKey { identity: identity.clone(), kind: source.kind, service_id: source.service_id.clone() };
            let seen = self.state.seen.entry(key).or_insert(Seen { first_ms: None, scan: 0 });
            seen.first_ms = seen.first_ms.or(update.chosen.changed_ms).filter(|at| *at <= MAX_INT_U64);
            seen.scan = self.state.scans;
        }
        self.forget_oldest();
        let offered_before: BTreeSet<&str> =
            self.state.seen.keys().map(|key| key.identity.update_id().as_str()).collect();

        let mut updates = Vec::with_capacity(merged.len());
        for (identity, update) in &merged {
            let raw = update.chosen;
            let kbs = raw.kbs.as_ref().map(|kbs| collect_kbs(kbs.iter().map(String::as_str)));
            let unread_kbs = kbs.is_none();
            let mut kbs = kbs.unwrap_or_default();
            kbs.truncated |= unread_kbs;
            if update.unreadable {
                incomplete.insert(IncompleteReason::Unreadable);
            }
            let classification = Classification::from_category_ids(raw.category_ids.iter().map(String::as_str));
            let key = SeenKey { identity: identity.clone(), kind: source.kind, service_id: source.service_id.clone() };
            let first_ms = self.state.seen.get(&key).and_then(|seen| seen.first_ms);
            let supersedes: BTreeSet<Id> = update
                .supersedes
                .iter()
                .filter(|id| *id != identity.update_id() && offered_before.contains(id.as_str()))
                .cloned()
                .collect();
            let attention = if update.licence_open {
                Some(AttentionReason::LicenceTerms)
            } else if update.asks_user {
                Some(AttentionReason::UserInput)
            } else if update.hidden {
                Some(AttentionReason::HiddenLocally)
            } else {
                None
            };
            updates.push(OfferedUpdate {
                identity: identity.clone(),
                title: update.title.clone(),
                classification,
                severity: raw.severity.as_deref().and_then(PatchSeverity::from_msrc),
                optional: update.optional,
                beta: update.beta,
                hidden: update.hidden,
                downloaded: update.downloaded,
                max_download_bytes: raw.max_download_bytes.filter(|bytes| *bytes <= MAX_INT_U64),
                evidence: evidence(source.kind, first_ms, server_now_ms),
                // Compared only when both are there: a time that could not be read has not changed.
                evidence_changed: raw.changed_ms.is_some_and(|at| first_ms.is_some_and(|first| first != at)),
                supersedes: supersedes.into_iter().take(MAX_SUPERSEDES).collect(),
                // Said by [`Self::complete`], which every report passes.
                decision: PatchDecision::AwaitingApproval,
                eligible_at_ms: None,
                attention,
                kbs,
            });
        }

        let other_warning = search
            .warnings
            .as_ref()
            .is_none_or(|warnings| warnings.iter().any(|warning| *warning != WARNING_RESTART_REQUIRED));
        if other_warning || OperationResultCode::from_code(search.code) != Some(OperationResultCode::Succeeded) {
            incomplete.insert(IncompleteReason::Source);
        }
        if search.warnings.as_ref().is_some_and(|warnings| warnings.contains(&WARNING_RESTART_REQUIRED)) {
            incomplete.insert(IncompleteReason::Restart);
        }
        if paused {
            incomplete.insert(IncompleteReason::Paused);
        }
        // Several entries of one identity are one update. What was not read at all counts as returned.
        let unread = search.returned.saturating_sub(u32::try_from(search.updates.len()).unwrap_or(u32::MAX));
        let offered = u32::try_from(updates.len()).unwrap_or(u32::MAX).saturating_add(unread);
        if unread > 0 || updates.len() > MAX_PATCH_UPDATES {
            incomplete.insert(IncompleteReason::Cut);
        }
        // `WU-64`, `Q-227`: before truncating the snapshot to 128 updates (and using the full `WU-115`-merged
        // `supersedes` plus `journal.replaces()` before `MAX_SUPERSEDES` truncation), mark every directly unreadable
        // update (and any `kbs.truncated` update), every update reachable from it via supersession or sharing its
        // `UpdateID`, and for `supersedes_unreadable` every update sharing a KB or classification group.
        let mut edges: BTreeMap<Id, BTreeSet<Id>> = self.journal.replaces().clone();
        for (identity, from) in &merged {
            let older = from.supersedes.iter().filter(|id| *id != identity.update_id()).cloned();
            edges.entry(identity.update_id().clone()).or_default().extend(older);
        }
        let mut unreadable_ids: BTreeSet<Id> = BTreeSet::new();
        for update in &updates {
            let Some(from) = merged.get(&update.identity) else { continue };
            if from.unreadable || update.kbs.truncated {
                unreadable_ids.insert(update.identity.update_id().clone());
            }
            if from.supersedes_unreadable {
                for other in &updates {
                    let shares_kb = !update.kbs.numbers.is_empty()
                        && update.kbs.numbers.iter().any(|kb| other.kbs.numbers.contains(kb));
                    if update.classification == Classification::Unknown
                        || shares_kb
                        || same_supersession_group(update.classification, other.classification)
                    {
                        unreadable_ids.insert(other.identity.update_id().clone());
                    }
                }
            }
        }
        let mut stack: Vec<Id> = unreadable_ids.iter().cloned().collect();
        while let Some(newer) = stack.pop() {
            for older in edges.get(&newer).into_iter().flatten() {
                if unreadable_ids.insert(older.clone()) {
                    stack.push(older.clone());
                }
            }
        }
        cut(&mut updates, MAX_PATCH_UPDATES);
        let unreadable = updates
            .iter()
            .filter(|update| unreadable_ids.contains(update.identity.update_id()))
            .map(|update| update.identity.clone())
            .collect();
        let snapshot = PatchSnapshot {
            observed,
            source: source.clone(),
            incomplete: incomplete.into_iter().collect(),
            offered,
            last_complete: None,
            updates,
        };
        (snapshot, unreadable)
    }

    fn forget_oldest(&mut self) {
        let excess = self.state.seen.len().saturating_sub(MAX_SEEN);
        if excess > 0 {
            let mut by_age: Vec<(u64, SeenKey)> =
                self.state.seen.iter().map(|(key, seen)| (seen.scan, key.clone())).collect();
            by_age.sort();
            for (_, key) in by_age.into_iter().take(excess) {
                self.state.seen.remove(&key);
            }
        }
    }

    fn look_ended(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        env: &RawEnvironment,
        now: u64,
    ) {
        self.inherited_is_quiet = env.busy == Some(false);
        self.meet_boot(driver, estimator, env, now);
        self.see_environment(driver, env);
        if self.worker.is_inheriting() {
            self.look_at_inherited(driver, env.busy);
        }
        let mut report = self.draft(driver, estimator, now);
        self.apply_environment(&mut report, env);
        report.control = self.control(&report);
        self.meet_hold(driver, env, report.manager, now);
        self.say_hold(driver, &mut report);
        self.keep_if_changed(driver, report);
    }

    /// Decides about the hold on what a look has found, and lets the thread do it (`WU-16`).
    fn meet_hold(&mut self, driver: &mut dyn AgentDriver, env: &RawEnvironment, manager: UpdateManager, now: u64) {
        let wall_ms = driver.wall_clock().unix_ms();
        self.hold.found(env.hold.clone(), wall_ms, now);
        self.hold.settle();
        self.has_other_owner = manager == UpdateManager::Elsewhere || env.domain == Some(true);
        let facts = HoldFacts {
            wish: self.plan.wish,
            is_alone: manager == UpdateManager::None,
            has_owner: self.has_other_owner,
            is_free: env.domain == Some(false) && env.mdm_registered == Some(false),
            is_candidate: self.is_candidate,
            wall_ms,
            now,
        };
        let Some(order) = self.hold.order(&facts) else { return };
        if driver.patch_backend().is_some_and(|backend| backend.start_hold(order)) {
            // Like a look: nothing else is asked of the thread meanwhile, and one that hangs is noticed.
            (self.looking, self.look_began_ms, self.hold_order) = (true, self.awake_ms, Some(order));
        }
    }

    /// This PC is nobody's now: its agent was revoked, or is not enrolled. So nobody patches it, and Windows does again
    /// (`WU-16`). What still runs is brought to its end as always. Nothing new is begun, and nothing is asked of Windows once
    /// there is nothing to give back.
    pub fn let_go(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        now: u64,
    ) {
        if driver.patch_backend().is_none() {
            return;
        }
        if std::mem::replace(&mut self.plan.wish, HoldWish::No) != HoldWish::No {
            // As with a policy that says so: at once, and not at the next look that was due anyway.
            self.next_look_mono_ms = now;
        }
        let inputs = PatchInputs { permission: None, request: None, machine_in_use: true };
        self.attend(driver, estimator, timing, inputs, now);
        let is_idle = matches!(self.worker.state(), WorkerState::Idle | WorkerState::RescanRequired);
        if is_idle && !self.looking && self.hold.may_hold() && now >= self.next_look_mono_ms {
            self.next_look_mono_ms = now.saturating_add(LOOK_WHILE_NOBODYS_MS);
            self.start_look(driver, false);
        }
    }

    fn say_hold(&self, driver: &dyn AgentDriver, report: &mut PatchReport) {
        let updates = report.snapshot.iter().flat_map(|snapshot| &snapshot.updates);
        let is_missing = updates.into_iter().any(OfferedUpdate::is_in_scope);
        let wall_ms = driver.wall_clock().unix_ms();
        let is_missed = self.plan.wish != HoldWish::No && !self.has_other_owner;
        let of = SaidOf { is_missed, is_missing };
        if let Some(said) = self.hold.say(report.hold, of, report.collected, wall_ms) {
            report.hold = Some(said);
            report.automatic_updates =
                if self.hold.is_held() { AutomaticUpdates::Held } else { AutomaticUpdates::Left };
        }
    }

    fn refresh_control(&mut self, driver: &dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) {
        self.publish(driver, estimator, now);
    }

    /// Makes a new report if the present state is not what the last one says (`WU-98`).
    fn publish(&mut self, driver: &dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) {
        let report = self.draft(driver, estimator, now);
        self.keep_if_changed(driver, report);
    }

    fn apply_environment(&mut self, report: &mut PatchReport, env: &RawEnvironment) {
        self.restart.machine_wants = env.restart_required;
        report.manager = judge_manager(env);
        report.source = judge_source(env);
        // An update of ours that waits for a restart is a need of its own, whatever the machine says of itself.
        // So is one without which Windows installs nothing more for us (`WU-74`).
        let ours = self.has_own_need();
        let cause = if ours { RestartCause::Ownrmm } else { RestartCause::Other };
        report.restart = match (env.restart_required, report.restart) {
            (Some(true), RestartReport::Needed(needed)) => RestartReport::Needed(PatchRestart { cause, ..needed }),
            (_, RestartReport::Needed(needed)) if ours => RestartReport::Needed(PatchRestart { cause, ..needed }),
            (None, _) if !ours => RestartReport::Unknown,
            (Some(false), _) if !ours => RestartReport::None,
            _ => RestartReport::Needed(pending(cause, report.collected)),
        };
        if self.restart.is_requested() {
            return self.say_request(report);
        }
        self.restart.say(&mut report.restart);
    }

    /// While an operator's request runs, the report speaks of that one (`WU-173`).
    fn say_request(&self, report: &mut PatchReport) {
        let since = match report.restart {
            RestartReport::Needed(needed) if needed.cause == RestartCause::Operator => needed.since,
            _ => match self.state.report.as_ref().map(|last| last.restart) {
                Some(RestartReport::Needed(last)) if last.cause == RestartCause::Operator => last.since,
                _ => report.collected,
            },
        };
        report.restart = RestartReport::Needed(pending(RestartCause::Operator, since));
        self.restart.say(&mut report.restart);
    }

    fn control(&self, report: &PatchReport) -> PatchControl {
        let missing = report.attempt.as_ref().is_some_and(|attempt| {
            attempt.result == ScanResult::Failed && attempt.hresult.is_some_and(|code| UNAVAILABLE.contains(&code))
        });
        if self.is_stuck() || self.look_hangs {
            PatchControl::Held(HeldReason::WuaStuck)
        } else if missing {
            PatchControl::Held(HeldReason::WuaUnavailable)
        } else if self.allowed.is_none() && !self.plan.enforces() {
            PatchControl::Observe
        } else {
            match report.manager {
                UpdateManager::None | UpdateManager::SourceOnly => PatchControl::Enforce,
                UpdateManager::Elsewhere => PatchControl::Held(HeldReason::ManagedElsewhere),
                UpdateManager::Unknown => PatchControl::Held(HeldReason::ManagerUnknown),
            }
        }
    }

    /// Fills in what the engine knows and a scan does not.
    fn complete(&self, report: &mut PatchReport, server_now_ms: Option<u64>) {
        report.restarts_left = self.restart.left();
        self.say_last_restart(report);
        if self.restart.is_requested() {
            return self.say_request(report);
        }
        if let RestartReport::Needed(PatchRestart { cause: RestartCause::Operator, since, .. }) = report.restart {
            // The request is over. What is left is what the machine wants by itself.
            report.restart = match self.restart.machine_wants {
                Some(true) => RestartReport::Needed(pending(RestartCause::Other, since)),
                Some(false) => RestartReport::None,
                None => RestartReport::Unknown,
            };
        }
        if self.has_own_need() {
            // Known since the last look at the machine, which said nothing of it or took it for somebody else's.
            let own = |since| pending(RestartCause::Ownrmm, since);
            report.restart = match report.restart {
                RestartReport::Needed(needed) if needed.cause != RestartCause::Other => RestartReport::Needed(needed),
                RestartReport::Needed(needed) => RestartReport::Needed(own(needed.since)),
                _ => RestartReport::Needed(own(report.collected)),
            };
        }
        self.restart.say(&mut report.restart);
        self.plan.say(report);
        if let Some((policy, _)) = &self.allowed {
            report.policy_sha256 = Some(*policy);
        }
        report.blocked = if report.control == PatchControl::Enforce { self.blocked } else { None };
        report.outcomes = self.outcomes_to_send();
        if let Some(snapshot) = &mut report.snapshot {
            self.judge_updates(snapshot, server_now_ms);
        }
    }

    /// The outcomes that the server has not confirmed, at most as many as fit (`WU-98`, `PR-193`).
    fn outcomes_to_send(&self) -> Vec<PatchOutcome> {
        let waiting = self.journal.unconfirmed();
        let mut chosen: Vec<PatchOutcome> = match &self.suspicion {
            Suspicion::None => waiting.into_iter().take(MAX_PATCH_OUTCOMES).cloned().collect(),
            Suspicion::Bare(_) => Vec::new(),
            Suspicion::Alone(ids) => {
                waiting.into_iter().filter(|outcome| ids.last() == Some(&outcome.outcome_id)).cloned().collect()
            }
        };
        chosen.sort_by(|a, b| a.outcome_id.cmp(&b.outcome_id));
        chosen
    }

    /// The next report: what the last one said, at the present time, under a new identifier (`WU-116`).
    fn draft(&self, driver: &dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) -> PatchReport {
        let collected = moment(driver, estimator, now);
        let mut report = self.state.report.clone().unwrap_or(PatchReport {
            report_id: Id::from_bytes([0; 16]),
            sequence: 1,
            collected,
            policy_sha256: None,
            control: PatchControl::Observe,
            manager: UpdateManager::Unknown,
            source: UNKNOWN_SOURCE,
            automatic_updates: AutomaticUpdates::Left,
            hold: None,
            blocked: None,
            unknown_settings: Vec::new(),
            attempt: None,
            snapshot: None,
            outcomes: Vec::new(),
            restart: RestartReport::Unknown,
            next_window: None,
            missed_window: None,
            restarts_left: None,
            last_restart: None,
            raised_settings: Vec::new(),
        });
        report.collected = collected;
        report.control = self.control(&report);
        self.say_hold(driver, &mut report);
        self.complete(&mut report, estimator.estimate_ms(now));
        report
    }

    fn keep_if_changed(&mut self, driver: &dyn AgentDriver, report: PatchReport) {
        let same = self
            .state
            .report
            .as_ref()
            .is_some_and(|last| PatchReport { collected: report.collected, ..last.clone() } == report);
        if !same {
            self.keep(driver, report);
        }
    }

    /// Makes `report` the latest one: a new identifier, the next sequence, and on disk before it is sent.
    fn keep(&mut self, driver: &dyn AgentDriver, mut report: PatchReport) {
        let mut id = [0; 16];
        if driver.rng().fill_bytes(&mut id).is_err() {
            return;
        }
        report.report_id = Id::from_bytes(id);
        report.sequence = self.state.next_sequence.clamp(1, MAX_INT_U64);
        self.state.next_sequence = report.sequence.saturating_add(1).min(MAX_INT_U64);
        self.state.report = Some(report);
        self.state.confirmed = false;
        self.in_flight = None;
        self.save(driver);
    }

    fn save(&self, driver: &dyn AgentDriver) {
        let saved = self
            .state
            .encode()
            .and_then(|record| write_atomic(driver.storage(), PATCH_STATE_PATH, &record, driver.rng()));
        if let Err(StoreError::Storage(error)) = saved {
            driver.log().record(LogEvent::StoreFailure { area: "patch", error });
        }
    }

    /// A new connection: whatever is not confirmed is sent again on it (`WU-116`).
    pub fn on_session_start(&mut self) {
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// The connection ended.
    pub fn on_session_ended(&mut self) {
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// Sends the latest report if the server has not confirmed it (`WU-98`, `WU-116`).
    ///
    /// # Errors
    ///
    /// [`TransportError`] if the connection fails.
    pub fn flush(&mut self, ctx: &mut PatchSessionCtx<'_>, now: u64) -> Result<(), TransportError> {
        if !ctx.has_patch || self.paused_for_session || self.state.confirmed || !self.may_send(&ctx.timing, now) {
            return Ok(());
        }
        while let Some(report) = self.state.report.clone() {
            let seq = *ctx.send_seq;
            let sequence = report.sequence;
            let framed = Framed { seq, re: None, frame: AgentFrame::PatchReport(Box::new(report)) };
            if let Ok(bytes) = framed.encode(ctx.limits) {
                *ctx.send_seq = seq.saturating_add(1);
                ctx.session.send_text(&bytes, ctx.driver.rng())?;
                if self.last_sent_sequence != Some(sequence) {
                    self.last_sent_sequence = Some(sequence);
                    self.last_new_report_mono_ms = Some(now);
                }
                self.in_flight = Some(InFlight { frame_seq: seq, sent_mono_ms: now });
                return Ok(());
            }
            // Only a server that lowered its limits refuses the size of a valid report.
            if !self.shorten(ctx.driver) {
                break;
            }
        }
        // Nothing is left to leave out. The next change makes another report.
        self.state.confirmed = true;
        Ok(())
    }

    /// Halves the list of a report that does not fit. `false` if there is nothing left to halve.
    fn shorten(&mut self, driver: &dyn AgentDriver) -> bool {
        let Some(mut report) = self.state.report.clone() else { return false };
        let Some(snapshot) = report.snapshot.as_mut().filter(|snapshot| !snapshot.updates.is_empty()) else {
            return false;
        };
        let keep = snapshot.updates.len() / 2;
        cut(&mut snapshot.updates, keep);
        if !snapshot.incomplete.contains(&IncompleteReason::Cut) {
            snapshot.incomplete.push(IncompleteReason::Cut);
            snapshot.incomplete.sort_unstable();
        }
        self.keep(driver, report);
        true
    }

    /// As if another report had gone just now.
    #[cfg(test)]
    pub(crate) const fn sent_just_now(&mut self, now: u64) {
        (self.last_new_report_mono_ms, self.last_sent_sequence, self.in_flight) = (Some(now), None, None);
    }

    /// Whether the latest report may go now.
    pub(crate) fn may_send(&self, timing: &PatchTiming, now: u64) -> bool {
        if let Some(sent) = &self.in_flight {
            return now.saturating_sub(sent.sent_mono_ms) >= timing.ack_timeout_ms;
        }
        let resend = self.state.report.as_ref().map(|report| report.sequence) == self.last_sent_sequence;
        resend
            || self.restart.is_urgent()
            || self.last_new_report_mono_ms.is_none_or(|at| now.saturating_sub(at) >= timing.report_interval_ms)
    }

    /// The server's answer (`PR-193`).
    pub fn on_report_ack(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        ack: &PatchReportAck,
        now: u64,
    ) {
        let Some(report) = &self.state.report else { return };
        if self.state.confirmed || report.report_id != ack.report_id || report.sequence != ack.sequence {
            return;
        }
        self.in_flight = None;
        match ack.status {
            PatchAckStatus::Accepted | PatchAckStatus::Duplicate => {
                let sent = report.outcomes.clone();
                self.state.confirmed = true;
                // `PR-193`, item 2: only in the state in which that report carried them.
                if self.journal.confirm(&sent) {
                    self.save_journal(driver);
                }
                if let Some(report) = &mut self.state.report {
                    report.outcomes.clear();
                }
                self.save(driver);
                let duplicate = ack.status == PatchAckStatus::Duplicate;
                driver.log().record(LogEvent::PatchReportDelivered { sequence: ack.sequence, duplicate });
                self.suspicion = match std::mem::take(&mut self.suspicion) {
                    // Without the outcomes it was accepted, so one of them was at fault.
                    Suspicion::Bare(ids) => Suspicion::Alone(ids),
                    Suspicion::Alone(ids) => next_alone(ids),
                    Suspicion::None => Suspicion::None,
                };
                self.send_what_is_left(driver, estimator, now);
            }
            PatchAckStatus::Stale => {
                // The record was lost and the count began again. The present state goes out after the stored one.
                let stored = ack.accepted.as_ref().map_or(ack.sequence, |(sequence, _)| *sequence);
                self.state.next_sequence = self.state.next_sequence.max(stored.saturating_add(1)).min(MAX_INT_U64);
                self.last_new_report_mono_ms = None;
                let report = self.draft(driver, estimator, now);
                self.keep(driver, report);
            }
            PatchAckStatus::Rejected => {
                let reason = ack.reason.unwrap_or(PatchRejectReason::InvalidReport);
                driver.log().record(LogEvent::PatchReportRejected { reason: reason.as_str() });
                match reason {
                    PatchRejectReason::ArchivedTenant => self.paused_for_session = true,
                    PatchRejectReason::InvalidReport => {
                        let sent: Vec<Id> = report.outcomes.iter().map(|outcome| outcome.outcome_id.clone()).collect();
                        self.state.confirmed = true;
                        self.save(driver);
                        self.suspicion = match std::mem::take(&mut self.suspicion) {
                            Suspicion::Alone(ids) => {
                                for id in &sent {
                                    self.journal.drop_outcome(id);
                                }
                                self.save_journal(driver);
                                next_alone(ids)
                            }
                            Suspicion::None if !sent.is_empty() => Suspicion::Bare(sent),
                            // Refused without any: they are not at fault, and stay unconfirmed.
                            Suspicion::None | Suspicion::Bare(_) => return,
                        };
                        let report = self.draft(driver, estimator, now);
                        self.keep(driver, report);
                    }
                }
            }
        }
    }

    /// Outcomes that the confirmed report did not carry make a new one (`WU-116`).
    fn send_what_is_left(&mut self, driver: &dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) {
        if !self.outcomes_to_send().is_empty() {
            let report = self.draft(driver, estimator, now);
            self.keep(driver, report);
        }
    }

    /// An `error` that answers the report that is under way.
    pub fn on_server_error(&mut self, driver: &dyn AgentDriver, code: &str, re: Option<u64>) {
        if self.in_flight.as_ref().map(|sent| sent.frame_seq) != re || re.is_none() {
            return;
        }
        self.in_flight = None;
        if code == ErrorFrame::INVALID || code == ErrorFrame::UNKNOWN_TYPE {
            self.state.confirmed = true;
            self.save(driver);
        } else {
            self.paused_for_session = true;
        }
    }

    /// When the next [`Self::let_go`] has something to do, or `None`.
    #[must_use]
    pub fn next_wake_while_nobodys(&self, now: u64) -> Option<u64> {
        if self.look_hangs {
            Some(now.saturating_add(ALLOWED_WAKE_MS))
        } else if self.looking || self.running.is_some() || self.work.is_some() || self.verify_due {
            Some(now.saturating_add(POLL_WAKE_MS))
        } else {
            self.hold.may_hold().then_some(self.next_look_mono_ms)
        }
    }

    /// When the next tick or flush has something to do.
    #[must_use]
    pub fn next_wake_mono_ms(&self, now: u64, has_patch: bool, timing: &PatchTiming) -> u64 {
        let due = self.next_scan.map_or(now, |(due, _)| due);
        // What is held back must not keep the loop turning.
        let due = if self.restart.hold == Hold::All { due.max(now.saturating_add(POLL_WAKE_MS)) } else { due };
        let mut wake = self.next_look_mono_ms.min(due);
        if self.worker.is_inheriting() {
            // The ordinary times do not count meanwhile, and may lie in the past.
            let scan = if self.inherited_is_quiet { self.next_inherited_scan_ms } else { u64::MAX };
            wake = self.next_inherited_look_ms.min(scan);
        }
        if self.look_hangs {
            wake = now.saturating_add(ALLOWED_WAKE_MS);
        } else if self.looking || self.running.is_some() || self.work.is_some() || self.verify_due {
            wake = now.saturating_add(POLL_WAKE_MS);
        } else if self.asked.is_some() {
            wake = wake.min(now.saturating_add(POLL_WAKE_MS));
        } else if self.allowed.is_some() {
            wake = wake.min(now.saturating_add(ALLOWED_WAKE_MS));
        }
        if has_patch && !self.paused_for_session && !self.state.confirmed {
            let send = match (&self.in_flight, self.last_new_report_mono_ms) {
                (Some(sent), _) => sent.sent_mono_ms.saturating_add(timing.ack_timeout_ms),
                (None, Some(_)) if self.restart.is_urgent() => now,
                (None, Some(at)) => at.saturating_add(timing.report_interval_ms),
                (None, None) => now,
            };
            wake = wake.min(send);
        }
        wake
    }
}

/// A restart that somebody needs and that has not begun.
const fn pending(cause: RestartCause, since: Moment) -> PatchRestart {
    PatchRestart {
        state: RestartState::Pending,
        cause,
        since,
        until_ms: None,
        snoozes_used: 0,
        problem: None,
        people: None,
    }
}

/// Goes on to the next suspect.
fn next_alone(mut ids: Vec<Id>) -> Suspicion {
    ids.pop();
    if ids.is_empty() { Suspicion::None } else { Suspicion::Alone(ids) }
}

fn identity(raw: &RawUpdate) -> Option<UpdateIdentity> {
    UpdateIdentity::from_windows(raw.update_id.as_deref()?, raw.revision?).ok()
}

/// Release evidence as a source of this kind gives it, or none (`WU-48`, item 4).
fn evidence(kind: SourceKind, first_ms: Option<u64>, now_ms: u64) -> Option<ReleaseEvidence> {
    let kind = match kind {
        SourceKind::WindowsUpdate | SourceKind::MicrosoftUpdate => EvidenceKind::Published,
        SourceKind::Wsus => EvidenceKind::ServerDeployed,
        SourceKind::Other | SourceKind::Unknown => return None,
    };
    let at_ms = first_ms?;
    let believable = at_ms >= OLDEST_EVIDENCE_MS && at_ms <= now_ms.saturating_add(EVIDENCE_AHEAD_MS);
    believable.then_some(ReleaseEvidence { kind, at_ms })
}

pub(crate) fn moment(driver: &dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) -> Moment {
    match estimator.estimate_ms(now) {
        Some(at_ms) => Moment { at_ms: at_ms.min(MAX_INT_U64), time_source: InventoryTimeSource::ServerEstimate },
        None => Moment {
            at_ms: driver.wall_clock().unix_ms().min(MAX_INT_U64),
            time_source: InventoryTimeSource::DeviceWallClock,
        },
    }
}

/// `value`, moved by a random amount within ±10%.
fn with_jitter(driver: &dyn AgentDriver, value: u64) -> u64 {
    let tenth = value / 10;
    driver.rng().uniform_u64(value - tenth, value.saturating_add(tenth)).unwrap_or(value)
}

pub(crate) fn can_read_patch_state(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, PATCH_STATE_PATH, MAX_STATE_BYTES, PatchState::decode)
}
