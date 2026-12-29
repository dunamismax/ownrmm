//! Windows Update: identity, asynchronous work, partial results and the patch report
//! (`docs/spec/patching.md`, `WU-5` to `WU-11`, `WU-20` to `WU-35`; `docs/spec/protocol.md`, `PR-191` to
//! `PR-193`).
//!
//! Pure: no clock, no I/O and no COM. The agent's Windows code reads raw values from the Windows Update
//! Agent, passes them in as integers and text, and acts on what these functions answer. Nothing here panics
//! on any input, and a value this module does not know always becomes the cautious one.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::encoding::{Id, Sha256Hex, require};
use crate::error::DecodeError;
use crate::intent::{MAX_FLOOR_SETTING_NAMES, validate_floor_setting_names};
use crate::inventory::InventoryTimeSource;
use crate::json::{MAX_INT, Value};

/// Optional protocol v1 feature that carries patch reports (`PR-191`).
pub const PATCH_FEATURE: &str = "patch.v1";

/// Most updates in one snapshot (`PR-192`). A snapshot that would hold more is cut and is incomplete.
pub const MAX_PATCH_UPDATES: usize = 128;

/// Most outcomes in one report (`PR-192`).
pub const MAX_PATCH_OUTCOMES: usize = 64;

/// Most KB numbers kept for one update (`WU-7`).
pub const MAX_KB_NUMBERS: usize = 16;

/// Most superseded identifiers reported for one update (`PR-192`).
pub const MAX_SUPERSEDES: usize = 16;

/// Longest title in bytes (`WU-11`).
pub const MAX_TITLE_BYTES: usize = 200;

/// Most setting names in `unknown_settings` (`PR-192`).
pub const MAX_UNKNOWN_SETTINGS: usize = 32;

/// How many complete searches in a row find nothing before an update counts as not installed (`WU-34`).
pub const NOTHING_FOUND_LIMIT: u8 = 3;

/// Most snoozes a policy can give (`WU-53`), and so the most a report can count.
pub const MAX_SNOOZES: u32 = 20;

/// Longest time a search may take (`WU-27`).
pub const SEARCH_LIMIT_MS: u64 = 3_600_000;

/// Longest time a download may take (`WU-27`).
pub const DOWNLOAD_LIMIT_MS: u64 = 21_600_000;

/// Longest time an install may take (`WU-27`).
pub const INSTALL_LIMIT_MS: u64 = 10_800_000;

/// How long an operation has to end after its cancellation was requested (`WU-28`).
pub const ABORT_GRACE_MS: u64 = 900_000;

/// `2015-07-29T00:00:00Z`, the day Windows 10 was released: no release evidence can be older (`WU-48`, item 4).
pub const OLDEST_EVIDENCE_MS: u64 = 1_438_128_000_000;

/// How far ahead of the server's clock release evidence may lie (`WU-48`, item 4).
pub const EVIDENCE_AHEAD_MS: u64 = 300_000;

const MAX_INT_U64: u64 = MAX_INT.unsigned_abs();

/// Whether both peers announced [`PATCH_FEATURE`] (`PR-191`).
#[must_use]
pub fn patch_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == PATCH_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// The age at which a snapshot is stale: two missed scans with their jitter (`WU-25`). Stale at equality.
#[must_use]
pub const fn snapshot_stale_after_ms(scan_interval_hours: u32) -> u64 {
    (scan_interval_hours as u64) * 7_920_000
}

/// An enumeration with one name for each value, the same on the wire, in the database and for the console.
macro_rules! names {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
        pub enum $name { $($(#[$vmeta])* #[serde(rename = $text)] $variant,)+ }

        impl $name {
            /// Every value, in the order of the specification.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The name of this value.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }

            /// Reads a name. `None` for one this version does not know.
            #[must_use]
            pub fn parse(text: &str) -> Option<Self> {
                match text { $($text => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

// ---------------------------------------------------------------------------------------------------------
// An update (section 2)
// ---------------------------------------------------------------------------------------------------------

/// One update: an `UpdateID` together with one revision, and never one without the other (`WU-5`, `WU-6`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateIdentity {
    update_id: Id,
    revision: u32,
}

impl UpdateIdentity {
    /// An identity from parts that were already read.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the revision is over 2,147,483,647.
    pub fn new(update_id: Id, revision: u32) -> Result<Self, DecodeError> {
        require(revision <= i32::MAX.unsigned_abs())?;
        Ok(Self { update_id, revision })
    }

    /// Reads what the Windows Update Agent returns: a UUID in any case and a signed revision.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for text that is not a UUID or a negative revision. The caller then drops
    /// the update and its snapshot is incomplete (`WU-37`).
    pub fn from_windows(update_id: &str, revision: i32) -> Result<Self, DecodeError> {
        let update_id = Id::parse(&update_id.to_ascii_lowercase())?;
        Self::new(update_id, u32::try_from(revision).map_err(|_| DecodeError::Invalid)?)
    }

    /// The identifier that all revisions share.
    #[must_use]
    pub const fn update_id(&self) -> &Id {
        &self.update_id
    }

    /// The revision.
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }
}

/// The KB numbers of one update: none, one or several (`WU-7`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KbNumbers {
    /// Ascending, none twice, at most [`MAX_KB_NUMBERS`].
    pub numbers: Vec<u32>,
    /// Whether valid numbers were left out.
    pub truncated: bool,
}

/// Reads one KB number: decimal digits, with an optional leading `KB` (`WU-7`).
#[must_use]
pub fn parse_kb(text: &str) -> Option<u32> {
    let text = text.trim();
    let digits = match text.get(..2) {
        Some(prefix) if prefix.eq_ignore_ascii_case("kb") => text.get(2..)?,
        _ => text,
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|number| *number > 0)
}

/// Collects an update's KB numbers and drops what is not one (`WU-7`).
#[must_use]
pub fn collect_kbs<'a>(texts: impl IntoIterator<Item = &'a str>) -> KbNumbers {
    let mut kept = BTreeSet::new();
    let mut truncated = false;
    for number in texts.into_iter().filter_map(parse_kb) {
        kept.insert(number);
        // Keeping the smallest makes the result independent of the order Windows used, and the set bounded.
        if kept.len() > MAX_KB_NUMBERS {
            kept.pop_last();
            truncated = true;
        }
    }
    KbNumbers { numbers: kept.into_iter().collect(), truncated }
}

/// Makes a title from the endpoint safe to carry: no control character, at most [`MAX_TITLE_BYTES`] (`WU-11`).
#[must_use]
pub fn clean_title(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars().filter(|ch| !ch.is_control()) {
        if out.len() + ch.len_utf8() > MAX_TITLE_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

names! {
    /// What kind of update this is, by Microsoft's category identifiers (`WU-8`).
    Classification {
        /// Application.
        Application = "application",
        /// Connectors.
        Connectors = "connectors",
        /// Critical updates.
        CriticalUpdates = "critical_updates",
        /// Definition updates, which Defender fetches for itself.
        DefinitionUpdates = "definition_updates",
        /// Developer kits.
        DeveloperKits = "developer_kits",
        /// Feature packs.
        FeaturePacks = "feature_packs",
        /// Guidance.
        Guidance = "guidance",
        /// Security updates.
        SecurityUpdates = "security_updates",
        /// Service packs.
        ServicePacks = "service_packs",
        /// Tools.
        Tools = "tools",
        /// Update rollups.
        UpdateRollups = "update_rollups",
        /// Updates.
        Updates = "updates",
        /// Feature updates, which OwnRMM never installs (`WU-2`).
        Upgrades = "upgrades",
        /// None of the published identifiers, or more than one.
        Unknown = "unknown",
    }
}

/// Microsoft's classification identifiers (`ff357803`, dated 2016-10-19, read 2026-12-22), compared with the
/// page by script. The last is not on the page: Windows itself lists it, as `Upgrades`, among the root
/// categories of a search (`patching.md`, section 16, item 3).
const CLASSIFICATION_IDS: [(&str, Classification); 13] = [
    ("5c9376ab-8ce6-464a-b136-22113dd69801", Classification::Application),
    ("434de588-ed14-48f5-8eed-a15e09a991f6", Classification::Connectors),
    ("e6cf1350-c01b-414d-a61f-263d14d133b4", Classification::CriticalUpdates),
    ("e0789628-ce08-4437-be74-2495b842f43b", Classification::DefinitionUpdates),
    ("e140075d-8433-45c3-ad87-e72345b36078", Classification::DeveloperKits),
    ("b54e7d24-7add-428f-8b75-90a396fa584f", Classification::FeaturePacks),
    ("9511d615-35b2-47bb-927f-f73d8e9260bb", Classification::Guidance),
    ("0fa1201d-4330-4fa8-8ae9-b877473b6441", Classification::SecurityUpdates),
    ("68c5b0a3-d1a6-4553-ae49-01d3a7827828", Classification::ServicePacks),
    ("b4832bd8-e735-4761-8daf-37f882276dab", Classification::Tools),
    ("28bc880e-0592-4cbf-8f95-c79b17911d5f", Classification::UpdateRollups),
    ("cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83", Classification::Updates),
    ("3689bdc8-b205-4af4-8d4a-a63924c5e9d5", Classification::Upgrades),
];

impl Classification {
    /// The classification among an update's category identifiers (`WU-8`). Products are categories too, so
    /// an identifier that is not a classification is passed over.
    #[must_use]
    pub fn from_category_ids<'a>(ids: impl IntoIterator<Item = &'a str>) -> Self {
        let mut found = None;
        for id in ids {
            let known = CLASSIFICATION_IDS.iter().find(|(known, _)| known.eq_ignore_ascii_case(id));
            if let Some((_, classification)) = known {
                if found.is_some_and(|earlier| earlier != *classification) {
                    return Self::Unknown;
                }
                found = Some(*classification);
            }
        }
        found.unwrap_or(Self::Unknown)
    }
}

names! {
    /// Microsoft's severity rating (`WU-9`). An update without one has no severity.
    PatchSeverity {
        /// Critical.
        Critical = "critical",
        /// Important.
        Important = "important",
        /// Moderate.
        Moderate = "moderate",
        /// Low.
        Low = "low",
    }
}

impl PatchSeverity {
    /// Reads `MsrcSeverity`. Anything but the four published ratings is no severity (`WU-9`).
    #[must_use]
    pub fn from_msrc(text: &str) -> Option<Self> {
        Self::parse(&text.trim().to_ascii_lowercase())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Results (sections 4 and 5)
// ---------------------------------------------------------------------------------------------------------

/// The Windows Update Agent's `OperationResultCode` (`WU-20`, `WU-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationResultCode {
    /// 0: not started.
    NotStarted,
    /// 1: in progress.
    InProgress,
    /// 2: succeeded.
    Succeeded,
    /// 3: complete, with errors. The results might be incomplete.
    SucceededWithErrors,
    /// 4: failed.
    Failed,
    /// 5: cancelled.
    Aborted,
}

impl OperationResultCode {
    /// Reads the number. `None` for one that Microsoft does not document.
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::NotStarted),
            1 => Some(Self::InProgress),
            2 => Some(Self::Succeeded),
            3 => Some(Self::SucceededWithErrors),
            4 => Some(Self::Failed),
            5 => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// The warning of a search on a machine that waits for a restart, `WU_S_REBOOT_REQUIRED` (`WU-20`).
pub const WARNING_RESTART_REQUIRED: u32 = 0x0024_0005;

/// Whether an HRESULT is an error: its highest bit is set.
const fn is_error(hresult: u32) -> bool {
    hresult & 0x8000_0000 != 0
}

/// The warning that a report names for a search that carried some: the first that is an error, or else the
/// first (`WU-20`).
#[must_use]
pub fn telling_warning(warnings: &[u32]) -> Option<u32> {
    warnings.iter().find(|warning| is_error(**warning)).or_else(|| warnings.first()).copied()
}

names! {
    /// How one scan attempt ended (`WU-20`).
    ScanResult {
        /// Finished without a warning.
        Succeeded = "succeeded",
        /// Finished, and may have missed something.
        Incomplete = "incomplete",
        /// Failed.
        Failed = "failed",
        /// Cancelled.
        Aborted = "aborted",
        /// Passed its limit.
        TimedOut = "timed_out",
    }
}

impl ScanResult {
    /// The result of a search that completed inside its limit (`WU-20`): its code, the HRESULTs of its
    /// warnings, and whether it returned any update. A search that returned nothing because a source did not
    /// answer has failed, so that it cannot replace the last good list with an empty one.
    #[must_use]
    pub fn of_search(code: i32, warnings: &[u32], returned_any: bool) -> Self {
        let source_failed = warnings.iter().any(|warning| is_error(*warning));
        match OperationResultCode::from_code(code) {
            Some(OperationResultCode::Succeeded) if warnings.is_empty() => Self::Succeeded,
            Some(OperationResultCode::Succeeded) if returned_any || !source_failed => Self::Incomplete,
            Some(OperationResultCode::SucceededWithErrors) if returned_any => Self::Incomplete,
            Some(OperationResultCode::Aborted) => Self::Aborted,
            _ => Self::Failed,
        }
    }

    /// Whether this attempt replaces the snapshot (`WU-21`).
    #[must_use]
    pub const fn makes_snapshot(self) -> bool {
        matches!(self, Self::Succeeded | Self::Incomplete)
    }
}

names! {
    /// What became of one update in one attempt (`WU-33` to `WU-35`).
    OutcomeState {
        /// Windows did not start it.
        NotStarted = "not_started",
        /// It is on the machine and not installed.
        Downloaded = "downloaded",
        /// It failed.
        Failed = "failed",
        /// Nobody knows what happened.
        Unknown = "unknown",
        /// Windows says it is installed, and no scan has confirmed it.
        InstalledUnverified = "installed_unverified",
        /// It needs a restart to finish.
        RestartPending = "restart_pending",
        /// A scan found the revision installed.
        Verified = "verified",
        /// A scan found the revision and it is not installed.
        NotInstalled = "not_installed",
        /// Something that replaces it is installed.
        Superseded = "superseded",
        /// A scan could not tell.
        Unresolved = "unresolved",
    }
}

impl OutcomeState {
    /// Whether the outcome still has to be checked (`WU-35`).
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Unknown | Self::InstalledUnverified | Self::RestartPending | Self::Unresolved)
    }

    /// Whether the update may be shown as installed (`WU-35`). Only one state is.
    #[must_use]
    pub const fn is_installed(self) -> bool {
        matches!(self, Self::Verified)
    }

    /// The outcome of one update of a download, from its own result (`WU-32`, `WU-33`). It is always final: a
    /// download that did not end as downloaded is simply made again. `cancelled` is true if the agent itself
    /// asked for the download to stop.
    #[must_use]
    pub const fn of_download(own_code: Option<i32>, cancelled: bool) -> Self {
        match Self::of_item(own_code) {
            Self::InstalledUnverified => Self::Downloaded,
            Self::NotStarted => Self::NotStarted,
            _ if cancelled => Self::NotStarted,
            _ => Self::Failed,
        }
    }

    /// The outcome of one update of an install (`WU-32`, `WU-33`).
    ///
    /// `own_code` is the update's own result, `None` if it could not be read. The result of the whole
    /// operation is not a parameter, because it must not improve an update's own. A restart is required if
    /// either the update or the operation says so. If neither does and one of them could not be read, nobody
    /// knows.
    #[must_use]
    pub const fn of_install(own_code: Option<i32>, own_restart: Option<bool>, operation_restart: Option<bool>) -> Self {
        match (Self::of_item(own_code), own_restart, operation_restart) {
            (Self::InstalledUnverified, Some(true), _) | (Self::InstalledUnverified, _, Some(true)) => {
                Self::RestartPending
            }
            (Self::InstalledUnverified, None, _) | (Self::InstalledUnverified, _, None) => Self::Unknown,
            (other, ..) => other,
        }
    }

    const fn of_item(own_code: Option<i32>) -> Self {
        let Some(code) = own_code else { return Self::Unknown };
        match OperationResultCode::from_code(code) {
            Some(OperationResultCode::NotStarted) => Self::NotStarted,
            Some(OperationResultCode::Succeeded) => Self::InstalledUnverified,
            Some(OperationResultCode::Failed) => Self::Failed,
            Some(
                OperationResultCode::InProgress
                | OperationResultCode::SucceededWithErrors
                | OperationResultCode::Aborted,
            )
            | None => Self::Unknown,
        }
    }

    /// What the outcome is once the machine has booted again (`WU-34`). The restart it waited for has
    /// happened, so nothing waits for one any more, and a search has to say what became of the update.
    #[must_use]
    pub const fn after_boot(self) -> Self {
        match self {
            Self::RestartPending => Self::InstalledUnverified,
            other => other,
        }
    }

    /// What a verifying search makes of an open outcome (`WU-34`). A final outcome does not change, and one
    /// that waits for a restart waits until [`OutcomeState::after_boot`].
    #[must_use]
    pub const fn after_search(self, search: &VerifyingSearch) -> Self {
        if !self.is_open() || matches!(self, Self::RestartPending) || !search.began_after_outcome {
            return self;
        }
        match search.quality {
            SearchQuality::Clean => {}
            // Every search says this on a machine that waits for a restart, so it cannot hide that very fact.
            SearchQuality::RestartWarning if matches!(search.finding, SearchFinding::RestartRequired) => {}
            SearchQuality::RestartWarning | SearchQuality::Unusable => return self,
        }
        match search.finding {
            SearchFinding::RestartRequired => Self::RestartPending,
            SearchFinding::Installed => Self::Verified,
            SearchFinding::NotInstalled => Self::NotInstalled,
            SearchFinding::ReplacedByInstalled => Self::Superseded,
            SearchFinding::Nothing if search.nothing_before.saturating_add(1) >= NOTHING_FOUND_LIMIT => {
                Self::NotInstalled
            }
            SearchFinding::Nothing => Self::Unresolved,
        }
    }
}

/// What a search for one identity showed (`WU-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchFinding {
    /// The revision, which needs a restart to finish, whether or not it is called installed.
    RestartRequired,
    /// The revision, installed.
    Installed,
    /// The revision, not installed.
    NotInstalled,
    /// Not the revision, but an installed update that supersedes it or a later revision that is installed.
    ReplacedByInstalled,
    /// None of these.
    Nothing,
}

/// How far a verifying search can be believed (`WU-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchQuality {
    /// It ended `succeeded`, with no warning.
    Clean,
    /// Its result code was 2 and its only warning was [`WARNING_RESTART_REQUIRED`]. It can show that an update
    /// waits for a restart, and nothing else.
    RestartWarning,
    /// Anything else.
    Unusable,
}

impl SearchQuality {
    /// The quality of a search with this result code and these warnings, `None` if they could not be read.
    #[must_use]
    pub fn of(code: i32, warnings: Option<&[u32]>) -> Self {
        match (OperationResultCode::from_code(code), warnings) {
            (Some(OperationResultCode::Succeeded), Some([])) => Self::Clean,
            (Some(OperationResultCode::Succeeded), Some(warnings))
                if warnings.iter().all(|warning| *warning == WARNING_RESTART_REQUIRED) =>
            {
                Self::RestartWarning
            }
            _ => Self::Unusable,
        }
    }
}

/// A search that may settle an open outcome (`WU-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingSearch {
    /// How it ended.
    pub quality: SearchQuality,
    /// Whether it began after the outcome was recorded.
    pub began_after_outcome: bool,
    /// How many such searches in a row had already found nothing.
    pub nothing_before: u8,
    /// What it showed.
    pub finding: SearchFinding,
}

// ---------------------------------------------------------------------------------------------------------
// The worker's state (WU-28 to WU-31)
// ---------------------------------------------------------------------------------------------------------

/// What one Windows Update Agent operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    /// A search.
    Scan,
    /// A download.
    Download,
    /// An install.
    Install,
}

impl OperationKind {
    /// Its limit (`WU-27`).
    #[must_use]
    pub const fn limit_ms(self) -> u64 {
        match self {
            Self::Scan => SEARCH_LIMIT_MS,
            Self::Download => DOWNLOAD_LIMIT_MS,
            Self::Install => INSTALL_LIMIT_MS,
        }
    }
}

/// Where the worker is (`WU-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerState {
    /// Nothing runs and nothing is in doubt.
    Idle,
    /// An operation runs inside its limit.
    Running,
    /// Cancellation was requested.
    Aborting,
    /// The operation neither ended nor stopped.
    Stuck,
    /// An install that an earlier process of the agent started may still run (`WU-31`).
    Inherited,
    /// What the machine now has is not known.
    RescanRequired,
}

/// Why an operation may not start (`WU-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRefusal {
    /// Another operation has not ended.
    Busy,
    /// Only a scan may start now.
    RescanFirst,
}

/// What the caller must do now (`WU-28`, `WU-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerAction {
    /// Nothing.
    Nothing,
    /// Request cancellation, once, and record every revision without a result as `unknown`.
    RequestAbort,
    /// Report that the Windows Update Agent is stuck.
    ReportStuck,
}

/// How an operation ended, as its caller read it (`WU-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    /// A scan. `complete` is true only for the whole search of `WU-19` that `succeeded` and whose every
    /// update could be read. A search for one identity, or for what is installed, is never complete.
    Scan {
        /// Whether it settles what the machine has.
        complete: bool,
    },
    /// A download or an install. `certain` is false if any update's outcome is `unknown`.
    Work {
        /// Whether every update's outcome is known.
        certain: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Current {
    number: u64,
    kind: OperationKind,
    phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running { deadline_ms: u64 },
    Aborting { stuck_at_ms: u64 },
    Stuck,
}

/// An install of an earlier process (`WU-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Inherited {
    until_ms: u64,
    stuck: bool,
}

/// The state of the one worker that calls the Windows Update Agent (`WU-26` to `WU-31`).
///
/// Times are readings of a clock that never goes backward, and each operation is timed by one clock from its
/// start to its end: an install by one that stops while the machine sleeps, everything else by one that does not
/// (`WU-27`). [`Worker::current_kind`] tells the caller which. Nothing here starts an operation: a late
/// completion only changes what the next call to [`Worker::start`] answers (`WU-30`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Worker {
    current: Option<Current>,
    inherited: Option<Inherited>,
    doubt: bool,
    last_number: u64,
}

impl Default for Worker {
    fn default() -> Self {
        Self::new()
    }
}

impl Worker {
    /// A worker in a process that has just started. What an earlier process left behind is not known, so it
    /// always begins in doubt and scans first (`WU-31`).
    #[must_use]
    pub const fn new() -> Self {
        Self { current: None, inherited: None, doubt: true, last_number: 0 }
    }

    /// A worker in a process that finds the intent of an install without a result, written in the present boot
    /// (`WU-31`). Windows may still work on it, and does not always say so, so nothing but a scan starts until
    /// [`Worker::inherited_ended`]. `now_ms` is the clock of an install.
    #[must_use]
    pub const fn inheriting(now_ms: u64) -> Self {
        let inherited = Inherited { until_ms: now_ms.saturating_add(INSTALL_LIMIT_MS), stuck: false };
        Self { current: None, inherited: Some(inherited), doubt: true, last_number: 0 }
    }

    /// An install of this process is out of its sight and may still run, because the thread that waited for it is gone
    /// (`WU-31`). From now on it is treated like one of an earlier process.
    pub const fn inherit(&mut self, now_ms: u64) {
        let until_ms = now_ms.saturating_add(INSTALL_LIMIT_MS);
        self.inherited = Some(Inherited { until_ms, stuck: false });
        self.doubt = true;
    }

    /// Whether such an install still holds the machine (`WU-39`), whatever a scan beside it does. It gives the machine
    /// up once its limit has passed, even if nobody could look at it.
    #[must_use]
    pub const fn inherited_holds(&self, now_ms: u64) -> bool {
        match self.inherited {
            Some(inherited) => !inherited.stuck && now_ms < inherited.until_ms,
            None => false,
        }
    }

    /// Whether an install of an earlier process may still run.
    #[must_use]
    pub const fn is_inheriting(&self) -> bool {
        self.inherited.is_some()
    }

    /// Windows no longer works on the install of an earlier process, or the machine has booted since. What that
    /// install left behind is in doubt.
    pub const fn inherited_ended(&mut self) {
        if self.inherited.take().is_some() {
            self.doubt = true;
        }
    }

    /// Looks at the install of an earlier process (`WU-31`). `now_ms` is the clock of an install, and `busy` is what
    /// Windows says of itself. "Not busy" ends the wait only once the limit has passed, because Windows 11 says it
    /// in the middle of an install too.
    pub const fn look_at_inherited(&mut self, now_ms: u64, busy: Option<bool>) -> WorkerAction {
        let Some(inherited) = self.inherited else { return WorkerAction::Nothing };
        if now_ms < inherited.until_ms {
            return WorkerAction::Nothing;
        }
        if matches!(busy, Some(false)) {
            self.inherited_ended();
            return WorkerAction::Nothing;
        }
        self.inherited = Some(Inherited { stuck: true, ..inherited });
        if inherited.stuck { WorkerAction::Nothing } else { WorkerAction::ReportStuck }
    }

    /// What the operation that has not ended does, if there is one.
    #[must_use]
    pub const fn current_kind(&self) -> Option<OperationKind> {
        match self.current {
            Some(current) => Some(current.kind),
            None => None,
        }
    }

    /// The state.
    #[must_use]
    pub const fn state(&self) -> WorkerState {
        match self.current {
            Some(Current { phase: Phase::Running { .. }, .. }) => WorkerState::Running,
            Some(Current { phase: Phase::Aborting { .. }, .. }) => WorkerState::Aborting,
            Some(Current { phase: Phase::Stuck, .. }) => WorkerState::Stuck,
            None if matches!(self.inherited, Some(Inherited { stuck: true, .. })) => WorkerState::Stuck,
            None if self.inherited.is_some() => WorkerState::Inherited,
            None if self.doubt => WorkerState::RescanRequired,
            None => WorkerState::Idle,
        }
    }

    /// The number of the operation that has not ended, if there is one.
    #[must_use]
    pub const fn current_number(&self) -> Option<u64> {
        match self.current {
            Some(current) => Some(current.number),
            None => None,
        }
    }

    /// Starts an operation and gives it its number.
    ///
    /// # Errors
    ///
    /// A [`StartRefusal`] if an operation has not ended, or if only a scan may start.
    pub fn start(&mut self, kind: OperationKind, now_ms: u64) -> Result<u64, StartRefusal> {
        if self.current.is_some() {
            return Err(StartRefusal::Busy);
        }
        if self.inherited.is_some() && kind != OperationKind::Scan {
            return Err(StartRefusal::Busy);
        }
        if self.doubt && kind != OperationKind::Scan {
            return Err(StartRefusal::RescanFirst);
        }
        // Numbers are never used again. At one a millisecond they last longer than any process.
        self.last_number = self.last_number.saturating_add(1);
        let phase = Phase::Running { deadline_ms: now_ms.saturating_add(kind.limit_ms()) };
        self.current = Some(Current { number: self.last_number, kind, phase });
        Ok(self.last_number)
    }

    /// Tells the worker the time. The limit has passed at equality.
    pub fn tick(&mut self, now_ms: u64) -> WorkerAction {
        match self.current.as_mut() {
            Some(current) => match current.phase {
                Phase::Running { deadline_ms } if now_ms >= deadline_ms => {
                    self.doubt = true;
                    current.phase = Phase::Aborting { stuck_at_ms: now_ms.saturating_add(ABORT_GRACE_MS) };
                    WorkerAction::RequestAbort
                }
                Phase::Aborting { stuck_at_ms } if now_ms >= stuck_at_ms => {
                    current.phase = Phase::Stuck;
                    WorkerAction::ReportStuck
                }
                _ => WorkerAction::Nothing,
            },
            None => WorkerAction::Nothing,
        }
    }

    /// Asks for the running operation to be cancelled. A second request does nothing.
    pub fn cancel(&mut self, now_ms: u64) -> WorkerAction {
        match self.current.as_mut() {
            Some(current) if matches!(current.phase, Phase::Running { .. }) => {
                self.doubt = true;
                current.phase = Phase::Aborting { stuck_at_ms: now_ms.saturating_add(ABORT_GRACE_MS) };
                WorkerAction::RequestAbort
            }
            _ => WorkerAction::Nothing,
        }
    }

    /// Takes the completion of operation `number`, however late. Answers whether its results may be read:
    /// `false` for any number but the current one, which changes nothing (`WU-30`), and for a completion of
    /// the wrong kind. One that arrives at or after the limit is late, even if no tick has said so yet.
    pub fn completed(&mut self, number: u64, completion: Completion, now_ms: u64) -> bool {
        let Some(current) = self.current else { return false };
        let is_scan = matches!(completion, Completion::Scan { .. });
        if current.number != number || is_scan != (current.kind == OperationKind::Scan) {
            return false;
        }
        let in_time = matches!(current.phase, Phase::Running { deadline_ms } if now_ms < deadline_ms);
        self.current = None;
        match completion {
            Completion::Scan { complete: true } if in_time => self.doubt = false,
            Completion::Work { certain: true } if in_time => {}
            Completion::Scan { .. } if in_time => {}
            _ => self.doubt = true,
        }
        true
    }
}

// ---------------------------------------------------------------------------------------------------------
// The report (PR-192, PR-193)
// ---------------------------------------------------------------------------------------------------------

names! {
    /// Whether the agent acts on this machine's updates (`WU-4`, `WU-15`, `WU-29`).
    PatchControlState {
        /// It only scans and reports.
        Observe = "observe",
        /// It installs and restarts as the policy says.
        Enforce = "enforce",
        /// The policy says enforce, and something stops the agent from acting.
        Held = "held",
    }
}

names! {
    /// Why control is held.
    HeldReason {
        /// Something else installs or restarts (`WU-14`).
        ManagedElsewhere = "managed_elsewhere",
        /// The agent cannot tell whether something else does.
        ManagerUnknown = "manager_unknown",
        /// An operation neither ended nor stopped (`WU-29`).
        WuaStuck = "wua_stuck",
        /// The Windows Update Agent is not there or does not answer.
        WuaUnavailable = "wua_unavailable",
    }
}

names! {
    /// Who else manages updates on this machine (`WU-14`).
    UpdateManager {
        /// Nobody.
        None = "none",
        /// Something chooses the source and does not install by itself.
        SourceOnly = "source_only",
        /// Something installs or restarts.
        Elsewhere = "elsewhere",
        /// It could not be read.
        Unknown = "unknown",
    }
}

names! {
    /// Where the updates of a scan came from (`WU-13`).
    SourceKind {
        /// Windows Update.
        WindowsUpdate = "windows_update",
        /// Microsoft Update.
        MicrosoftUpdate = "microsoft_update",
        /// A managed server.
        Wsus = "wsus",
        /// Another service, or several.
        Other = "other",
        /// It could not be read.
        Unknown = "unknown",
    }
}

names! {
    /// Why something can be missing from a snapshot (`WU-22`).
    IncompleteReason {
        /// More updates were returned than fit.
        Cut = "cut",
        /// Somebody paused updates in Settings, and a search then leaves some out.
        Paused = "paused",
        /// The machine waits for a restart, and a search may then be wrong.
        Restart = "restart",
        /// A source did not answer, or the search carried another warning.
        Source = "source",
        /// An update, or a property that matters, could not be read.
        Unreadable = "unreadable",
    }
}

names! {
    /// Why a scan started (`WU-18`).
    ScanTrigger {
        /// Its time came.
        Schedule = "schedule",
        /// The agent started or resumed and a scan was overdue.
        Startup = "startup",
        /// An operator asked.
        Request = "request",
        /// A window is about to be used.
        Window = "window",
        /// An outcome has to be checked.
        Verify = "verify",
        /// The last attempt failed.
        Retry = "retry",
    }
}

names! {
    /// What a release time is (`WU-48`).
    EvidenceKind {
        /// The time Microsoft's own service gives.
        Published = "published",
        /// The time a managed server gives. It is not a release date.
        ServerDeployed = "server_deployed",
    }
}

names! {
    /// Whether an update may install, and why not (`WU-63`).
    PatchDecision {
        /// It may.
        Eligible = "eligible",
        /// OwnRMM or the policy leaves out this kind of update.
        Excluded = "excluded",
        /// It is held, or cannot be matched.
        Held = "held",
        /// It is declined.
        Declined = "declined",
        /// A newer update replaces it.
        Superseded = "superseded",
        /// The ring needs an approval.
        AwaitingApproval = "awaiting_approval",
        /// Nobody knows when it was released.
        ReleaseUnknown = "release_unknown",
        /// The ring's wait is not over.
        Waiting = "waiting",
    }
}

names! {
    /// Whether OwnRMM's hold on Windows' own automatic updating is in place now (`WU-16`).
    AutomaticUpdates {
        /// OwnRMM wrote nothing, or what it wrote is gone.
        Left = "left",
        /// Its values are there.
        Held = "held",
    }
}

names! {
    /// Where OwnRMM's hold on Windows' own automatic updating is (`WU-168`).
    HoldState {
        /// There is none. Windows updates itself as it is set up.
        None = "none",
        /// It is there.
        Held = "held",
        /// It has gone, and only an install of OwnRMM's brings it back (`WU-165`).
        Gone = "gone",
    }
}

names! {
    /// Why the 45 days count (`WU-164`).
    HoldWait {
        /// An update in scope is missing.
        UpdateMissing = "update_missing",
        /// No scan was complete.
        NoCompleteScan = "no_complete_scan",
    }
}

names! {
    /// Why the hold has gone (`WU-165`).
    HoldGone {
        /// OwnRMM installed nothing for 45 days.
        Limit = "limit",
        /// Somebody or something else took it away.
        Removed = "removed",
        /// Its record could not be read.
        RecordLost = "record_lost",
    }
}

/// What a report says about the hold (`PR-290`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldReport {
    /// Where it is.
    pub state: HoldState,
    /// The day on which it will go if nothing changes, by the clock of the report, and what holds the days up. Exactly while
    /// it is held.
    pub ends: Option<(u64, HoldWait)>,
    /// Why it has gone, and when. Exactly while it is gone.
    pub gone: Option<(HoldGone, Moment)>,
}

/// Whether an update counts for the compliance of a device (`WU-103`), whatever a policy says of it.
#[must_use]
pub const fn is_in_scope(
    classification: Classification,
    severity: Option<PatchSeverity>,
    optional: bool,
    beta: bool,
) -> bool {
    use Classification::{CriticalUpdates, SecurityUpdates, ServicePacks, Unknown, UpdateRollups, Updates, Upgrades};
    let is_named =
        matches!(classification, CriticalUpdates | SecurityUpdates | UpdateRollups | Updates | ServicePacks | Unknown);
    !optional && !beta && !matches!(classification, Upgrades) && (is_named || severity.is_some())
}

/// Validates agent-reported release evidence against the snapshot's update source and server clock (`WU-48`, item 4).
///
/// - `published` is accepted only from `windows_update` or `microsoft_update`.
/// - `server_deployed` is accepted only from `wsus`.
/// - `other` and `unknown` sources yield `None`.
/// - Timestamps before `2015-07-29T00:00:00Z` ([`OLDEST_EVIDENCE_MS`]) or more than 5 minutes ahead of `now_ms`
///   ([`EVIDENCE_AHEAD_MS`]) are rejected (`None`).
#[must_use]
pub const fn validate_release_evidence(
    source: SourceKind,
    evidence: Option<ReleaseEvidence>,
    now_ms: Option<u64>,
) -> Option<ReleaseEvidence> {
    let Some(ev) = evidence else {
        return None;
    };
    let matches_source = match source {
        SourceKind::WindowsUpdate | SourceKind::MicrosoftUpdate => matches!(ev.kind, EvidenceKind::Published),
        SourceKind::Wsus => matches!(ev.kind, EvidenceKind::ServerDeployed),
        SourceKind::Other | SourceKind::Unknown => false,
    };
    let too_far = match now_ms {
        Some(now) => ev.at_ms > now.saturating_add(EVIDENCE_AHEAD_MS),
        None => false,
    };
    if matches_source && ev.at_ms >= OLDEST_EVIDENCE_MS && !too_far { Some(ev) } else { None }
}

names! {
    /// The check that stops the next eligible update (`WU-41`, `WU-45`).
    BlockedReason {
        /// A complete scan has to come first.
        RescanRequired = "rescan_required",
        /// The time is not certain.
        ClockUncertain = "clock_uncertain",
        /// No window is open with enough time left.
        NoWindow = "no_window",
        /// Windows is installing something else.
        Busy = "busy",
        /// Windows wants a restart before it installs more.
        RestartFirst = "restart_first",
        /// The connection costs money.
        Metered = "metered",
        /// The intent could not be stored (`WU-38`).
        Journal = "journal",
        /// The boot could not be named (`WU-114`).
        BootUnknown = "boot_unknown",
        /// A script runs (`WU-39`).
        ScriptRunning = "script_running",
        /// Its content has to be downloaded first (`WU-41`).
        NotDownloaded = "not_downloaded",
        /// Somebody paused updates in Settings (`Q-126`).
        Paused = "paused",
        /// The machine lives on its battery (`Q-127`).
        OnBattery = "on_battery",
    }
}

names! {
    /// Why an update needs a person (`WU-42`).
    AttentionReason {
        /// Its licence terms are not accepted.
        LicenceTerms = "licence_terms",
        /// It may ask the user something.
        UserInput = "user_input",
        /// Someone at the machine hid it.
        HiddenLocally = "hidden_locally",
        /// It failed three times.
        RepeatedFailure = "repeated_failure",
        /// The system drive is too full.
        LowDisk = "low_disk",
    }
}

names! {
    /// What an outcome is the outcome of (`WU-34`, `WU-38`).
    OutcomeOperation {
        /// A download.
        Download = "download",
        /// An install.
        Install = "install",
        /// Nothing OwnRMM did: a scan found that the update was installed or replaced.
        Observed = "observed",
    }
}

names! {
    /// Where a restart stands (`WU-75`).
    RestartState {
        /// None is needed.
        None = "none",
        /// Whether one is needed could not be read (`WU-37`).
        Unknown = "unknown",
        /// One is needed.
        Pending = "pending",
        /// People are being shown the notice.
        Noticing = "noticing",
        /// Somebody asked for more time.
        Snoozed = "snoozed",
        /// OwnRMM is asking Windows to restart, or Windows accepted (`WU-82`).
        Restarting = "restarting",
    }
}

names! {
    /// Who needs the restart (`WU-74`).
    RestartCause {
        /// An update that OwnRMM installed or is about to.
        Ownrmm = "ownrmm",
        /// An operator asked for it (`WU-93`).
        Operator = "operator",
        /// Something else.
        Other = "other",
    }
}

names! {
    /// Why a restart does not go on (`PR-192`).
    RestartProblem {
        /// Somebody is signed in and away, and the policy waits for them (`WU-77`).
        SessionAway = "session_away",
        /// A notice could not be shown or was lost (`WU-90`).
        NoticeFailed = "notice_failed",
        /// Windows accepted a restart and did not carry it out (`WU-75`).
        RestartNotObserved = "restart_not_observed",
        /// Windows refused the request (`WU-82`).
        RestartRefused = "restart_refused",
        /// OwnRMM restarted the machine once and Windows still asks (`WU-74`).
        StillRequired = "still_required",
    }
}

/// A time and the clock it came from (`PR-192`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// Milliseconds since 1970, 0 to 2^53 − 1.
    pub at_ms: u64,
    /// The clock.
    pub time_source: InventoryTimeSource,
}

/// Whether the agent acts (`PR-192`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchControl {
    /// It only scans and reports.
    Observe,
    /// It acts as the policy says.
    Enforce,
    /// It would act, and does not, for this reason.
    Held(HeldReason),
}

/// The source of a scan (`WU-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchSource {
    /// What kind it is.
    pub kind: SourceKind,
    /// The identifier of the registered service.
    pub service_id: Option<Id>,
}

/// The latest scan attempt (`WU-20`, `WU-21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanAttempt {
    /// Why it started.
    pub trigger: ScanTrigger,
    /// When it started.
    pub started: Moment,
    /// When it ended or passed its limit.
    pub finished: Moment,
    /// How it ended.
    pub result: ScanResult,
    /// The source it asked.
    pub source: PatchSource,
    /// The error, as Windows gave it.
    pub hresult: Option<u32>,
}

/// When an update was released, as far as its source says (`WU-48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseEvidence {
    /// What the time is.
    pub kind: EvidenceKind,
    /// The time, by the source's clock.
    pub at_ms: u64,
}

/// One update that the source offered (`PR-192`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedUpdate {
    /// Which update it is.
    pub identity: UpdateIdentity,
    /// Its KB numbers.
    pub kbs: KbNumbers,
    /// Its title, untrusted ([`clean_title`]).
    pub title: String,
    /// Its classification.
    pub classification: Classification,
    /// Microsoft's rating, if it has one.
    pub severity: Option<PatchSeverity>,
    /// Whether Microsoft considers it optional, or offers it for an optional install (`WU-10`).
    pub optional: bool,
    /// Whether it is a beta, which is never installed (`WU-2`).
    pub beta: bool,
    /// Whether someone hid it on the machine.
    pub hidden: bool,
    /// Whether it is on the machine already.
    pub downloaded: bool,
    /// The most a download can take. Never what was downloaded.
    pub max_download_bytes: Option<u64>,
    /// When it was released: the first value read (`WU-48`).
    pub evidence: Option<ReleaseEvidence>,
    /// Whether a later scan gave another time.
    pub evidence_changed: bool,
    /// What it replaces, among updates this machine was offered before: ascending, none twice.
    pub supersedes: Vec<Id>,
    /// The agent's decision.
    pub decision: PatchDecision,
    /// When the ring's wait ends. Only with [`PatchDecision::Waiting`].
    pub eligible_at_ms: Option<u64>,
    /// Why it needs a person.
    pub attention: Option<AttentionReason>,
}

/// The list from the last scan that gave one (`WU-21`, `WU-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchSnapshot {
    /// When the scan was made.
    pub observed: Moment,
    /// Where it came from.
    pub source: PatchSource,
    /// Why something can be missing from it, ascending. Empty for a complete one.
    pub incomplete: Vec<IncompleteReason>,
    /// How many different updates the search returned. More than are listed if the list was cut.
    pub offered: u32,
    /// When the last complete one was made.
    pub last_complete: Option<Moment>,
    /// The updates, ascending by identity, none twice.
    pub updates: Vec<OfferedUpdate>,
}

/// What became of one update in one attempt (`WU-32` to `WU-35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchOutcome {
    /// Made before the operation started (`WU-38`).
    pub outcome_id: Id,
    /// What was done.
    pub operation: OutcomeOperation,
    /// To which update.
    pub identity: UpdateIdentity,
    /// What became of it.
    pub state: OutcomeState,
    /// When it started.
    pub started: Moment,
    /// When the state last changed.
    pub changed: Moment,
    /// Whether the agent accepted its licence terms, because the policy says so (`WU-43`).
    pub licence_accepted: bool,
    /// The error, as Windows gave it.
    pub hresult: Option<u32>,
    /// The compiled policy that allowed it (`PR-213`). Nothing allowed what was only observed, and an older agent does not
    /// say it.
    pub policy_sha256: Option<Sha256Hex>,
}

/// What a report says about a restart (`PR-192`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartReport {
    /// None is needed.
    None,
    /// It could not be read. Never taken for "none" (`WU-37`).
    Unknown,
    /// One is needed or on its way.
    Needed(PatchRestart),
}

/// A restart that is needed or on its way (`WU-75`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchRestart {
    /// Where it stands. Never [`RestartState::None`] or [`RestartState::Unknown`], which [`RestartReport`] says.
    pub state: RestartState,
    /// Who needs it.
    pub cause: RestartCause,
    /// Since when.
    pub since: Moment,
    /// When the notice or the snooze ends. Only while there is one.
    pub until_ms: Option<u64>,
    /// Snoozes used, at most [`MAX_SNOOZES`].
    pub snoozes_used: u32,
    /// What went wrong.
    pub problem: Option<RestartProblem>,
    /// How many people are at the machine. Only with [`RestartCause::Operator`] (`PR-303`).
    pub people: Option<PeopleCount>,
}

/// How many people are signed in, and how many of them are away (`PR-303`). Numbers and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeopleCount {
    /// At most [`MAX_PEOPLE`].
    pub signed_in: u32,
    /// Those of them whose session is locked or disconnected.
    pub away: u32,
}

names! {
    /// Why OwnRMM restarted a machine (`PR-304`).
    LastRestartKind {
        /// A policy said so.
        Policy = "policy",
        /// An operator asked for it.
        Request = "request",
    }
}

names! {
    /// What was seen of it (`PR-304`).
    LastRestartResult {
        /// The machine has started since.
        Restarted = "restarted",
        /// It has not, as far as the agent saw.
        NotObserved = "not_observed",
    }
}

/// The last time that OwnRMM had Windows restart the machine (`PR-304`). It names nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastRestart {
    /// Why.
    pub kind: LastRestartKind,
    /// When Windows was asked.
    pub asked: Moment,
    /// What was seen of it.
    pub result: LastRestartResult,
    /// Whether the machine has started once more after the start that this led to, or, if none was seen in time, at all since
    /// then. OwnRMM did not ask Windows for that one. `None` while nobody can tell, or if there was none after a restart that
    /// was not seen.
    pub started_again: Option<bool>,
}

/// Most people that a report counts.
pub const MAX_PEOPLE: u32 = 256;

/// One slot of a maintenance window (`WU-65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchWindow {
    /// Its start, included.
    pub start_ms: u64,
    /// Its end, excluded.
    pub end_ms: u64,
}

/// `patch.report` (`PR-192`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchReport {
    /// Kept when the report is sent again.
    pub report_id: Id,
    /// Higher for every new report.
    pub sequence: u64,
    /// When the report was made.
    pub collected: Moment,
    /// The policy it acted on.
    pub policy_sha256: Option<Sha256Hex>,
    /// Whether the agent acts.
    pub control: PatchControl,
    /// Who else manages updates.
    pub manager: UpdateManager,
    /// Where updates come from now, whether or not a scan has asked it yet (`WU-98`).
    pub source: PatchSource,
    /// Whether the hold of `WU-16` is in place.
    pub automatic_updates: AutomaticUpdates,
    /// More about it. `None` from an agent that knows nothing of it.
    pub hold: Option<HoldReport>,
    /// What stops the next eligible update.
    pub blocked: Option<BlockedReason>,
    /// Settings the agent does not know or whose value it does not know (`WU-54`): ascending, none twice.
    pub unknown_settings: Vec<String>,
    /// The latest attempt.
    pub attempt: Option<ScanAttempt>,
    /// The last list.
    pub snapshot: Option<PatchSnapshot>,
    /// Outcomes the server has not confirmed, ascending by identifier, none twice.
    pub outcomes: Vec<PatchOutcome>,
    /// The restart, if one is needed.
    pub restart: RestartReport,
    /// The next window, or the one that is open.
    pub next_window: Option<PatchWindow>,
    /// The latest window that passed unused while an update was eligible (`WU-70`).
    pub missed_window: Option<PatchWindow>,
    /// How many requests to restart the agent would take up now, 0 to
    /// [`MAX_RESTARTS_A_DAY`](crate::restart::MAX_RESTARTS_A_DAY). Only from an agent with that feature (`PR-303`).
    pub restarts_left: Option<u8>,
    /// The last restart that was OwnRMM's own, if this agent knows of one (`PR-304`).
    pub last_restart: Option<LastRestart>,
    /// Settings raised above the held policy by the protection floor (`PR-275`, `PF-5`). Omitted when empty.
    pub raised_settings: Vec<String>,
}

names! {
    /// The server's answer to a report (`PR-193`).
    PatchAckStatus {
        /// Stored.
        Accepted = "accepted",
        /// Stored before.
        Duplicate = "duplicate",
        /// Older than what is stored.
        Stale = "stale",
        /// Refused.
        Rejected = "rejected",
    }
}

names! {
    /// Why a report was refused (`PR-193`).
    PatchRejectReason {
        /// The tenant is archived.
        ArchivedTenant = "archived_tenant",
        /// Its content breaks a rule.
        InvalidReport = "invalid_report",
    }
}

/// `patch.report_ack` (`PR-193`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchReportAck {
    /// The report's identifier.
    pub report_id: Id,
    /// The report's sequence.
    pub sequence: u64,
    /// The answer.
    pub status: PatchAckStatus,
    /// The sequence and identifier now stored. Present unless the report was rejected.
    pub accepted: Option<(u64, Id)>,
    /// Present exactly when the report was rejected.
    pub reason: Option<PatchRejectReason>,
}

fn time_in_range(at_ms: u64) -> Result<(), DecodeError> {
    require(at_ms <= MAX_INT_U64)
}

/// Whether this is a setting's name: a lowercase letter, then at most 63 lowercase letters, digits and underscores.
#[must_use]
pub fn is_setting_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|first: char| first.is_ascii_lowercase())
        && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| matches!(pair, [a, b] if a < b))
}

impl OfferedUpdate {
    /// Whether it counts for the compliance of a device (`WU-103`).
    #[must_use]
    pub const fn is_in_scope(&self) -> bool {
        is_in_scope(self.classification, self.severity, self.optional, self.beta)
    }

    /// Checks the bounds of `PR-192`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if a bound is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let kbs = &self.kbs.numbers;
        require(kbs.len() <= MAX_KB_NUMBERS && ascending(kbs) && kbs.first() != Some(&0))?;
        require(self.title.len() <= MAX_TITLE_BYTES && !self.title.chars().any(char::is_control))?;
        require(self.supersedes.len() <= MAX_SUPERSEDES && ascending(&self.supersedes))?;
        require(!self.supersedes.contains(self.identity.update_id()))?;
        require(self.eligible_at_ms.is_none() || self.decision == PatchDecision::Waiting)?;
        time_in_range(self.max_download_bytes.unwrap_or(0))?;
        time_in_range(self.eligible_at_ms.unwrap_or(0))?;
        time_in_range(self.evidence.map_or(0, |evidence| evidence.at_ms))
    }
}

impl PatchSnapshot {
    /// Whether nothing can be missing from it (`WU-22`).
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.incomplete.is_empty()
    }

    /// Checks the bounds of `PR-192`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if a bound is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        time_in_range(self.observed.at_ms)?;
        time_in_range(self.last_complete.map_or(0, |moment| moment.at_ms))?;
        require(ascending(&self.incomplete))?;
        require(!self.is_complete() || self.last_complete == Some(self.observed))?;
        require(self.updates.len() <= MAX_PATCH_UPDATES)?;
        require(usize::try_from(self.offered).is_ok_and(|offered| offered >= self.updates.len()))?;
        let ordered = self.updates.windows(2).all(|pair| matches!(pair, [a, b] if a.identity < b.identity));
        require(ordered)?;
        self.updates.iter().try_for_each(OfferedUpdate::validate)
    }
}

impl PatchReport {
    /// Checks the bounds of `PR-192`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if a bound is broken.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        time_in_range(self.collected.at_ms)?;
        if let Some(attempt) = &self.attempt {
            time_in_range(attempt.started.at_ms)?;
            time_in_range(attempt.finished.at_ms)?;
        }
        if let Some(snapshot) = &self.snapshot {
            snapshot.validate()?;
        }
        require(self.outcomes.len() <= MAX_PATCH_OUTCOMES)?;
        require(self.outcomes.windows(2).all(|pair| matches!(pair, [a, b] if a.outcome_id < b.outcome_id)))?;
        for outcome in &self.outcomes {
            // PR-213: nothing allowed what was only observed.
            require(outcome.operation != OutcomeOperation::Observed || outcome.policy_sha256.is_none())?;
            time_in_range(outcome.started.at_ms)?;
            time_in_range(outcome.changed.at_ms)?;
        }
        if let RestartReport::Needed(restart) = &self.restart {
            time_in_range(restart.since.at_ms)?;
            time_in_range(restart.until_ms.unwrap_or(0))?;
            require(!matches!(restart.state, RestartState::None | RestartState::Unknown))?;
            require(restart.snoozes_used <= MAX_SNOOZES)?;
            require(restart.cause != RestartCause::Other || restart.state == RestartState::Pending)?;
            let timed = matches!(restart.state, RestartState::Noticing | RestartState::Snoozed);
            require(timed || restart.until_ms.is_none())?;
            require(restart.people.is_none_or(|people| {
                restart.cause == RestartCause::Operator
                    && people.away <= people.signed_in
                    && people.signed_in <= MAX_PEOPLE
            }))?;
        }
        if let Some(hold) = &self.hold {
            require((hold.state == HoldState::Held) == (self.automatic_updates == AutomaticUpdates::Held))?;
            require((hold.state == HoldState::Gone) == hold.gone.is_some())?;
            require((hold.state == HoldState::Held) == hold.ends.is_some())?;
            time_in_range(hold.ends.map_or(0, |(at_ms, _)| at_ms))?;
            time_in_range(hold.gone.map_or(0, |(_, at)| at.at_ms))?;
        }
        require(self.unknown_settings.len() <= MAX_UNKNOWN_SETTINGS && ascending(&self.unknown_settings))?;
        require(self.unknown_settings.iter().all(|name| is_setting_name(name)))?;
        require(self.restarts_left.is_none_or(|left| left <= crate::restart::MAX_RESTARTS_A_DAY))?;
        if let Some(last) = &self.last_restart {
            time_in_range(last.asked.at_ms)?;
            require(last.started_again != Some(false) || last.result == LastRestartResult::Restarted)?;
        }
        for window in [&self.next_window, &self.missed_window].into_iter().flatten() {
            time_in_range(window.end_ms)?;
            require(window.start_ms < window.end_ms)?;
        }
        validate_floor_setting_names(&self.raised_settings)
    }

    /// Reads a report from the members of its frame.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] if a known member is missing, malformed or over its bound.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let mut members = Members::read(value)?;
        let out = Self {
            report_id: members.id("report_id")?,
            sequence: members.uint("sequence")?,
            collected: Moment {
                at_ms: members.uint("collected_at_ms")?,
                time_source: members.name("time_source", InventoryTimeSource::parse)?,
            },
            policy_sha256: members.optional("policy_sha256", |value| Sha256Hex::parse(&text(value)?))?,
            control: read_control(members.take("control")?)?,
            manager: members.name("manager", UpdateManager::parse)?,
            source: read_source(members.take("source")?)?,
            automatic_updates: members.name("automatic_updates", AutomaticUpdates::parse)?,
            hold: members.optional("hold", read_hold)?,
            blocked: members.optional_name("blocked", BlockedReason::parse)?,
            unknown_settings: members.list("unknown_settings", MAX_UNKNOWN_SETTINGS, text)?,
            attempt: members.optional("attempt", read_attempt)?,
            snapshot: members.optional("snapshot", read_snapshot)?,
            outcomes: members.list("outcomes", MAX_PATCH_OUTCOMES, read_outcome)?,
            restart: read_restart(members.take("restart")?)?,
            next_window: members.optional("next_window", read_window)?,
            missed_window: members.optional("missed_window", read_window)?,
            restarts_left: members
                .optional("restarts_left", |value| u8::try_from(uint(value)?).map_err(|_| DecodeError::Invalid))?,
            last_restart: members.optional("last_restart", read_last_restart)?,
            raised_settings: members
                .optional("raised_settings", |value| {
                    let Value::Array(items) = value else {
                        return Err(DecodeError::Invalid);
                    };
                    require(!items.is_empty() && items.len() <= MAX_FLOOR_SETTING_NAMES)?;
                    items.into_iter().map(text).collect()
                })?
                .unwrap_or_default(),
        };
        out.validate()?;
        Ok(out)
    }

    /// Writes the members of the frame.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the reader would refuse the result.
    pub fn to_value(&self) -> Result<Value, DecodeError> {
        self.validate()?;
        let mut out = Writer::default();
        out.str("report_id", self.report_id.as_str());
        out.uint("sequence", self.sequence)?;
        out.uint("collected_at_ms", self.collected.at_ms)?;
        out.str("time_source", self.collected.time_source.as_str());
        if let Some(sha256) = &self.policy_sha256 {
            out.str("policy_sha256", &crate::encoding::hex_encode(&sha256.0));
        }
        let mut control = Writer::default();
        match self.control {
            PatchControl::Observe => control.str("state", PatchControlState::Observe.as_str()),
            PatchControl::Enforce => control.str("state", PatchControlState::Enforce.as_str()),
            PatchControl::Held(reason) => {
                control.str("state", PatchControlState::Held.as_str());
                control.str("held_reason", reason.as_str());
            }
        }
        out.put("control", control.done());
        out.str("manager", self.manager.as_str());
        out.put("source", write_source(&self.source));
        out.str("automatic_updates", self.automatic_updates.as_str());
        if let Some(hold) = &self.hold {
            out.put("hold", write_hold(hold)?);
        }
        if let Some(blocked) = self.blocked {
            out.str("blocked", blocked.as_str());
        }
        out.list("unknown_settings", &self.unknown_settings, |name| Ok(Value::Str(name.clone())))?;
        if let Some(attempt) = &self.attempt {
            out.put("attempt", write_attempt(attempt)?);
        }
        if let Some(snapshot) = &self.snapshot {
            out.put("snapshot", write_snapshot(snapshot)?);
        }
        out.list("outcomes", &self.outcomes, write_outcome)?;
        out.put("restart", write_restart(&self.restart)?);
        if let Some(window) = &self.next_window {
            out.put("next_window", write_window(window)?);
        }
        if let Some(window) = &self.missed_window {
            out.put("missed_window", write_window(window)?);
        }
        if let Some(left) = self.restarts_left {
            out.uint("restarts_left", u64::from(left))?;
        }
        if let Some(last) = &self.last_restart {
            out.put("last_restart", write_last_restart(last)?);
        }
        if !self.raised_settings.is_empty() {
            out.list("raised_settings", &self.raised_settings, |name| Ok(Value::Str(name.clone())))?;
        }
        Ok(out.done())
    }
}

impl PatchReportAck {
    /// Checks which members go together (`PR-193`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if they do not.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        let rejected = self.status == PatchAckStatus::Rejected;
        require(self.reason.is_some() == rejected && self.accepted.is_none() == rejected)?;
        let Some((sequence, report_id)) = &self.accepted else { return Ok(()) };
        require((1..=MAX_INT_U64).contains(sequence))?;
        let same = *sequence == self.sequence && *report_id == self.report_id;
        match self.status {
            PatchAckStatus::Stale => require(!same && *sequence >= self.sequence),
            _ => require(same),
        }
    }

    /// Reads an acknowledgment from the members of its frame.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] if a known member is missing or malformed, or if members do not go together.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let mut members = Members::read(value)?;
        let accepted_sequence = members.optional("accepted_sequence", uint)?;
        let accepted_report_id = members.optional("accepted_report_id", |value| Id::parse(&text(value)?))?;
        let accepted = match (accepted_sequence, accepted_report_id) {
            (Some(sequence), Some(report_id)) => Some((sequence, report_id)),
            (None, None) => None,
            _ => return Err(DecodeError::Invalid),
        };
        let out = Self {
            report_id: members.id("report_id")?,
            sequence: members.uint("sequence")?,
            status: members.name("status", PatchAckStatus::parse)?,
            accepted,
            reason: members.optional_name("reason", PatchRejectReason::parse)?,
        };
        out.validate()?;
        Ok(out)
    }

    /// Writes the members of the frame.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the reader would refuse the result.
    pub fn to_value(&self) -> Result<Value, DecodeError> {
        self.validate()?;
        let mut out = Writer::default();
        out.str("report_id", self.report_id.as_str());
        out.uint("sequence", self.sequence)?;
        out.str("status", self.status.as_str());
        if let Some((sequence, report_id)) = &self.accepted {
            out.uint("accepted_sequence", *sequence)?;
            out.str("accepted_report_id", report_id.as_str());
        }
        if let Some(reason) = self.reason {
            out.str("reason", reason.as_str());
        }
        Ok(out.done())
    }
}

fn read_moment(value: Value) -> Result<Moment, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(Moment { at_ms: members.uint("at_ms")?, time_source: members.name("time_source", InventoryTimeSource::parse)? })
}

fn write_moment(moment: &Moment) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.uint("at_ms", moment.at_ms)?;
    out.str("time_source", moment.time_source.as_str());
    Ok(out.done())
}

/// Reads the member `hold` of a report (`PR-290`).
///
/// # Errors
///
/// [`DecodeError`] if it is none.
pub fn read_hold(value: Value) -> Result<HoldReport, DecodeError> {
    let mut members = Members::read(value)?;
    let state = members.name("state", HoldState::parse)?;
    let ends = (members.optional("ends_at_ms", uint)?, members.optional_name("waits_for", HoldWait::parse)?);
    let gone = (members.optional_name("reason", HoldGone::parse)?, members.optional("gone_at", read_moment)?);
    // What belongs together comes together.
    require(ends.0.is_some() == ends.1.is_some() && gone.0.is_some() == gone.1.is_some())?;
    Ok(HoldReport { state, ends: ends.0.zip(ends.1), gone: gone.0.zip(gone.1) })
}

fn write_hold(hold: &HoldReport) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.str("state", hold.state.as_str());
    if let Some((at_ms, wait)) = hold.ends {
        out.uint("ends_at_ms", at_ms)?;
        out.str("waits_for", wait.as_str());
    }
    if let Some((reason, at)) = hold.gone {
        out.str("reason", reason.as_str());
        out.put("gone_at", write_moment(&at)?);
    }
    Ok(out.done())
}

fn read_window(value: Value) -> Result<PatchWindow, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(PatchWindow { start_ms: members.uint("start_ms")?, end_ms: members.uint("end_ms")? })
}

fn write_window(window: &PatchWindow) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.uint("start_ms", window.start_ms)?;
    out.uint("end_ms", window.end_ms)?;
    Ok(out.done())
}

fn read_control(value: Value) -> Result<PatchControl, DecodeError> {
    let mut members = Members::read(value)?;
    let state = members.name("state", PatchControlState::parse)?;
    match (state, members.optional_name("held_reason", HeldReason::parse)?) {
        (PatchControlState::Observe, None) => Ok(PatchControl::Observe),
        (PatchControlState::Enforce, None) => Ok(PatchControl::Enforce),
        (PatchControlState::Held, Some(reason)) => Ok(PatchControl::Held(reason)),
        _ => Err(DecodeError::Invalid),
    }
}

fn read_source(value: Value) -> Result<PatchSource, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(PatchSource {
        kind: members.name("kind", SourceKind::parse)?,
        service_id: members.optional("service_id", |value| Id::parse(&text(value)?))?,
    })
}

fn write_source(source: &PatchSource) -> Value {
    let mut out = Writer::default();
    out.str("kind", source.kind.as_str());
    if let Some(service_id) = &source.service_id {
        out.str("service_id", service_id.as_str());
    }
    out.done()
}

fn read_attempt(value: Value) -> Result<ScanAttempt, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(ScanAttempt {
        trigger: members.name("trigger", ScanTrigger::parse)?,
        started: read_moment(members.take("started")?)?,
        finished: read_moment(members.take("finished")?)?,
        result: members.name("result", ScanResult::parse)?,
        source: read_source(members.take("source")?)?,
        hresult: members.optional("hresult", uint32)?,
    })
}

fn write_attempt(attempt: &ScanAttempt) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.str("trigger", attempt.trigger.as_str());
    out.put("started", write_moment(&attempt.started)?);
    out.put("finished", write_moment(&attempt.finished)?);
    out.str("result", attempt.result.as_str());
    out.put("source", write_source(&attempt.source));
    if let Some(hresult) = attempt.hresult {
        out.uint("hresult", u64::from(hresult))?;
    }
    Ok(out.done())
}

fn read_snapshot(value: Value) -> Result<PatchSnapshot, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(PatchSnapshot {
        observed: read_moment(members.take("observed")?)?,
        source: read_source(members.take("source")?)?,
        incomplete: members.list("incomplete", IncompleteReason::ALL.len(), |value| {
            IncompleteReason::parse(&text(value)?).ok_or(DecodeError::Invalid)
        })?,
        offered: uint32(members.take("offered")?)?,
        last_complete: members.optional("last_complete", read_moment)?,
        updates: members.list("updates", MAX_PATCH_UPDATES, read_update)?,
    })
}

fn write_snapshot(snapshot: &PatchSnapshot) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.put("observed", write_moment(&snapshot.observed)?);
    out.put("source", write_source(&snapshot.source));
    out.list("incomplete", &snapshot.incomplete, |reason| Ok(Value::Str(reason.as_str().to_owned())))?;
    out.uint("offered", u64::from(snapshot.offered))?;
    if let Some(moment) = &snapshot.last_complete {
        out.put("last_complete", write_moment(moment)?);
    }
    out.list("updates", &snapshot.updates, write_update)?;
    Ok(out.done())
}

/// Reads one update of a snapshot, as [`PatchReport::to_value`] wrote it.
///
/// # Errors
///
/// [`DecodeError`] if a member is missing or malformed.
pub fn read_offered_update(value: Value) -> Result<OfferedUpdate, DecodeError> {
    read_update(value)
}

fn read_update(value: Value) -> Result<OfferedUpdate, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(OfferedUpdate {
        identity: UpdateIdentity::new(members.id("update_id")?, uint32(members.take("revision")?)?)?,
        kbs: KbNumbers {
            numbers: members.list("kbs", MAX_KB_NUMBERS, uint32)?,
            truncated: members.flag("kb_truncated")?,
        },
        title: text(members.take("title")?)?,
        classification: members.name("classification", Classification::parse)?,
        severity: members.optional_name("severity", PatchSeverity::parse)?,
        optional: members.flag("optional")?,
        beta: members.flag("beta")?,
        hidden: members.flag("hidden")?,
        downloaded: members.flag("downloaded")?,
        max_download_bytes: members.optional("max_download_bytes", uint)?,
        evidence: members.optional("evidence", |value| {
            let mut members = Members::read(value)?;
            Ok(ReleaseEvidence { kind: members.name("kind", EvidenceKind::parse)?, at_ms: members.uint("at_ms")? })
        })?,
        evidence_changed: members.flag("evidence_changed")?,
        supersedes: members.list("supersedes", MAX_SUPERSEDES, |value| Id::parse(&text(value)?))?,
        decision: members.name("decision", PatchDecision::parse)?,
        eligible_at_ms: members.optional("eligible_at_ms", uint)?,
        attention: members.optional_name("attention", AttentionReason::parse)?,
    })
}

fn write_update(update: &OfferedUpdate) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.str("update_id", update.identity.update_id().as_str());
    out.uint("revision", u64::from(update.identity.revision()))?;
    out.list("kbs", &update.kbs.numbers, |number| Ok(Value::Int(i64::from(*number))))?;
    out.put("kb_truncated", Value::Bool(update.kbs.truncated));
    out.str("title", &update.title);
    out.str("classification", update.classification.as_str());
    if let Some(severity) = update.severity {
        out.str("severity", severity.as_str());
    }
    out.put("optional", Value::Bool(update.optional));
    out.put("beta", Value::Bool(update.beta));
    out.put("evidence_changed", Value::Bool(update.evidence_changed));
    out.put("hidden", Value::Bool(update.hidden));
    out.put("downloaded", Value::Bool(update.downloaded));
    if let Some(bytes) = update.max_download_bytes {
        out.uint("max_download_bytes", bytes)?;
    }
    if let Some(evidence) = &update.evidence {
        let mut writer = Writer::default();
        writer.str("kind", evidence.kind.as_str());
        writer.uint("at_ms", evidence.at_ms)?;
        out.put("evidence", writer.done());
    }
    out.list("supersedes", &update.supersedes, |id| Ok(Value::Str(id.as_str().to_owned())))?;
    out.str("decision", update.decision.as_str());
    if let Some(at_ms) = update.eligible_at_ms {
        out.uint("eligible_at_ms", at_ms)?;
    }
    if let Some(attention) = update.attention {
        out.str("attention", attention.as_str());
    }
    Ok(out.done())
}

/// Reads one outcome, from a report or from the agent's own journal (`WU-116`).
///
/// # Errors
///
/// [`DecodeError`] if a known member is missing, malformed or over its bound.
pub fn read_outcome(value: Value) -> Result<PatchOutcome, DecodeError> {
    let mut members = Members::read(value)?;
    Ok(PatchOutcome {
        outcome_id: members.id("outcome_id")?,
        operation: members.name("operation", OutcomeOperation::parse)?,
        identity: UpdateIdentity::new(members.id("update_id")?, uint32(members.take("revision")?)?)?,
        state: members.name("state", OutcomeState::parse)?,
        started: read_moment(members.take("started")?)?,
        changed: read_moment(members.take("changed")?)?,
        licence_accepted: members.flag("licence_accepted")?,
        hresult: members.optional("hresult", uint32)?,
        policy_sha256: members.optional("policy_sha256", |value| Sha256Hex::parse(&text(value)?))?,
    })
}

/// Writes one outcome, for a report or for the agent's own journal (`WU-116`).
///
/// # Errors
///
/// [`DecodeError::Invalid`] if a number is out of its range.
pub fn write_outcome(outcome: &PatchOutcome) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.str("outcome_id", outcome.outcome_id.as_str());
    out.str("operation", outcome.operation.as_str());
    out.str("update_id", outcome.identity.update_id().as_str());
    out.uint("revision", u64::from(outcome.identity.revision()))?;
    out.str("state", outcome.state.as_str());
    out.put("started", write_moment(&outcome.started)?);
    out.put("changed", write_moment(&outcome.changed)?);
    out.put("licence_accepted", Value::Bool(outcome.licence_accepted));
    if let Some(hresult) = outcome.hresult {
        out.uint("hresult", u64::from(hresult))?;
    }
    if let Some(sha256) = &outcome.policy_sha256 {
        out.str("policy_sha256", &crate::encoding::hex_encode(&sha256.0));
    }
    Ok(out.done())
}

fn read_restart(value: Value) -> Result<RestartReport, DecodeError> {
    let mut members = Members::read(value)?;
    let state = members.name("state", RestartState::parse)?;
    if matches!(state, RestartState::None | RestartState::Unknown) {
        let known = ["cause", "since", "until_ms", "snoozes_used", "problem", "people"];
        require(known.iter().all(|key| !members.0.contains_key(*key)))?;
        return Ok(if state == RestartState::None { RestartReport::None } else { RestartReport::Unknown });
    }
    Ok(RestartReport::Needed(PatchRestart {
        state,
        cause: members.name("cause", RestartCause::parse)?,
        since: read_moment(members.take("since")?)?,
        until_ms: members.optional("until_ms", uint)?,
        // Zero is written as absence, so a zero on the wire is refused and every report has one form.
        snoozes_used: match members.optional("snoozes_used", uint32)? {
            Some(0) => return Err(DecodeError::Invalid),
            used => used.unwrap_or(0),
        },
        problem: members.optional_name("problem", RestartProblem::parse)?,
        people: members.optional("people", read_people)?,
    }))
}

fn read_last_restart(value: Value) -> Result<LastRestart, DecodeError> {
    let mut members = Members::read(value)?;
    let is_true = |value| if let Value::Bool(is) = value { Ok(is) } else { Err(DecodeError::Invalid) };
    Ok(LastRestart {
        kind: members.name("kind", LastRestartKind::parse)?,
        asked: read_moment(members.take("asked")?)?,
        result: members.name("result", LastRestartResult::parse)?,
        started_again: members.optional("started_again", is_true)?,
    })
}

fn write_last_restart(last: &LastRestart) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    out.str("kind", last.kind.as_str());
    out.put("asked", write_moment(&last.asked)?);
    out.str("result", last.result.as_str());
    if let Some(again) = last.started_again {
        out.put("started_again", Value::Bool(again));
    }
    Ok(out.done())
}

fn write_restart(restart: &RestartReport) -> Result<Value, DecodeError> {
    let mut out = Writer::default();
    let restart = match restart {
        RestartReport::Needed(restart) => restart,
        RestartReport::None | RestartReport::Unknown => {
            let state = if *restart == RestartReport::None { RestartState::None } else { RestartState::Unknown };
            out.str("state", state.as_str());
            return Ok(out.done());
        }
    };
    out.str("state", restart.state.as_str());
    out.str("cause", restart.cause.as_str());
    out.put("since", write_moment(&restart.since)?);
    if let Some(until_ms) = restart.until_ms {
        out.uint("until_ms", until_ms)?;
    }
    if restart.snoozes_used > 0 {
        out.uint("snoozes_used", u64::from(restart.snoozes_used))?;
    }
    if let Some(problem) = restart.problem {
        out.str("problem", problem.as_str());
    }
    if let Some(people) = restart.people {
        let mut count = Writer::default();
        count.uint("signed_in", u64::from(people.signed_in))?;
        count.uint("away", u64::from(people.away))?;
        out.put("people", count.done());
    }
    Ok(out.done())
}

fn read_people(value: Value) -> Result<PeopleCount, DecodeError> {
    let mut members = Members::read(value)?;
    let mut count = |name: &str| u32::try_from(members.uint(name)?).map_err(|_| DecodeError::Invalid);
    Ok(PeopleCount { signed_in: count("signed_in")?, away: count("away")? })
}

fn text(value: Value) -> Result<String, DecodeError> {
    if let Value::Str(text) = value { Ok(text) } else { Err(DecodeError::Invalid) }
}

fn uint(value: Value) -> Result<u64, DecodeError> {
    let Value::Int(number) = value else { return Err(DecodeError::Invalid) };
    u64::try_from(number).map_err(|_| DecodeError::Invalid)
}

fn uint32(value: Value) -> Result<u32, DecodeError> {
    u32::try_from(uint(value)?).map_err(|_| DecodeError::Invalid)
}

/// The members of one object. What is left at the end is unknown and is ignored (`PR-12`).
struct Members(BTreeMap<String, Value>);

impl Members {
    fn read(value: Value) -> Result<Self, DecodeError> {
        if let Value::Object(members) = value { Ok(Self(members)) } else { Err(DecodeError::Invalid) }
    }

    fn take(&mut self, key: &str) -> Result<Value, DecodeError> {
        self.0.remove(key).ok_or(DecodeError::Invalid)
    }

    fn uint(&mut self, key: &str) -> Result<u64, DecodeError> {
        uint(self.take(key)?)
    }

    fn id(&mut self, key: &str) -> Result<Id, DecodeError> {
        Id::parse(&text(self.take(key)?)?)
    }

    fn flag(&mut self, key: &str) -> Result<bool, DecodeError> {
        if let Value::Bool(flag) = self.take(key)? { Ok(flag) } else { Err(DecodeError::Invalid) }
    }

    fn name<T>(&mut self, key: &str, parse: impl FnOnce(&str) -> Option<T>) -> Result<T, DecodeError> {
        parse(&text(self.take(key)?)?).ok_or(DecodeError::Invalid)
    }

    fn optional<T>(
        &mut self,
        key: &str,
        read: impl FnOnce(Value) -> Result<T, DecodeError>,
    ) -> Result<Option<T>, DecodeError> {
        self.0.remove(key).map(read).transpose()
    }

    fn optional_name<T>(&mut self, key: &str, parse: impl FnOnce(&str) -> Option<T>) -> Result<Option<T>, DecodeError> {
        self.optional(key, |value| parse(&text(value)?).ok_or(DecodeError::Invalid))
    }

    fn list<T>(
        &mut self,
        key: &str,
        most: usize,
        read: impl FnMut(Value) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let Value::Array(items) = self.take(key)? else { return Err(DecodeError::Invalid) };
        require(items.len() <= most)?;
        items.into_iter().map(read).collect()
    }
}

/// Builds one object.
#[derive(Default)]
struct Writer(BTreeMap<String, Value>);

impl Writer {
    fn put(&mut self, key: &str, value: Value) {
        self.0.insert(key.to_owned(), value);
    }

    fn str(&mut self, key: &str, text: &str) {
        self.put(key, Value::Str(text.to_owned()));
    }

    fn uint(&mut self, key: &str, number: u64) -> Result<(), DecodeError> {
        require(number <= MAX_INT_U64)?;
        self.put(key, Value::Int(i64::try_from(number).map_err(|_| DecodeError::Invalid)?));
        Ok(())
    }

    fn list<T>(
        &mut self,
        key: &str,
        items: &[T],
        write: impl FnMut(&T) -> Result<Value, DecodeError>,
    ) -> Result<(), DecodeError> {
        let items = items.iter().map(write).collect::<Result<Vec<_>, _>>()?;
        self.put(key, Value::Array(items));
        Ok(())
    }

    fn done(self) -> Value {
        Value::Object(self.0)
    }
}
