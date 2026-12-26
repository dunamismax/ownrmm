//! Downloading and installing (`docs/spec/patching.md`, `WU-26` to `WU-47`, `WU-114`, `WU-117`, `WU-118`; `P3.1c`).
//!
//! **Nothing here starts without a [`PatchPermission`],** and nothing outside a test or a build with the feature
//! `lab-install` can make one. `P3.2d1` works out what a policy allows (`plan`), and `P3.2d5` lets it into the agent that
//! ships, once the hold on Windows' own updating is there (`WU-16`). So a shipped agent has no way to download or install,
//! whatever a policy, a frame, a command line or a file says (`WU-4`).
//!
//! An operation has three parts. The backend finds the live update and reads the machine ([`RawReady`]); this module
//! makes every check on that, writes the intent and says *go on* in one step (`WU-41`); the backend does it and hands
//! back each update's own result ([`RawWork`]).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::install::{InstallEnd, InstallReason};
use ownrmm_proto::patch::{
    AttentionReason, BlockedReason, Classification, Completion, OfferedUpdate, OperationKind, OutcomeOperation,
    OutcomeState, PatchControl, PatchDecision, PatchOutcome, ScanTrigger, SearchFinding, SearchQuality, UpdateIdentity,
    UpdateManager, WorkerAction, WorkerState,
};

use super::journal::{Approvals, MAX_INSTALL_TRIES};
use super::request::RequestInput;
use super::restart_side::Hold;
use super::{
    HOUR_MS, MINUTE_MS, Merged, PatchEngine, PatchTiming, RawBoot, RawEnvironment, RawSearch, RawUpdate, identity,
    judge_manager, moment,
};
use crate::clock::ServerTimeEstimator;
use crate::os::{AgentDriver, LogEvent};
use crate::store::{StoreError, VerifiedPolicy};

/// The least that must be left of a window when an install starts (`WU-41`).
const LEAST_WINDOW_MS: u64 = HOUR_MS / 2;
/// How old a complete scan may be for the first install of a window (`WU-18`).
pub(super) const FRESH_SCAN_MS: u64 = 4 * HOUR_MS;
/// The pause after something stopped an operation that was about to start (`WU-36`, `WU-45`).
const REST_MS: u64 = HOUR_MS / 4;
/// How long whatever waits for the machine has to take it between two installs (`WU-39`). A script needs one tick to ask.
const TURN_MS: u64 = 2_000;
/// How old what was read immediately before an install may be (`WU-41`). It is one search in Windows' own store.
const INSTALL_FRESH_MS: u64 = 2 * MINUTE_MS;
/// How often Windows may refuse to start one revision in one slot (`WU-36`).
const MAX_REFUSALS: u8 = 4;
/// Most updates in one download.
const MAX_DOWNLOAD: usize = 32;
/// How often to look whether an earlier process's install has ended (`WU-31`).
pub(super) const INHERITED_LOOK_MS: u64 = 30_000;
/// How often to scan for what came of it.
pub(super) const INHERITED_SCAN_MS: u64 = HOUR_MS / 6;

/// `WU_E_OPERATIONINPROGRESS`: another operation runs.
const BUSY: u32 = 0x8024_0009;
/// `WU_E_INSTALL_NOT_ALLOWED`: another install runs, or the machine has to restart first.
const NOT_ALLOWED: u32 = 0x8024_0016;
/// Whether a failed install says that the content is missing or not usable (`WU-118`): `WU_E_UH_NEEDANOTHERDOWNLOAD`,
/// or any code of Windows' download manager. With the content deleted, Windows 10 answered `0x80246010`, which is in no
/// published list, and until then it still called the update downloaded.
const fn content_is_gone(hresult: u32) -> bool {
    hresult == 0x8024_200D || hresult & 0xFFFF_F000 == 0x8024_6000
}

/// Whether a machine lives on its battery, by the two values that Windows gives (`WU-151`): `ACLineStatus` is 0 without the
/// mains, 1 with them and 255 if that is not known, and `BatteryFlag` is 128 without a battery and 255 if that is not known.
#[must_use]
pub const fn lives_on_battery(ac_line: u8, battery_flag: u8) -> bool {
    const UNKNOWN: u8 = 255;
    let has_none = battery_flag != UNKNOWN && battery_flag & 128 != 0;
    match ac_line {
        0 => !has_none,
        1 => false,
        // Then a battery that is there counts as in use, and one that nobody knows of holds nothing back.
        _ => !has_none && battery_flag != UNKNOWN,
    }
}

// ---------------------------------------------------------------------------------------------------------
// What allows it
// ---------------------------------------------------------------------------------------------------------

/// The slot of a maintenance window that is open now (`WU-65`, `WU-66`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenSlot {
    /// Tells this slot from every other one of the machine.
    pub id: u64,
    /// How long it stays open.
    pub left_ms: u64,
}

/// What a verified policy that says `enforce` allows at this moment. There is no other way to a download or an
/// install, and holding one is not enough: every check of `WU-41` still has to pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchPermission {
    policy_sha256: Sha256Hex,
    eligible: BTreeSet<UpdateIdentity>,
    /// The approvals that cover each update, where there is one (`WU-36`).
    approvals: BTreeMap<UpdateIdentity, Approvals>,
    slot: Option<OpenSlot>,
    accept_licences: bool,
    minimum_free_bytes: u64,
    pause_on_metered: bool,
    /// An operator asked for these by name (`WU-92`). It stands in for the window and the attempts of the policy.
    by_request: bool,
}

impl PatchPermission {
    /// What the agent's verified policy allows. **Nothing, always,** until `P3.2d` opens the door: the hold on Windows' own
    /// updating has to be there first (`WU-4`, `WU-16`). What a policy would allow is [`Self::by_policy`], which a shipped
    /// agent does not have.
    #[must_use]
    pub const fn from_policy(_policy: Option<&VerifiedPolicy>) -> Option<Self> {
        None
    }

    /// A permission made by hand, for tests and for lab builds. A shipped agent does not have this function.
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub fn by_hand(policy_sha256: Sha256Hex, eligible: BTreeSet<UpdateIdentity>, slot: Option<OpenSlot>) -> Self {
        Self {
            policy_sha256,
            eligible,
            approvals: BTreeMap::new(),
            slot,
            accept_licences: false,
            minimum_free_bytes: 10_240 * 1024 * 1024,
            pause_on_metered: true,
            by_request: false,
        }
    }

    /// What an operator's request may do now, for the names that nothing refuses. Only
    /// [`judge_request`](super::request) makes one, and only in a build that can install by name (`WU-140`, `WU-147`).
    pub(super) fn by_request(
        policy_sha256: Sha256Hex,
        settings: &ownrmm_policy::UpdateSettings,
        free_mb: u64,
        may: BTreeSet<UpdateIdentity>,
    ) -> Self {
        Self {
            policy_sha256,
            eligible: may,
            approvals: BTreeMap::new(),
            slot: None,
            accept_licences: settings.accept_licences,
            minimum_free_bytes: free_mb.saturating_mul(1024 * 1024),
            pause_on_metered: !settings.metered_downloads,
            by_request: true,
        }
    }

    /// What a policy allows at this moment (`WU-63`, `WU-71`). `None` if it only observes, or if the free space it asks for
    /// is not known (`WU-54`). A shipped agent does not have this function: `P3.2d` lets it into one, together with the
    /// hold of `WU-16`.
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub fn by_policy(
        policy_sha256: Sha256Hex,
        settings: &ownrmm_policy::UpdateSettings,
        evidence: &ownrmm_policy::Evidence<'_>,
        window: Option<ownrmm_policy::windows::Open>,
    ) -> Option<Self> {
        let decided = ownrmm_policy::decide(settings, evidence);
        let slot = window.map(|open| OpenSlot { id: open.slot.name, left_ms: open.left_ms });
        Some(Self::by_decisions(policy_sha256, settings, evidence, &decided)?.in_slot(slot))
    }

    /// The same from decisions that were made already, and without a window.
    #[cfg(any(test, feature = "lab-install"))]
    pub(super) fn by_decisions(
        policy_sha256: Sha256Hex,
        settings: &ownrmm_policy::UpdateSettings,
        evidence: &ownrmm_policy::Evidence<'_>,
        decided: &BTreeMap<UpdateIdentity, ownrmm_policy::Decided>,
    ) -> Option<Self> {
        let free_mb = settings.minimum_free_disk_mb.filter(|_| settings.enforce)?;
        let eligible = decided
            .iter()
            .filter(|(_, decided)| decided.decision == PatchDecision::Eligible)
            .map(|(identity, _)| identity.clone())
            .collect();
        let approvals = evidence.offered.iter().filter_map(|offer| {
            let approvals = settings.approvals(offer.update, evidence.source, evidence.now_ms);
            (!approvals.is_empty()).then(|| (offer.update.identity.clone(), approvals))
        });
        Some(Self {
            policy_sha256,
            eligible,
            approvals: approvals.collect(),
            slot: None,
            accept_licences: settings.accept_licences,
            minimum_free_bytes: free_mb.saturating_mul(1024 * 1024),
            pause_on_metered: !settings.metered_downloads,
            by_request: false,
        })
    }

    /// The same permission in this slot, or without one.
    #[must_use]
    pub(super) const fn in_slot(mut self, slot: Option<OpenSlot>) -> Self {
        self.slot = slot;
        self
    }

    /// The slot this is for, if a window is open.
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub const fn slot(&self) -> Option<OpenSlot> {
        self.slot
    }

    /// Allows downloads over a connection that costs money (`WU-45`).
    #[cfg(test)]
    #[must_use]
    pub const fn over_metered(mut self) -> Self {
        self.pause_on_metered = false;
        self
    }

    /// The same permission in this window.
    #[cfg(test)]
    #[must_use]
    pub fn in_window(mut self, window: Option<ownrmm_policy::windows::Open>) -> Self {
        self.slot = window.map(|open| OpenSlot { id: open.slot.name, left_ms: open.left_ms });
        self
    }

    /// Takes the time off that the window has been open already.
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub const fn after(mut self, open_for_ms: u64) -> Self {
        if let Some(slot) = &mut self.slot {
            slot.left_ms = slot.left_ms.saturating_sub(open_for_ms);
        }
        self
    }

    /// Reads what a person wrote for a lab machine:
    /// `{"updates": [["<UpdateID>", 1]], "slot": 1, "window_minutes": 120, "accept_licences": false, "minimum_free_mb": 10240}`.
    /// Without `window_minutes` no window is open. Anything it does not understand allows nothing.
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub fn from_lab_file(raw: &[u8]) -> Option<Self> {
        use ownrmm_proto::json::{self, Value};
        let Value::Object(mut members) = json::parse(raw, 64 * 1024).ok()? else { return None };
        let mut number = |name: &str| match members.remove(name) {
            None => Some(None),
            Some(Value::Int(number)) => u64::try_from(number).ok().map(Some),
            Some(_) => None,
        };
        let (slot, minutes, free) = (number("slot")?, number("window_minutes")?, number("minimum_free_mb")?);
        let accept = match members.remove("accept_licences") {
            None => false,
            Some(Value::Bool(accept)) => accept,
            Some(_) => return None,
        };
        let Some(Value::Array(rows)) = members.remove("updates") else { return None };
        let mut eligible = BTreeSet::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [Value::Str(update_id), Value::Int(revision)] = row.as_slice() else { return None };
            eligible.insert(UpdateIdentity::from_windows(update_id, i32::try_from(*revision).ok()?).ok()?);
        }
        if !members.is_empty() {
            return None;
        }
        let slot = minutes.map(|minutes| OpenSlot { id: slot.unwrap_or(1), left_ms: minutes.saturating_mul(60_000) });
        let permission = Self::by_hand(Sha256Hex::of(raw), eligible, slot);
        let permission = if accept { permission.accepting_licences() } else { permission };
        Some(match free {
            Some(megabytes) => permission.with_free_bytes(megabytes.saturating_mul(1024 * 1024)),
            None => permission,
        })
    }

    /// Accepts licence terms (`WU-43`).
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub const fn accepting_licences(mut self) -> Self {
        self.accept_licences = true;
        self
    }

    /// Asks for this much free space on the system drive (`minimum_free_disk_mb`).
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub const fn with_free_bytes(mut self, bytes: u64) -> Self {
        self.minimum_free_bytes = bytes;
        self
    }

    /// The policy that allows it.
    #[must_use]
    pub const fn policy_sha256(&self) -> Sha256Hex {
        self.policy_sha256
    }
}

/// What a tick is given from outside.
#[derive(Debug, Clone, Copy, Default)]
pub struct PatchInputs<'a> {
    /// What the policy allows now. `None` is no permission (`WU-4`).
    pub permission: Option<&'a PatchPermission>,
    /// What an operator has asked for by name, if a request runs (`WU-92`).
    pub request: Option<RequestInput<'a>>,
    /// Whether a script runs or is about to (`WU-39`).
    pub machine_in_use: bool,
}

// ---------------------------------------------------------------------------------------------------------
// What passes between the engine and the backend
// ---------------------------------------------------------------------------------------------------------

/// A download or an install that the backend is to prepare, and not to start (`WU-117`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkRequest {
    /// The operation's number (`WU-28`).
    pub number: u64,
    /// A download or an install.
    pub kind: OperationKind,
    /// Which updates. One for an install (`WU-40`).
    pub updates: Vec<UpdateIdentity>,
    /// Whether to report a connection that starts to cost money (`WU-45`).
    pub watch_cost: bool,
}

/// The order to go on with a prepared operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkOrder {
    /// The operation's number.
    pub number: u64,
    /// Which of the prepared updates.
    pub updates: Vec<UpdateIdentity>,
    /// Whether to accept the licence terms of those whose terms are open (`WU-43`).
    pub accept_licences: bool,
}

/// The machine and the live updates, read immediately before an operation would start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawMachine {
    /// The boot has been named by now if it can be (`WU-114`).
    pub environment: RawEnvironment,
    /// `IUpdateInstaller::IsBusy`.
    pub busy: Option<bool>,
    /// `RebootRequiredBeforeInstallation`.
    pub restart_first: Option<bool>,
    /// Free bytes on the system drive.
    pub free_bytes: Option<u64>,
    /// Whether the connection costs money. `None` if it could not be read, and `Some(false)` on a Windows that has no
    /// such notion (`WU-45`).
    pub metered: Option<bool>,
    /// Whether it lives on its battery (`WU-151`).
    pub on_battery: bool,
    /// The search for each update that was asked for, in the same order (`WU-117`).
    pub found: Vec<RawSearch>,
}

/// A prepared operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawReady {
    /// The operation's number.
    pub number: u64,
    /// What was read, or the HRESULT of the call that failed.
    pub machine: Result<RawMachine, Option<u32>>,
}

/// What Windows says about one update of an operation (`WU-32`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawItem {
    /// Its own `ResultCode`.
    pub code: Option<i32>,
    /// Its own `HResult`.
    pub hresult: Option<u32>,
    /// Its own `RebootRequired`. Only an install has one.
    pub restart_required: Option<bool>,
}

/// An operation that Windows carried out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawOperation {
    /// The `ResultCode` of all of it. Recorded in the log, and never used for an update.
    pub code: Option<i32>,
    /// `IInstallationResult::RebootRequired`.
    pub restart_required: Option<bool>,
    /// Each update of the order, in its order.
    pub items: Vec<RawItem>,
}

/// Why there is no result. Each says how far it came, because that decides what is known (`WU-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawFault {
    /// The licence terms could not be accepted. Nothing started.
    Licence(Option<u32>),
    /// Windows refused to start it. Nothing started.
    Refused(Option<u32>),
    /// It started and ended, and its result could not be read.
    Lost(Option<u32>),
    /// It started, and nobody saw it end.
    Adrift(Option<u32>),
}

/// An operation that has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWork {
    /// Its number.
    pub number: u64,
    /// How it ended.
    pub result: Result<RawOperation, RawFault>,
    /// The updates whose licence terms the agent accepted (`WU-43`).
    pub licences_accepted: Vec<UpdateIdentity>,
    /// Read immediately after it.
    pub environment: RawEnvironment,
}

// ---------------------------------------------------------------------------------------------------------
// The engine's side
// ---------------------------------------------------------------------------------------------------------

/// The operation under way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RunningWork {
    pub(super) number: u64,
    pub(super) kind: OperationKind,
    slot: Option<u64>,
    /// The job of the operator's request that it is done for. `None` for the policy.
    pub(super) for_job: Option<Id>,
    /// What the backend was asked to find, in the order of its answer, and when.
    asked: Vec<UpdateIdentity>,
    asked_ms: u64,
    /// Empty until the intent is on disk. In the order of the [`WorkOrder`].
    pub(super) started: Vec<(UpdateIdentity, Id)>,
    /// The agent itself asked for a download to stop.
    pub(super) cancelled: bool,
    /// The device was enrolled anew meanwhile, so the result is nobody's (`WU-116`).
    orphaned: bool,
}

/// What stops the next update, until when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Rest {
    until_ms: u64,
    reason: Option<BlockedReason>,
}

enum Step {
    /// Something else has its turn.
    Yield,
    Start(OperationKind, Vec<UpdateIdentity>, Option<u64>),
    Scan,
    Wait(Option<BlockedReason>),
}

/// Why a prepared operation does not go on.
enum Stop {
    /// The machine or the policy does not allow it now.
    Blocked(BlockedReason),
    /// The policy no longer allows it, or somebody else decides. Nothing to report but `control`.
    NotAllowed,
    /// What the last scan said is no longer so.
    Changed,
    /// The machine could not be read. The same as `Changed`, and not to be asked again at once.
    Unreadable,
    /// This update needs something first.
    Attention,
}

/// What is true of a live update now.
struct Live {
    downloaded: bool,
    licence_open: bool,
}

pub(super) const fn may_ever_install(classification: Classification, beta: bool) -> bool {
    // `WU-2` and `WU-63`, lines 1 and 2: no permission changes this.
    !beta && !matches!(classification, Classification::Upgrades | Classification::Unknown)
}

/// Finds one update in the search made for it (`WU-117`) and makes the checks that are about the update.
fn live(raw: &RawSearch, wanted: &UpdateIdentity, permission: &PatchPermission) -> Result<Live, Stop> {
    if SearchQuality::of(raw.code, raw.warnings.as_deref()) == SearchQuality::Unusable {
        return Err(Stop::Changed);
    }
    let entries = raw.updates.iter().filter(|update| identity(update).as_ref() == Some(wanted)).map(Merged::new);
    let Some(update) = entries.reduce(Merged::join) else { return Err(Stop::Changed) };
    let raw = update.chosen;
    // Installed already, or waiting for a restart: there is nothing to do, and a scan has to say so.
    if update.installed != Some(false) || update.restart_required != Some(false) {
        return Err(Stop::Changed);
    }
    let classification = Classification::from_category_ids(raw.category_ids.iter().map(String::as_str));
    if !update.software || update.unreadable || !may_ever_install(classification, update.beta) {
        return Err(Stop::Changed);
    }
    if update.licence_open && !permission.accept_licences {
        return Err(Stop::Attention);
    }
    if update.asks_user {
        return Err(Stop::Attention);
    }
    if update.hidden {
        return Err(Stop::Attention);
    }
    Ok(Live { downloaded: update.downloaded, licence_open: update.licence_open })
}

/// Which entry of a search stands for this update: the one that `WU-115` keeps.
#[must_use]
pub fn chosen_entry(raw: &RawSearch, wanted: &UpdateIdentity) -> Option<usize> {
    let entries = raw.updates.iter().filter(|update| identity(update).as_ref() == Some(wanted)).map(Merged::new);
    let chosen = entries.reduce(Merged::join)?.chosen;
    raw.updates.iter().position(|update| std::ptr::eq(update, chosen))
}

fn enough_room(raw: &RawSearch, free_bytes: Option<u64>, permission: &PatchPermission) -> bool {
    let recommended = raw.updates.iter().filter_map(|update| update.recommended_disk_mb).max().unwrap_or(0);
    let wanted = permission.minimum_free_bytes.max(recommended.saturating_mul(1024 * 1024));
    free_bytes.is_some_and(|free| free >= wanted)
}

impl PatchEngine {
    /// Whether an install of this agent holds the machine: no script starts and no remote uninstall goes on
    /// meanwhile (`WU-39`). One that is stuck gives it up.
    #[must_use]
    pub const fn holds_machine(&self) -> bool {
        let installing = matches!(self.worker.current_kind(), Some(OperationKind::Install))
            && !matches!(self.worker.state(), WorkerState::Stuck);
        installing || self.worker.inherited_holds(self.awake_ms)
    }

    /// The clock of the operation that has not ended (`WU-27`): an install does not grow old while the machine sleeps.
    pub(super) const fn operation_clock(&self, now: u64) -> u64 {
        if matches!(self.worker.current_kind(), Some(OperationKind::Install)) { self.awake_ms } else { now }
    }

    /// Writes the journal. On a full disk what is in memory goes on, and [`Self::meet_policy`] tries again (`WU-150`).
    pub(super) fn save_journal(&mut self, driver: &dyn AgentDriver) -> bool {
        self.plan.journal_changes = self.plan.journal_changes.wrapping_add(1);
        self.plan.save_mono_ms = Some(driver.mono_clock().now_ms().saturating_add(MINUTE_MS / 2));
        match self.journal.save(driver.storage(), driver.rng()) {
            Ok(()) => {
                self.plan.save_mono_ms = None;
                true
            }
            Err(StoreError::Storage(error)) => {
                driver.log().record(LogEvent::StoreFailure { area: "patch_journal", error });
                false
            }
            Err(_) => false,
        }
    }

    /// Takes note of a permission that came, went or changed, so that the report says so (`WU-98`).
    pub(super) fn meet_permission(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        permission: Option<&PatchPermission>,
        now: u64,
    ) {
        let eligible = permission.map(|permission| (permission.policy_sha256, permission.eligible.clone()));
        // A new approval gives an update that failed three times new attempts (`WU-36`).
        let approved = permission.into_iter().flat_map(|permission| &permission.approvals);
        let renewed = approved.fold(false, |any, (update, approvals)| self.journal.renew(update, approvals) || any);
        if renewed {
            self.save_journal(driver);
        }
        let is_new = std::mem::take(&mut self.plan.is_new);
        if self.allowed != eligible || renewed || is_new {
            self.allowed = eligible;
            if self.state.report.is_some() {
                self.publish(driver, estimator, now);
            }
        }
    }

    /// The machine has booted or not since anything here was written (`WU-31`, `WU-83`).
    pub(super) fn meet_boot(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        env: &RawEnvironment,
        now: u64,
    ) {
        if self.journal.on_boot(&env.boot, moment(driver, estimator, now)) {
            self.save_journal(driver);
        }
        self.close_inherited(driver);
    }

    /// A look found Windows busy or not while an earlier process's install may still run (`WU-31`).
    pub(super) fn look_at_inherited(&mut self, driver: &dyn AgentDriver, busy: Option<bool>) {
        if self.worker.look_at_inherited(self.awake_ms, busy) == WorkerAction::ReportStuck {
            driver.log().record(LogEvent::PatchScanStuck);
        }
        if !self.worker.is_inheriting() && self.journal.installing_in().is_some() && self.work.is_none() {
            // Its time is over and Windows is quiet. From now on a search can say that it is not installed.
            self.journal.install_ended();
            self.save_journal(driver);
            self.verify_due = true;
        }
    }

    /// Ends the wait for an earlier process's install once the machine has booted, or a search has found what came
    /// of it.
    pub(super) fn close_inherited(&mut self, driver: &dyn AgentDriver) {
        if !self.worker.is_inheriting() {
            return;
        }
        // After a new enrollment nobody knows which update it was, and only time or a boot can end it.
        let found = self.journal.has_outlived() && !self.journal.awaits_result();
        if self.journal.installing_in().is_some() && found {
            self.journal.install_ended();
            self.save_journal(driver);
        }
        if self.journal.installing_in().is_none() {
            self.worker.inherited_ended();
            self.verify_due = true;
        }
    }

    /// Sets the `attention` of each update as it is now (`WU-42`). What the policy says of it follows
    /// ([`PatchEngine::judge_updates`]).
    pub(super) fn judge_attention(&self, updates: &mut [OfferedUpdate]) {
        for update in updates {
            let passing = [AttentionReason::RepeatedFailure, AttentionReason::LowDisk];
            if update.attention.is_none_or(|attention| passing.contains(&attention)) {
                update.attention = if self.journal.tries(&update.identity).installs >= MAX_INSTALL_TRIES {
                    Some(AttentionReason::RepeatedFailure)
                } else if self.no_room.contains(&update.identity) {
                    Some(AttentionReason::LowDisk)
                } else {
                    None
                };
            }
        }
    }

    /// Does the next thing the policy allows, if there is one. Called only while nothing runs and no scan is due.
    pub(super) fn work_on(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        inputs: PatchInputs<'_>,
        now: u64,
    ) {
        let certain = estimator.estimate_ms(now).is_some();
        // What an operator asked for is looked at first, and the policy whenever that has to wait (`WU-144`).
        let asked = self.meet_request(driver, estimator, inputs.request, now);
        if let Some(asked) = &asked {
            match self.next_step(asked, inputs.machine_in_use, certain, now) {
                Step::Yield => return,
                Step::Start(kind, updates, slot) => return self.prepare(driver, asked, kind, updates, slot, now),
                Step::Scan => return self.start_scan(driver, estimator, timing, ScanTrigger::Window, now),
                Step::Wait(blocked) => self.note_blocked_request(blocked),
            }
        }
        let step = match inputs.permission {
            Some(_) if self.restart.hold == Hold::All => return,
            // Nothing begins that changes the machine. What was installed is still looked for.
            Some(_) if self.restart.hold == Hold::Work => Step::Wait(self.blocked),
            Some(permission) => self.next_step(permission, inputs.machine_in_use, certain, now),
            None => Step::Wait(None),
        };
        // `WU-154`: a notice waits for what can be installed now, and not for a download.
        self.restart.has_ready_work =
            matches!(step, Step::Yield | Step::Scan | Step::Start(OperationKind::Install, ..));
        let is_held = self.restart.hold == Hold::Downloads && matches!(step, Step::Start(OperationKind::Download, ..));
        // Another scan that is due goes on, or the notice would wait for it and it for the download.
        let step = if is_held { Step::Wait(self.blocked) } else { step };
        match (step, inputs.permission) {
            (Step::Start(kind, updates, slot), Some(permission)) => {
                self.prepare(driver, permission, kind, updates, slot, now);
            }
            (step, _) => self.do_next(driver, estimator, timing, step, now),
        }
    }

    /// What there is to do beside starting an operation.
    fn do_next(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        timing: &PatchTiming,
        step: Step,
        now: u64,
    ) {
        match step {
            Step::Yield | Step::Start(..) => {}
            Step::Scan => self.start_scan(driver, estimator, timing, ScanTrigger::Window, now),
            Step::Wait(blocked) => {
                if self.blocked != blocked {
                    self.blocked = blocked;
                    self.publish(driver, estimator, now);
                }
                if self.verify_due {
                    self.start_scan(driver, estimator, timing, ScanTrigger::Verify, now);
                }
            }
        }
    }

    /// Whether an earlier install has crossed a boot, and no scan has said yet what became of it. Windows may still finish
    /// it, or take it back and restart by itself (`WU-34`, `WU-83`).
    pub(super) fn has_to_look_after_boot(&self) -> bool {
        !self.looked_after_boot && self.journal.has_crossed()
    }

    /// Chooses by what the last scan said. The checks that count are made again on the live update (`WU-41`).
    fn next_step(&mut self, permission: &PatchPermission, in_use: bool, certain: bool, now: u64) -> Step {
        let by_request = permission.by_request;
        if by_request {
            let fresh = self.has_fresh_scan(now);
            // Names are looked for in a scan that is new enough, and the request makes one if there is none (`WU-141`).
            let may_scan = certain && matches!(self.worker.state(), WorkerState::Idle | WorkerState::RescanRequired);
            if let Some(asked) = &mut self.asked {
                if fresh {
                    asked.scanned = false;
                } else if may_scan && !std::mem::replace(&mut asked.scanned, true) {
                    return Step::Scan;
                }
            }
            if !fresh {
                return Step::Wait(Some(BlockedReason::RescanRequired));
            }
        }
        if by_request && self.asked.as_ref().is_some_and(|asked| now < asked.rest_until_ms) {
            return Step::Wait(Some(BlockedReason::Journal));
        }
        let Some(report) = &self.state.report else { return Step::Wait(None) };
        let Some(snapshot) = &report.snapshot else { return Step::Wait(None) };
        // For a request this has been judged already, by the policy that is in force (`WU-141`).
        if report.control != PatchControl::Enforce && !by_request {
            return Step::Wait(None);
        }
        let slot = permission.slot;
        let usable = |update: &&OfferedUpdate| {
            let tries = self.journal.tries(&update.identity);
            if by_request {
                return permission.eligible.contains(&update.identity);
            }
            let attention = match update.attention {
                None | Some(AttentionReason::LowDisk) => true,
                Some(AttentionReason::LicenceTerms) => permission.accept_licences,
                Some(_) => false,
            };
            permission.eligible.contains(&update.identity)
                && update.decision == PatchDecision::Eligible
                && attention
                && tries.installs < MAX_INSTALL_TRIES
                && (slot.is_none() || tries.used_slot != slot.map(|slot| slot.id))
                && !self.waiting_for_restart.contains(&update.identity)
                && !self.journal.has_open_install(&update.identity)
        };
        // `WU-40`: what is not optional first, then by identity, which is the snapshot's order.
        let mut updates: Vec<&OfferedUpdate> = snapshot.updates.iter().filter(usable).collect();
        if by_request && !updates.is_empty() {
            // A scan has to say first what became of the last one of these. The others go on.
            updates.retain(|update| !self.journal.has_open_install(&update.identity));
            if updates.is_empty() {
                return Step::Wait(Some(BlockedReason::RescanRequired));
            }
        }
        if updates.is_empty() {
            return Step::Wait(None);
        }
        updates.sort_by_key(|update| update.optional);

        if self.worker.state() != WorkerState::Idle {
            // Only a scan of this process counts: the machine may have booted since an older one (`WU-41`).
            let reason = if self.restart_only { BlockedReason::RestartFirst } else { BlockedReason::RescanRequired };
            return Step::Wait(Some(reason));
        }
        // Whether updates are paused is read immediately before an operation, and not taken from the scan.
        if self.has_to_look_after_boot() {
            return Step::Wait(Some(BlockedReason::RescanRequired));
        }
        if !certain {
            return Step::Wait(Some(BlockedReason::ClockUncertain));
        }
        // What stopped the policy alone does not hold up what an operator asked for (`WU-151`).
        let rest = self.rest.filter(|rest| now < rest.until_ms);
        let on_battery = rest.is_some_and(|rest| rest.reason == Some(BlockedReason::OnBattery));
        let is_policys = on_battery || rest.is_some_and(|rest| rest.reason == Some(BlockedReason::NoWindow));
        if let Some(rest) = rest.filter(|_| !on_battery && !(by_request && is_policys)) {
            return Step::Wait(rest.reason);
        }

        let mut blocked = None;
        let mut rested = Vec::new();
        for update in updates {
            match self.rests.get(&update.identity).filter(|rest| now < rest.until_ms) {
                Some(rest) => blocked = blocked.or(rest.reason),
                None => rested.push(update),
            }
        }
        let there = |update: &&OfferedUpdate| {
            self.fetched.contains(&update.identity) || (update.downloaded && !self.evicted.contains(&update.identity))
        };
        let (ready, missing): (Vec<_>, Vec<_>) = rested.into_iter().partition(there);

        if let Some(first) = ready.first() {
            match slot {
                _ if by_request => {
                    if in_use {
                        return Step::Wait(Some(BlockedReason::ScriptRunning));
                    }
                    if now < self.turn_until_ms {
                        return Step::Yield;
                    }
                    return Step::Start(OperationKind::Install, vec![first.identity.clone()], None);
                }
                // Downloads go on meanwhile (`WU-45`).
                Some(_) if on_battery => blocked = Some(BlockedReason::OnBattery),
                Some(slot) if slot.left_ms >= LEAST_WINDOW_MS => {
                    if in_use {
                        return Step::Wait(Some(BlockedReason::ScriptRunning));
                    }
                    if now < self.turn_until_ms {
                        return Step::Yield;
                    }
                    // The first install of a window wants a scan that is fresh and good. One that failed is none.
                    let stale = self.last_full_scan_ms.is_none_or(|at| now.saturating_sub(at) > FRESH_SCAN_MS);
                    if stale && self.begun_slot != Some(slot.id) {
                        if self.scanned_slot != Some(slot.id) {
                            self.scanned_slot = Some(slot.id);
                            return Step::Scan;
                        }
                        let restart = self.restart_only;
                        let reason = if restart { BlockedReason::RestartFirst } else { BlockedReason::RescanRequired };
                        return Step::Wait(Some(reason));
                    }
                    return Step::Start(OperationKind::Install, vec![first.identity.clone()], Some(slot.id));
                }
                _ => blocked = blocked.or(Some(BlockedReason::NoWindow)),
            }
        }
        if missing.is_empty() {
            return Step::Wait(blocked);
        }
        if now < self.metered_until_ms {
            return Step::Wait(blocked.or(Some(BlockedReason::Metered)));
        }
        let updates = missing.into_iter().take(MAX_DOWNLOAD).map(|update| update.identity.clone()).collect();
        Step::Start(OperationKind::Download, updates, None)
    }

    fn prepare(
        &mut self,
        driver: &mut dyn AgentDriver,
        permission: &PatchPermission,
        kind: OperationKind,
        updates: Vec<UpdateIdentity>,
        slot: Option<u64>,
        now: u64,
    ) {
        let clock = if kind == OperationKind::Install { self.awake_ms } else { now };
        let Ok(number) = self.worker.start(kind, clock) else { return };
        let watch_cost = kind == OperationKind::Download && permission.pause_on_metered;
        let request = WorkRequest { number, kind, updates: updates.clone(), watch_cost };
        if driver.patch_backend().is_some_and(|backend| backend.start_work(request)) {
            self.work = Some(RunningWork {
                number,
                kind,
                slot,
                for_job: self.asked.as_ref().filter(|_| permission.by_request).map(|asked| asked.job_id().clone()),
                asked: updates,
                asked_ms: now,
                started: Vec::new(),
                cancelled: false,
                orphaned: false,
            });
        } else {
            // Nothing took it, as in a shipped build, whose backend cannot do this at all.
            self.worker.completed(number, Completion::Work { certain: true }, clock);
            self.rest = Some(Rest { until_ms: now.saturating_add(REST_MS), reason: None });
        }
    }

    /// The backend has the live updates. Every check of `WU-41` is made here, on what it has just read, and the
    /// intent is written and the order given with nothing in between that could wait.
    pub(super) fn work_ready(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        inputs: PatchInputs<'_>,
        raw: RawReady,
        now: u64,
    ) {
        let Some(work) = self.work.clone().filter(|work| work.number == raw.number && work.started.is_empty()) else {
            return;
        };
        let environment = raw.machine.as_ref().ok().map(|machine| &machine.environment);
        if let Some(environment) = environment {
            self.meet_boot(driver, estimator, environment, now);
        }
        if let (Ok(machine), OperationKind::Install) = (&raw.machine, work.kind) {
            self.see_environment(driver, &machine.environment);
            self.see_sign(driver, None, machine.restart_first);
        }
        let wall_ms = driver.wall_clock().unix_ms();
        // `WU-141`: a request is judged once more now, by the policy that is in force at this moment.
        let by_request = work.for_job.is_some();
        let asked = if by_request { self.meet_request(driver, estimator, inputs.request, now) } else { None };
        let asked = asked.filter(|_| self.is_for_request(&work));
        let permission = if by_request { asked.as_ref() } else { inputs.permission };
        let (order, stop) = self.check(estimator, permission, inputs.machine_in_use, &work, &raw, wall_ms, now);
        let (Some(order), Some(permission)) = (order, permission) else {
            self.stand_down(driver, estimator, &work, stop, environment, now);
            return;
        };

        let boot = environment.and_then(|environment| environment.boot.id());
        let at = moment(driver, estimator, now);
        let before = self.journal.clone();
        let mut started = Vec::new();
        for (update, licence_accepted) in &order {
            let mut id = [0; 16];
            if !self.journal.has_room(by_request) || driver.rng().fill_bytes(&mut id).is_err() {
                break;
            }
            let install = work.kind == OperationKind::Install;
            let outcome = PatchOutcome {
                outcome_id: Id::from_bytes(id),
                operation: if install { OutcomeOperation::Install } else { OutcomeOperation::Download },
                identity: update.clone(),
                state: OutcomeState::Unknown,
                started: at,
                changed: at,
                licence_accepted: *licence_accepted,
                hresult: None,
                policy_sha256: Some(permission.policy_sha256),
            };
            started.push((update.clone(), outcome.outcome_id.clone()));
            let none = Approvals::new();
            let approvals = permission.approvals.get(update).unwrap_or(&none);
            if by_request {
                self.journal.intend_asked(outcome, boot);
            } else {
                self.journal.intend(outcome, boot, work.slot, approvals);
            }
        }
        if let Some(at_ms) = estimator.estimate_ms(now).filter(|_| work.kind == OperationKind::Install) {
            self.journal.install_began(at_ms);
        }
        // `WU-38`: the intent is on disk, or nothing starts.
        if started.len() < order.len() || !self.save_journal(driver) {
            self.journal = before;
            self.stand_down(driver, estimator, &work, Some(Stop::Blocked(BlockedReason::Journal)), environment, now);
            return;
        }
        let updates: Vec<_> = order.into_iter().map(|(update, _)| update).collect();
        self.set_blocked(by_request, None);
        self.rests.retain(|identity, _| !updates.contains(identity));
        self.no_room.retain(|identity| !updates.contains(identity));
        if let Some(work) = &mut self.work {
            work.started = started;
        }
        if work.kind == OperationKind::Install && !by_request {
            self.begun_slot = work.slot;
        }
        let order = WorkOrder { number: work.number, updates, accept_licences: permission.accept_licences };
        driver.log().record(LogEvent::PatchWorkStarted {
            operation: operation_name(work.kind),
            updates: u32::try_from(order.updates.len()).unwrap_or(u32::MAX),
        });
        if !driver.patch_backend().is_some_and(|backend| backend.go_on(order)) {
            // The thread is gone, and with it everything it had prepared.
            let (result, environment) = (Err(RawFault::Refused(None)), RawEnvironment::default());
            let raw = RawWork { number: work.number, result, licences_accepted: Vec::new(), environment };
            self.work_ended(driver, estimator, raw, now);
        }
    }

    /// The updates that may go on, each with whether its licence terms are to be accepted, and what stopped the first
    /// that may not.
    #[expect(clippy::too_many_arguments, reason = "everything that WU-41 looks at, read at this moment")]
    fn check(
        &mut self,
        estimator: &ServerTimeEstimator,
        permission: Option<&PatchPermission>,
        machine_in_use: bool,
        work: &RunningWork,
        raw: &RawReady,
        wall_ms: u64,
        now: u64,
    ) -> (Option<Vec<(UpdateIdentity, bool)>>, Option<Stop>) {
        let install = work.kind == OperationKind::Install;
        let blocked = |reason| (None, Some(Stop::Blocked(reason)));
        // 1. The operation is inside its limit, the policy still says `enforce`, nobody else decides, and the time is
        //    certain.
        //    What was read for another device, or too long ago, is not of this moment.
        if self.worker.state() != WorkerState::Running || work.orphaned || self.has_to_look_after_boot() {
            return (None, Some(Stop::Changed));
        }
        if now.saturating_sub(work.asked_ms) > if install { INSTALL_FRESH_MS } else { REST_MS } {
            return (None, Some(Stop::Unreadable));
        }
        let Some(permission) = permission else { return (None, Some(Stop::NotAllowed)) };
        let Ok(machine) = &raw.machine else { return (None, Some(Stop::Unreadable)) };
        if !matches!(judge_manager(&machine.environment), UpdateManager::None | UpdateManager::SourceOnly) {
            return (None, Some(Stop::NotAllowed));
        }
        if estimator.estimate_ms(now).is_none() {
            return blocked(BlockedReason::ClockUncertain);
        }
        if super::is_paused(&machine.environment.pause, wall_ms) {
            return blocked(BlockedReason::Paused);
        }
        if install {
            // 3. The window, which may have closed since. 4. and 5. What Windows says about itself.
            let is_open = |slot: OpenSlot| slot.left_ms >= LEAST_WINDOW_MS && Some(slot.id) == work.slot;
            if work.for_job.is_none() && !permission.slot.is_some_and(is_open) {
                return blocked(BlockedReason::NoWindow);
            }
            if machine_in_use {
                return blocked(BlockedReason::ScriptRunning);
            }
            if machine.busy != Some(false) {
                return blocked(BlockedReason::Busy);
            }
            match machine.restart_first {
                Some(false) => {}
                Some(true) => return blocked(BlockedReason::RestartFirst),
                None => return (None, Some(Stop::Unreadable)),
            }
            // `Q-127`: what an operator asks for does not wait for the mains.
            if machine.on_battery && work.for_job.is_none() {
                return blocked(BlockedReason::OnBattery);
            }
            if machine.environment.boot.id().is_none() {
                return blocked(BlockedReason::BootUnknown);
            }
        } else if permission.pause_on_metered && machine.metered != Some(false) {
            return blocked(BlockedReason::Metered);
        }

        // 2., 6. and 7. What is about one update.
        let mut order = Vec::new();
        let mut stopped = None;
        for (update, found) in work.asked.iter().zip(&machine.found) {
            if !permission.eligible.contains(update) {
                stopped.get_or_insert(Stop::NotAllowed);
                continue;
            }
            let until_ms = now.saturating_add(REST_MS);
            let rest = |reason| Rest { until_ms, reason };
            let live = match live(found, update, permission) {
                Ok(live) => live,
                Err(stop) => {
                    if work.for_job.is_some() && matches!(stop, Stop::Attention) {
                        self.answer_refused(update, InstallReason::NeedsAttention);
                    }
                    self.rests.insert(update.clone(), rest(None));
                    stopped.get_or_insert(stop);
                    continue;
                }
            };
            if live.downloaded != install {
                if install {
                    // Its content has gone, or was never there. That uses up no attempt.
                    if self.fetched.remove(update) {
                        // Downloaded a moment ago and gone again. Do not go round in circles.
                        self.rests.insert(update.clone(), rest(Some(BlockedReason::NotDownloaded)));
                    }
                    self.evicted.insert(update.clone());
                    stopped.get_or_insert(Stop::Blocked(BlockedReason::NotDownloaded));
                } else {
                    self.fetched.insert(update.clone());
                }
                continue;
            }
            if !enough_room(found, machine.free_bytes, permission) {
                if work.for_job.is_some() {
                    self.answer_refused(update, InstallReason::LowDisk);
                }
                self.rests.insert(update.clone(), rest(None));
                self.no_room.insert(update.clone());
                stopped.get_or_insert(Stop::Attention);
                continue;
            }
            order.push((update.clone(), live.licence_open));
        }
        (if order.is_empty() { None } else { Some(order) }, stopped)
    }

    /// Gives up an operation that was prepared and not started. No intent was written, so there is no outcome.
    fn stand_down(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        work: &RunningWork,
        stop: Option<Stop>,
        environment: Option<&RawEnvironment>,
        now: u64,
    ) {
        if let Some(backend) = driver.patch_backend() {
            backend.stand_down(work.number);
        }
        self.work = None;
        let clock = self.operation_clock(now);
        let certain = !matches!(stop, Some(Stop::Changed | Stop::Unreadable));
        self.worker.completed(work.number, Completion::Work { certain }, clock);
        let until_ms = now.saturating_add(REST_MS);
        match stop {
            Some(Stop::Changed | Stop::Unreadable) => {
                let reason = Some(BlockedReason::RescanRequired);
                if matches!(stop, Some(Stop::Unreadable)) {
                    self.rest = Some(Rest { until_ms, reason });
                }
                self.set_blocked(work.for_job.is_some(), reason);
                self.verify_due = true;
            }
            Some(Stop::Blocked(BlockedReason::Metered)) => {
                self.metered_until_ms = until_ms;
                // On battery the report goes on saying that, or it would change with each try.
                let rests = self.rest.is_some_and(|rest| now < rest.until_ms);
                if work.for_job.is_some() || !rests {
                    self.set_blocked(work.for_job.is_some(), Some(BlockedReason::Metered));
                }
            }
            // The next step is the download.
            Some(Stop::Blocked(reason @ BlockedReason::NotDownloaded)) => {
                self.set_blocked(work.for_job.is_some(), Some(reason));
            }
            // What is left of the journal is for the policy, which goes on (`WU-146`, item 8).
            Some(Stop::Blocked(reason @ BlockedReason::Journal)) if work.for_job.is_some() => {
                if let Some(asked) = &mut self.asked {
                    asked.rest_until_ms = until_ms;
                }
                self.note_blocked_request(Some(reason));
            }
            // The request ends with that, and does not wait for a restart (`WU-142`).
            Some(Stop::Blocked(BlockedReason::RestartFirst)) if work.for_job.is_some() => {
                if let Some(asked) = &mut self.asked {
                    asked.restart_first = true;
                }
            }
            Some(Stop::Blocked(reason)) => {
                self.rest = Some(Rest { until_ms, reason: Some(reason) });
                self.set_blocked(work.for_job.is_some(), Some(reason));
            }
            // Everything to be downloaded is there already. The next step is the install.
            None => {}
            // The name that needs somebody has its answer, and a request that may do nothing more has them all.
            Some(Stop::Attention | Stop::NotAllowed) if work.for_job.is_some() => {}
            Some(Stop::Attention | Stop::NotAllowed) => {
                self.rest = Some(Rest { until_ms: now.saturating_add(REST_MS), reason: None });
            }
        }
        let mut report = self.draft(driver, estimator, now);
        if let Some(environment) = environment {
            // Somebody else may decide here since the last look, and the report has to say so.
            self.apply_environment(&mut report, environment);
            report.control = self.control(&report);
            self.complete(&mut report, estimator.estimate_ms(now));
        }
        self.keep_if_changed(driver, report);
    }

    /// `WU-27`, `WU-29`: the operation passed its limit. What it was asked to do is unknown until it ends.
    pub(super) fn work_limit_passed(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        now: u64,
    ) {
        let Some(work) = self.work.clone() else { return };
        if let Some(backend) = driver.patch_backend() {
            backend.request_abort(work.number);
        }
        let at = moment(driver, estimator, now);
        for (_, outcome_id) in &work.started {
            // A download has only final outcomes, so it gets none before it has ended (`WU-33`).
            if work.kind == OperationKind::Install
                && let Some(entry) = self.journal.entry_mut(outcome_id)
            {
                entry.running = false;
                // Should the agent end before it does, the next one must not believe "not installed" (`WU-31`).
                entry.outlived = true;
                entry.set(OutcomeState::Unknown, at);
            }
        }
        self.save_journal(driver);
        self.publish(driver, estimator, now);
    }

    /// The thread that worked on it is gone. What was only prepared never started.
    pub(super) fn work_vanished(&mut self, driver: &mut dyn AgentDriver, estimator: &ServerTimeEstimator, now: u64) {
        let Some(work) = self.work.clone() else { return };
        if work.started.is_empty() {
            self.stand_down(driver, estimator, &work, Some(Stop::Unreadable), None, now);
        } else {
            let (result, environment) = (Err(RawFault::Adrift(None)), RawEnvironment::default());
            // Nobody knows whether they were. "Not accepted" would hide an act that the operator answers for.
            let licences_accepted = work.started.iter().map(|(update, _)| update.clone()).collect();
            let raw = RawWork { number: work.number, result, licences_accepted, environment };
            self.work_ended(driver, estimator, raw, now);
        }
    }

    /// The connection began to cost money while a download ran (`WU-45`).
    pub(super) fn metered(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        number: u64,
        now: u64,
    ) {
        let Some(work) = self.work.as_mut().filter(|work| work.number == number) else { return };
        if work.kind != OperationKind::Download || self.worker.cancel(now) != WorkerAction::RequestAbort {
            return;
        }
        work.cancelled = true;
        if let Some(backend) = driver.patch_backend() {
            backend.request_abort(number);
        }
        let by_request = work.for_job.is_some();
        self.metered_until_ms = now.saturating_add(REST_MS);
        self.set_blocked(by_request, Some(BlockedReason::Metered));
        self.publish(driver, estimator, now);
    }

    /// An operation ended, in time or late (`WU-30`, `WU-32`, `WU-33`).
    pub(super) fn work_ended(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        raw: RawWork,
        now: u64,
    ) {
        let Some(work) = self.work.clone().filter(|work| work.number == raw.number) else { return };
        let install = work.kind == OperationKind::Install;
        let at = moment(driver, estimator, now);
        // An install that nobody saw end may still run.
        let adrift = install && matches!(raw.result, Err(RawFault::Adrift(_)));
        let mut certain = true;
        for (index, (update, outcome_id)) in work.started.iter().enumerate() {
            let (state, hresult) = judge_item(&raw.result, index, install, work.cancelled);
            certain &= state != OutcomeState::Unknown;
            if work.orphaned {
                continue;
            }
            if let Some(entry) = self.journal.entry_mut(outcome_id) {
                entry.running = false;
                entry.outcome.hresult = hresult;
                entry.outcome.licence_accepted &= raw.licences_accepted.contains(update);
                entry.outlived = adrift;
                entry.set(state, at);
            }
            if self.is_for_request(&work) && (install || (state != OutcomeState::Downloaded && !work.cancelled)) {
                self.answer(update, InstallEnd::Began(outcome_id.clone()));
            }
            if install && work.for_job.is_some() {
                self.count_asked_install(update, state, hresult, now);
            } else if install {
                self.count_install(update, work.slot, state, hresult, &raw, now);
            } else {
                self.count_download(driver, update, state, work.cancelled, now);
            }
        }
        if install && !adrift {
            self.journal.install_ended();
        }
        let clock = self.operation_clock(now);
        self.work = None;
        self.worker.completed(work.number, Completion::Work { certain }, clock);
        if adrift {
            self.worker.inherit(self.awake_ms);
        }
        self.turn_until_ms = now.saturating_add(TURN_MS);
        self.meet_boot(driver, estimator, &raw.environment, now);
        self.save_journal(driver);
        self.verify_due |=
            self.journal.has_work_for_a_scan() || self.worker.state() == WorkerState::RescanRequired || install;

        let (code, hresult) = match &raw.result {
            Ok(operation) => {
                (operation.code, operation.items.iter().find_map(|item| item.hresult.filter(|hresult| *hresult != 0)))
            }
            Err(
                RawFault::Licence(hresult)
                | RawFault::Refused(hresult)
                | RawFault::Lost(hresult)
                | RawFault::Adrift(hresult),
            ) => (None, *hresult),
        };
        driver.log().record(LogEvent::PatchWorkFinished { operation: operation_name(work.kind), code, hresult });
        if raw.environment != RawEnvironment::default() {
            let mut report = self.draft(driver, estimator, now);
            self.apply_environment(&mut report, &raw.environment);
            report.control = self.control(&report);
            self.keep_if_changed(driver, report);
        } else {
            self.publish(driver, estimator, now);
        }
    }

    /// An install that an operator asked for uses up nothing of the policy's (`WU-36`, `WU-142`). What it found out about
    /// the update holds for the policy too.
    fn count_asked_install(&mut self, update: &UpdateIdentity, state: OutcomeState, hresult: Option<u32>, now: u64) {
        if state == OutcomeState::Failed && hresult.is_some_and(content_is_gone) {
            self.fetched.remove(update);
            self.evicted.insert(update.clone());
        } else if state == OutcomeState::NotStarted {
            self.rests.insert(update.clone(), Rest { until_ms: now.saturating_add(REST_MS), reason: None });
        }
    }

    /// What stands in the way: of the request, or of the policy, which the report speaks of (`PR-192`).
    const fn set_blocked(&mut self, by_request: bool, blocked: Option<BlockedReason>) {
        if by_request {
            self.note_blocked_request(blocked);
        } else {
            self.blocked = blocked;
        }
    }

    /// `WU-36`: what this install has used up, and what follows for the next one.
    fn count_install(
        &mut self,
        update: &UpdateIdentity,
        slot: Option<u64>,
        state: OutcomeState,
        hresult: Option<u32>,
        raw: &RawWork,
        now: u64,
    ) {
        let until_ms = now.saturating_add(REST_MS);
        let again = state == OutcomeState::Failed && hresult.is_some_and(content_is_gone);
        let refused = state == OutcomeState::NotStarted;
        let tries = self.journal.tries_mut(update);
        if !refused && !again {
            return;
        }
        // The intent counted it. It has used up none.
        tries.installs = tries.installs.saturating_sub(1);
        tries.used_slot = None;
        if again {
            // Once more in this slot, and then in the next one.
            if tries.redone_slot == slot {
                tries.used_slot = slot;
            }
            tries.redone_slot = slot;
            self.fetched.remove(update);
            self.evicted.insert(update.clone());
            return;
        }
        if tries.refused_slot != slot {
            (tries.refused_slot, tries.refused) = (slot, 0);
        }
        tries.refused = tries.refused.saturating_add(1);
        if tries.refused >= MAX_REFUSALS {
            tries.used_slot = slot;
        }
        let reason = match (&raw.result, hresult) {
            // Windows was not busy when it was asked, so it means the other half of this code.
            (Err(RawFault::Refused(_)), Some(NOT_ALLOWED)) => Some(BlockedReason::RestartFirst),
            (Err(RawFault::Licence(_)), _) => None,
            _ => Some(BlockedReason::Busy),
        };
        self.rests.insert(update.clone(), Rest { until_ms, reason });
        self.blocked = reason;
    }

    /// A download that failed is made again after 1, 2, 4 and 8 hours. It never uses up an install (`WU-36`).
    fn count_download(
        &mut self,
        driver: &dyn AgentDriver,
        update: &UpdateIdentity,
        state: OutcomeState,
        cancelled: bool,
        now: u64,
    ) {
        if state == OutcomeState::Downloaded {
            self.fetched.insert(update.clone());
            self.evicted.remove(update);
            self.failed_downloads.remove(update);
        } else if !cancelled {
            let failures = self.failed_downloads.entry(update.clone()).or_insert(0);
            let wait = super::with_jitter(driver, HOUR_MS << (*failures).min(3));
            *failures = failures.saturating_add(1);
            self.rests.insert(update.clone(), Rest { until_ms: now.saturating_add(wait), reason: None });
        }
    }

    /// The device is another one from now on. An operation that runs goes on, and its result is nobody's (`WU-116`).
    pub(super) fn orphaned_work(&self) -> Option<RunningWork> {
        self.work.clone().map(|work| RunningWork { orphaned: true, ..work })
    }
}

const fn operation_name(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Scan => "scan",
        OperationKind::Download => "download",
        OperationKind::Install => "install",
    }
}

/// The outcome of the update at `index`, from its own result (`WU-32`, `WU-33`).
fn judge_item(
    result: &Result<RawOperation, RawFault>,
    index: usize,
    install: bool,
    cancelled: bool,
) -> (OutcomeState, Option<u32>) {
    match result {
        Ok(operation) => {
            let item = operation.items.get(index).copied().unwrap_or_default();
            let state = if install {
                OutcomeState::of_install(item.code, item.restart_required, operation.restart_required)
            } else {
                OutcomeState::of_download(item.code, cancelled)
            };
            // A result that says nothing went wrong carries 0, which is no error.
            let hresult = item.hresult.filter(|hresult| *hresult != 0);
            let refused = state == OutcomeState::Failed && matches!(hresult, Some(BUSY | NOT_ALLOWED));
            (if refused { OutcomeState::NotStarted } else { state }, hresult)
        }
        Err(RawFault::Licence(hresult)) => (OutcomeState::NotStarted, *hresult),
        Err(RawFault::Refused(hresult @ (None | Some(BUSY | NOT_ALLOWED)))) => (OutcomeState::NotStarted, *hresult),
        Err(RawFault::Refused(hresult)) => (OutcomeState::Failed, *hresult),
        Err(RawFault::Lost(hresult) | RawFault::Adrift(hresult)) if install => (OutcomeState::Unknown, *hresult),
        Err(RawFault::Lost(hresult) | RawFault::Adrift(hresult)) => {
            (OutcomeState::of_download(None, cancelled), *hresult)
        }
    }
}

/// What a scan's searches for one revision show (`WU-34`). `None` if a property that decides could not be read.
pub(super) fn finding(
    wanted: &UpdateIdentity,
    own: &RawSearch,
    installed: Option<&RawSearch>,
) -> Option<(SearchQuality, SearchFinding)> {
    let quality = SearchQuality::of(own.code, own.warnings.as_deref());
    let entries = own.updates.iter().filter(|update| identity(update).as_ref() == Some(wanted)).map(Merged::new);
    if let Some(update) = entries.clone().reduce(Merged::join) {
        if update.restart_required == Some(true) {
            return Some((quality, SearchFinding::RestartRequired));
        }
        // Several entries of one identity that disagree prove no install (`WU-115`).
        if update.installed == Some(true) && !entries.map(|entry| entry.installed).all(|own| own == Some(true)) {
            return None;
        }
        update.restart_required?;
        let finding = if update.installed? { SearchFinding::Installed } else { SearchFinding::NotInstalled };
        return Some((quality, finding));
    }
    let installed = installed?;
    let worse = SearchQuality::of(installed.code, installed.warnings.as_deref());
    let quality = if worse == SearchQuality::Clean { quality } else { worse };
    match successor(wanted, installed) {
        Successor::There => Some((quality, SearchFinding::ReplacedByInstalled)),
        // It is not finished before the machine restarts, and may still be rolled back.
        Successor::Waits | Successor::Unclear => None,
        Successor::None => all_read(own).then_some((quality, SearchFinding::Nothing)),
    }
}

/// Whether everything that this search returned could be read. What could not may be the one that is looked for.
fn all_read(search: &RawSearch) -> bool {
    usize::try_from(search.returned) == Ok(search.updates.len())
        && search.updates.iter().all(|update| identity(update).is_some())
}

/// Whether `update` takes the place of `wanted`: a later revision, or one that names it.
fn replaces(update: &RawUpdate, wanted: &UpdateIdentity) -> bool {
    let later = identity(update)
        .is_some_and(|other| other.update_id() == wanted.update_id() && other.revision() > wanted.revision());
    let names_it = update.supersedes.iter().any(|id| id.eq_ignore_ascii_case(wanted.update_id().as_str()));
    later || names_it
}

/// What takes the place of an update.
enum Successor {
    /// Something that is installed and finished.
    There,
    /// Something that needs a restart to finish.
    Waits,
    /// A property or an entry that decides could not be read.
    Unclear,
    /// Nothing.
    None,
}

fn successor(wanted: &UpdateIdentity, installed: &RawSearch) -> Successor {
    let named = |update: &&RawUpdate| replaces(update, wanted);
    let successors: BTreeSet<_> = installed.updates.iter().filter(named).filter_map(identity).collect();
    let mut answer = if all_read(installed) { Successor::None } else { Successor::Unclear };
    for one in successors {
        // Every entry of it has to be installed, and one that waits for a restart is enough (`WU-115`).
        let entries = installed.updates.iter().filter(|update| identity(update).as_ref() == Some(&one));
        let there = entries.clone().all(|update| update.installed == Some(true));
        let waits = entries.map(Merged::new).reduce(Merged::join).and_then(|entry| entry.restart_required);
        match (there, waits) {
            (true, Some(false)) => return Successor::There,
            (_, Some(true)) => answer = Successor::Waits,
            _ if matches!(answer, Successor::None) => answer = Successor::Unclear,
            _ => {}
        }
    }
    answer
}

/// What the search for everything that is installed says about an update that is no longer offered and that OwnRMM did
/// not install (`WU-34`). `None` if it settles nothing, `Some(None)` if neither the update nor a successor is there.
pub(super) fn among_installed(wanted: &UpdateIdentity, installed: Option<&RawSearch>) -> Option<Option<OutcomeState>> {
    let installed = installed?;
    if SearchQuality::of(installed.code, installed.warnings.as_deref()) != SearchQuality::Clean {
        return None;
    }
    let own = installed.updates.iter().filter(|update| identity(update).as_ref() == Some(wanted)).map(Merged::new);
    if own.clone().next().is_some() {
        // Several entries of one identity that disagree prove no install (`WU-115`).
        let all = own.clone().all(|entry| entry.installed == Some(true));
        let restart = own.reduce(Merged::join)?.restart_required?;
        return match (restart, all) {
            (true, _) => Some(Some(OutcomeState::RestartPending)),
            (false, true) => Some(Some(OutcomeState::Verified)),
            (false, false) => None,
        };
    }
    match successor(wanted, installed) {
        Successor::There => Some(Some(OutcomeState::Superseded)),
        Successor::Waits => Some(Some(OutcomeState::RestartPending)),
        Successor::Unclear => None,
        Successor::None => Some(None),
    }
}

impl RawBoot {
    /// The boot's identifier, if it has one.
    #[must_use]
    pub const fn id(&self) -> Option<&Id> {
        match self {
            Self::Is(id) => Some(id),
            Self::Absent | Self::Unreadable => None,
        }
    }
}
