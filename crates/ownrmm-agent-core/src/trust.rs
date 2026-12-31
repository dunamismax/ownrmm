//! What a PC trusts, on its own disk (`docs/spec/signed-intent.md`, `SI-4` to `SI-14` and section 17).
//!
//! `ownrmm_proto::intent` judges what was signed. This module keeps what the PC has accepted: the record of `SI-9`, how
//! it changes, and what a PC does with a record that it cannot read. It never takes the server's word for anything, and
//! every doubt ends in "in the mode, and runs nothing".
//!
//! It is also the only place that gives a [`Leave`] to create a script's process (`SI-70`): for a script that an operator
//! signed and that is in the ledger, or on a PC that is not in the mode.

use std::collections::BTreeMap;

use ownrmm_policy::floor::{Floor, SettingName, Values, format_setting_names};
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::ledger::MARK_AHEAD_MS;
use ownrmm_proto::intent::trust::USE_SCRIPT;
use ownrmm_proto::intent::{
    Allowed, Asked, Clocks, ENFORCES_PROTECTION, KeyList, Ledger, MayStart, NewestList, Over, Pc, Refusal,
    SIGNER_CLOCK_MS, SignedFloor, Started, StoredTrust, TRUST_RECORD_BYTES, TakenBack, TrustAnchor, TrustRefusal,
    TrustReport, TrustReportFrame, TrustState, Withdrawal, WithdrawnRule, check_pc_exceptions, check_removal,
    check_script, check_start, check_tenant_exceptions, check_trust_change, check_withdrawal,
};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::policy::{CompiledPolicyDocument, DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY};
use ownrmm_proto::sign::{Envelope, PublicKey};
use ownrmm_proto::update::Phase;

use crate::clock::{RandomSource, ServerTimeEstimator};
use crate::os::{AgentDriver, LogEvent, Storage, StorageError};
use crate::store::{StoreError, open_record, seal_record, write_atomic};

/// The record's file in the state folder (`SI-56`).
pub const TRUST_RECORD_PATH: &str = "trust.cache";
/// Sealed sidecar marker in the protected state folder recording that the protection floor has been engaged
/// (via joining with a held policy, accepting a policy, refusing a policy, or detecting a corrupt `policy.cache`)
/// without altering `trust.cache` format 1/2/3 (`PF-3`, `PR-93`, `SI-56`, `UP-19`).
pub const FLOOR_ENGAGED_PATH: &str = "floor_engaged.cache";
/// The largest file: a record of [`TRUST_RECORD_BYTES`], which the seal writes as base64url.
const MAX_FILE_BYTES: usize = 3 * 1024 * 1024;
const KIND_TRUST: &str = "trust";
const KIND_FLOOR_ENGAGED: &str = "floor_engaged.v1";
const MAX_FLOOR_ENGAGED_BYTES: usize = 1024;
/// How often the signed floor is saved while nothing else changes (`SI-24`).
const SAVE_FLOOR_MS: u64 = 60 * 60 * 1000;
/// How soon a save that failed is tried again.
const SAVE_AGAIN_MS: u64 = 5 * 60 * 1000;
/// How often a record that could not be read is looked at again. Another program may only have held it open.
const READ_AGAIN_MS: u64 = 60 * 1000;

/// Policy families covered by the protection floor (`PF-10`).
pub const FLOOR_FAMILIES: &[&str] = &[DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY];

/// What this version enforces in the mode without a protection floor yet (`SI-38`, `SI-73`, `PF-9`, `PF-22`).
pub const ENFORCES: &[&str] = &[USE_SCRIPT];
/// What this version enforces in the mode once a protection floor is durable (`PF-22`), strictly ascending.
pub const ENFORCES_WITH_FLOOR: &[&str] = &[ENFORCES_PROTECTION, USE_SCRIPT];

/// What the configuration says about the mode (`SI-9`, `SI-59`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TrustText {
    /// Nothing.
    #[default]
    Absent,
    /// Whoever installed the agent chose to go without the mode.
    Unsigned,
    /// A trust line, as it was given. It need not be a valid one: that it is there says that a record should be.
    Line(String),
}

/// The record of `SI-9`. Whether the PC is in the mode is whether it holds an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRecord {
    anchor: Option<TrustAnchor>,
    key_list: Option<Envelope>,
    change_serial: u64,
    floor: SignedFloor,
    ledger: Ledger,
    protection_floor: Option<Floor>,
    exceptions_list: Option<Envelope>,
    newest_exceptions: Option<NewestList>,
    removal_in_progress: Option<Id>,
    /// True once this PC has held, accepted, or refused a policy (or detected a corrupt `policy.cache`)
    /// while in signed-script mode (`PF-3`, `PR-93`, `TM-19`, `TM-60`).
    floor_engaged: bool,
}

impl TrustRecord {
    /// The record of a PC that joins (`SI-5`), over what it still knows from before, if it knows anything.
    ///
    /// `mark_wall_ms` is the wall clock when a mark has to be set. Only a PC that has neither an identity nor a record
    /// goes without one: it makes its key now, and every statement names that key.
    #[must_use]
    pub fn joining(anchor: TrustAnchor, before: Option<Self>, mark_wall_ms: Option<u64>, mono_ms: u64) -> Self {
        Self::joining_with_policy(anchor, before, mark_wall_ms, mono_ms, None).0
    }

    /// The record of a PC that joins (`SI-5`, `PF-20`, section 4), initializing its protection floor from
    /// `held_policy` when present or [`Floor::start`] otherwise. Returns the list of settings where `held_policy` is
    /// weaker than a fresh PC's start floor.
    #[must_use]
    pub fn joining_with_policy(
        anchor: TrustAnchor,
        before: Option<Self>,
        mark_wall_ms: Option<u64>,
        mono_ms: u64,
        held_policy: Option<&CompiledPolicyDocument>,
    ) -> (Self, Vec<SettingName>) {
        let prior_engaged = before.as_ref().is_some_and(|old| old.floor_engaged);
        let mut record = before.unwrap_or(Self {
            anchor: None,
            key_list: None,
            change_serial: 0,
            floor: SignedFloor::restore(0, mono_ms),
            ledger: Ledger::default(),
            protection_floor: None,
            exceptions_list: None,
            newest_exceptions: None,
            removal_in_progress: None,
            floor_engaged: false,
        });
        record.anchor = Some(anchor);
        if let Some(wall_ms) = mark_wall_ms {
            record.ledger.join_at(wall_ms);
        }
        let (protection_floor, weaker) = match held_policy {
            Some(doc) => Floor::joined(FLOOR_FAMILIES, &Values::of(doc)),
            None => (Floor::start(FLOOR_FAMILIES), Vec::new()),
        };
        record.protection_floor = Some(protection_floor);
        record.floor_engaged = prior_engaged || held_policy.is_some();
        (record, weaker)
    }

    /// A new record (`SI-9`, item 5): what the old one still says was used stays, and the mark, the floor and the anchor
    /// start again. The serials of trust changes count for one root key. Under another one they start again too, or
    /// whoever had the old key could have used up all of them.
    #[must_use]
    pub fn started_anew(anchor: TrustAnchor, before: Option<Self>, wall_ms: u64, mono_ms: u64) -> Self {
        Self::started_anew_with_policy(anchor, before, wall_ms, mono_ms, None).0
    }

    /// A new record (`SI-9` item 5, `PF-20` section 4), keeping the old protection floor if readable and otherwise
    /// starting as [`Self::joining_with_policy`]. Always clears `removal_in_progress`.
    #[must_use]
    pub fn started_anew_with_policy(
        anchor: TrustAnchor,
        before: Option<Self>,
        wall_ms: u64,
        mono_ms: u64,
        held_policy: Option<&CompiledPolicyDocument>,
    ) -> (Self, Vec<SettingName>) {
        let (key_list, change_serial, ledger, old_floor, old_engaged, exceptions_list, newest_exceptions) = before
            .map_or((None, 0, Ledger::default(), None, false, None, None), |old| {
                let same_root = old.anchor.as_ref().is_some_and(|held| same_trust(held, &anchor));
                (
                    old.key_list,
                    if same_root { old.change_serial } else { 0 },
                    old.ledger,
                    old.protection_floor,
                    old.floor_engaged,
                    if same_root { old.exceptions_list } else { None },
                    if same_root { old.newest_exceptions } else { None },
                )
            });
        let floor_engaged = old_engaged
            || held_policy.is_some()
            || old_floor.as_ref().is_some_and(|floor| *floor != Floor::start(FLOOR_FAMILIES));
        let (protection_floor, weaker) = match old_floor {
            Some(floor) => (floor, Vec::new()),
            None => match held_policy {
                Some(doc) => Floor::joined(FLOOR_FAMILIES, &Values::of(doc)),
                None => (Floor::start(FLOOR_FAMILIES), Vec::new()),
            },
        };
        (
            Self {
                anchor: Some(anchor),
                key_list,
                change_serial,
                floor: SignedFloor::restore(0, mono_ms),
                ledger: ledger.into_new_record(wall_ms),
                protection_floor: Some(protection_floor),
                exceptions_list,
                newest_exceptions,
                removal_in_progress: None,
                floor_engaged,
            },
            weaker,
        )
    }

    /// The same record after the PC has left the mode. It forgets nothing it has learned (`SI-8`), and drops the
    /// protection floor, exceptions list, newest-list marker, and any removal-in-progress marker (section 4).
    #[must_use]
    pub fn left(self) -> Self {
        Self {
            anchor: None,
            protection_floor: None,
            exceptions_list: None,
            newest_exceptions: None,
            removal_in_progress: None,
            floor_engaged: false,
            ..self
        }
    }

    /// The protection floor in force, if initialized (`PF-1`, `PF-9`).
    #[must_use]
    pub const fn protection_floor(&self) -> Option<&Floor> {
        self.protection_floor.as_ref()
    }

    /// Whether the protection floor has been durably engaged (`PF-3`, `PR-93`, `TM-19`, `TM-60`).
    #[must_use]
    pub const fn floor_engaged(&self) -> bool {
        self.anchor.is_some() && self.protection_floor.is_some() && self.floor_engaged
    }

    /// The stored tenant exceptions list envelope, if any (`PF-13`).
    #[must_use]
    pub const fn exceptions_list(&self) -> Option<&Envelope> {
        self.exceptions_list.as_ref()
    }

    /// The last accepted tenant exceptions list marker, if any (`PF-13`).
    #[must_use]
    pub const fn newest_exceptions(&self) -> Option<&NewestList> {
        self.newest_exceptions.as_ref()
    }

    /// The `request_id` of an interrupted signed removal recorded in `trust.cache`, if any (`PF-23`, item 2).
    #[must_use]
    pub const fn removal_in_progress(&self) -> Option<&Id> {
        self.removal_in_progress.as_ref()
    }

    /// Clears format-3 floor fields so tests can write a pre-`P4.7b` format 1/2 record (`PF-9`, `PF-20`).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn without_floor(mut self) -> Self {
        self.protection_floor = None;
        self.exceptions_list = None;
        self.newest_exceptions = None;
        self.removal_in_progress = None;
        self.floor_engaged = false;
        self
    }

    /// The anchor in force, or `None` when the PC has left the mode.
    #[must_use]
    pub const fn anchor(&self) -> Option<&TrustAnchor> {
        self.anchor.as_ref()
    }

    /// What was signed at or before it is refused (`SI-5`).
    #[must_use]
    pub const fn mark_ms(&self) -> u64 {
        self.ledger.mark_ms()
    }

    /// The highest serial of a trust change this PC has accepted.
    #[must_use]
    pub const fn change_serial(&self) -> u64 {
        self.change_serial
    }

    /// How many statements were used or taken back, as far as this PC remembers (`SI-26`).
    #[must_use]
    pub fn used(&self) -> usize {
        self.ledger.len()
    }

    /// How many rules it remembers (`SI-82`).
    #[must_use]
    pub fn rules(&self) -> usize {
        self.ledger.rules().len()
    }

    /// What was taken back here (`SI-106`): how many statements for one run, and each rule with the time up to which.
    #[must_use]
    pub fn taken_back(&self) -> (usize, Vec<(Id, u64)>) {
        let rules = self.ledger.rules().taken_back().map(|(rule_id, signed_ms)| (rule_id.clone(), signed_ms));
        (self.ledger.taken_back(), rules.collect())
    }

    /// Fills the record with rules that ran at `run_ms`, for a test.
    #[cfg(test)]
    pub(crate) fn fill_with_rules(&mut self, run_ms: u64) {
        use ownrmm_proto::intent::{Ran, RuleRun, rule::RULE_ENTRIES};
        for rule in 0..RULE_ENTRIES as u128 {
            let rule_id = Id::from_bytes((0xee_u128 << 120 | rule).to_be_bytes());
            self.ledger.over(&Over::Run(RuleRun { rule_id, signed_ms: run_ms, ran: Ran::Slot(run_ms) }));
        }
    }

    /// The key list, verified again (`SI-9`, item 1). One that the root in force did not sign counts as none.
    #[must_use]
    pub fn keys(&self) -> Option<KeyList> {
        KeyList::read(self.key_list.as_ref()?, self.anchor.as_ref()?).ok()
    }

    /// Reads the record. `None` when there is none.
    ///
    /// # Errors
    ///
    /// A [`StoreError`] when there is one and it cannot be read, whatever the reason.
    pub fn read(storage: &dyn Storage, mono_ms: u64) -> Result<Option<Self>, StoreError> {
        let raw = match storage.read_file(TRUST_RECORD_PATH, MAX_FILE_BYTES) {
            Ok(raw) => raw,
            Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let inner = open_record(KIND_TRUST, &raw, MAX_FILE_BYTES, TRUST_RECORD_BYTES)?;
        let stored = StoredTrust::from_bytes(&inner).map_err(|_| StoreError::Corrupt)?;
        let protection_floor =
            stored.protection_floor.as_ref().map(Floor::from_stored).transpose().map_err(|_| StoreError::Corrupt)?;
        let floor_engaged = if stored.anchor.is_some()
            && let Some(floor) = &protection_floor
        {
            read_floor_engaged(storage) || *floor != Floor::start(FLOOR_FAMILIES)
        } else {
            false
        };
        Ok(Some(Self {
            anchor: stored.anchor,
            key_list: stored.key_list,
            change_serial: stored.change_serial,
            floor: SignedFloor::restore(stored.floor_ms, mono_ms),
            ledger: stored.ledger,
            protection_floor,
            exceptions_list: stored.exceptions_list,
            newest_exceptions: stored.newest_exceptions,
            removal_in_progress: stored.removal_in_progress,
            floor_engaged,
        }))
    }

    /// Writes the record whole, or leaves the old one (`SI-9`, `SI-56`).
    ///
    /// Writes `trust.cache` strictly before updating `floor_engaged.cache` so a crash or write failure on
    /// `trust.cache` never pairs a new `floor_engaged.cache` marker with an older un-updated `Floor::start()`
    /// (`DF-64`, `SI-57` item 5).
    ///
    /// # Errors
    ///
    /// A [`StoreError`]. Nobody may act on this record then.
    pub fn write(&self, storage: &dyn Storage, rng: &dyn RandomSource, mono_ms: u64) -> Result<(), StoreError> {
        self.write_trust_only(storage, rng, mono_ms)?;
        if self.floor_engaged() {
            if !has_valid_floor_engaged(storage) {
                write_floor_engaged(storage, rng)?;
            }
        } else {
            clear_floor_engaged(storage);
        }
        Ok(())
    }

    /// Writes `trust.cache` alone without touching `floor_engaged.cache` so [`TrustKeeper`] can honor
    /// `UP-19` probation (zero sidecar writes while on probation) and keep in-memory trust synchronized with
    /// `trust.cache` even if updating the sidecar fails transiently.
    fn write_trust_only(&self, storage: &dyn Storage, rng: &dyn RandomSource, mono_ms: u64) -> Result<(), StoreError> {
        let stored = StoredTrust {
            anchor: self.anchor.clone(),
            key_list: self.key_list.clone(),
            change_serial: self.change_serial,
            floor_ms: self.floor.at(mono_ms),
            ledger: self.ledger.clone(),
            protection_floor: self.protection_floor.as_ref().map(Floor::to_stored),
            exceptions_list: self.exceptions_list.clone(),
            newest_exceptions: self.newest_exceptions,
            removal_in_progress: self.removal_in_progress.clone(),
        };
        let sealed =
            seal_record(KIND_TRUST, &stored.to_bytes().map_err(|_| StoreError::EncodeFailed)?, MAX_FILE_BYTES)?;
        write_atomic(storage, TRUST_RECORD_PATH, &sealed, rng)
    }
}

/// Whether two anchors name the same tenant and the same root key, whatever lowest serial their lines have.
#[must_use]
pub fn same_trust(one: &TrustAnchor, other: &TrustAnchor) -> bool {
    one.tenant_id() == other.tenant_id() && one.root() == other.root()
}

/// Whether the PC is in the mode (`SI-9`, items 1 to 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// It is not. What it learned before it left, if it was in the mode once.
    Out(Option<Box<TrustRecord>>),
    /// It is.
    In(Box<TrustRecord>),
    /// It is, and cannot read what it trusts. It runs nothing until somebody repairs it on the PC.
    ///
    /// The anchor is there when the configuration names one and there is no record at all: a join that was cut off, which
    /// the same join finishes (`SI-9`, item 4).
    Unreadable(Option<Box<TrustAnchor>>),
}

impl Trust {
    /// Reads it from the disk and the configuration.
    #[must_use]
    pub fn read(storage: &dyn Storage, text: &TrustText, mono_ms: u64) -> Self {
        match TrustRecord::read(storage, mono_ms) {
            Ok(Some(record)) if record.anchor.is_some() => Self::In(Box::new(record)),
            Ok(Some(record)) => Self::Out(Some(Box::new(record))),
            Ok(None) => match text {
                TrustText::Line(line) => Self::Unreadable(TrustAnchor::parse(line).ok().map(Box::new)),
                TrustText::Absent | TrustText::Unsigned => Self::Out(None),
            },
            Err(_) => Self::Unreadable(None),
        }
    }

    /// The record, if there is one that can be read.
    #[must_use]
    pub fn record(&self) -> Option<&TrustRecord> {
        match self {
            Self::Out(record) => record.as_deref(),
            Self::In(record) => Some(record),
            Self::Unreadable(_) => None,
        }
    }
}

/// What the PC knows about itself when it judges something (`SI-30`, rows 11 and 12).
#[derive(Debug, Clone, Copy)]
pub struct OwnIdentity<'a> {
    /// The identifier it was given.
    pub device_id: &'a Id,
    /// The public half of the key it made.
    pub device_key: &'a PublicKey,
    /// Its name, or `None` when it cannot read it (`SI-64`).
    pub hostname: Option<&'a str>,
}

/// Leave to create the process of one script now (`SI-70`). Only [`TrustKeeper::leave`] gives one. It cannot be copied, and
/// whoever creates the process uses it up. It is good for this moment alone: nothing is awaited between the two.
#[derive(Debug)]
#[must_use = "it is good only for the process that is created next"]
pub struct Leave(Because);

/// Linear capability token authorizing the agent to open one interactive terminal shell (`SI-117`, `RT-4`, `Q-133`).
/// Only [`TrustKeeper::terminal_leave`] can mint one, strictly when [`TrustKeeper::allows_unsigned`] is `true`.
#[derive(Debug)]
#[must_use = "consume it when opening a terminal shell"]
pub struct TerminalLeave(());

/// Linear capability token authorizing the agent to initiate a server-requested remote uninstall (`SI-62`, `SI-117`).
/// Only [`TrustKeeper::uninstall_leave`] can mint one, strictly when [`TrustKeeper::allows_unsigned`] is `true`.
#[derive(Debug)]
#[must_use = "consume it when initiating a confirmed remote uninstall"]
pub struct UninstallLeave(());

impl Leave {
    /// The rule whose script it is, if it is one's, and when its statement was signed.
    #[must_use]
    pub fn rule(&self) -> Option<WithdrawnRule> {
        match &self.0 {
            Because::Signed(leave) => match leave.allowed() {
                Allowed::Rule(rule, _) => {
                    Some(WithdrawnRule { rule_id: rule.rule_id.clone(), signed_ms: rule.signed_ms })
                }
                Allowed::Once(_) => None,
            },
            Because::OutOfMode => None,
        }
    }
}

#[derive(Debug)]
enum Because {
    /// The PC is not in the mode.
    OutOfMode,
    /// An operator signed it, and the ledger has it.
    Signed(Box<MayStart>),
}

/// What an administrator asks for on the PC (`SI-58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalTrustAction {
    /// Put the PC in the mode.
    Join(TrustAnchor),
    /// Start a new record.
    NewRecord(TrustAnchor),
    /// Take the PC out of the mode.
    Leave,
}

/// One such request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTrustRequest {
    /// Names the request, so that its answer is not taken for another's.
    pub request_id: Id,
    /// What is asked.
    pub action: LocalTrustAction,
    /// The administrator has seen that the clock differs, or cannot be compared, and goes on.
    pub clock_confirmed: bool,
}

/// What became of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTrustOutcome {
    /// It is done, and on the disk.
    Done,
    /// It was so already, and nothing was written.
    Unchanged,
    /// The PC is in the mode under another anchor. Only a new record changes that.
    OtherAnchor,
    /// The record cannot be read. Only a new record, or leaving, changes that.
    Unreadable,
    /// An update of the agent is on probation (`SI-10`).
    OnProbation,
    /// The PC's clock differs from the server's by more than 10 minutes, or there is no server time (`SI-5`).
    Clock {
        /// The PC's own time.
        wall_ms: u64,
        /// The server's, if the agent has one.
        server_ms: Option<u64>,
    },
    /// It could not be written. Nothing has changed, or the PC runs nothing until this is done again.
    NotStored,
}

/// Why a policy was refused by the protection floor (`PF-3`, `PF-14`, `PF-18`, `PR-273`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRefusal {
    /// Up to 32 ascending setting names (`<family>.<setting>`), zero values.
    pub weakened_settings: Vec<String>,
    /// Total unique weakened setting count (`0` when refused before floor diff).
    pub weakened_count: u32,
    /// Optional `Refusal` or `TrustRefusal` name when a statement check or record write failed.
    pub check: Option<String>,
    /// Optional clock or member name (never a policy value).
    pub detail: Option<String>,
}

impl From<TrustRefusal> for FloorRefusal {
    fn from(refusal: TrustRefusal) -> Self {
        let detail = match refusal {
            TrustRefusal::Check(inner) => inner.detail().map(str::to_owned),
            _ => None,
        };
        Self { weakened_settings: Vec::new(), weakened_count: 0, check: Some(refusal.reason().to_owned()), detail }
    }
}

/// Accepted protection floor transition persisted atomically with the ledger (`PF-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorAccepted {
    /// The committed floor.
    pub floor: Floor,
    /// Settings raised above the policy because an exception ended (`PF-16`).
    pub raised: Vec<SettingName>,
    /// Settings omitted by the policy (`PF-4`, item 3).
    pub missing: Vec<SettingName>,
}

/// Keeps the PC's trust: the one writer of the record while the service runs (`SI-57`).
#[derive(Debug)]
pub struct TrustKeeper {
    trust: Trust,
    /// The key list of the record, read once and not at each use.
    keys: Option<KeyList>,
    /// Settings where the held policy was weaker than the fresh start floor during the last `trust join` (section 4).
    weaker_than_start: Vec<SettingName>,
    /// Counts what a report would say differently.
    changes: u64,
    next_save_ms: u64,
    /// Whether this process has given its word on this PC (`SI-74`), so that it has one to take back.
    said: bool,
    /// What this agent is beside an update. While that is open no rule runs and none is taken back (`SI-82`, item 4), and as
    /// long as the predecessor can come back nothing is stored that the server sends (`UP-19`).
    phase: Phase,
    /// True when `floor_engaged` became true in memory while probation or a transient storage failure prevented
    /// persisting `floor_engaged.cache`; retried on subsequent ticks and probation exit.
    floor_engaged_dirty: bool,
}

impl TrustKeeper {
    /// Reads the PC's trust when the agent starts, and finishes a leave that was cut off (`SI-9`, item 4).
    #[must_use]
    pub fn open(driver: &dyn AgentDriver, phase: Phase) -> Self {
        let mono_ms = driver.mono_clock().now_ms();
        let text = driver.trust_text();
        let trust = Trust::read(driver.storage(), &text, mono_ms);
        match &trust {
            Trust::Out(Some(_)) => {
                clear_floor_engaged(driver.storage());
                if matches!(text, TrustText::Line(_)) {
                    clear_text(driver);
                }
            }
            Trust::Out(None) => clear_floor_engaged(driver.storage()),
            Trust::Unreadable(_) => driver.log().record(LogEvent::TrustUnreadable),
            Trust::In(_) => {}
        }
        let wait_ms = if matches!(trust, Trust::Unreadable(_)) { READ_AGAIN_MS } else { SAVE_FLOOR_MS };
        let mut keeper = Self {
            trust,
            keys: None,
            weaker_than_start: Vec::new(),
            changes: 0,
            next_save_ms: mono_ms.saturating_add(wait_ms),
            said: false,
            phase,
            floor_engaged_dirty: false,
        };
        keeper.keys = keeper.read_keys();
        keeper.say(driver);
        keeper
    }

    /// Settings where the held policy was weaker than a fresh PC's start floor during the last `trust join`
    /// (`protection-floor.md`, section 4).
    #[must_use]
    pub fn weaker_than_start(&self) -> &[SettingName] {
        &self.weaker_than_start
    }

    /// The protection floor in force, if initialized (`PF-1`, `PF-9`).
    #[must_use]
    pub fn floor(&self) -> Option<&Floor> {
        self.trust.record().and_then(TrustRecord::protection_floor)
    }

    /// Whether the protection floor is engaged and must hold Defender to the floor even without a cached policy
    /// (`PF-3`, `PR-93`, `TM-19`, `TM-60`).
    #[must_use]
    pub fn is_floor_engaged(&self) -> bool {
        matches!(&self.trust, Trust::In(record) if record.floor_engaged())
    }

    /// Durably marks the protection floor as engaged (after joining with a policy, accepting a policy, refusing
    /// a policy, or detecting a corrupt `policy.cache`) so Defender stays held to the floor across restarts even
    /// when no `policy.cache` is held (`PF-3`, `DF-55`, `TM-19`, `TM-60`).
    ///
    /// Does nothing outside signed-script mode, when unreadable, or before a protection floor exists (`PF-9`).
    /// While an agent update is on probation (`UP-19`), updates in-memory state immediately and defers the
    /// sidecar write until probation ends.
    pub fn engage_floor(&mut self, driver: &dyn AgentDriver) {
        let Trust::In(record) = &mut self.trust else {
            return;
        };
        if record.protection_floor.is_none() {
            return;
        }
        record.floor_engaged = true;
        if self.phase.on_probation() {
            self.floor_engaged_dirty = true;
            return;
        }
        if has_valid_floor_engaged(driver.storage()) {
            self.floor_engaged_dirty = false;
            return;
        }
        match write_floor_engaged(driver.storage(), driver.rng()) {
            Ok(()) => self.floor_engaged_dirty = false,
            Err(error) => {
                self.floor_engaged_dirty = true;
                let retry_at = driver.mono_clock().now_ms().saturating_add(SAVE_AGAIN_MS);
                self.next_save_ms = self.next_save_ms.min(retry_at);
                log_failure(driver, error);
            }
        }
    }

    /// The active protection floor and current three clocks for enforcing Defender or Windows Update (`PF-5`, `PF-16`).
    /// Returns `None` outside signed-script mode, when unreadable, or before a floor is initialized (`PF-9`).
    #[must_use]
    pub fn floor_and_clocks(&self, driver: &dyn AgentDriver, time: &ServerTimeEstimator) -> Option<(Floor, Clocks)> {
        let Trust::In(record) = &self.trust else { return None };
        let floor = record.protection_floor.as_ref()?.clone();
        let clocks = Self::clocks(record, driver, time);
        Some((floor, clocks))
    }

    /// Upgrades an existing format 1/2 record in signed-script mode to format 3 by initializing its first protection
    /// floor once, strictly when not on probation (`PF-9`, `PF-20`).
    ///
    /// # Errors
    ///
    /// [`TrustRefusal::NotStored`] if persisting the upgraded record failed.
    pub fn ensure_floor(
        &mut self,
        driver: &dyn AgentDriver,
        held_policy: Option<&CompiledPolicyDocument>,
    ) -> Result<(), TrustRefusal> {
        if self.phase.on_probation() {
            return Ok(());
        }
        let Trust::In(record) = &self.trust else {
            return Ok(());
        };
        if record.protection_floor.is_some() {
            return Ok(());
        }
        let mut next = record.as_ref().clone();
        let (floor, weaker) = match held_policy {
            Some(doc) => Floor::joined(FLOOR_FAMILIES, &Values::of(doc)),
            None => (Floor::start(FLOOR_FAMILIES), Vec::new()),
        };
        next.protection_floor = Some(floor);
        next.floor_engaged = held_policy.is_some();
        self.keep(driver, next)?;
        self.weaker_than_start = weaker;
        Ok(())
    }

    /// The agent's own update has gone on, or is over.
    pub const fn set_phase(&mut self, phase: Phase) {
        self.phase = phase;
    }

    /// Says on this PC what holds now (`SI-74`, item 2). If that fails the signing tool only refuses.
    fn say(&mut self, driver: &dyn AgentDriver) {
        let in_force = if let Trust::In(record) = &self.trust { record.anchor() } else { None };
        match driver.say_enforced(in_force) {
            Ok(()) => self.said = in_force.is_some(),
            Err(error) => driver.log().record(LogEvent::StoreFailure { area: "agent_state", error }),
        }
    }

    /// The PC's trust as it is now.
    #[must_use]
    pub const fn trust(&self) -> &Trust {
        &self.trust
    }

    /// The anchor in force.
    #[must_use]
    pub fn anchor(&self) -> Option<&TrustAnchor> {
        self.trust.record().and_then(TrustRecord::anchor)
    }

    /// Whether the PC may start what nobody signed: only outside the mode.
    #[must_use]
    pub const fn allows_unsigned(&self) -> bool {
        matches!(self.trust, Trust::Out(_))
    }

    /// Mints a linear [`TerminalLeave`] token strictly when the PC is outside signed-script mode
    /// (`SI-117`, `RT-4`, `Q-133`). Returns `None` whenever an anchor is held or the trust record is unreadable.
    #[must_use]
    pub fn terminal_leave(&self) -> Option<TerminalLeave> {
        self.allows_unsigned().then_some(TerminalLeave(()))
    }

    /// Mints a linear [`UninstallLeave`] token strictly when the PC is outside signed-script mode
    /// (`SI-62`, `SI-117`). Single constructor, never gated on a caller-supplied boolean.
    #[must_use]
    pub fn uninstall_leave(&self) -> Option<UninstallLeave> {
        self.allows_unsigned().then_some(UninstallLeave(()))
    }

    /// Authorizes a remote `agent.uninstall`, consuming its signed `remove_agent` statement and persisting
    /// `removal_in_progress = Some(request_id)` atomically in `trust.cache` format 3 before minting
    /// [`UninstallLeave`] (`PF-23`, `PF-25`, `SI-62`, `SI-117` item 3, `PR-274`).
    ///
    /// Outside signed-script mode, delegates directly to [`Self::allows_unsigned`].
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`] from `PF-18` checks or `trust.cache` persistence.
    pub fn consume_signed_removal(
        &mut self,
        request_id: &Id,
        statement: Option<&Envelope>,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<UninstallLeave, TrustRefusal> {
        // `UP-19`, `SI-56` item 2, `PF-9`: never write `trust.cache` format 3 or persist `removal_in_progress`
        // while an agent update is on probation or restoring.
        if self.phase.on_probation() {
            return Err(TrustRefusal::OnProbation);
        }
        if self.allows_unsigned() {
            return self.uninstall_leave().ok_or(TrustRefusal::NotInMode);
        }
        let record = self.in_mode()?;
        let pc = Self::pc(record, self.keys.as_ref(), own, Self::clocks(record, driver, time))?;
        let pc = Pc { on_probation: self.phase.on_probation(), ..pc };
        let unused = check_removal(statement, request_id, &pc).map_err(TrustRefusal::Check)?;
        let signed_ms = unused.statement().signed_ms;
        let mut next = record.clone();
        let mono_ms = driver.mono_clock().now_ms();
        next.floor.accept(signed_ms, mono_ms);
        next.ledger.forget_ended(next.floor.at(mono_ms));
        let _may_act = next.ledger.use_statement(unused).map_err(TrustRefusal::Check)?;
        next.removal_in_progress = Some(request_id.clone());
        self.store(driver, next)?;
        Ok(UninstallLeave(()))
    }

    /// Returns the `request_id` of an interrupted signed removal recorded in `trust.cache`, if any
    /// (`PF-23`, item 2).
    #[must_use]
    pub fn resume_removal_in_progress(&self) -> Option<Id> {
        self.trust.record().and_then(|record| record.removal_in_progress.clone())
    }

    /// Mints a linear [`UninstallLeave`] strictly to resume a removal already persisted in `trust.cache`
    /// (`PF-23` item 2, `PF-25`, `SI-117` item 3).
    #[must_use]
    pub fn removal_leave_for_resume(&self) -> Option<UninstallLeave> {
        self.resume_removal_in_progress().map(|_| UninstallLeave(()))
    }

    /// Grows whenever [`Self::report`] may say something else than before.
    #[must_use]
    pub const fn changes(&self) -> u64 {
        self.changes
    }

    /// What the PC says about itself (`PR-202`, `PF-22`).
    #[must_use]
    pub fn report(&self) -> TrustReportFrame {
        let change_serial = self.trust.record().map_or(0, TrustRecord::change_serial);
        let (state, anchor, change_serial) = match &self.trust {
            Trust::Out(_) => (TrustState::None, None, Some(change_serial)),
            Trust::Unreadable(_) => (TrustState::Unreadable, None, None),
            Trust::In(record) => (TrustState::Anchor, record.anchor(), Some(change_serial)),
        };
        let has_floor = self.floor().is_some();
        let enforces = if has_floor { ENFORCES_WITH_FLOOR } else { ENFORCES };
        let record_mark = self.trust.record().map_or(0, TrustRecord::mark_ms).min(MAX_INT.unsigned_abs());
        let anchor = anchor.map(|anchor| TrustReport {
            tenant_id: anchor.tenant_id().clone(),
            root: FixedBytes(anchor.root().to_bytes()),
            list_serial: self.keys.as_ref().map(KeyList::serial),
            list_expires_ms: self.keys.as_ref().map(KeyList::expires_ms),
            mark_ms: record_mark,
            enforces: enforces.iter().map(|name| (*name).to_owned()).collect(),
        });
        TrustReportFrame { state, anchor, change_serial }
    }

    /// The three clocks now (`SI-23`).
    fn clocks(record: &TrustRecord, driver: &dyn AgentDriver, time: &ServerTimeEstimator) -> Clocks {
        let mono_ms = driver.mono_clock().now_ms();
        Clocks {
            signed_floor_ms: record.floor.at(mono_ms),
            server_ms: time.estimate_ms(mono_ms),
            wall_ms: driver.wall_clock().unix_ms(),
        }
    }

    /// The record of a PC in the mode, or why nothing can be judged by it.
    const fn in_mode(&self) -> Result<&TrustRecord, TrustRefusal> {
        match &self.trust {
            Trust::In(record) => Ok(record),
            Trust::Out(_) => Err(TrustRefusal::NotInMode),
            Trust::Unreadable(_) => Err(TrustRefusal::NoRecord),
        }
    }

    /// Writes a record and only then goes by it (`SI-57`). For a change that a report shows.
    fn keep(&mut self, driver: &dyn AgentDriver, record: TrustRecord) -> Result<(), TrustRefusal> {
        let stays = matches!((self.anchor(), record.anchor()), (Some(held), Some(next)) if same_trust(held, next));
        // `SI-74`, item 2: the word goes before the anchor does. An operator may be about to type a passphrase.
        if !stays
            && self.said
            && let Err(error) = driver.say_enforced(None)
        {
            driver.log().record(LogEvent::StoreFailure { area: "agent_state", error });
            return Err(TrustRefusal::NotStored);
        }
        let stored = self.store(driver, record);
        if stored.is_ok() {
            self.keys = self.read_keys();
            self.changes = self.changes.saturating_add(1);
        }
        if !stays {
            self.say(driver);
        }
        stored
    }

    /// [`Self::keep`] for a change of the ledger and the floor alone: the anchor and the list stay what they are.
    ///
    /// Writes `trust.cache` first and updates `floor_engaged.cache` strictly afterward (and never while on
    /// probation per `UP-19`), so a failed `trust.cache` write never strands an engaged sidecar over an older
    /// `Floor::start()` (`DF-64`, `SI-57` item 5), and a transient sidecar failure never desynchronizes
    /// in-memory trust from an already-committed `trust.cache`.
    fn store(&mut self, driver: &dyn AgentDriver, record: TrustRecord) -> Result<(), TrustRefusal> {
        let mono_ms = driver.mono_clock().now_ms();
        if let Err(error) = record.write_trust_only(driver.storage(), driver.rng(), mono_ms) {
            log_failure(driver, error);
            return Err(TrustRefusal::NotStored);
        }
        self.next_save_ms = mono_ms.saturating_add(SAVE_FLOOR_MS);
        let in_mode = record.anchor.is_some();
        let engaged = record.floor_engaged();
        let record = Box::new(record);
        self.trust = if in_mode { Trust::In(record) } else { Trust::Out(Some(record)) };
        self.sync_floor_engaged_sidecar(driver, engaged);
        Ok(())
    }

    fn sync_floor_engaged_sidecar(&mut self, driver: &dyn AgentDriver, engaged: bool) {
        if !engaged {
            self.floor_engaged_dirty = false;
            clear_floor_engaged(driver.storage());
            return;
        }
        if self.phase.on_probation() {
            // `UP-19`, `PF-9`: never write `floor_engaged.cache` while an agent update is on probation.
            self.floor_engaged_dirty = true;
            return;
        }
        if has_valid_floor_engaged(driver.storage()) {
            self.floor_engaged_dirty = false;
            return;
        }
        match write_floor_engaged(driver.storage(), driver.rng()) {
            Ok(()) => self.floor_engaged_dirty = false,
            Err(error) => {
                self.floor_engaged_dirty = true;
                let retry_at = driver.mono_clock().now_ms().saturating_add(SAVE_AGAIN_MS);
                self.next_save_ms = self.next_save_ms.min(retry_at);
                log_failure(driver, error);
            }
        }
    }

    fn read_keys(&self) -> Option<KeyList> {
        match &self.trust {
            Trust::In(record) => record.keys(),
            Trust::Out(_) | Trust::Unreadable(_) => None,
        }
    }

    /// Judges a key list from the server (`SI-13`) and keeps it.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. The PC goes by the list it had.
    pub fn take_keys(
        &mut self,
        envelope: Envelope,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<(), TrustRefusal> {
        let record = self.in_mode()?;
        let anchor = record.anchor().ok_or(TrustRefusal::NotInMode)?;
        let clocks = Self::clocks(record, driver, time);
        let accepted = KeyList::accept(&envelope, anchor, self.keys.as_ref(), &clocks).map_err(TrustRefusal::Check)?;
        let Some(list) = accepted else { return Ok(()) };
        let mut next = record.clone();
        next.floor.accept(list.signed_ms(), driver.mono_clock().now_ms());
        next.key_list = Some(envelope);
        self.keep(driver, next)?;
        driver.log().record(LogEvent::TrustChanged { what: "key_list" });
        Ok(())
    }

    /// Judges a trust change that the server carried (`SI-7`) and carries it out.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. Nothing has changed.
    pub fn take_change(
        &mut self,
        envelope: &Envelope,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<(), TrustRefusal> {
        let record = self.in_mode()?;
        let pc = Self::pc(record, self.keys.as_ref(), own, Self::clocks(record, driver, time))?;
        let change = check_trust_change(envelope, &pc, record.change_serial).map_err(TrustRefusal::Check)?;
        let mut next = record.clone();
        next.floor.accept(change.signed_ms, driver.mono_clock().now_ms());
        next.change_serial = change.serial;
        next.anchor = change.anchor_after();
        if next.anchor.is_some() {
            // `SI-8`: nothing runs until a list by the new root arrives.
            next.key_list = None;
        }
        let leaves = next.anchor.is_none();
        if leaves {
            // Section 4: leaving drops the protection floor, exceptions list, marker, and removal-in-progress.
            next = next.left();
        }
        self.keep(driver, next)?;
        if leaves {
            clear_text(driver);
        }
        driver.log().record(LogEvent::TrustChanged { what: if leaves { "left" } else { "root_replaced" } });
        Ok(())
    }

    /// Judges a tenant's exceptions list (`PF-13`, `PF-18`, `PR-271`) and stores it in `trust.cache` format 3.
    ///
    /// Refuses with [`TrustRefusal::OnProbation`] while an agent update is on probation (`PF-9`, `UP-19`, `PR-271`).
    /// Does NOT check the replay mark (`PF-18`).
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. Any previously stored exceptions list remains unchanged.
    pub fn receive_exceptions(
        &mut self,
        envelope: Envelope,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
        held_policy: Option<&CompiledPolicyDocument>,
    ) -> Result<(), TrustRefusal> {
        let record = self.in_mode()?;
        if self.phase.on_probation() {
            return Err(TrustRefusal::OnProbation);
        }
        let pc = Self::pc(record, self.keys.as_ref(), own, Self::clocks(record, driver, time))?;
        let (list, newest) =
            check_tenant_exceptions(&envelope, &pc, record.newest_exceptions.as_ref()).map_err(TrustRefusal::Check)?;
        let mut next = record.clone();
        let mono_ms = driver.mono_clock().now_ms();
        if next.protection_floor.is_none() {
            let (floor, weaker) = match held_policy {
                Some(doc) => Floor::joined(FLOOR_FAMILIES, &Values::of(doc)),
                None => (Floor::start(FLOOR_FAMILIES), Vec::new()),
            };
            next.protection_floor = Some(floor);
            if held_policy.is_some() {
                next.floor_engaged = true;
            }
            self.weaker_than_start = weaker;
        }
        next.floor.accept(list.signed_ms, mono_ms);
        next.exceptions_list = Some(envelope);
        next.newest_exceptions = Some(newest);
        self.keep(driver, next)?;
        driver.log().record(LogEvent::TrustChanged { what: "exceptions_list" });
        Ok(())
    }

    /// Judges `document` against the protection floor and any tenant/per-PC exceptions, committing the ledger entry
    /// (if any) and new floor in ONE atomic `trust.cache` write before returning (`PF-2`–`PF-7`, `PF-14`, `PF-18`,
    /// `PF-26`, `PR-272`, `PR-273`).
    ///
    /// Returns `Ok(None)` when outside signed-script mode or while on probation without a floor yet (`PF-9`).
    /// Pass `statement = None` when re-judging the held policy after accepting `trust.exceptions` (`PF-26`).
    ///
    /// # Errors
    ///
    /// A [`FloorRefusal`] with up to 32 setting names, total count, and zero values. Neither the floor, ledger, nor
    /// policy cache changes on error.
    pub fn judge_and_commit_policy(
        &mut self,
        document: &CompiledPolicyDocument,
        statement: Option<&Envelope>,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<Option<FloorAccepted>, FloorRefusal> {
        let record = match &self.trust {
            Trust::Out(_) => return Ok(None),
            Trust::Unreadable(_) => {
                return Err(FloorRefusal {
                    weakened_settings: Vec::new(),
                    weakened_count: 0,
                    check: Some("no_record".to_owned()),
                    detail: None,
                });
            }
            Trust::In(record) => record,
        };
        let had_floor = record.protection_floor.is_some();
        if !had_floor && self.phase.on_probation() {
            return Ok(None);
        }
        let mono_ms = driver.mono_clock().now_ms();
        let clocks = Self::clocks(record, driver, time);
        let pc = match Self::pc(record, self.keys.as_ref(), own, clocks) {
            Ok(pc) => pc,
            Err(refusal) => {
                self.engage_floor_on_refusal(driver, had_floor);
                return Err(FloorRefusal {
                    weakened_settings: Vec::new(),
                    weakened_count: 0,
                    check: Some(refusal.reason().to_owned()),
                    detail: None,
                });
            }
        };
        let pc = Pc { on_probation: self.phase.on_probation(), ..pc };

        let unused = match statement {
            Some(env) => match check_pc_exceptions(env, &pc) {
                Ok(unused) => Some(unused),
                Err(refusal) => {
                    self.engage_floor_on_refusal(driver, had_floor);
                    return Err(FloorRefusal {
                        weakened_settings: Vec::new(),
                        weakened_count: 0,
                        check: Some(refusal.reason().to_owned()),
                        detail: refusal.detail().map(str::to_owned),
                    });
                }
            },
            None => None,
        };
        let stmt_signed_ms = unused.as_ref().map(|u| u.statement().signed_ms);

        // Re-verify the stored tenant list against the current key list and clocks without advancing
        // `newest_exceptions` (`newest = None`): if a signing key was removed or the list expired, it contributes
        // zero exceptions (stopping further lowering per `PF-13` item 3) while raising remains free (`PF-2`).
        let tenant_items = match &record.exceptions_list {
            Some(env) => check_tenant_exceptions(env, &pc, None).map(|(list, _)| list.exceptions).unwrap_or_default(),
            None => Vec::new(),
        };

        let start_floor;
        let floor = match &record.protection_floor {
            Some(floor) => floor,
            None => {
                start_floor = Floor::start(FLOOR_FAMILIES);
                &start_floor
            }
        };
        let values = Values::of(document);
        let commit = match floor.judge_for_commit(&values, &tenant_items, unused, &clocks) {
            Ok(commit) => commit,
            Err(too_weak) => {
                let (names, _) = format_setting_names(&too_weak.settings);
                let total = u32::try_from(too_weak.count).unwrap_or(u32::MAX);
                self.engage_floor_on_refusal(driver, had_floor);
                return Err(FloorRefusal {
                    weakened_settings: names,
                    weakened_count: total,
                    check: None,
                    detail: None,
                });
            }
        };

        let mut next = record.as_ref().clone();
        let committed = match commit.commit(&mut next.ledger) {
            Ok(committed) => committed,
            Err(refusal) => {
                self.engage_floor_on_refusal(driver, had_floor);
                return Err(FloorRefusal {
                    weakened_settings: Vec::new(),
                    weakened_count: 0,
                    check: Some(refusal.reason().to_owned()),
                    detail: refusal.detail().map(str::to_owned),
                });
            }
        };
        if let Some(signed_ms) = stmt_signed_ms {
            next.floor.accept(signed_ms, mono_ms);
            next.ledger.forget_ended(next.floor.at(mono_ms));
        }
        next.protection_floor = Some(committed.floor.clone());
        next.floor_engaged = true;
        if next != **record {
            let res = if had_floor { self.store(driver, next) } else { self.keep(driver, next) };
            if let Err(refusal) = res {
                // `DF-64`, `SI-57` item 5: the policy passed `judge_for_commit` and only storage failed;
                // do NOT engage the pre-commit `Floor::start()` (`enforce`) over a valid signed `observe` policy.
                return Err(FloorRefusal {
                    weakened_settings: Vec::new(),
                    weakened_count: 0,
                    check: Some(refusal.reason().to_owned()),
                    detail: None,
                });
            }
        } else if self.floor_engaged_dirty {
            self.engage_floor(driver);
        }
        Ok(Some(FloorAccepted { floor: committed.floor, raised: committed.raised, missing: committed.missing }))
    }

    fn engage_floor_on_refusal(&mut self, driver: &dyn AgentDriver, had_floor: bool) {
        if !had_floor && !self.phase.on_probation() {
            let _ = self.ensure_floor(driver, None);
        }
        self.engage_floor(driver);
    }

    /// Judges a withdrawal (`SI-21`) and writes it to the ledger. The caller ends the job it names.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. Nothing has changed.
    pub fn take_withdrawal(
        &mut self,
        envelope: &Envelope,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<Withdrawal, TrustRefusal> {
        let record = self.in_mode()?;
        let pc = Self::pc(record, self.keys.as_ref(), own, Self::clocks(record, driver, time))?;
        let withdrawal = check_withdrawal(envelope, &pc).map_err(TrustRefusal::Check)?;
        // `UP-19`: no script runs meanwhile, and the server sends it again. Once the candidate stays, scripts run again, so what
        // takes one back counts again too. Rules still wait, and so does what takes them back.
        let waits = self.phase.holds_work()
            || (self.phase.on_probation() && matches!(withdrawal.withdrawn, TakenBack::Rule(_)));
        if waits {
            return Err(TrustRefusal::Check(Refusal::OnProbation));
        }
        let mut next = record.clone();
        let mono_ms = driver.mono_clock().now_ms();
        next.floor.accept(withdrawal.signed_ms, mono_ms);
        next.ledger.forget_ended(next.floor.at(mono_ms));
        next.ledger.take_back(&withdrawal.withdrawn).map_err(TrustRefusal::Check)?;
        if next.ledger == record.ledger {
            // It is known already. A server that repeats it makes the PC write nothing.
            return Ok(withdrawal);
        }
        self.keep(driver, next)?;
        driver.log().record(LogEvent::TrustChanged { what: "withdrawal" });
        Ok(withdrawal)
    }

    /// Whether a job can be judged now at all (`SI-68`): always outside the mode, and in it once rows 1 to 3 of `SI-30` pass.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`], which can pass.
    pub fn can_judge(
        &self,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<(), TrustRefusal> {
        let Some(pc) = self.judging(own, driver, time)? else { return Ok(()) };
        pc.can_judge().map_err(TrustRefusal::Check)
    }

    /// Judges a job before its start is granted (`SI-29`, `SI-67`, `SI-68`): at the offer, and before a start is asked for.
    /// `started` is the entry that this attempt has in the ledger already, if it has one.
    ///
    /// Gives what the job uses up should it end without a process, and `None` outside the mode, where nothing is judged.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. [`TrustRefusal::outcome`] says whether it can pass.
    pub fn judge(
        &self,
        asked: &Asked<'_>,
        started: Option<&Started>,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<Option<Over>, TrustRefusal> {
        let Some(pc) = self.judging(own, driver, time)? else { return Ok(None) };
        // `SI-67`: no list and no time could help it.
        if asked.statement.is_none() {
            return Err(TrustRefusal::Check(Refusal::Unsigned));
        }
        let over = match started {
            None => check_script(asked, &pc).map(|authorized| authorized.allowed().over()),
            Some(started) => check_start(asked, &pc, started).map(|leave| leave.allowed().over()),
        };
        over.map(Some).map_err(TrustRefusal::Check)
    }

    /// Uses a statement up (`SI-28`; `SI-69`, items 2 and 3): judges the job once more, and gives the entry that is now in
    /// the ledger and on the disk. `None` outside the mode.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. Nothing may start.
    pub fn use_up(
        &mut self,
        asked: &Asked<'_>,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<Option<Started>, TrustRefusal> {
        let Some(pc) = self.judging(own, driver, time)? else { return Ok(None) };
        let authorized = check_script(asked, &pc).map_err(TrustRefusal::Check)?;
        let mut next = self.in_mode()?.clone();
        let mono_ms = driver.mono_clock().now_ms();
        next.floor.accept(authorized.allowed().signed_ms(), mono_ms);
        next.ledger.forget_ended(next.floor.at(mono_ms));
        let started = next.ledger.use_once(authorized).map_err(TrustRefusal::Check)?;
        self.store(driver, next)?;
        Ok(Some(started))
    }

    /// The last judgement of a start (`SI-69`, item 5). The caller has waited for the ledger and the journal, and awaits
    /// nothing between this and the process.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`]. In the mode a start without its entry in the ledger gets no leave.
    pub fn leave(
        &self,
        asked: &Asked<'_>,
        started: Option<&Started>,
        own: OwnIdentity<'_>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<Leave, TrustRefusal> {
        let Some(pc) = self.judging(own, driver, time)? else { return Ok(Leave(Because::OutOfMode)) };
        let started = started.ok_or(TrustRefusal::NotStored)?;
        check_start(asked, &pc, started)
            .map(|leave| Leave(Because::Signed(Box::new(leave))))
            .map_err(TrustRefusal::Check)
    }

    /// Writes to the ledger that a job is over which never started (`SI-22`, `SI-71`, `SI-86`). Outside the mode there is nothing to
    /// write.
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`] when the record cannot be written or read now. The job must not be reported as over.
    pub fn over(&mut self, over: &Over, driver: &dyn AgentDriver) -> Result<(), TrustRefusal> {
        let record = match &self.trust {
            Trust::Out(_) => return Ok(()),
            Trust::Unreadable(_) => return Err(TrustRefusal::NoRecord),
            Trust::In(record) => record,
        };
        let mut next = record.as_ref().clone();
        next.ledger.over(over);
        if next.ledger == record.ledger { Ok(()) } else { self.store(driver, next) }
    }

    /// What a check goes by at this moment, or `None` when the PC is not in the mode.
    fn judging<'a>(
        &'a self,
        own: OwnIdentity<'a>,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> Result<Option<Pc<'a>>, TrustRefusal> {
        match &self.trust {
            Trust::Out(_) => Ok(None),
            Trust::Unreadable(_) => Err(TrustRefusal::NoRecord),
            Trust::In(record) => Self::pc(record, self.keys.as_ref(), own, Self::clocks(record, driver, time))
                .map(|pc| Some(Pc { on_probation: self.phase.on_probation(), ..pc })),
        }
    }

    fn pc<'a>(
        record: &'a TrustRecord,
        keys: Option<&'a KeyList>,
        own: OwnIdentity<'a>,
        clocks: Clocks,
    ) -> Result<Pc<'a>, TrustRefusal> {
        Ok(Pc {
            anchor: record.anchor().ok_or(TrustRefusal::Check(Refusal::NoKeyList))?,
            keys,
            ledger: &record.ledger,
            clocks,
            device_id: own.device_id,
            device_key: own.device_key,
            hostname: own.hostname,
            on_probation: false,
        })
    }

    /// Reads a record again that could not be read. What a restart would find counts now.
    fn read_again(&mut self, driver: &dyn AgentDriver) {
        if !matches!(self.trust, Trust::Unreadable(_)) {
            return;
        }
        let trust = Trust::read(driver.storage(), &driver.trust_text(), driver.mono_clock().now_ms());
        if trust != self.trust {
            if matches!(trust, Trust::Out(_)) {
                clear_floor_engaged(driver.storage());
            }
            self.trust = trust;
            self.keys = self.read_keys();
            self.changes = self.changes.saturating_add(1);
            self.say(driver);
        }
    }

    /// Does what an administrator asked for on the PC (`SI-58`).
    pub fn local(
        &mut self,
        request: &LocalTrustRequest,
        on_probation: bool,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
    ) -> LocalTrustOutcome {
        self.local_with_policy(request, on_probation, driver, time, None)
    }

    /// Does what an administrator asked for on the PC (`SI-58`, `PF-20`, section 4), initializing or carrying over
    /// the protection floor against `held_policy` when joining or starting a new record.
    pub fn local_with_policy(
        &mut self,
        request: &LocalTrustRequest,
        on_probation: bool,
        driver: &dyn AgentDriver,
        time: &ServerTimeEstimator,
        held_policy: Option<&CompiledPolicyDocument>,
    ) -> LocalTrustOutcome {
        // Before anything is replaced: a record that can be read by now is not thrown away.
        self.read_again(driver);
        let anchor = match &request.action {
            LocalTrustAction::Leave => return self.leave_here(driver),
            LocalTrustAction::Join(anchor) => {
                match &self.trust {
                    Trust::In(record) => {
                        let same = record.anchor().is_some_and(|held| same_trust(held, anchor));
                        return if same { LocalTrustOutcome::Unchanged } else { LocalTrustOutcome::OtherAnchor };
                    }
                    Trust::Unreadable(Some(begun)) if same_trust(begun, anchor) => {}
                    Trust::Unreadable(_) => return LocalTrustOutcome::Unreadable,
                    Trust::Out(_) => {}
                }
                anchor
            }
            LocalTrustAction::NewRecord(anchor) => anchor,
        };
        if on_probation {
            return LocalTrustOutcome::OnProbation;
        }
        let mono_ms = driver.mono_clock().now_ms();
        let wall_ms = driver.wall_clock().unix_ms();
        let server_ms = time.estimate_ms(mono_ms);
        if !request.clock_confirmed && server_ms.is_none_or(|server| server.abs_diff(wall_ms) > SIGNER_CLOCK_MS) {
            return LocalTrustOutcome::Clock { wall_ms, server_ms };
        }
        let before = self.trust.record().cloned();
        let anew = matches!(request.action, LocalTrustAction::NewRecord(_));
        let (record, weaker) = if anew {
            TrustRecord::started_anew_with_policy(anchor.clone(), before, wall_ms, mono_ms, held_policy)
        } else {
            TrustRecord::joining_with_policy(anchor.clone(), before, Some(wall_ms), mono_ms, held_policy)
        };
        // `SI-9`, item 4: the configuration first, so that a cut leaves a PC that runs nothing and not one that forgot.
        let old_text = driver.trust_text();
        let begun = driver.settle_trust().and_then(|()| driver.set_trust_text(&TrustText::Line(anchor.to_string())));
        if let Err(error) = begun {
            driver.log().record(LogEvent::StoreFailure { area: "trust", error });
            return LocalTrustOutcome::NotStored;
        }
        if self.keep(driver, record).is_err() {
            let _ = driver.set_trust_text(&old_text);
            // What is on the disk decides, and not what was meant.
            self.trust = Trust::read(driver.storage(), &driver.trust_text(), mono_ms);
            if matches!(self.trust, Trust::Out(_)) {
                clear_floor_engaged(driver.storage());
            }
            self.keys = self.read_keys();
            self.changes = self.changes.saturating_add(1);
            self.say(driver);
            self.next_save_ms = mono_ms.saturating_add(READ_AGAIN_MS);
            return LocalTrustOutcome::NotStored;
        }
        self.weaker_than_start = weaker;
        driver.log().record(LogEvent::TrustChanged { what: if anew { "new_record" } else { "joined" } });
        LocalTrustOutcome::Done
    }

    fn leave_here(&mut self, driver: &dyn AgentDriver) -> LocalTrustOutcome {
        let mono_ms = driver.mono_clock().now_ms();
        let record = match &self.trust {
            Trust::Out(_) => return LocalTrustOutcome::Unchanged,
            Trust::In(record) => record.as_ref().clone().left(),
            // Nothing is known any more, so the mark stands in for it should the PC join again.
            Trust::Unreadable(_) => {
                let mut ledger = Ledger::default();
                ledger.join_at(driver.wall_clock().unix_ms());
                TrustRecord {
                    anchor: None,
                    key_list: None,
                    change_serial: 0,
                    floor: SignedFloor::restore(0, mono_ms),
                    ledger,
                    protection_floor: None,
                    exceptions_list: None,
                    newest_exceptions: None,
                    removal_in_progress: None,
                    floor_engaged: false,
                }
            }
        };
        if let Err(error) = driver.settle_trust() {
            driver.log().record(LogEvent::StoreFailure { area: "trust", error });
            return LocalTrustOutcome::NotStored;
        }
        if self.keep(driver, record).is_err() {
            return LocalTrustOutcome::NotStored;
        }
        self.weaker_than_start.clear();
        clear_text(driver);
        driver.log().record(LogEvent::TrustChanged { what: "left" });
        LocalTrustOutcome::Done
    }

    /// Saves the signed floor once an hour (`SI-24`), and looks again at a record that could not be read.
    pub fn tick(&mut self, driver: &dyn AgentDriver) {
        let mono_ms = driver.mono_clock().now_ms();
        if mono_ms < self.next_save_ms {
            return;
        }
        self.read_again(driver);
        let Trust::In(record) = &mut self.trust else {
            let unreadable = matches!(self.trust, Trust::Unreadable(_));
            self.next_save_ms = mono_ms.saturating_add(if unreadable { READ_AGAIN_MS } else { SAVE_FLOOR_MS });
            return;
        };
        // `SI-27`, `SI-82`: a full record makes room by itself. What is forgotten here and not written is forgotten again.
        record.ledger.forget_ended(record.floor.at(mono_ms));
        let engaged = record.floor_engaged();
        let trust_written = record.write_trust_only(driver.storage(), driver.rng(), mono_ms);
        match trust_written {
            Ok(()) => {
                self.next_save_ms = mono_ms.saturating_add(SAVE_FLOOR_MS);
                self.sync_floor_engaged_sidecar(driver, engaged);
            }
            Err(error) => {
                log_failure(driver, error);
                self.next_save_ms = mono_ms.saturating_add(SAVE_AGAIN_MS);
            }
        }
    }
}

fn read_floor_engaged(storage: &dyn Storage) -> bool {
    match storage.read_file(FLOOR_ENGAGED_PATH, MAX_FLOOR_ENGAGED_BYTES) {
        Err(StorageError::NotFound) => false,
        // Fail closed: the sidecar marker exists only once the floor was engaged, so a valid or damaged
        // marker keeps Defender held to the floor (`PF-3`, `TM-19`).
        Ok(_) | Err(_) => true,
    }
}

fn has_valid_floor_engaged(storage: &dyn Storage) -> bool {
    let Ok(raw) = storage.read_file(FLOOR_ENGAGED_PATH, MAX_FLOOR_ENGAGED_BYTES) else {
        return false;
    };
    let Ok(inner) = open_record(KIND_FLOOR_ENGAGED, &raw, MAX_FLOOR_ENGAGED_BYTES, MAX_FLOOR_ENGAGED_BYTES) else {
        return false;
    };
    let Ok(Value::Object(map)) = json::parse(&inner, MAX_FLOOR_ENGAGED_BYTES) else {
        return false;
    };
    map.len() == 2
        && map.get("schema_version") == Some(&Value::Int(1))
        && map.get("engaged") == Some(&Value::Bool(true))
}

fn write_floor_engaged(storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
    let mut map = BTreeMap::new();
    map.insert("engaged".to_owned(), Value::Bool(true));
    map.insert("schema_version".to_owned(), Value::Int(1));
    let inner = json::to_canonical(&Value::Object(map));
    let sealed = seal_record(KIND_FLOOR_ENGAGED, &inner, MAX_FLOOR_ENGAGED_BYTES)?;
    write_atomic(storage, FLOOR_ENGAGED_PATH, &sealed, rng)
}

fn clear_floor_engaged(storage: &dyn Storage) {
    let _ = storage.remove_file(FLOOR_ENGAGED_PATH);
}

/// The time up to which a PC that joins at `wall_ms` refuses what is signed.
#[must_use]
pub const fn mark_of(wall_ms: u64) -> u64 {
    wall_ms.saturating_add(MARK_AHEAD_MS)
}

fn log_failure(driver: &dyn AgentDriver, error: StoreError) {
    let error =
        if let StoreError::Storage(error) = error { error } else { StorageError::Io(std::io::ErrorKind::Other) };
    driver.log().record(LogEvent::StoreFailure { area: "trust", error });
}

/// Takes the trust line out of the configuration after a leave. The record already says that the PC has left, so a
/// failure changes nothing but what is tried again at the next start.
fn clear_text(driver: &dyn AgentDriver) {
    if let Err(error) = driver.set_trust_text(&TrustText::Absent) {
        driver.log().record(LogEvent::StoreFailure { area: "trust", error });
    }
}
