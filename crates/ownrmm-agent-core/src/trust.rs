//! What a PC trusts, on its own disk (`docs/spec/signed-intent.md`, `SI-4` to `SI-14` and section 17).
//!
//! `ownrmm_proto::intent` judges what was signed. This module keeps what the PC has accepted: the record of `SI-9`, how
//! it changes, and what a PC does with a record that it cannot read. It never takes the server's word for anything, and
//! every doubt ends in "in the mode, and runs nothing".
//!
//! It is also the only place that gives a [`Leave`] to create a script's process (`SI-70`): for a script that an operator
//! signed and that is in the ledger, or on a PC that is not in the mode.

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::ledger::MARK_AHEAD_MS;
use ownrmm_proto::intent::trust::USE_SCRIPT;
use ownrmm_proto::intent::{
    Allowed, Asked, Clocks, KeyList, Ledger, MayStart, Over, Pc, Refusal, SIGNER_CLOCK_MS, SignedFloor, Started,
    StoredTrust, TRUST_RECORD_BYTES, TakenBack, TrustAnchor, TrustRefusal, TrustReport, TrustReportFrame, TrustState,
    Withdrawal, WithdrawnRule, check_script, check_start, check_trust_change, check_withdrawal,
};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::sign::{Envelope, PublicKey};
use ownrmm_proto::update::Phase;

use crate::clock::{RandomSource, ServerTimeEstimator};
use crate::os::{AgentDriver, LogEvent, Storage, StorageError};
use crate::store::{StoreError, open_record, seal_record, write_atomic};

/// The record's file in the state folder (`SI-56`).
pub const TRUST_RECORD_PATH: &str = "trust.cache";
/// The largest file: a record of [`TRUST_RECORD_BYTES`], which the seal writes as base64url.
const MAX_FILE_BYTES: usize = 3 * 1024 * 1024;
const KIND_TRUST: &str = "trust";
/// How often the signed floor is saved while nothing else changes (`SI-24`).
const SAVE_FLOOR_MS: u64 = 60 * 60 * 1000;
/// How soon a save that failed is tried again.
const SAVE_AGAIN_MS: u64 = 5 * 60 * 1000;
/// How often a record that could not be read is looked at again. Another program may only have held it open.
const READ_AGAIN_MS: u64 = 60 * 1000;

/// What this version enforces in the mode (`SI-38`, `SI-73`), in ascending order.
pub const ENFORCES: &[&str] = &[USE_SCRIPT];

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
}

impl TrustRecord {
    /// The record of a PC that joins (`SI-5`), over what it still knows from before, if it knows anything.
    ///
    /// `mark_wall_ms` is the wall clock when a mark has to be set. Only a PC that has neither an identity nor a record
    /// goes without one: it makes its key now, and every statement names that key.
    #[must_use]
    pub fn joining(anchor: TrustAnchor, before: Option<Self>, mark_wall_ms: Option<u64>, mono_ms: u64) -> Self {
        let mut record = before.unwrap_or(Self {
            anchor: None,
            key_list: None,
            change_serial: 0,
            floor: SignedFloor::restore(0, mono_ms),
            ledger: Ledger::default(),
        });
        record.anchor = Some(anchor);
        if let Some(wall_ms) = mark_wall_ms {
            record.ledger.join_at(wall_ms);
        }
        record
    }

    /// A new record (`SI-9`, item 5): what the old one still says was used stays, and the mark, the floor and the anchor
    /// start again. The serials of trust changes count for one root key. Under another one they start again too, or
    /// whoever had the old key could have used up all of them.
    #[must_use]
    pub fn started_anew(anchor: TrustAnchor, before: Option<Self>, wall_ms: u64, mono_ms: u64) -> Self {
        let (key_list, change_serial, ledger) = before.map_or((None, 0, Ledger::default()), |old| {
            let same_root = old.anchor.as_ref().is_some_and(|held| same_trust(held, &anchor));
            (old.key_list, if same_root { old.change_serial } else { 0 }, old.ledger)
        });
        Self {
            anchor: Some(anchor),
            key_list,
            change_serial,
            floor: SignedFloor::restore(0, mono_ms),
            ledger: ledger.into_new_record(wall_ms),
        }
    }

    /// The same record after the PC has left the mode. It forgets nothing it has learned (`SI-8`).
    #[must_use]
    pub fn left(self) -> Self {
        Self { anchor: None, ..self }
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
        Ok(Some(Self {
            anchor: stored.anchor,
            key_list: stored.key_list,
            change_serial: stored.change_serial,
            floor: SignedFloor::restore(stored.floor_ms, mono_ms),
            ledger: stored.ledger,
        }))
    }

    /// Writes the record whole, or leaves the old one (`SI-9`).
    ///
    /// # Errors
    ///
    /// A [`StoreError`]. Nobody may act on this record then.
    pub fn write(&self, storage: &dyn Storage, rng: &dyn RandomSource, mono_ms: u64) -> Result<(), StoreError> {
        let stored = StoredTrust {
            anchor: self.anchor.clone(),
            key_list: self.key_list.clone(),
            change_serial: self.change_serial,
            floor_ms: self.floor.at(mono_ms),
            ledger: self.ledger.clone(),
            protection_floor: None,
            exceptions_list: None,
            newest_exceptions: None,
            removal_in_progress: None,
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

/// Keeps the PC's trust: the one writer of the record while the service runs (`SI-57`).
#[derive(Debug)]
pub struct TrustKeeper {
    trust: Trust,
    /// The key list of the record, read once and not at each use.
    keys: Option<KeyList>,
    /// Counts what a report would say differently.
    changes: u64,
    next_save_ms: u64,
    /// Whether this process has given its word on this PC (`SI-74`), so that it has one to take back.
    said: bool,
    /// What this agent is beside an update. While that is open no rule runs and none is taken back (`SI-82`, item 4), and as
    /// long as the predecessor can come back nothing is stored that the server sends (`UP-19`).
    phase: Phase,
}

impl TrustKeeper {
    /// Reads the PC's trust when the agent starts, and finishes a leave that was cut off (`SI-9`, item 4).
    #[must_use]
    pub fn open(driver: &dyn AgentDriver, phase: Phase) -> Self {
        let mono_ms = driver.mono_clock().now_ms();
        let text = driver.trust_text();
        let trust = Trust::read(driver.storage(), &text, mono_ms);
        match &trust {
            Trust::Out(Some(_)) if matches!(text, TrustText::Line(_)) => clear_text(driver),
            Trust::Unreadable(_) => driver.log().record(LogEvent::TrustUnreadable),
            Trust::Out(_) | Trust::In(_) => {}
        }
        let wait_ms = if matches!(trust, Trust::Unreadable(_)) { READ_AGAIN_MS } else { SAVE_FLOOR_MS };
        let mut keeper =
            Self { trust, keys: None, changes: 0, next_save_ms: mono_ms.saturating_add(wait_ms), said: false, phase };
        keeper.keys = keeper.read_keys();
        keeper.say(driver);
        keeper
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

    /// Grows whenever [`Self::report`] may say something else than before.
    #[must_use]
    pub const fn changes(&self) -> u64 {
        self.changes
    }

    /// What the PC says about itself (`PR-202`).
    #[must_use]
    pub fn report(&self) -> TrustReportFrame {
        let change_serial = self.trust.record().map_or(0, TrustRecord::change_serial);
        let (state, anchor, change_serial) = match &self.trust {
            Trust::Out(_) => (TrustState::None, None, Some(change_serial)),
            Trust::Unreadable(_) => (TrustState::Unreadable, None, None),
            Trust::In(record) => (TrustState::Anchor, record.anchor(), Some(change_serial)),
        };
        let record_mark = self.trust.record().map_or(0, TrustRecord::mark_ms).min(MAX_INT.unsigned_abs());
        let anchor = anchor.map(|anchor| TrustReport {
            tenant_id: anchor.tenant_id().clone(),
            root: FixedBytes(anchor.root().to_bytes()),
            list_serial: self.keys.as_ref().map(KeyList::serial),
            list_expires_ms: self.keys.as_ref().map(KeyList::expires_ms),
            mark_ms: record_mark,
            enforces: ENFORCES.iter().map(|name| (*name).to_owned()).collect(),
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
    fn store(&mut self, driver: &dyn AgentDriver, record: TrustRecord) -> Result<(), TrustRefusal> {
        let mono_ms = driver.mono_clock().now_ms();
        if let Err(error) = record.write(driver.storage(), driver.rng(), mono_ms) {
            log_failure(driver, error);
            return Err(TrustRefusal::NotStored);
        }
        self.next_save_ms = mono_ms.saturating_add(SAVE_FLOOR_MS);
        let in_mode = record.anchor.is_some();
        let record = Box::new(record);
        self.trust = if in_mode { Trust::In(record) } else { Trust::Out(Some(record)) };
        Ok(())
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
        self.keep(driver, next)?;
        if leaves {
            clear_text(driver);
        }
        driver.log().record(LogEvent::TrustChanged { what: if leaves { "left" } else { "root_replaced" } });
        Ok(())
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
        let record = if anew {
            TrustRecord::started_anew(anchor.clone(), before, wall_ms, mono_ms)
        } else {
            TrustRecord::joining(anchor.clone(), before, Some(wall_ms), mono_ms)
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
            self.keys = self.read_keys();
            self.changes = self.changes.saturating_add(1);
            self.say(driver);
            self.next_save_ms = mono_ms.saturating_add(READ_AGAIN_MS);
            return LocalTrustOutcome::NotStored;
        }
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
        self.next_save_ms = match record.write(driver.storage(), driver.rng(), mono_ms) {
            Ok(()) => mono_ms.saturating_add(SAVE_FLOOR_MS),
            Err(error) => {
                log_failure(driver, error);
                mono_ms.saturating_add(SAVE_AGAIN_MS)
            }
        };
    }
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
