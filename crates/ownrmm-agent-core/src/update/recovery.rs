//! The recovery service (`docs/spec/self-update.md`, `UP-10` to `UP-25`): it exchanges the agent's program, watches the
//! new one, and puts the old one back.
//!
//! `ownrmm_proto::update::recover` decides what comes next, from what is on the PC. This module carries it out, step by
//! step, and looks again whenever something is not as it expected. Everything of the operating system is behind [`Place`],
//! so a simulated PC can lose its power at every single step.

use std::fmt;

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::update::{
    Boot, Found, HEALTH_DEADLINE_MS, HEALTHY_RUN_MS, INSTALLER_WAIT_MS, Installer, Outcome, Program, RollbackReason,
    SIGN_OF_LIFE_MS, Step, SwapMoment, TransactionState, UpdateFailure, UpdateRecord, recover,
};

use super::record::{UPDATE_RECORD_PATH, read_record, write_record};
use super::transaction::{
    HealthMark, Order, PackageNote, Process, SPARE_FILE, Stage, TRANSACTION_FILE, Transaction, with_spare,
};
use crate::clock::RandomSource;
use crate::os::{Storage, StorageError};
use crate::store::{StoreError, write_atomic};

/// The agent has this long to stop before a swap (`UP-15`).
const STOP_MS: u64 = 60_000;
/// The candidate has this long to stop before a rollback (`UP-20`).
const STOP_CANDIDATE_MS: u64 = 30_000;
/// A rename that Windows refuses is tried again for this long (`UP-15`, `UP-20`).
const EXCHANGE_MS: u64 = 20_000;
/// While the candidate works on because its file is held open, it is stopped this often for a new try (`UP-20`).
const TRY_AGAIN_MS: u64 = 5 * 60_000;
/// How long such a try takes.
const SHORT_EXCHANGE_MS: u64 = 5_000;
/// The pause between two tries of what has no end, and between two looks at a quarantine (`UP-20`, `UP-23`, `UP-24`).
const PAUSE_MS: u64 = 10_000;
/// An update does not end before the agent's service was seen to run for this long (`UP-15`).
const SEEN_RUNNING_MS: u64 = 2_000;
/// Or before it was tried to start it for this long.
const START_MS: u64 = 2 * 60_000;
/// Something that cannot be read or asked at this moment is asked again for this long.
const PATIENCE_MS: u64 = 20_000;
/// How often the candidate is looked at.
const LOOK_MS: u64 = 250;
/// How long an installation that has just begun may take until it shows whether it is one of ours (`UP-25`).
const GRACE_MS: u64 = 30_000;
/// From this start in 10 minutes on, the service leaves the work to the agent (`UP-11`).
pub const MANY_STARTS: u32 = 5;
/// For this long: more than the 10 minutes after which the agent takes over.
pub const REST_MS: u64 = 11 * 60_000;

/// One of the programs of an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    /// The one in the program's place, which the agent's service starts.
    Installed,
    /// The candidate in the update folder.
    Candidate,
    /// The predecessor's second copy, which is moved back.
    Second,
    /// The copy that the recovery service runs from.
    Own,
}

/// A program, by its SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hashed {
    /// It is this one.
    Is(Sha256Hex),
    /// There is nothing.
    Nothing,
    /// It cannot be read at this moment.
    Unreadable,
}

/// What the agent's service does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doing {
    /// It does not run.
    Stopped,
    /// It starts.
    Starting,
    /// It runs.
    Running,
    /// It was told to stop and has not.
    Stopping,
}

/// The agent's service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentService {
    /// There is none any more: the agent was removed.
    Gone,
    /// Windows did not say.
    Unknown,
    /// It is there.
    There {
        /// What it does.
        doing: Doing,
        /// Its process, if it has one.
        process: Option<Process>,
        /// Windows starts it neither at the next boot nor when asked.
        disabled: bool,
    },
}

/// The recovery service, as Windows has it registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registration {
    /// There is none.
    Nothing,
    /// It is there, and this is its order. `None` if its command line is not one of ours, or cannot be read.
    There(Option<Order>),
}

/// What an administrator reads in the event log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// No program that can be trusted is in place (`UP-23`).
    Quarantined,
}

/// The PC, as an update sees it. Nothing here waits longer than the operating system's own call.
pub trait Place: fmt::Debug {
    /// The agent's state folder.
    fn state(&self) -> &dyn Storage;
    /// The update folder.
    fn updates(&self) -> &dyn Storage;
    /// Names temporary files.
    fn rng(&self) -> &dyn RandomSource;
    /// Time that nobody can set and that stands still while the PC sleeps.
    fn awake_ms(&self) -> u64;
    /// Waits for this long.
    fn pause(&mut self, ms: u64);
    /// Windows is shutting down.
    fn is_shutting_down(&self) -> bool;

    /// Reads one of the programs.
    fn hash(&self, file: File) -> Hashed;
    /// Moves the candidate or the second copy onto the program's place, once, and puts that on the disk.
    ///
    /// # Errors
    ///
    /// The [`StorageError`]. The old file is in place then.
    fn exchange(&mut self, from: File) -> Result<(), StorageError>;
    /// Makes a copy of the predecessor anew from the other one.
    ///
    /// # Errors
    ///
    /// The [`StorageError`].
    fn copy(&mut self, from: File, to: File) -> Result<(), StorageError>;
    /// Deletes one of the programs, because it is worth nothing and the disk is full.
    fn discard(&mut self, file: File);
    /// Takes the right to read the program in place from everybody but `SYSTEM` and Administrators, and sees that nobody has it
    /// open who does not let others read and delete it (`UP-15`).
    ///
    /// # Errors
    ///
    /// The [`StorageError`]. Somebody may still have it open.
    fn close_program(&mut self) -> Result<(), StorageError>;
    /// Gives the program in place the access list that lets users read it. Answers whether that worked.
    fn protect(&mut self) -> bool;
    /// Drops what Windows does with the program's folder at its next restart (`PK-18`). Answers whether nothing is left.
    fn drop_scheduled(&mut self) -> bool;

    /// The agent's service.
    fn agent(&self) -> AgentService;
    /// Tells it to stop.
    fn stop_agent(&mut self);
    /// Asks Windows to start it. Answers whether Windows did, or it runs already. No restart rule applies to a refusal.
    fn start_agent(&mut self) -> bool;
    /// Lets Windows start it, or not. Answers whether that worked.
    fn enable_agent(&mut self, enabled: bool) -> bool;
    /// Has it look at the update again.
    fn wake_agent(&mut self);
    /// Whether this process still runs.
    fn runs(&self, process: Process) -> bool;
    /// Ends this process.
    fn end_process(&mut self, process: Process);

    /// Windows Installer is at work.
    fn installer_at_work(&self) -> bool;
    /// The boot mark of this transaction is there: the PC has not restarted since (`UP-16`).
    fn has_boot_mark(&self, id: &Id) -> bool;
    /// The recovery service gives a sign of life, or whoever has just registered it, in memory that a restart empties.
    fn give_sign_of_life(&mut self);
    /// The last one, in awake time. One that is later than now is none.
    fn last_sign_of_life(&self) -> Option<u64>;
    /// Counts a start of the recovery service in the same memory. Answers how many there were in the last 10 minutes.
    fn count_start(&mut self) -> u32;

    /// Makes the boot mark of this transaction. Only the agent that prepares an update does. Answers whether that worked.
    fn make_boot_mark(&mut self, id: &Id) -> bool;
    /// What is registered as the recovery service.
    fn registration(&self) -> Registration;
    /// Registers the recovery service with this command line, enabled, and starts it.
    ///
    /// # Errors
    ///
    /// [`UpdateFailure::NotAllowed`] if Windows does not allow its program to start, or [`UpdateFailure::NotPrepared`].
    fn register(&mut self, order: &Order) -> Result<(), UpdateFailure>;
    /// Starts the recovery service if it is registered, enabled and does not run (`UP-24`).
    fn start_recovery(&mut self);
    /// Disables the recovery service and ends its process. Answers whether it does not run any more.
    fn end_recovery(&mut self) -> bool;
    /// Deletes the registration of the recovery service with every boot mark, and puts that on the disk. Answers whether there
    /// is none any more.
    fn deregister(&mut self) -> bool;
    /// Tells an administrator.
    fn notice(&mut self, notice: Notice);
}

/// How the recovery service ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The update is over, or there is no agent any more.
    Over,
    /// Windows shuts down. The next start decides.
    ShutDown,
}

/// Windows shuts down. Nothing more is moved.
struct ShutDown;

/// What a step leads to.
enum Next {
    /// Looks at everything again (`UP-25`).
    Look,
    /// The service has nothing more to do.
    Over,
}

type Done = Result<Next, ShutDown>;

/// What became of the agent's service when it was to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// It has run for 2 seconds.
    Runs,
    /// Windows started it, and it ended again each time for 2 minutes. The restart rules go on.
    KeepsEnding,
    /// Windows does not start it, or it is gone. No restart rule applies.
    Refused,
    /// An administrator has disabled it.
    Disabled,
    /// A package of ours is at work, and starts the agent itself.
    GivesWay,
}

/// What became of an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Moved {
    Yes,
    No,
    /// Scheduled work could not be dropped before a candidate swap (`UP-15`).
    NotPrepared,
    /// A package of ours is at work. Nothing was moved.
    GivesWay,
}

/// What the recovery service can ask of the operating system before [`Place`] is open (`UP-11`, `UP-16`).
pub trait EarlyPlace {
    /// Time that nobody can set and that stands still while the PC sleeps.
    fn awake_ms(&self) -> u64;
    /// Waits for this long, waking early if the system is shutting down.
    fn pause(&mut self, ms: u64);
    /// Windows is shutting down.
    fn is_shutting_down(&self) -> bool;
    /// Counts this start of the recovery service in volatile memory (`UP-11`, `UP-16`).
    ///
    /// Returns the number of starts in the last 10 minutes, or `None` if the start counter could not be
    /// persisted (which fails safe to resting rather than spinning in a tight restart loop).
    fn count_start(&mut self) -> Option<u32>;
    /// Starts the agent's service if the program in place matches either the predecessor or the candidate.
    fn start_matching_agent(&mut self);
}

/// Outcome of a recovery service start when opening [`Place`] can fail (`UP-11`, `UP-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRun<E> {
    /// [`Place`] opened and recovery ran to [`End`].
    Ran(End),
    /// Opening [`Place`] failed; if `rested` is `true`, the service rested for [`REST_MS`] (or until shutdown)
    /// without giving a sign of life so the agent can take over (`UP-11`, `UP-24`).
    OpenFailed {
        /// The error returned by `open`.
        error: E,
        /// Whether this start entered the [`REST_MS`] crash-loop rest before exiting.
        rested: bool,
        /// Whether OS shutdown was requested.
        shut_down: bool,
    },
}

/// Runs an update to its end, from wherever it is.
pub fn run(place: &mut dyn Place, order: &Order) -> End {
    let starts = place.count_start();
    run_counted(place, order, starts)
}

/// Runs an update to its end using a service-start count already recorded before [`Place`] opened,
/// so normal starts are never double-counted (`UP-11`, `UP-16`).
pub fn run_counted(place: &mut dyn Place, order: &Order, starts: u32) -> End {
    match Recovery::new(place, order).run(starts) {
        Ok(()) => End::Over,
        Err(ShutDown) => End::ShutDown,
    }
}

/// Rests for [`REST_MS`] without giving any sign of life, checking shutdown promptly (`UP-11`, `UP-24`).
///
/// Returns `true` if interrupted by OS shutdown.
pub fn rest_early(early: &mut dyn EarlyPlace) -> bool {
    let until = early.awake_ms().saturating_add(REST_MS);
    loop {
        if early.is_shutting_down() {
            return true;
        }
        let now_ms = early.awake_ms();
        if now_ms >= until {
            return false;
        }
        early.pause((until - now_ms).min(LOOK_MS));
    }
}

/// Counts a service start before opening [`Place`], runs recovery with that start count if `open` succeeds
/// (never double-counting), and on `open` failure starts a matching agent and rests for [`REST_MS`] without
/// giving a sign of life once `starts >= MANY_STARTS` (or when counting fails) (`UP-11`, `UP-16`).
pub fn run_service_start<P, E>(
    early: &mut dyn EarlyPlace,
    order: &Order,
    open: impl FnOnce() -> Result<P, E>,
) -> ServiceRun<E>
where
    P: Place,
{
    let count_result = early.count_start();
    let must_rest = match count_result {
        Some(starts) => starts >= MANY_STARTS,
        None => true,
    };
    let starts = count_result.unwrap_or(MANY_STARTS);
    match open() {
        Ok(mut place) => ServiceRun::Ran(run_counted(&mut place, order, starts)),
        Err(error) => {
            early.start_matching_agent();
            if !must_rest {
                return ServiceRun::OpenFailed { error, rested: false, shut_down: early.is_shutting_down() };
            }
            let shut_down = rest_early(early);
            ServiceRun::OpenFailed { error, rested: true, shut_down }
        }
    }
}

pub(super) fn program(place: &dyn Place, order: &Order) -> Option<Program> {
    match place.hash(File::Installed) {
        Hashed::Is(hash) if hash == order.predecessor => Some(Program::Predecessor),
        Hashed::Is(hash) if hash == order.candidate => Some(Program::Candidate),
        Hashed::Is(_) => Some(Program::Other),
        Hashed::Nothing => Some(Program::Nothing),
        Hashed::Unreadable => None,
    }
}

/// The transaction record, if it is the one of this order.
pub(super) fn transaction(place: &dyn Place, order: &Order) -> Result<Option<Transaction>, StoreError> {
    Ok(Transaction::read(place.updates())?.filter(|record| record.order() == *order))
}

/// Removes a transaction record that says nothing. Without the registration nobody could tell that its update is over, and the
/// agent would take it for an open one (`UP-24`).
pub(super) fn drop_unreadable(place: &dyn Place) {
    if !matches!(Transaction::read(place.updates()), Ok(_) | Err(StoreError::Storage(_))) {
        let _ = place.updates().remove_file(TRANSACTION_FILE);
    }
}

/// Whether the package has put its program in place, and said so for this transaction (`PK-26`).
fn package_took_over(place: &dyn Place, order: &Order) -> bool {
    let Some(note) = PackageNote::read(place.updates()) else { return false };
    matches!(place.hash(File::Installed), Hashed::Is(program) if note.stands(&order.transaction, program))
}

/// How far the candidate has come, by its own word. A mark of another process counts for nothing.
pub(super) fn health(place: &dyn Place, order: &Order, process: Process) -> Option<HealthMark> {
    HealthMark::read(place.updates()).filter(|mark| mark.id == order.transaction && mark.process == process)
}

pub(super) fn in_time(mark: Option<&HealthMark>, began_ms: u64) -> bool {
    mark.is_some_and(|mark| {
        mark.stage == Stage::Acknowledged && mark.at_ms < began_ms.saturating_add(HEALTH_DEADLINE_MS)
    })
}

pub(super) fn too_late(mark: Option<&HealthMark>) -> Outcome {
    Outcome::RolledBack(mark.map_or(Stage::Started, |mark| mark.stage).too_late())
}

/// The update record that an outcome goes into: the one on the disk, or the copy in the transaction record when that one
/// was damaged meanwhile (`UP-3`).
pub(super) enum Ledger {
    Record(Box<UpdateRecord>),
    /// It cannot be read at this moment.
    Later,
    /// Neither can be read. Nobody but an administrator begins a new one.
    Lost,
}

pub(super) fn ledger(place: &dyn Place, copy: Option<&UpdateRecord>) -> Ledger {
    let copied = |none| copy.map_or(none, |record| Ledger::Record(Box::new(record.clone())));
    match read_record(place.state()) {
        Ok(Some(record)) => Ledger::Record(Box::new(record)),
        // While an update is open there was one. Without it a retired key would be good again.
        Ok(None) => copied(Ledger::Lost),
        Err(StoreError::Storage(StorageError::TooLarge)) => copied(Ledger::Lost),
        Err(StoreError::Storage(_)) => Ledger::Later,
        Err(_) => copied(Ledger::Lost),
    }
}

pub(super) fn save(place: &dyn Place, record: &UpdateRecord) -> bool {
    with_spare(place.updates(), || write_record(place.state(), place.rng(), record)).is_ok()
}

/// Leaves a record that cannot be read where there is none, so that the agent refuses every update and does not begin afresh as
/// if it had retired and barred nothing. Answers whether an unreadable record is durably on disk.
pub(super) fn say_lost(place: &dyn Place) -> bool {
    match read_record(place.state()) {
        Ok(None) => {
            with_spare(place.updates(), || write_atomic(place.state(), UPDATE_RECORD_PATH, b"lost", place.rng()))
                .is_ok()
        }
        Err(StoreError::Storage(StorageError::TooLarge)) => true,
        Err(StoreError::Storage(_)) | Ok(Some(_)) => false,
        Err(_) => true,
    }
}

/// Sees to it that the copy `to` of the predecessor is good, from the other one if need be, and makes room for it.
pub(super) fn copy_is_ready(place: &mut dyn Place, order: &Order, from: File, to: File) -> bool {
    let good = Hashed::Is(order.predecessor);
    match place.hash(to) {
        hash if hash == good => return true,
        Hashed::Unreadable => return false,
        _ if place.hash(from) != good => return false,
        _ => {}
    }
    // What makes room, from the least to the most. A program in place that matches nothing is worth nothing.
    for room in 0..4 {
        match room {
            0 => {}
            1 => drop(place.updates().remove_file(SPARE_FILE)),
            2 => place.discard(File::Candidate),
            _ if program(place, order) == Some(Program::Other) => place.discard(File::Installed),
            _ => break,
        }
        if place.copy(from, to) != Err(StorageError::NoSpace) {
            break;
        }
    }
    place.hash(to) == good
}

struct Recovery<'a> {
    place: &'a mut dyn Place,
    order: &'a Order,
    /// What the transaction record says, or has to say as soon as the disk takes it. `None` if it was damaged.
    record: Option<Transaction>,
    /// The record on the disk is older than [`Self::record`].
    unwritten: bool,
    /// The bar is not on the disk yet (`UP-20`, item 1).
    bar_due: bool,
    /// Tries to go back that Windows has refused.
    refused: bool,
    quarantined: bool,
    /// The agent was stopped since a program was last put in place, so whatever runs is that program (`UP-15`).
    stopped: bool,
    /// How long this update has waited for Windows Installer.
    waited_ms: u64,
    signed_ms: Option<u64>,
    wrote_ms: u64,
}

impl<'a> Recovery<'a> {
    fn new(place: &'a mut dyn Place, order: &'a Order) -> Self {
        Self {
            place,
            order,
            record: None,
            unwritten: false,
            bar_due: false,
            refused: false,
            quarantined: false,
            stopped: false,
            waited_ms: 0,
            signed_ms: None,
            wrote_ms: 0,
        }
    }

    fn run(&mut self, starts: u32) -> Result<(), ShutDown> {
        self.signed_ms = Some(self.place.awake_ms());
        self.record = self.patiently(|recovery| match transaction(recovery.place, recovery.order) {
            Ok(record) => Some(record),
            Err(StoreError::Storage(_)) => None,
            Err(_) => Some(None),
        })?;
        self.waited_ms = self.record.as_ref().map_or(0, |record| record.waited_ms);
        if starts >= MANY_STARTS {
            self.rest()?;
        }
        loop {
            let found = self.look()?;
            let next = match recover(&found) {
                Step::Leave => self.leave()?,
                Step::WaitForInstaller => self.wait_for_installer()?,
                Step::Swap => self.swap()?,
                Step::Watch => self.watch()?,
                Step::End(outcome) => self.end(outcome)?,
                Step::PutBack(outcome) => self.put_back(outcome)?,
                Step::Quarantine => {
                    // Which outcome it would have been, for the day on which a good copy turns up.
                    let Step::PutBack(outcome) = recover(&Found { has_a_copy: true, ..found }) else { continue };
                    self.quarantine(outcome)?
                }
            };
            if matches!(next, Next::Over) {
                return Ok(());
            }
        }
    }

    /// The service crashes again and again. It leaves the PC with an agent and gives no sign of life, so that the agent can take
    /// over.
    fn rest(&mut self) -> Result<(), ShutDown> {
        self.signed_ms = Some(u64::MAX);
        let until = self.place.awake_ms().saturating_add(REST_MS);
        let mut runs = false;
        while !runs && self.place.awake_ms() < until {
            // It may still be stopping, and then one request does nothing.
            runs = matches!(program(self.place, self.order), Some(Program::Predecessor | Program::Candidate))
                && self.see_it_run()? == Seen::Runs;
            self.nap(if runs { 0 } else { PAUSE_MS })?;
        }
        self.nap(until.saturating_sub(self.place.awake_ms()))?;
        self.signed_ms = Some(self.place.awake_ms());
        Ok(())
    }

    // ---- Waiting ----

    /// Waits, gives the sign of life meanwhile, and writes what the disk has refused before.
    fn nap(&mut self, ms: u64) -> Result<(), ShutDown> {
        let until = self.place.awake_ms().saturating_add(ms);
        loop {
            if self.place.is_shutting_down() {
                return Err(ShutDown);
            }
            let now_ms = self.place.awake_ms();
            if self.signed_ms.is_none_or(|signed| now_ms.saturating_sub(signed) >= SIGN_OF_LIFE_MS) {
                self.signed_ms = Some(now_ms);
                self.place.give_sign_of_life();
            }
            if (self.unwritten || self.bar_due) && now_ms.saturating_sub(self.wrote_ms) >= PAUSE_MS {
                self.write_what_is_due();
            }
            if now_ms >= until {
                return Ok(());
            }
            self.place.pause((until - now_ms).min(LOOK_MS));
        }
    }

    /// Asks something again that has no answer at this moment. After 20 seconds it takes the answer `T` has for none.
    fn patiently<T: Default>(&mut self, ask: impl Fn(&Self) -> Option<T>) -> Result<T, ShutDown> {
        let until = self.place.awake_ms().saturating_add(PATIENCE_MS);
        self.nap(0)?;
        loop {
            if let Some(answer) = ask(self) {
                return Ok(answer);
            }
            if self.place.awake_ms() >= until {
                return Ok(T::default());
            }
            self.nap(LOOK_MS)?;
        }
    }

    // ---- Records ----

    fn write_what_is_due(&mut self) {
        self.wrote_ms = self.place.awake_ms();
        if self.bar_due {
            let copy = self.record.as_ref().map(|record| &record.record);
            self.bar_due = match ledger(self.place, copy) {
                Ledger::Record(mut record) => {
                    record.bar(self.order.version);
                    !save(self.place, &record)
                }
                Ledger::Later => true,
                Ledger::Lost => false,
            };
        }
        if let Some(record) = self.record.as_ref().filter(|_| self.unwritten) {
            self.unwritten = record.write(self.place.updates(), self.place.rng()).is_err();
        }
    }

    /// Writes a state before what it announces begins. If that fails, the state is the old one, and nothing may begin.
    fn enter(&mut self, state: TransactionState, change: impl FnOnce(&mut Transaction)) -> bool {
        let Some(mut record) = self.record.clone() else { return false };
        record.state = state;
        change(&mut record);
        if record.write(self.place.updates(), self.place.rng()).is_err() {
            return false;
        }
        (self.record, self.unwritten) = (Some(record), false);
        true
    }

    /// Goes by a state although the disk may not take it yet.
    fn go_by(&mut self, state: TransactionState, change: impl FnOnce(&mut Transaction)) {
        if let Some(record) = &mut self.record {
            record.state = state;
            change(record);
            self.unwritten = true;
        }
        self.write_what_is_due();
    }

    /// Changes something beside the state, in the same way.
    fn note(&mut self, change: impl FnOnce(&mut Transaction)) {
        if let Some(state) = self.record.as_ref().map(|record| record.state) {
            self.go_by(state, change);
        }
    }

    // ---- Looking ----

    fn look(&mut self) -> Result<Found, ShutDown> {
        let service = self.patiently(|recovery| match recovery.place.agent() {
            AgentService::Unknown => None,
            service => Some(Some(service)),
        })?;
        let program = self.program_in_place()?;
        let place = &*self.place;
        let is_over = matches!(read_record(place.state()), Ok(Some(record)) if record.last_transaction() == Some(&self.order.transaction));
        let same_boot = place.has_boot_mark(&self.order.transaction)
            && self.record.as_ref().is_none_or(|record| place.awake_ms() >= record.prepared_ms);
        // One that cannot be read at this moment may be good. Nothing is decided without it (`UP-23`).
        let may_be_good = |file| {
            let hash = place.hash(file);
            hash == Hashed::Unreadable || hash == Hashed::Is(self.order.predecessor)
        };
        let has_a_copy = may_be_good(File::Second) || may_be_good(File::Own);
        // In quarantine there is nothing to do but wait for a good program, and an installation may bring it.
        let is_quarantined = matches!(&self.record, Some(record) if record.state == TransactionState::Quarantined)
            || !has_a_copy && matches!(program, Program::Other | Program::Nothing);
        let waited_ms = if is_quarantined { 0 } else { self.waited_ms };
        // A removal can still be taken back while it goes on.
        let is_being_removed =
            service == Some(AgentService::Gone) && place.installer_at_work() && waited_ms < INSTALLER_WAIT_MS;
        let installer = if place.installer_at_work() {
            let touched_the_agent = is_being_removed || is_quarantined || self.has_note() || self.is_touched(program);
            Installer::AtWork { touched_the_agent, waited_ms }
        } else {
            Installer::Idle
        };
        Ok(Found {
            is_over,
            agent_is_installed: service != Some(AgentService::Gone) || is_being_removed,
            state: self.record.as_ref().map(|record| record.state),
            recorded: self.record.as_ref().and_then(|record| record.outcome),
            boot: if same_boot { Boot::Same } else { Boot::Another },
            program,
            installer,
            package_took_over: package_took_over(place, self.order),
            has_a_copy,
        })
    }

    /// The program in place. One that cannot be read is none of the four: nothing is stopped and nothing moved for it.
    fn program_in_place(&mut self) -> Result<Program, ShutDown> {
        let begun_ms = self.place.awake_ms();
        loop {
            self.nap(0)?;
            if let Some(program) = program(self.place, self.order) {
                return Ok(program);
            }
            let is_long = self.place.awake_ms().saturating_sub(begun_ms) >= PATIENCE_MS;
            if is_long && self.is_untouched() {
                // Nothing was moved yet, so it is what it was. The swap does not begin, because somebody has it open, and the
                // agent does not hold its work for them.
                return Ok(Program::Predecessor);
            }
            if is_long && matches!(self.place.agent(), AgentService::There { doing: Doing::Stopped, .. }) {
                self.place.start_agent();
            }
            self.nap(1_000)?;
        }
    }

    /// Whether this update has not touched the agent yet.
    fn is_untouched(&self) -> bool {
        self.record.as_ref().is_some_and(|record| record.state == TransactionState::Prepared)
    }

    /// Whether the agent's program or its process is not as this service left it.
    fn is_touched(&self, program: Program) -> bool {
        let runs = |process: Option<Process>| process.is_some_and(|process| self.place.runs(process));
        let Some(record) = &self.record else { return matches!(program, Program::Other | Program::Nothing) };
        match record.state {
            TransactionState::Prepared => program != Program::Predecessor || !runs(Some(record.writer)),
            TransactionState::Probation | TransactionState::Committed => {
                program != Program::Candidate || !runs(record.started.map(|(process, _)| process))
            }
            _ => matches!(program, Program::Other | Program::Nothing),
        }
    }

    /// A package of ours says that it is at work (`PK-26`). It may carry the very program that was there before.
    fn has_note(&self) -> bool {
        PackageNote::read(self.place.updates()).is_some_and(|note| note.id == self.order.transaction)
    }

    /// Before the agent is started or its program is moved: an installation that has just begun gets a moment to show whether
    /// it is one of ours. Answers whether it is (`UP-25`).
    fn gives_way(&mut self) -> Result<bool, ShutDown> {
        let until = self.place.awake_ms().saturating_add(GRACE_MS);
        while self.place.installer_at_work() && self.waited_ms < INSTALLER_WAIT_MS {
            let is_other = matches!(program(self.place, self.order), Some(Program::Other | Program::Nothing));
            if is_other || self.has_note() {
                return Ok(true);
            }
            if self.place.awake_ms() >= until {
                return Ok(false);
            }
            self.nap(LOOK_MS)?;
        }
        Ok(false)
    }

    fn wait_for_installer(&mut self) -> Done {
        self.nap(1_000)?;
        self.waited_ms = self.waited_ms.saturating_add(1_000);
        if let Some(record) = &mut self.record {
            record.waited_ms = self.waited_ms;
            // Written with the next state, or now and then: a crash may cost a little of it.
            self.unwritten = true;
        }
        Ok(Next::Look)
    }

    // ---- The agent's service ----

    /// Stops the agent's service and waits for the end of its process. Answers whether it stopped by itself.
    fn stop(&mut self, limit_ms: u64) -> Result<bool, ShutDown> {
        let by_itself = self.stop_and_wait(limit_ms)?;
        self.stopped = true;
        Ok(by_itself)
    }

    fn stop_and_wait(&mut self, limit_ms: u64) -> Result<bool, ShutDown> {
        let until = self.place.awake_ms().saturating_add(limit_ms);
        let mut last: Option<Process> = None;
        let mut asked_ms = None;
        loop {
            self.nap(0)?;
            let now_ms = self.place.awake_ms();
            let mut is_stopped = false;
            match self.place.agent() {
                AgentService::Gone => is_stopped = true,
                AgentService::Unknown => {}
                AgentService::There { doing, process, .. } => {
                    last = process.or(last);
                    is_stopped = doing == Doing::Stopped;
                    if doing != Doing::Stopped && asked_ms.is_none_or(|asked| now_ms.saturating_sub(asked) >= 1_000) {
                        asked_ms = Some(now_ms);
                        self.place.stop_agent();
                    }
                }
            }
            if is_stopped && last.is_none_or(|process| !self.place.runs(process)) {
                return Ok(true);
            }
            if now_ms >= until {
                break;
            }
            self.nap(LOOK_MS)?;
        }
        if let Some(process) = last {
            self.place.end_process(process);
            let until = self.place.awake_ms().saturating_add(PAUSE_MS);
            while self.place.runs(process) && self.place.awake_ms() < until {
                self.nap(LOOK_MS)?;
            }
        }
        Ok(false)
    }

    /// Whether this service has disabled the agent's, or nobody knows who did (`UP-23`).
    fn may_enable(&self) -> bool {
        self.record.as_ref().is_none_or(|record| record.disabled)
    }

    /// Sees to it that the agent's service runs for 2 seconds (`UP-15`).
    fn see_it_run(&mut self) -> Result<Seen, ShutDown> {
        let begun_ms = self.place.awake_ms();
        let mut running: Option<(Process, u64)> = None;
        let (mut started_ms, mut stopping_ms, mut asked_ms) = (None, None, None);
        loop {
            self.nap(0)?;
            let now_ms = self.place.awake_ms();
            let since = |then: u64| now_ms.saturating_sub(then);
            if let AgentService::There { doing, process, disabled } = self.place.agent() {
                if disabled && !self.may_enable() {
                    return Ok(Seen::Disabled);
                }
                if disabled
                    && self.place.enable_agent(true)
                    && self.record.as_ref().is_some_and(|record| record.disabled)
                {
                    self.note(|record| record.disabled = false);
                }
                if doing != Doing::Stopping {
                    stopping_ms = None;
                }
                match (doing, process) {
                    (Doing::Running, Some(process)) => {
                        started_ms.get_or_insert(now_ms);
                        match running {
                            Some((same, then)) if same == process => {
                                if since(then) >= SEEN_RUNNING_MS {
                                    return Ok(Seen::Runs);
                                }
                            }
                            _ => running = Some((process, now_ms)),
                        }
                    }
                    (Doing::Starting, _) => {
                        started_ms.get_or_insert(now_ms);
                    }
                    (Doing::Stopping, process) => {
                        running = None;
                        if since(*stopping_ms.get_or_insert(now_ms)) >= STOP_MS {
                            stopping_ms = None;
                            if let Some(process) = process {
                                self.place.end_process(process);
                            }
                        }
                    }
                    _ => {
                        running = None;
                        if self.place.installer_at_work() {
                            // It may have stopped the agent, so nothing is counted against the program.
                            started_ms = None;
                            if self.gives_way()? {
                                return Ok(Seen::GivesWay);
                            }
                        }
                        if asked_ms.is_none_or(|asked| since(asked) >= 1_000) {
                            asked_ms = Some(now_ms);
                            if self.place.start_agent() {
                                started_ms.get_or_insert(now_ms);
                            }
                        }
                    }
                }
            } else if self.place.agent() == AgentService::Gone {
                return Ok(Seen::Refused);
            }
            match started_ms {
                Some(started) if since(started) >= START_MS => return Ok(Seen::KeepsEnding),
                // Nothing but this service brings it back.
                None if since(begun_ms) >= PATIENCE_MS && stopping_ms.is_none() => return Ok(Seen::Refused),
                _ => {}
            }
            self.nap(LOOK_MS)?;
        }
    }

    // ---- The swap ----

    /// Moves a program onto the program's place, and tries again for as long as it is told.
    fn exchange(&mut self, from: File, limit_ms: u64) -> Result<Moved, ShutDown> {
        let until = self.place.awake_ms().saturating_add(limit_ms);
        loop {
            if self.gives_way()? {
                return Ok(Moved::GivesWay);
            }
            // Windows can have started the agent by itself after an earlier crash, and no program is replaced while it runs.
            if !matches!(self.place.agent(), AgentService::There { doing: Doing::Stopped, .. } | AgentService::Gone) {
                self.stop(PAUSE_MS)?;
            }
            // Before swapping the candidate in, pending scheduled work must be dropped (`UP-15`).
            // On rollback (`File::Second`), proceed promptly and enforce final cleanup in `end`.
            if !self.place.drop_scheduled() && from == File::Candidate {
                if self.place.awake_ms() >= until {
                    return Ok(Moved::NotPrepared);
                }
                self.nap(1_000)?;
                continue;
            }
            match self.place.exchange(from) {
                Ok(()) => {
                    self.stopped = false;
                    return Ok(Moved::Yes);
                }
                Err(StorageError::NotFound) => return Ok(Moved::No),
                Err(_) if self.place.awake_ms() >= until => return Ok(Moved::No),
                Err(_) => self.nap(1_000)?,
            }
        }
    }

    fn swap(&mut self) -> Done {
        let Some(record) = self.record.clone() else { return Ok(Next::Look) };
        let is = |file, hash| self.place.hash(file) == Hashed::Is(hash);
        let moment = SwapMoment {
            programs_match: is(File::Own, self.order.predecessor)
                && is(File::Second, self.order.predecessor)
                && is(File::Candidate, self.order.candidate),
            prepared_for_ms: self.place.awake_ms().saturating_sub(record.prepared_ms),
            writer_runs: self.place.runs(record.writer),
            installer_at_work: self.place.installer_at_work(),
        };
        if let Err(why) = moment.allows() {
            return self.end(Outcome::Failed(why));
        }
        if matches!(self.place.agent(), AgentService::There { disabled: true, .. }) {
            return self.end(Outcome::Failed(UpdateFailure::Interrupted));
        }
        if !self.place.drop_scheduled() {
            return self.end(Outcome::Failed(UpdateFailure::NotPrepared));
        }
        let until = self.place.awake_ms().saturating_add(EXCHANGE_MS);
        while self.place.close_program().is_err() {
            if self.place.awake_ms() >= until {
                return self.end(Outcome::Failed(UpdateFailure::SwapDenied));
            }
            self.nap(1_000)?;
        }
        if !self.enter(TransactionState::Swapping, |_| {}) {
            return self.end(Outcome::Failed(UpdateFailure::DiskFull));
        }
        if !self.stop(STOP_MS)? {
            return self.end(Outcome::Failed(UpdateFailure::StopTimeout));
        }
        // It lay there while the agent stopped (`UP-8`, `TM-40`).
        if self.place.hash(File::Candidate) != Hashed::Is(self.order.candidate) {
            return self.end(Outcome::Failed(UpdateFailure::NotPrepared));
        }
        let moved = self.exchange(File::Candidate, EXCHANGE_MS)?;
        if moved == Moved::GivesWay {
            return Ok(Next::Look);
        }
        match self.program_in_place()? {
            Program::Candidate => {}
            Program::Predecessor if moved == Moved::NotPrepared => {
                return self.end(Outcome::Failed(UpdateFailure::NotPrepared));
            }
            Program::Predecessor if moved == Moved::No => return self.end(Outcome::Failed(UpdateFailure::SwapDenied)),
            _ => return self.put_back(Outcome::Failed(UpdateFailure::Interrupted)),
        }
        // Windows can have started the agent by itself again, after a crash. Nobody can say which program that process has.
        let has_run = matches!(self.place.agent(), AgentService::There { process: Some(_), .. });
        if has_run {
            self.stop(PAUSE_MS)?;
        }
        self.stopped = true;
        let now_ms = self.place.awake_ms();
        if !self.enter(TransactionState::Probation, |record| record.began_ms = Some(now_ms)) {
            return self.put_back(if has_run {
                Outcome::RolledBack(RollbackReason::Restarted)
            } else {
                Outcome::Failed(UpdateFailure::DiskFull)
            });
        }
        self.start_candidate()
    }

    fn start_candidate(&mut self) -> Done {
        let until = self.place.awake_ms().saturating_add(PAUSE_MS);
        let mut started = false;
        loop {
            started = started || self.place.start_agent();
            if let AgentService::There { process: Some(process), .. } = self.place.agent() {
                let seen_ms = self.place.awake_ms();
                self.go_by(TransactionState::Probation, |record| record.started = Some((process, seen_ms)));
                return self.watch();
            }
            if self.place.awake_ms() >= until {
                let why = if started { RollbackReason::Exited } else { RollbackReason::NotStarted };
                return self.put_back(Outcome::RolledBack(why));
            }
            self.nap(LOOK_MS)?;
        }
    }

    // ---- The probation ----

    fn watch(&mut self) -> Done {
        let exited = Outcome::RolledBack(RollbackReason::Exited);
        let timing = self.record.as_ref().and_then(|record| Some((record.began_ms?, record.started?)));
        let Some((began_ms, (process, seen_ms))) = timing else { return self.put_back(exited) };
        let deadline_ms = began_ms.saturating_add(HEALTH_DEADLINE_MS);
        loop {
            self.nap(0)?;
            let agent = self.place.agent();
            let is_there = match agent {
                AgentService::There { process: now, .. } => now == Some(process),
                AgentService::Gone => return Ok(Next::Look),
                AgentService::Unknown => true,
            };
            if !is_there || !self.place.runs(process) {
                // Windows ends it too when it shuts down, and so does an installation.
                self.nap(2_000)?;
                if self.place.installer_at_work() && self.waited_ms < INSTALLER_WAIT_MS {
                    return Ok(Next::Look);
                }
                return self.put_back(exited);
            }
            let is_running = matches!(
                agent,
                AgentService::There { doing: Doing::Running, process: Some(now), .. } if now == process
            );
            let mark = health(self.place, self.order, process);
            let now_ms = self.place.awake_ms();
            if in_time(mark.as_ref(), began_ms) {
                if now_ms.saturating_sub(seen_ms) >= HEALTHY_RUN_MS {
                    match program(self.place, self.order) {
                        Some(Program::Candidate) if is_running => {
                            if self.enter(TransactionState::Committed, |_| {}) {
                                return self.end(Outcome::Installed);
                            }
                        }
                        Some(Program::Candidate) | None => {}
                        Some(_) => return Ok(Next::Look),
                    }
                    if now_ms >= deadline_ms {
                        return self.put_back(Outcome::RolledBack(RollbackReason::TimeoutAck));
                    }
                }
            } else if now_ms >= deadline_ms {
                return self.put_back(too_late(mark.as_ref()));
            }
            self.nap(LOOK_MS)?;
        }
    }

    // ---- Going back ----

    /// Sees to it that the second copy is good. Without one nothing is moved back.
    fn second_is_ready(&mut self) -> bool {
        copy_is_ready(self.place, self.order, File::Own, File::Second)
    }

    fn put_back(&mut self, outcome: Outcome) -> Done {
        if !self.refused {
            self.bar_due = outcome.bars();
            self.go_by(TransactionState::Restoring, |record| record.outcome = Some(outcome));
        }
        self.stop(STOP_CANDIDATE_MS)?;
        let limit_ms = if self.refused { SHORT_EXCHANGE_MS } else { EXCHANGE_MS };
        let moved = if self.second_is_ready() { self.exchange(File::Second, limit_ms)? } else { Moved::No };
        if moved == Moved::GivesWay {
            return Ok(Next::Look);
        }
        if moved == Moved::Yes {
            if matches!(self.place.agent(), AgentService::There { process: Some(_), .. }) {
                self.stop(PAUSE_MS)?;
            }
            if self.program_in_place()? == Program::Predecessor {
                self.stopped = true;
                self.go_by(TransactionState::Restored, |_| {});
                return self.end(outcome);
            }
        }
        self.refused = true;
        let mut runs = false;
        if program(self.place, self.order) == Some(Program::Candidate) {
            // Better the new agent, which takes no work, than none.
            self.stopped = false;
            runs = self.see_it_run()? == Seen::Runs;
        }
        // One that does not run is worth no rest.
        self.nap(if runs { TRY_AGAIN_MS } else { PAUSE_MS })?;
        Ok(Next::Look)
    }

    fn quarantine(&mut self, outcome: Outcome) -> Done {
        if !self.quarantined {
            self.quarantined = true;
            self.go_by(TransactionState::Quarantined, |record| {
                record.outcome = Some(outcome);
            });
            self.place.notice(Notice::Quarantined);
        }
        // Until both hold: Windows must not start that file at the next boot either.
        if let AgentService::There { doing, disabled, .. } = self.place.agent() {
            if !disabled {
                if self.record.as_ref().is_some_and(|record| !record.disabled) {
                    self.note(|record| record.disabled = true);
                }
                self.place.enable_agent(false);
            }
            if doing != Doing::Stopped {
                self.stop(STOP_CANDIDATE_MS)?;
            }
        }
        self.nap(PAUSE_MS)?;
        Ok(Next::Look)
    }

    // ---- The end ----

    /// Whether the program in place is the one that this outcome speaks of.
    fn fits(&self, outcome: Outcome) -> bool {
        match outcome {
            Outcome::Installed | Outcome::InstalledWithoutPredecessor => {
                program(self.place, self.order) == Some(Program::Candidate)
            }
            Outcome::Failed(UpdateFailure::Superseded) => package_took_over(self.place, self.order),
            Outcome::Failed(_) | Outcome::RolledBack(_) => {
                program(self.place, self.order) == Some(Program::Predecessor)
            }
        }
    }

    fn end(&mut self, outcome: Outcome) -> Done {
        let is_new = matches!(outcome, Outcome::Installed | Outcome::InstalledWithoutPredecessor);
        let superseded = outcome == Outcome::Failed(UpdateFailure::Superseded);
        let is_untouched = self.is_untouched();
        if !superseded && !is_new && !self.stopped && !is_untouched {
            // A file can be exchanged while the program that was there still runs.
            self.stop(STOP_CANDIDATE_MS)?;
        }
        match self.see_it_run()? {
            Seen::Runs | Seen::Disabled => {}
            // It was good for a while. Everything that it wrote the predecessor can read (`UP-24`).
            Seen::KeepsEnding if outcome == Outcome::Installed => {
                return self.put_back(Outcome::RolledBack(RollbackReason::Exited));
            }
            Seen::KeepsEnding => {}
            Seen::GivesWay => return Ok(Next::Look),
            Seen::Refused => {
                self.nap(PAUSE_MS)?;
                return Ok(Next::Look);
            }
        }
        let mut dropped = superseded;
        let mut protected = superseded;
        let cleanup_began_ms = self.place.awake_ms();
        loop {
            while self.place.installer_at_work() && self.waited_ms < INSTALLER_WAIT_MS {
                self.wait_for_installer()?;
                if !superseded {
                    dropped = false;
                    protected = false;
                }
            }
            if self.place.agent() == AgentService::Gone || !(is_untouched || self.fits(outcome)) {
                // Something was exchanged meanwhile.
                self.nap(LOOK_MS)?;
                return Ok(Next::Look);
            }
            if !dropped {
                dropped = self.place.drop_scheduled();
            }
            if !protected {
                // From here on users may read it again (`UP-24`, `PK-12`).
                protected = self.place.protect();
            }
            if dropped && protected {
                let copy = self.record.as_ref().map(|record| &record.record);
                match ledger(self.place, copy) {
                    Ledger::Record(mut record) => {
                        record.end(&self.order.transaction, self.order.version, outcome);
                        if save(self.place, &record) {
                            break;
                        }
                    }
                    Ledger::Later => {}
                    Ledger::Lost => {
                        // Nobody can write an outcome. The agent refuses every update until an administrator begins a new record.
                        if say_lost(self.place) {
                            self.leave()?;
                            let _ = self.place.updates().remove_file(TRANSACTION_FILE);
                            return Ok(Next::Over);
                        }
                    }
                }
            }
            let wait_ms =
                if (dropped && protected) || self.place.awake_ms().saturating_sub(cleanup_began_ms) >= PATIENCE_MS {
                    PAUSE_MS
                } else {
                    1_000
                };
            self.nap(wait_ms)?;
        }
        (self.bar_due, self.unwritten) = (false, false);
        self.leave()
    }

    /// Deletes the registration. One that stays belongs to no open update, and the agent removes it.
    fn leave(&mut self) -> Done {
        drop_unreadable(self.place);
        for _ in 0..10 {
            if self.place.deregister() {
                break;
            }
            self.nap(1_000)?;
        }
        self.place.wake_agent();
        Ok(Next::Over)
    }
}
