//! The agent's side of a swap (`docs/spec/self-update.md`): it hands over to the recovery service (`UP-12`), sees what an
//! open update makes of it (`UP-26`), cleans up after one (`UP-24`), and ends one whose recovery service is dead.

use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::manifest::ReleaseManifest;
use ownrmm_proto::update::{
    ABANDONED_MS, Boot, Found, Installer, Outcome, Phase, Program, Sighting, Step, TransactionState, UpdateFailure,
    UpdateRecord, phase, recover,
};

use super::record::read_record;
use super::recovery::{
    AgentService, File, Hashed, Ledger, Notice, Place, Registration, copy_is_ready, drop_unreadable, health, in_time,
    ledger, program, save, say_lost, too_late, transaction,
};
use super::transaction::{
    CANDIDATE_FILE, HEALTH_FILE, NOTE_FILE, OWN_FILE, Order, Process, ProgramInfo, SECOND_FILE, SPARE_BYTES,
    SPARE_FILE, TRANSACTION_FILE, Transaction,
};
use crate::os::{Storage, StorageError};
use crate::store::{StoreError, cleanup_stale_temps, write_atomic};

/// Everything that an update leaves in its folder. The transaction record goes last (`UP-24`).
const LEFTOVERS: [&str; 7] =
    [CANDIDATE_FILE, SECOND_FILE, OWN_FILE, SPARE_FILE, HEALTH_FILE, NOTE_FILE, TRANSACTION_FILE];

/// After so many takeovers in one update the candidate stays (`UP-24`).
const TAKEOVERS: u64 = 3;

/// What hands an update over: the agent that runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Predecessor {
    /// Its program.
    pub program: ProgramInfo,
    /// Its process.
    pub process: Process,
}

/// Removes the recovery service. An entry that is only marked for deletion is still there, for as long as somebody has a handle
/// to it (`W-7`), and still names its update.
fn remove_registration(place: &mut dyn Place) -> bool {
    place.registration() == Registration::Nothing
        || (place.end_recovery() && place.deregister() && place.registration() == Registration::Nothing)
}

/// Prepares the swap and starts the recovery service (`UP-12`, items 4 to 6). The two copies and the candidate lie ready.
///
/// # Errors
///
/// Why nothing was handed over. The agent goes on, and nothing was replaced. Once the transaction record is written there is
/// no error any more: how the update ended stands in the update record then.
pub fn hand_over(
    place: &mut dyn Place,
    id: Id,
    manifest: &ReleaseManifest,
    own: &Predecessor,
) -> Result<(), UpdateFailure> {
    let candidate = ProgramInfo { version: manifest.version, sha256: manifest.sha256, size_bytes: manifest.size_bytes };
    let is = |file, hash| place.hash(file) == Hashed::Is(hash);
    if !(is(File::Candidate, candidate.sha256)
        && is(File::Second, own.program.sha256)
        && is(File::Own, own.program.sha256)
        && is(File::Installed, own.program.sha256))
    {
        return Err(UpdateFailure::NotPrepared);
    }
    // One that belongs to no open update (`UP-11`). Whoever asks has seen that none is open.
    if !remove_registration(place) {
        return Err(UpdateFailure::NotPrepared);
    }
    for name in [HEALTH_FILE, NOTE_FILE, TRANSACTION_FILE] {
        if !gone(place.updates().remove_file(name)) {
            return Err(UpdateFailure::NotPrepared);
        }
    }
    let of_disk = |error| match error {
        StoreError::Storage(StorageError::NoSpace) => UpdateFailure::DiskFull,
        _ => UpdateFailure::NotPrepared,
    };
    // Not a hole: a file of zeros that is written takes its space.
    write_atomic(place.updates(), SPARE_FILE, &vec![0; SPARE_BYTES], place.rng()).map_err(of_disk)?;
    // The agent has just written it (`UP-12`, item 4). From here on one that is gone counts as damaged (`UP-3`).
    let record = read_record(place.state()).ok().flatten().ok_or(UpdateFailure::NotPrepared)?;
    // Before `prepared`, or a cut in between would look like the same boot.
    if !place.make_boot_mark(&id) {
        return Err(UpdateFailure::NotPrepared);
    }
    let transaction = Transaction {
        id,
        state: TransactionState::Prepared,
        predecessor: own.program,
        candidate,
        writer: own.process,
        prepared_ms: place.awake_ms(),
        record,
        began_ms: None,
        started: None,
        outcome: None,
        waited_ms: 0,
        takeovers: 0,
        disabled: false,
    };
    transaction.write(place.updates(), place.rng()).map_err(of_disk)?;
    let order = transaction.order();
    if let Err(why) = place.register(&order)
        && place.end_recovery()
    {
        // Windows may have started it a moment later all the same. Then the update goes on.
        match Transaction::read(place.updates()) {
            Ok(Some(now)) if now.state != TransactionState::Prepared => {
                let _ = place.register(&order);
            }
            _ => {
                let mut kept = transaction.record;
                kept.end(&order.transaction, order.version, Outcome::Failed(why));
                if save(place, &kept) && place.deregister() {
                    let _ = place.updates().remove_file(TRANSACTION_FILE);
                }
            }
        }
    }
    place.give_sign_of_life();
    // Whatever became of it stands in the records, and the agent looks there.
    Ok(())
}

/// What there is of an update.
struct Seen {
    sighting: Sighting,
    /// The order of the open update, by the service's command line or by the record.
    order: Option<Order>,
}

fn see(place: &dyn Place, own: Sha256Hex) -> Seen {
    let record = Transaction::read(place.updates());
    let registration = match place.registration() {
        // An entry that somebody still has open after a removal. Without its program and its record it is no update (`W-7`).
        Registration::There(_) if record == Ok(None) && place.hash(File::Own) == Hashed::Nothing => {
            Registration::Nothing
        }
        registration => registration,
    };
    let kept = read_record(place.state()).ok().flatten();
    let named = if let Registration::There(order) = &registration { order.clone() } else { None };
    let recorded = record.as_ref().ok().and_then(|record| record.as_ref()).map(Transaction::order);
    let known: Vec<&Order> = named.iter().chain(&recorded).collect();
    let last = kept.as_ref().and_then(UpdateRecord::last_transaction);
    let sighting = Sighting {
        recovery_service: registration != Registration::Nothing,
        record: record != Ok(None),
        state: record.as_ref().ok().and_then(|record| record.as_ref()).map(|record| record.state),
        is_over: !known.is_empty() && known.iter().all(|order| Some(&order.transaction) == last),
        is_predecessor: known.iter().any(|order| order.predecessor == own),
    };
    Seen { sighting, order: named.or(recorded) }
}

/// What the agent whose program this is, is beside an update (`UP-26`).
pub fn phase_of(place: &dyn Place, own: Sha256Hex) -> Phase {
    phase(&see(place, own).sighting)
}

/// The transaction that the update folder or the recovery service names, open or not. A new update record has to know it, or
/// what is left of it would look like an open update (`UP-3`).
pub fn known_transaction(place: &dyn Place) -> Option<Id> {
    see(place, Sha256Hex([0; 32])).order.map(|order| order.transaction)
}

/// The transaction record of an update that is not over, for an administrator to read.
pub fn open_transaction(place: &dyn Place) -> Option<Transaction> {
    let over = see(place, Sha256Hex([0; 32])).sighting.is_over;
    Transaction::read(place.updates()).ok().flatten().filter(|_| !over)
}

/// An update that is not over, as an installation finds it (`PK-25`, `PK-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    /// Its transaction, which the package's note names.
    pub id: Id,
    /// The candidate's version, as long as the candidate may still stay.
    pub candidate: Option<Version>,
}

/// The update that is not over, if there is one and something names it.
pub fn beside(place: &dyn Place) -> Option<Beside> {
    use TransactionState::{Committed, Prepared, Probation, Swapping};
    let Seen { sighting, order } = see(place, Sha256Hex([0; 32]));
    let order = order.filter(|_| !sighting.is_over)?;
    let may_stay = matches!(sighting.state, Some(Prepared | Swapping | Probation | Committed));
    Some(Beside { id: order.transaction, candidate: may_stay.then_some(order.version) })
}

/// The lowest version that a package may have on this PC (`PK-25`). `None` if any will do.
///
/// # Errors
///
/// Why what the PC remembers cannot be read.
pub fn lowest_for_package(state: &dyn Storage, place: Option<&dyn Place>) -> Result<Option<Version>, StoreError> {
    let open = place.and_then(|place| Some((place, beside(place)?)));
    let Some((place, open)) = open else {
        return Ok(read_record(state)?.and_then(|record| record.proven()));
    };
    let copy = Transaction::read(place.updates()).ok().flatten().filter(|record| record.id == open.id);
    match ledger(place, copy.as_ref().map(|record| &record.record)) {
        Ledger::Record(record) => Ok(record.proven().max(open.candidate)),
        Ledger::Later => Err(StoreError::Storage(StorageError::InterruptedReplace)),
        Ledger::Lost => Err(StoreError::Corrupt),
    }
}

/// What [`abolish`] found when clearing an update away during removal (`PK-27`, `PK-28`, `Q-261`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbolishOutcome {
    /// Recovery stop and deregistration are confirmed (or nothing was registered), and all update files are gone.
    Cleared,
    /// Recovery stop and deregistration are confirmed (or nothing was registered), so ordinary key/state erasure
    /// proceeds, but one or more leftover files in the update folder could not be deleted (`PK-27`, `PK-28`).
    LeftoversRemain,
    /// Either recovery stop or deregistration could not be confirmed (`PK-27`); no update files were deleted and
    /// identity/key erasure must be delayed (`Q-261`).
    RecoveryUnconfirmed,
}

/// Clears an update away with everything it has left, open or not (`PK-27`).
///
/// Confirms recovery has stopped before deregistering, and confirms deregistration (gone or marked for deletion)
/// before deleting any update files.
pub fn abolish(place: &mut dyn Place) -> AbolishOutcome {
    if place.registration() != Registration::Nothing {
        // Confirm stop first; never deregister while recovery may still be running, and never delete update files
        // while either PK-27 confirmation is missing.
        if !place.end_recovery() || !place.deregister() {
            return AbolishOutcome::RecoveryUnconfirmed;
        }
    }
    if delete_leftovers(place.updates()) { AbolishOutcome::Cleared } else { AbolishOutcome::LeftoversRemain }
}

/// Deletes the files of an update. Answers whether none is left.
pub fn delete_leftovers(updates: &dyn Storage) -> bool {
    // What a cut has left of a file that was being written.
    cleanup_stale_temps(updates, "");
    // One that is still in use does not stop the rest.
    LEFTOVERS.iter().filter(|name| !gone(updates.remove_file(name))).count() == 0
}

/// Deletes what an update has left, with its registration (`UP-11`, `UP-24`). It never touches an open one. Answers whether
/// nothing is left.
pub fn clean_up(place: &mut dyn Place, own: Sha256Hex) -> bool {
    let seen = see(place, own).sighting;
    if (seen.recovery_service || seen.record) && !seen.is_over {
        return false;
    }
    remove_registration(place) && delete_leftovers(place.updates())
}

/// Looks after an open update from the agent's side: ends it once its recovery service has been silent for 10 minutes of awake
/// time, in which this agent has run (`UP-24`). It is asked every 10 seconds.
pub fn tend(place: &mut dyn Place, own: Sha256Hex, running_since_ms: u64) {
    let seen = see(place, own);
    if (!seen.sighting.recovery_service && !seen.sighting.record) || seen.sighting.is_over {
        return;
    }
    // Cut off before there was a service. Nobody else is at work then, and nothing was moved.
    let never_began = !seen.sighting.recovery_service
        && seen.sighting.is_predecessor
        && seen.sighting.state == Some(TransactionState::Prepared);
    // Windows does not start one again that did not come up at the boot.
    place.start_recovery();
    let heard_ms = place.last_sign_of_life().map_or(running_since_ms, |life| life.max(running_since_ms));
    if !never_began && place.awake_ms().saturating_sub(heard_ms) < ABANDONED_MS {
        return;
    }
    if let Some(order) = seen.order {
        take_over(place, &order, own);
    } else if place.end_recovery()
        && match ledger(place, None) {
            Ledger::Record(_) => true,
            Ledger::Later => false,
            Ledger::Lost => say_lost(place),
        }
        && place.deregister()
    {
        // Nothing says which update this was, so there is nothing to go back by.
        let _ = place.updates().remove_file(TRANSACTION_FILE);
    }
}

/// Ends an update whose recovery service is dead (`UP-24`). It is asked again after 10 seconds until it says yes. `own` is the
/// SHA-256 of the program that runs.
fn take_over(place: &mut dyn Place, order: &Order, own: Sha256Hex) -> bool {
    if !place.end_recovery() {
        return false;
    }
    let record = match transaction(place, order) {
        Ok(record) => record,
        Err(StoreError::Storage(_)) => return false,
        Err(_) => None,
    };
    let mut kept = match ledger(place, record.as_ref().map(|record| &record.record)) {
        Ledger::Record(kept) => kept,
        Ledger::Later => return false,
        Ledger::Lost => {
            let superseded = own != order.predecessor && own != order.candidate;
            if !superseded && (!place.drop_scheduled() || !place.protect()) {
                return false;
            }
            if !say_lost(place) {
                return false;
            }
            return place.deregister() && gone(place.updates().remove_file(TRANSACTION_FILE));
        }
    };
    if kept.last_transaction() == Some(&order.transaction) {
        drop_unreadable(place);
        return place.deregister();
    }
    let Some(in_place) = program(place, order) else { return false };
    let same_boot = place.has_boot_mark(&order.transaction)
        && record.as_ref().is_none_or(|record| place.awake_ms() >= record.prepared_ms);
    let state = record.as_ref().map(|record| record.state);
    let found = Found {
        is_over: false,
        agent_is_installed: true,
        state,
        recorded: record.as_ref().and_then(|record| record.outcome),
        boot: if same_boot { Boot::Same } else { Boot::Another },
        program: in_place,
        installer: Installer::Idle,
        package_took_over: false,
        has_a_copy: true,
    };
    let outcome = if own != order.predecessor && own != order.candidate {
        Outcome::Failed(UpdateFailure::Superseded)
    } else if in_place == Program::Predecessor {
        match recover(&found) {
            Step::End(outcome) => outcome,
            _ => Outcome::Failed(UpdateFailure::Interrupted),
        }
    } else {
        let mark = record.as_ref().and_then(|record| {
            let ((process, _), began_ms) = (record.started?, record.began_ms?);
            health(place, order, process).filter(|mark| in_time(Some(mark), began_ms))
        });
        let is_healthy = state == Some(TransactionState::Probation) && same_boot && mark.is_some();
        if in_place == Program::Candidate && (state == Some(TransactionState::Committed) || is_healthy) {
            Outcome::Installed
        } else {
            // `UP-10`: check both predecessor copies (`File::Second` and `File::Own`) before giving up.
            let second = place.hash(File::Second);
            let own_copy = place.hash(File::Own);
            let has_copy = second == Hashed::Is(order.predecessor) || own_copy == Hashed::Is(order.predecessor);
            let any_unreadable = second == Hashed::Unreadable || own_copy == Hashed::Unreadable;
            if !has_copy && any_unreadable {
                // Nothing is decided about a copy that cannot be read at this moment (`UP-23`).
                return false;
            } else if has_copy && record.as_ref().is_some_and(|record| record.takeovers < TAKEOVERS) {
                return hand_back(place, order, record, &found, kept);
            } else if in_place == Program::Candidate {
                // `UP-24`: candidate stays after the third takeover, with no predecessor copy, or when
                // `transaction.cache` cannot be read; the bar stays then too.
                kept.bar(order.version);
                Outcome::InstalledWithoutPredecessor
            } else {
                // `UP-23`: `in_place` is `Program::Other` (corrupted/unverified) or `Program::Nothing` (missing)
                // and no usable predecessor copy can be handed back. Quarantine `OwnRMMAgent` instead of calling
                // `protect()` or reporting `InstalledWithoutPredecessor`.
                let quarantine_outcome = match recover(&found) {
                    Step::PutBack(outcome) | Step::End(outcome) => outcome,
                    _ => Outcome::Failed(UpdateFailure::Interrupted),
                };
                place.notice(Notice::Quarantined);
                if let AgentService::There { disabled: false, .. } = place.agent() {
                    if let Some(mut tx) = record
                        && !tx.disabled
                    {
                        tx.disabled = true;
                        tx.state = TransactionState::Quarantined;
                        tx.outcome = Some(quarantine_outcome);
                        let _ = tx.write(place.updates(), place.rng());
                    }
                    if !place.enable_agent(false) {
                        return false;
                    }
                }
                kept.bar(order.version);
                kept.end(&order.transaction, order.version, quarantine_outcome);
                if !save(place, &kept) {
                    return false;
                }
                drop_unreadable(place);
                return place.deregister();
            }
        }
    };
    if outcome != Outcome::Failed(UpdateFailure::Superseded) && (!place.drop_scheduled() || !place.protect()) {
        return false;
    }
    kept.end(&order.transaction, order.version, outcome);
    if !save(place, &kept) {
        return false;
    }
    drop_unreadable(place);
    if !place.deregister() {
        return false;
    }
    if own == order.candidate
        && in_place == Program::Predecessor
        && let AgentService::There { process: Some(process), .. } = place.agent()
    {
        // This very process runs a program that is not in place any more. Windows starts the one that is, after a crash.
        place.end_process(process);
    }
    true
}

/// The candidate has proved nothing: the recovery service is set up once more, from the second copy, and goes back.
fn hand_back(
    place: &mut dyn Place,
    order: &Order,
    record: Option<Transaction>,
    found: &Found,
    mut kept: Box<UpdateRecord>,
) -> bool {
    let outcome = match recover(found) {
        Step::PutBack(outcome) | Step::End(outcome) => outcome,
        _ => {
            let process = record.as_ref().and_then(|record| record.started).map(|(process, _)| process);
            too_late(process.and_then(|process| health(place, order, process)).as_ref())
        }
    };
    if outcome.bars() {
        kept.bar(order.version);
        if !save(place, &kept) {
            return false;
        }
    }
    // Before it is counted: a takeover that cannot begin is none.
    if !copy_is_ready(place, order, File::Second, File::Own) {
        return false;
    }
    if let Some(mut record) = record {
        (record.state, record.outcome) = (TransactionState::Restoring, Some(outcome));
        record.takeovers = record.takeovers.saturating_add(1);
        if record.write(place.updates(), place.rng()).is_err() {
            return false;
        }
    }
    let is_registered = place.register(order).is_ok();
    // The new one has its 10 minutes too.
    place.give_sign_of_life();
    is_registered
}

fn gone(result: Result<(), StorageError>) -> bool {
    matches!(result, Ok(()) | Err(StorageError::NotFound))
}
