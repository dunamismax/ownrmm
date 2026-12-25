//! What lies in the update folder while an update is open: the transaction record (`UP-12`, `UP-15`), the candidate's health
//! mark (`UP-18`) and the note of the installer package (`PK-26`).
//!
//! The seal is a checksum. What protects these files is the folder, which only `SYSTEM` and Administrators can open.

use std::collections::BTreeMap;

use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::update::{Outcome, RollbackReason, TRANSACTION_BYTES, TransactionState, UpdateFailure, UpdateRecord};

use crate::clock::RandomSource;
use crate::os::{Storage, StorageError};
use crate::store::{StoreError, open_record, seal_record, write_atomic};

/// The candidate, as it was fetched (`UP-8`).
pub const CANDIDATE_FILE: &str = "candidate.exe";
/// The copy of the predecessor that lies ready to be moved back (`UP-10`).
pub const SECOND_FILE: &str = "predecessor.exe";
/// The copy of the predecessor that the recovery service runs from (`UP-10`).
pub const OWN_FILE: &str = "recovery.exe";
/// The transaction record.
pub const TRANSACTION_FILE: &str = "transaction.cache";
/// Keeps space free. Whoever finds the disk full deletes it first (`UP-12`).
pub const SPARE_FILE: &str = "spare.bin";
/// Its size.
pub const SPARE_BYTES: usize = 1024 * 1024;
/// The candidate's health mark.
pub const HEALTH_FILE: &str = "health.mark";
/// The package's note.
pub const NOTE_FILE: &str = "package.note";

const KIND_TRANSACTION: &str = "update-transaction";
const KIND_HEALTH: &str = "update-health";
const KIND_NOTE: &str = "update-note";
const SMALL_BYTES: usize = 1024;

/// A process that cannot be mistaken for a later one with the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Process {
    /// Its number.
    pub pid: u32,
    /// When it was created, as the operating system counts.
    pub created: u64,
}

/// One of the two programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramInfo {
    /// Its version.
    pub version: Version,
    /// Its SHA-256.
    pub sha256: Sha256Hex,
    /// Its size.
    pub size_bytes: u64,
}

/// What the command line of the recovery service says (`UP-11`). It is enough to go back by when the record is damaged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    /// The transaction.
    pub transaction: Id,
    /// The candidate's version.
    pub version: Version,
    /// The predecessor's SHA-256.
    pub predecessor: Sha256Hex,
    /// The candidate's SHA-256.
    pub candidate: Sha256Hex,
}

/// The transaction record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// Names this update.
    pub id: Id,
    /// How far it is.
    pub state: TransactionState,
    /// The program that ran before.
    pub predecessor: ProgramInfo,
    /// The release.
    pub candidate: ProgramInfo,
    /// The process of the agent that wrote `prepared`.
    pub writer: Process,
    /// When, in awake time.
    pub prepared_ms: u64,
    /// The update record as it was then.
    pub record: UpdateRecord,
    /// When the 90 seconds began.
    pub began_ms: Option<u64>,
    /// The candidate's process, and when it was first seen.
    pub started: Option<(Process, u64)>,
    /// The outcome that a rollback will have.
    pub outcome: Option<Outcome>,
    /// How long this update has waited for Windows Installer.
    pub waited_ms: u64,
    /// How often the agent has taken over from a dead recovery service (`UP-24`).
    pub takeovers: u64,
    /// The recovery service has disabled the agent's service, and nobody else (`UP-23`).
    pub disabled: bool,
}

impl Transaction {
    /// What the command line of the recovery service has to say.
    #[must_use]
    pub fn order(&self) -> Order {
        Order {
            transaction: self.id.clone(),
            version: self.candidate.version,
            predecessor: self.predecessor.sha256,
            candidate: self.candidate.sha256,
        }
    }

    fn to_bytes(&self) -> Result<Vec<u8>, StoreError> {
        let record = self.record.to_bytes().map_err(|_| StoreError::EncodeFailed)?;
        let record = String::from_utf8(record).map_err(|_| StoreError::EncodeFailed)?;
        let program = |program: &ProgramInfo| {
            Ok::<_, StoreError>(Value::Array(vec![
                text(program.version),
                text(program.sha256),
                number(program.size_bytes)?,
            ]))
        };
        let mut members = BTreeMap::new();
        let mut put = |name: &str, value| members.insert(name.to_owned(), value);
        put("id", text(&self.id));
        put("state", text(state_name(self.state)));
        put("predecessor", program(&self.predecessor)?);
        put("candidate", program(&self.candidate)?);
        put("writer", process(self.writer)?);
        put("prepared_ms", number(self.prepared_ms)?);
        put("record", Value::Str(record));
        put("began_ms", self.began_ms.map_or(Ok(Value::Null), number)?);
        put(
            "started",
            match self.started {
                Some((started, seen_ms)) => Value::Array(vec![process(started)?, number(seen_ms)?]),
                None => Value::Null,
            },
        );
        put("outcome", self.outcome.map_or(Value::Null, |outcome| Value::Str(outcome_name(outcome))));
        put("waited_ms", number(self.waited_ms)?);
        put("takeovers", number(self.takeovers)?);
        put("disabled", Value::Bool(self.disabled));
        Ok(json::to_canonical(&Value::Object(members)))
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let Value::Object(mut members) = json::parse(bytes, TRANSACTION_BYTES).ok()? else { return None };
        let mut take = |name: &str| members.remove(name);
        let read = Self {
            id: Id::parse(&as_text(take("id")?)?).ok()?,
            state: state_of(&as_text(take("state")?)?)?,
            predecessor: as_program(take("predecessor")?)?,
            candidate: as_program(take("candidate")?)?,
            writer: as_process(&take("writer")?)?,
            prepared_ms: as_number(&take("prepared_ms")?)?,
            record: UpdateRecord::from_bytes(as_text(take("record")?)?.as_bytes()).ok()?,
            began_ms: or_none(take("began_ms")?, |value| as_number(&value))?,
            started: or_none(take("started")?, |value| {
                let Value::Array(parts) = value else { return None };
                let [started, seen_ms] = parts.as_slice() else { return None };
                Some((as_process(started)?, as_number(seen_ms)?))
            })?,
            outcome: or_none(take("outcome")?, |value| outcome_of(&as_text(value)?))?,
            waited_ms: as_number(&take("waited_ms")?)?,
            takeovers: as_number(&take("takeovers")?)?,
            disabled: as_flag(&take("disabled")?)?,
        };
        members.is_empty().then_some(read)
    }

    /// Reads the record. `None` when there is none.
    ///
    /// # Errors
    ///
    /// A [`StoreError`] when there is one and it cannot be read. [`StoreError::Storage`] can pass.
    pub fn read(folder: &dyn Storage) -> Result<Option<Self>, StoreError> {
        let raw = match folder.read_file(TRANSACTION_FILE, TRANSACTION_BYTES) {
            Ok(raw) => raw,
            Err(StorageError::NotFound) => return Ok(None),
            Err(StorageError::TooLarge) => return Err(StoreError::Corrupt),
            Err(error) => return Err(error.into()),
        };
        let inner = open_record(KIND_TRANSACTION, &raw, TRANSACTION_BYTES, TRANSACTION_BYTES)?;
        Self::from_bytes(&inner).map(Some).ok_or(StoreError::Corrupt)
    }

    /// Writes it whole, or leaves the old one.
    ///
    /// # Errors
    ///
    /// A [`StoreError`]. What the state announces may not begin then.
    pub fn write(&self, folder: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
        let sealed = seal_record(KIND_TRANSACTION, &self.to_bytes()?, TRANSACTION_BYTES)?;
        with_spare(folder, || write_atomic(folder, TRANSACTION_FILE, &sealed, rng))
    }
}

/// Does something that writes. If the disk is full, the file that keeps space free goes, and it is done once more (`UP-12`).
///
/// # Errors
///
/// The [`StoreError`] of the last try.
pub fn with_spare<T>(folder: &dyn Storage, mut act: impl FnMut() -> Result<T, StoreError>) -> Result<T, StoreError> {
    match act() {
        Err(StoreError::Storage(StorageError::NoSpace)) if folder.remove_file(SPARE_FILE).is_ok() => act(),
        result => result,
    }
}

/// How far a candidate has come (`UP-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// It runs.
    Started,
    /// It has reached the server.
    Reached,
    /// The server has accepted its handshake.
    Welcomed,
    /// The server has acknowledged a heartbeat.
    Acknowledged,
}

impl Stage {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Started, "started"),
        (Self::Reached, "reached"),
        (Self::Welcomed, "welcomed"),
        (Self::Acknowledged, "acknowledged"),
    ];

    /// Why a candidate that came this far and no further was too late.
    #[must_use]
    pub const fn too_late(self) -> RollbackReason {
        match self {
            Self::Started => RollbackReason::TimeoutConnect,
            Self::Reached => RollbackReason::TimeoutWelcome,
            Self::Welcomed | Self::Acknowledged => RollbackReason::TimeoutAck,
        }
    }
}

/// The health mark. Only the candidate writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthMark {
    /// The transaction.
    pub id: Id,
    /// The candidate's process.
    pub process: Process,
    /// How far it has come.
    pub stage: Stage,
    /// When, in awake time.
    pub at_ms: u64,
}

impl HealthMark {
    /// Writes it.
    ///
    /// # Errors
    ///
    /// A [`StoreError`]. The candidate tries again.
    pub fn write(&self, folder: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
        let stage = Stage::ALL.iter().find(|(stage, _)| *stage == self.stage).map_or("", |(_, name)| *name);
        let members = BTreeMap::from([
            ("id".to_owned(), text(&self.id)),
            ("process".to_owned(), process(self.process)?),
            ("stage".to_owned(), text(stage)),
            ("at_ms".to_owned(), number(self.at_ms)?),
        ]);
        write_small(folder, rng, HEALTH_FILE, KIND_HEALTH, members)
    }

    /// Reads it. One that cannot be read says nothing.
    #[must_use]
    pub fn read(folder: &dyn Storage) -> Option<Self> {
        let mut members = read_small(folder, HEALTH_FILE, KIND_HEALTH)?;
        let stage = as_text(members.remove("stage")?)?;
        Some(Self {
            id: Id::parse(&as_text(members.remove("id")?)?).ok()?,
            process: as_process(&members.remove("process")?)?,
            stage: Stage::ALL.iter().find(|(_, name)| *name == stage)?.0,
            at_ms: as_number(&members.remove("at_ms")?)?,
        })
    }
}

/// What the installer package leaves when it goes ahead beside an open update (`PK-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageNote {
    /// The transaction.
    pub id: Id,
    /// The SHA-256 of the package's program.
    pub program: Sha256Hex,
    /// The installation has succeeded. Without this the note means nothing: it may have been cut off or taken back.
    pub finished: bool,
    /// The program of an installation that had succeeded right before this one.
    pub earlier: Option<Sha256Hex>,
}

impl PackageNote {
    /// The note of an installation that begins, over the one that is there.
    #[must_use]
    pub fn begin(there: Option<Self>, id: Id, program: Sha256Hex) -> Self {
        let there = there.filter(|note| note.id == id);
        let earlier = there.and_then(|note| if note.finished { Some(note.program) } else { note.earlier });
        Self { id, program, finished: false, earlier }
    }

    /// What is left of this note when its installation is taken back. A finished one is another installation's.
    #[must_use]
    pub fn taken_back(self) -> Option<Self> {
        if self.finished {
            return Some(self);
        }
        let program = self.earlier?;
        Some(Self { program, finished: true, earlier: None, ..self })
    }

    /// Whether an installation that has succeeded put this program in place during this transaction.
    #[must_use]
    pub fn stands(&self, id: &Id, in_place: Sha256Hex) -> bool {
        self.id == *id && (self.finished && self.program == in_place || self.earlier == Some(in_place))
    }

    /// Writes it.
    ///
    /// # Errors
    ///
    /// A [`StoreError`]. The installation stops then.
    pub fn write(&self, folder: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
        let members = BTreeMap::from([
            ("id".to_owned(), text(&self.id)),
            ("program".to_owned(), text(self.program)),
            ("finished".to_owned(), Value::Bool(self.finished)),
            ("earlier".to_owned(), self.earlier.map_or(Value::Null, text)),
        ]);
        write_small(folder, rng, NOTE_FILE, KIND_NOTE, members)
    }

    /// Reads it. One that cannot be read says nothing.
    #[must_use]
    pub fn read(folder: &dyn Storage) -> Option<Self> {
        let mut members = read_small(folder, NOTE_FILE, KIND_NOTE)?;
        Some(Self {
            id: Id::parse(&as_text(members.remove("id")?)?).ok()?,
            program: Sha256Hex::parse(&as_text(members.remove("program")?)?).ok()?,
            finished: as_flag(&members.remove("finished")?)?,
            earlier: match members.remove("earlier")? {
                Value::Null => None,
                earlier => Some(Sha256Hex::parse(&as_text(earlier)?).ok()?),
            },
        })
    }
}

fn write_small(
    folder: &dyn Storage,
    rng: &dyn RandomSource,
    name: &str,
    kind: &str,
    members: BTreeMap<String, Value>,
) -> Result<(), StoreError> {
    let sealed = seal_record(kind, &json::to_canonical(&Value::Object(members)), SMALL_BYTES)?;
    with_spare(folder, || write_atomic(folder, name, &sealed, rng))
}

fn read_small(folder: &dyn Storage, name: &str, kind: &str) -> Option<BTreeMap<String, Value>> {
    let raw = folder.read_file(name, SMALL_BYTES).ok()?;
    match json::parse(&open_record(kind, &raw, SMALL_BYTES, SMALL_BYTES).ok()?, SMALL_BYTES).ok()? {
        Value::Object(members) => Some(members),
        _ => None,
    }
}

fn text(value: impl ToString) -> Value {
    Value::Str(value.to_string())
}

fn number(value: u64) -> Result<Value, StoreError> {
    i64::try_from(value).map(Value::Int).map_err(|_| StoreError::EncodeFailed)
}

/// The time of its creation is larger than a number in a message may be, so it is text.
fn process(process: Process) -> Result<Value, StoreError> {
    Ok(Value::Array(vec![number(process.pid.into())?, text(process.created)]))
}

fn as_text(value: Value) -> Option<String> {
    if let Value::Str(text) = value { Some(text) } else { None }
}

fn as_number(value: &Value) -> Option<u64> {
    if let Value::Int(number) = value { u64::try_from(*number).ok() } else { None }
}

fn as_flag(value: &Value) -> Option<bool> {
    if let Value::Bool(flag) = value { Some(*flag) } else { None }
}

fn as_process(value: &Value) -> Option<Process> {
    let Value::Array(parts) = value else { return None };
    let [pid, Value::Str(created)] = parts.as_slice() else { return None };
    Some(Process { pid: u32::try_from(as_number(pid)?).ok()?, created: created.parse().ok()? })
}

fn as_program(value: Value) -> Option<ProgramInfo> {
    let Value::Array(parts) = value else { return None };
    let [Value::Str(version), Value::Str(sha256), size_bytes] = parts.as_slice() else { return None };
    Some(ProgramInfo {
        version: Version::parse(version).ok()?,
        sha256: Sha256Hex::parse(sha256).ok()?,
        size_bytes: as_number(size_bytes)?,
    })
}

/// `null` is an answer, and anything that is wrong is none.
fn or_none<T>(value: Value, read: impl FnOnce(Value) -> Option<T>) -> Option<Option<T>> {
    if value == Value::Null { Some(None) } else { read(value).map(Some) }
}

const fn state_name(state: TransactionState) -> &'static str {
    match state {
        TransactionState::Prepared => "prepared",
        TransactionState::Swapping => "swapping",
        TransactionState::Probation => "probation",
        TransactionState::Restoring => "restoring",
        TransactionState::Restored => "restored",
        TransactionState::Committed => "committed",
        TransactionState::Quarantined => "quarantined",
    }
}

fn state_of(name: &str) -> Option<TransactionState> {
    TransactionState::ALL.into_iter().find(|state| state_name(*state) == name)
}

/// Every outcome has a name of its own: how it ended, and why.
fn outcome_name(outcome: Outcome) -> String {
    let kind = match outcome {
        Outcome::Installed | Outcome::InstalledWithoutPredecessor => "installed",
        Outcome::Failed(_) => "failed",
        Outcome::RolledBack(_) => "rolled_back",
    };
    format!("{kind}:{}", outcome.reason().unwrap_or_default())
}

fn outcome_of(name: &str) -> Option<Outcome> {
    [Outcome::Installed, Outcome::InstalledWithoutPredecessor]
        .into_iter()
        .chain(UpdateFailure::ALL.map(Outcome::Failed))
        .chain(RollbackReason::ALL.map(Outcome::RolledBack))
        .find(|outcome| outcome_name(*outcome) == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{FaultRule, SimulatedRandom, SimulatedStorage, WriteFault};

    fn transaction() -> Transaction {
        let mut record = UpdateRecord::default();
        record.retire(&(0..32).map(|key| format!("{key:016x}")).collect::<Vec<_>>()).expect("room");
        record.end(
            &Id::from_bytes([3; 16]),
            Version::new(9, 9, 9),
            Outcome::RolledBack(RollbackReason::TimeoutConnect),
        );
        let program = |byte: u8| ProgramInfo {
            version: Version::new(u16::MAX, u16::MAX, byte.into()),
            sha256: Sha256Hex([byte; 32]),
            size_bytes: 64 * 1024 * 1024,
        };
        let process = Process { pid: u32::MAX, created: u64::MAX };
        Transaction {
            id: Id::from_bytes([7; 16]),
            state: TransactionState::Prepared,
            predecessor: program(1),
            candidate: program(2),
            writer: process,
            prepared_ms: 1 << 50,
            record,
            began_ms: Some(1 << 50),
            started: Some((process, 1 << 50)),
            outcome: None,
            waited_ms: 1,
            takeovers: 3,
            disabled: true,
        }
    }

    #[test]
    fn up_12_the_transaction_record_survives_the_disk_and_a_damaged_one_is_not_believed() {
        let (folder, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
        assert_eq!(Transaction::read(&folder), Ok(None));
        let outcomes = [None, Some(Outcome::Installed), Some(Outcome::InstalledWithoutPredecessor)]
            .into_iter()
            .chain(UpdateFailure::ALL.map(|why| Some(Outcome::Failed(why))))
            .chain(RollbackReason::ALL.map(|why| Some(Outcome::RolledBack(why))));
        for (outcome, state) in outcomes.zip(TransactionState::ALL.into_iter().cycle()) {
            let written = Transaction { outcome, state, ..transaction() };
            written.write(&folder, &rng).expect("the fullest record fits");
            assert_eq!(Transaction::read(&folder), Ok(Some(written)));
        }
        let none = Transaction { began_ms: None, started: None, ..transaction() };
        none.write(&folder, &rng).expect("written");
        assert_eq!(Transaction::read(&folder), Ok(Some(none)));
        let raw = folder.read_file(TRANSACTION_FILE, TRANSACTION_BYTES).expect("read");
        for at in 0..raw.len() {
            let mut damaged = raw.clone();
            damaged[at] ^= 1;
            write_atomic(&folder, TRANSACTION_FILE, &damaged, &rng).expect("written");
            assert!(Transaction::read(&folder).is_err(), "byte {at}");
        }
    }

    #[test]
    fn up_12_whoever_finds_the_disk_full_takes_the_space_that_was_kept_free() {
        let (folder, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
        write_atomic(&folder, SPARE_FILE, &[0; 8], &rng).expect("written");
        let full = || FaultRule::once(TRANSACTION_FILE, WriteFault::CreateTemp(StorageError::NoSpace));
        folder.inject_fault(full());
        transaction().write(&folder, &rng).expect("there was room after all");
        assert_eq!(folder.read_file(SPARE_FILE, 8), Err(StorageError::NotFound));
        folder.inject_fault(full());
        assert_eq!(
            transaction().write(&folder, &rng),
            Err(StoreError::Storage(StorageError::NoSpace)),
            "there is nothing more to give"
        );
    }

    #[test]
    fn up_18_pk_26_the_mark_and_the_note_say_nothing_when_they_are_damaged() {
        let (folder, rng) = (SimulatedStorage::new(), SimulatedRandom::new(1));
        assert_eq!((HealthMark::read(&folder), PackageNote::read(&folder)), (None, None));
        for (stage, _) in Stage::ALL {
            let mark = HealthMark {
                id: Id::from_bytes([7; 16]),
                process: Process { pid: 4, created: u64::MAX },
                stage,
                at_ms: 5,
            };
            mark.write(&folder, &rng).expect("written");
            assert_eq!(HealthMark::read(&folder), Some(mark));
        }
        let (id, [a, b]) = (Id::from_bytes([7; 16]), [Sha256Hex([1; 32]), Sha256Hex([2; 32])]);
        let begun = PackageNote::begin(None, id.clone(), a);
        assert!(!begun.stands(&id, a), "it can still be taken back");
        assert_eq!(begun.clone().taken_back(), None);
        let first = PackageNote { finished: true, ..begun };
        assert!(first.stands(&id, a) && !first.stands(&id, b) && !first.stands(&Id::from_bytes([8; 16]), a));
        // A second one begins, once with another program and once with the same.
        for program in [b, a] {
            let second = PackageNote::begin(Some(first.clone()), id.clone(), program);
            assert!(second.stands(&id, a), "what the first has put there stands");
            assert!(!second.stands(&id, b));
            second.write(&folder, &rng).expect("written");
            assert_eq!(PackageNote::read(&folder), Some(second.clone()));
            let third = PackageNote::begin(Some(second.clone()), id.clone(), b);
            assert_eq!(third.earlier, Some(a), "one that was cut off is passed over");
            assert_eq!(second.taken_back(), Some(first.clone()));
        }
        assert_eq!(first.clone().taken_back(), Some(first.clone()), "a refused one has begun none");
        assert_eq!(PackageNote::begin(Some(first.clone()), Id::from_bytes([8; 16]), b).earlier, None);
        first.write(&folder, &rng).expect("written");
        assert_eq!(PackageNote::read(&folder), Some(first));
        for name in [HEALTH_FILE, NOTE_FILE] {
            let mut raw = folder.read_file(name, SMALL_BYTES).expect("read");
            let middle = raw.len() / 2;
            raw[middle] ^= 1;
            write_atomic(&folder, name, &raw, &rng).expect("written");
        }
        assert_eq!((HealthMark::read(&folder), PackageNote::read(&folder)), (None, None));
    }
}
