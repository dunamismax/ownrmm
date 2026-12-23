//! The journal of downloads and installs (`docs/spec/patching.md`, `WU-36`, `WU-38`, `WU-116`; `P3.1c`).
//!
//! An intent is on disk before anything starts, and what became of it afterwards. The journal is a record of its own,
//! so that a damaged report cannot take it along, and the other way round.

use std::collections::BTreeMap;

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{
    MAX_PATCH_OUTCOMES, OutcomeOperation, OutcomeState, PatchOutcome, SearchFinding, SearchQuality, UpdateIdentity,
    VerifyingSearch, read_outcome, write_outcome,
};

use super::{RawBoot, number};
use crate::clock::RandomSource;
use crate::os::{Storage, StorageError};
use crate::store::{StoreError, open_record, seal_record, write_atomic};

/// Where the journal is kept.
pub const PATCH_JOURNAL_PATH: &str = "patch_journal.cache";

const KIND_PATCH_JOURNAL: &str = "patch_journal.v1";
const MAX_JOURNAL_BYTES: usize = 2 * 1024 * 1024;
/// Most outcomes, and most revisions whose tries are remembered (`WU-116`).
pub const MAX_JOURNAL_ENTRIES: usize = 1_024;
/// Most installs of one revision that the policy starts (`WU-36`).
pub const MAX_INSTALL_TRIES: u8 = 3;

/// One download or install, from its intent on (`WU-38`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub outcome: PatchOutcome,
    /// The boot in which it started (`WU-114`). A download may have none.
    pub boot: Option<Id>,
    /// The policy that allowed it.
    pub policy: Sha256Hex,
    /// Started, and no result yet. Its state is `unknown` until there is one.
    pub running: bool,
    /// How many clean searches in a row have found nothing (`WU-34`).
    pub nothing: u8,
    /// Whether the server has it in its present state (`PR-193`).
    pub confirmed: bool,
    /// Older entries have smaller ones.
    pub order: u64,
    /// The agent that started it ended before it did. While Windows may still work on it, no search can say that it
    /// is not installed (`WU-31`).
    pub outlived: bool,
}

/// How often a revision was tried (`WU-36`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Tries {
    /// Installs that used up an attempt.
    pub installs: u8,
    /// The last slot in which the policy may not try it again.
    pub used_slot: Option<u64>,
    /// The slot that `refused` counts.
    pub refused_slot: Option<u64>,
    /// How often Windows refused to start it in that slot.
    pub refused: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Journal {
    entries: BTreeMap<Id, Entry>,
    tries: BTreeMap<UpdateIdentity, Tries>,
    /// An install runs, or ran when the agent ended, in this boot (`WU-31`). It says nothing about whose it is, so it
    /// outlives a new enrollment.
    installing_in: Option<Id>,
    /// What a revision without an entry in `tries` has used up. Above 0 only after a journal was damaged.
    floor: u8,
    next_order: u64,
}

fn uint(value: &Value) -> Option<u64> {
    if let Value::Int(number) = value { u64::try_from(*number).ok() } else { None }
}

fn small(value: &Value) -> Option<u8> {
    u8::try_from(uint(value)?).ok()
}

fn id(value: &Value) -> Option<Id> {
    if let Value::Str(text) = value { Id::parse(text).ok() } else { None }
}

/// `null` for nothing. `None` if it is there and wrong.
fn maybe<T>(value: &Value, read: impl FnOnce(&Value) -> Option<T>) -> Option<Option<T>> {
    if *value == Value::Null { Some(None) } else { read(value).map(Some) }
}

fn or_null(value: Option<u64>) -> Value {
    value.map_or(Value::Null, number)
}

fn id_or_null(value: Option<&Id>) -> Value {
    value.map_or(Value::Null, |id| Value::Str(id.as_str().to_owned()))
}

impl Journal {
    /// Opens the journal. One that is there and cannot be used is set aside, and then every revision has one attempt
    /// left (`WU-116`). The caller always starts in doubt, whatever this answers (`WU-31`).
    pub fn open(storage: &dyn Storage) -> (Self, Option<StorageError>) {
        let damaged = || Self { floor: MAX_INSTALL_TRIES - 1, ..Self::default() };
        match storage.read_file(PATCH_JOURNAL_PATH, MAX_JOURNAL_BYTES) {
            Ok(raw) => (Self::decode(&raw).unwrap_or_else(damaged), None),
            Err(StorageError::NotFound) => (Self::default(), None),
            Err(error) => (damaged(), Some(error)),
        }
    }

    pub fn save(&self, storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
        write_atomic(storage, PATCH_JOURNAL_PATH, &self.encode()?, rng)
    }

    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let entries = self
            .entries
            .values()
            .map(|entry| {
                Ok(Value::Array(vec![
                    write_outcome(&entry.outcome).map_err(|_| StoreError::EncodeFailed)?,
                    id_or_null(entry.boot.as_ref()),
                    Value::Str(entry.policy.to_string()),
                    Value::Bool(entry.running),
                    number(u64::from(entry.nothing)),
                    Value::Bool(entry.confirmed),
                    number(entry.order),
                    Value::Bool(entry.outlived),
                ]))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let tries = self.tries.iter().map(|(identity, tries)| {
            Value::Array(vec![
                Value::Str(identity.update_id().as_str().to_owned()),
                number(u64::from(identity.revision())),
                number(u64::from(tries.installs)),
                or_null(tries.used_slot),
                or_null(tries.refused_slot),
                number(u64::from(tries.refused)),
            ])
        });
        let members = BTreeMap::from([
            ("entries".to_owned(), Value::Array(entries)),
            ("tries".to_owned(), Value::Array(tries.collect())),
            ("installing_in".to_owned(), id_or_null(self.installing_in.as_ref())),
            ("floor".to_owned(), number(u64::from(self.floor))),
            ("next_order".to_owned(), number(self.next_order)),
        ]);
        seal_record(KIND_PATCH_JOURNAL, &json::to_canonical(&Value::Object(members)), MAX_JOURNAL_BYTES)
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let payload = open_record(KIND_PATCH_JOURNAL, raw, MAX_JOURNAL_BYTES, MAX_JOURNAL_BYTES).ok()?;
        let Value::Object(mut members) = json::parse(&payload, MAX_JOURNAL_BYTES).ok()? else { return None };
        let Some(Value::Array(rows)) = members.remove("entries") else { return None };
        let mut entries = BTreeMap::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [outcome, boot, Value::Str(policy), Value::Bool(running), nothing, Value::Bool(confirmed), order, end] =
                row.as_slice()
            else {
                return None;
            };
            let entry = Entry {
                outcome: read_outcome(outcome.clone()).ok()?,
                boot: maybe(boot, id)?,
                policy: Sha256Hex::parse(policy).ok()?,
                running: *running,
                nothing: small(nothing)?,
                confirmed: *confirmed,
                order: uint(order)?,
                outlived: *end == Value::Bool(true),
            };
            entries.insert(entry.outcome.outcome_id.clone(), entry);
        }
        let Some(Value::Array(rows)) = members.remove("tries") else { return None };
        let mut tries = BTreeMap::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [update_id, revision, installs, used_slot, refused_slot, refused] = row.as_slice() else { return None };
            let identity = UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()?;
            let read = Tries {
                installs: small(installs)?,
                used_slot: maybe(used_slot, uint)?,
                refused_slot: maybe(refused_slot, uint)?,
                refused: small(refused)?,
            };
            tries.insert(identity, read);
        }
        Some(Self {
            entries,
            tries,
            installing_in: maybe(members.get("installing_in")?, id)?,
            floor: small(members.get("floor")?)?,
            next_order: uint(members.get("next_order")?)?,
        })
    }

    /// Forgets the device this agent was. What belongs to the machine stays (`WU-116`).
    pub fn forget_device(&mut self) {
        *self = Self { installing_in: self.installing_in.take(), floor: self.floor, ..Self::default() };
    }

    /// Whether nothing would be lost by not having a file.
    pub fn is_empty(&self) -> bool {
        *self == Self { next_order: self.next_order, ..Self::default() }
    }

    pub fn is_full(&self, more: usize) -> bool {
        self.entries.len().saturating_add(more) > MAX_JOURNAL_ENTRIES
    }

    /// Writes down what is about to start.
    pub fn intend(&mut self, outcome: PatchOutcome, boot: Option<&Id>, policy: Sha256Hex, slot: Option<u64>) {
        self.next_order = self.next_order.saturating_add(1);
        let (install, identity) = (outcome.operation == OutcomeOperation::Install, outcome.identity.clone());
        let entry = Entry {
            outcome,
            boot: boot.cloned(),
            policy,
            running: true,
            nothing: 0,
            confirmed: false,
            order: self.next_order,
            outlived: false,
        };
        if install {
            // Counted before it runs, so that a crash in the middle has used up an attempt and its slot.
            let tries = self.tries_mut(&identity);
            tries.used_slot = slot;
            tries.installs = tries.installs.saturating_add(1);
            self.installing_in = boot.cloned();
        }
        self.entries.insert(entry.outcome.outcome_id.clone(), entry);
    }

    pub fn entry_mut(&mut self, outcome_id: &Id) -> Option<&mut Entry> {
        self.entries.get_mut(outcome_id)
    }

    /// The machine is no longer installing anything that this journal knows of.
    pub fn install_ended(&mut self) {
        self.installing_in = None;
        for entry in self.entries.values_mut() {
            entry.outlived = false;
        }
    }

    /// The boot in which an install was running when it was last written down.
    pub const fn installing_in(&self) -> Option<&Id> {
        self.installing_in.as_ref()
    }

    pub fn tries(&self, identity: &UpdateIdentity) -> Tries {
        self.tries.get(identity).copied().unwrap_or(Tries { installs: self.floor, ..Tries::default() })
    }

    pub fn tries_mut(&mut self, identity: &UpdateIdentity) -> &mut Tries {
        let new = self.tries(identity);
        self.tries.entry(identity.clone()).or_insert(new)
    }

    /// Whether an install of this revision still has to be checked. It is not tried again before that.
    pub fn has_open_install(&self, identity: &UpdateIdentity) -> bool {
        self.entries.values().any(|entry| entry.outcome.identity == *identity && entry.outcome.state.is_open())
    }

    /// Whether the machine waits for a restart of its own accord in this boot because of an install of ours (`WU-74`).
    pub fn waits_for_restart(&self) -> bool {
        self.entries.values().any(|entry| entry.outcome.state == OutcomeState::RestartPending)
    }

    /// Whether an install of an earlier process, started in the boot that `installing_in` names, still has no result
    /// that a search could stand behind (`WU-31`). "Not installed" is none: Windows may still be at it.
    pub fn awaits_result(&self) -> bool {
        self.entries.values().any(|entry| entry.outlived && entry.can_be_checked())
    }

    /// Whether it is known which install outlived the agent.
    pub fn has_outlived(&self) -> bool {
        self.entries.values().any(|entry| entry.outlived)
    }

    /// Whether a scan could settle something.
    pub fn has_work_for_a_scan(&self) -> bool {
        self.entries.values().any(Entry::can_be_checked)
    }

    /// The revisions whose installs a scan should check, none twice (`WU-34`).
    pub fn to_check(&self) -> Vec<UpdateIdentity> {
        let mut wanted: Vec<_> =
            self.entries.values().filter(|entry| entry.can_be_checked()).map(|e| e.outcome.identity.clone()).collect();
        wanted.sort();
        wanted.dedup();
        wanted
    }

    /// The agent started: nothing that was running then will ever report to it (`WU-31`, `WU-33`).
    pub fn on_start(&mut self, now: ownrmm_proto::patch::Moment) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut().filter(|entry| entry.running) {
            entry.running = false;
            entry.outlived = entry.outcome.operation == OutcomeOperation::Install;
            // An install stays `unknown`, as it was written. A download is simply made again.
            let download = entry.outcome.operation == OutcomeOperation::Download;
            entry.outcome.state = if download { OutcomeState::Failed } else { OutcomeState::Unknown };
            entry.outcome.changed = now;
            entry.confirmed = false;
            changed = true;
        }
        changed
    }

    /// What the machine's present boot makes of older entries (`WU-34`, `WU-83`). `true` if anything changed.
    pub fn on_boot(&mut self, present: &RawBoot, now: ownrmm_proto::patch::Moment) -> bool {
        let same = |boot: Option<&Id>| match present {
            // What could not be read proves no restart.
            RawBoot::Unreadable => true,
            RawBoot::Absent => false,
            RawBoot::Is(present) => boot == Some(present),
        };
        let mut changed = false;
        for entry in self.entries.values_mut() {
            let next = entry.outcome.state.after_boot();
            if next != entry.outcome.state && !same(entry.boot.as_ref()) {
                entry.set(next, now);
                changed = true;
            }
        }
        if self.installing_in.is_some() && !same(self.installing_in.as_ref()) {
            self.install_ended();
            changed = true;
        }
        changed
    }

    /// Takes what a search found for one revision (`WU-34`). `true` if anything changed.
    pub fn on_search(
        &mut self,
        identity: &UpdateIdentity,
        quality: SearchQuality,
        finding: SearchFinding,
        now: ownrmm_proto::patch::Moment,
    ) -> bool {
        let still_running = self.installing_in.is_some();
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if entry.outcome.identity != *identity || !entry.can_be_checked() {
                continue;
            }
            let positive = matches!(finding, SearchFinding::Installed | SearchFinding::RestartRequired);
            if entry.outlived && still_running && !positive {
                continue;
            }
            // One operation runs at a time, so a scan that has just ended began after every outcome that is here.
            let search = VerifyingSearch { quality, began_after_outcome: true, nothing_before: entry.nothing, finding };
            let next = entry.outcome.state.after_search(&search);
            if quality == SearchQuality::Clean {
                let nothing = finding == SearchFinding::Nothing;
                let count = if nothing { entry.nothing.saturating_add(1) } else { 0 };
                changed |= count != entry.nothing;
                entry.nothing = count;
            }
            if next != entry.outcome.state {
                entry.set(next, now);
                changed = true;
            }
        }
        if changed && finding == SearchFinding::Installed && quality == SearchQuality::Clean {
            // It worked. If somebody removes it and it is offered again, that is a new beginning (`WU-36`).
            self.tries_mut(identity).installs = 0;
        }
        changed
    }

    /// The outcomes that the server has not confirmed, oldest first (`WU-98`).
    pub fn unconfirmed(&self) -> Vec<&PatchOutcome> {
        let mut waiting: Vec<_> = self.entries.values().filter(|entry| !entry.confirmed && !entry.running).collect();
        waiting.sort_by_key(|entry| entry.order);
        waiting.into_iter().map(|entry| &entry.outcome).collect()
    }

    /// The server has stored these outcomes as they were sent (`PR-193`, item 2). `true` if anything changed.
    pub fn confirm(&mut self, sent: &[PatchOutcome]) -> bool {
        let mut changed = false;
        for outcome in sent {
            if let Some(entry) = self.entries.get_mut(&outcome.outcome_id)
                && entry.outcome == *outcome
            {
                entry.confirmed = true;
                changed = true;
            }
        }
        self.entries.retain(|_, entry| !entry.confirmed || entry.outcome.state.is_open());
        changed
    }

    /// Gives up on an outcome that the server refuses for itself.
    pub fn drop_outcome(&mut self, outcome_id: &Id) {
        if let Some(entry) = self.entries.get_mut(outcome_id) {
            entry.confirmed = true;
        }
        self.entries.retain(|_, entry| !entry.confirmed || entry.outcome.state.is_open());
    }

    /// Keeps the tries of what is still offered or still open, once there are too many (`WU-116`).
    pub fn forget_tries(&mut self, offered: impl Fn(&UpdateIdentity) -> bool) {
        if self.tries.len() > MAX_JOURNAL_ENTRIES {
            let open: Vec<_> = self.to_check();
            self.tries.retain(|identity, _| offered(identity) || open.contains(identity));
        }
        while self.tries.len() > MAX_JOURNAL_ENTRIES {
            self.tries.pop_first();
        }
    }
}

impl Entry {
    fn can_be_checked(&self) -> bool {
        self.outcome.operation == OutcomeOperation::Install
            && !self.running
            && self.outcome.state.is_open()
            && self.outcome.state != OutcomeState::RestartPending
    }

    pub fn set(&mut self, state: OutcomeState, now: ownrmm_proto::patch::Moment) {
        self.outcome.state = state;
        self.outcome.changed = now;
        self.confirmed = false;
    }
}

const _: () = assert!(MAX_PATCH_OUTCOMES <= MAX_JOURNAL_ENTRIES);
