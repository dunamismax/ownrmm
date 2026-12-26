//! The journal of downloads and installs, and of what a scan found that OwnRMM did not install
//! (`docs/spec/patching.md`, `WU-34`, `WU-36`, `WU-38`, `WU-116`; `P3.1c`, `P3.1`).
//!
//! An intent is on disk before anything starts, and what became of it afterwards. The journal is a record of its own,
//! so that a damaged report cannot take it along, and the other way round.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{
    MAX_PATCH_OUTCOMES, OutcomeOperation, OutcomeState, PatchOutcome, PatchSource, SearchFinding, SearchQuality,
    SourceKind, UpdateIdentity, VerifyingSearch, read_outcome, write_outcome,
};

use super::{RawBoot, number};
use crate::clock::RandomSource;
use crate::os::{Storage, StorageError};
use crate::store::{StoreError, can_read, open_record, seal_record, write_atomic};

/// Where the journal is kept.
pub const PATCH_JOURNAL_PATH: &str = "patch_journal.cache";

const KIND_PATCH_JOURNAL: &str = "patch_journal.v1";
const MAX_JOURNAL_BYTES: usize = 2 * 1024 * 1024;
/// Most outcomes, and most revisions whose tries are remembered (`WU-116`).
pub const MAX_JOURNAL_ENTRIES: usize = 1_024;
/// How many entries a request leaves to what the policy installs (`WU-146`, item 8). A server that asks again and again, and
/// confirms no report, cannot fill the journal.
const LEFT_BY_REQUESTS: usize = 128;
/// Outcomes `observed` leave this much of the journal to installs, which do not start when it is full (`WU-41`).
const MAX_WITH_OBSERVED: usize = MAX_JOURNAL_ENTRIES / 2;
/// Most updates whose disappearance is followed up: everything one scan can offer, and as many again that are gone.
const MAX_WATCHED: usize = 2 * super::MAX_SEARCH_UPDATES;
/// Most installs of one revision that the policy starts (`WU-36`).
pub const MAX_INSTALL_TRIES: u8 = 3;

/// One download or install, from its intent on (`WU-38`), or something that a scan observed (`WU-34`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub outcome: PatchOutcome,
    /// The boot in which it started (`WU-114`). A download may have none, and what was observed has none.
    pub boot: Option<Id>,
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
    /// The machine has booted since it started. Windows may finish it, or take it back, for a while after that
    /// (`WU-34`).
    pub crossed: bool,
}

/// Updates, each with the source that offered it.
pub(super) type Watched = BTreeMap<UpdateIdentity, PatchSource>;

/// Of how many revisions that failed three times the approvals are kept, and how many of each. A machine in order has
/// none, and the journal has to fit whole.
const MAX_FAILED: usize = 128;
const MAX_OLD_APPROVALS: usize = 32;

/// Approvals, each by the identifier and the version of its decision (`WU-61`).
pub(super) type Approvals = BTreeSet<(Id, u64)>;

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
    /// The slot in which it was installed once more because its content was gone (`WU-118`).
    pub redone_slot: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Journal {
    entries: BTreeMap<Id, Entry>,
    tries: BTreeMap<UpdateIdentity, Tries>,
    /// For each revision that has used up its attempts, the approvals that covered it at the last one. One that is not
    /// among them is new, and gives it new attempts (`WU-36`).
    old_approvals: BTreeMap<UpdateIdentity, Approvals>,
    /// An install runs, or ran when the agent ended, in this boot (`WU-31`). It says nothing about whose it is, so it
    /// outlives a new enrollment.
    installing_in: Option<Id>,
    /// The updates of the last complete scan, and those of earlier ones that are no longer offered and of which it is not
    /// known yet whether somebody installed them (`WU-34`). Each with the source that offered it.
    watched: Watched,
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
                // The policy has always had a place of its own here, and keeps it: an older agent reads it there (`UP-2`).
                let policy = entry.outcome.policy_sha256;
                let outcome = PatchOutcome { policy_sha256: None, ..entry.outcome.clone() };
                Ok(Value::Array(vec![
                    write_outcome(&outcome).map_err(|_| StoreError::EncodeFailed)?,
                    id_or_null(entry.boot.as_ref()),
                    policy.map_or(Value::Null, |policy| Value::Str(policy.to_string())),
                    Value::Bool(entry.running),
                    number(u64::from(entry.nothing)),
                    Value::Bool(entry.confirmed),
                    number(entry.order),
                    Value::Bool(entry.outlived),
                    Value::Bool(entry.crossed),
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
                or_null(tries.redone_slot),
            ])
        });
        let watched = self.watched.iter().map(|(identity, source)| {
            Value::Array(vec![
                Value::Str(identity.update_id().as_str().to_owned()),
                number(u64::from(identity.revision())),
                Value::Str(source.kind.as_str().to_owned()),
                id_or_null(source.service_id.as_ref()),
            ])
        });
        let mut members = BTreeMap::from([
            ("entries".to_owned(), Value::Array(entries)),
            ("tries".to_owned(), Value::Array(tries.collect())),
            ("installing_in".to_owned(), id_or_null(self.installing_in.as_ref())),
            ("watched".to_owned(), Value::Array(watched.collect())),
            ("floor".to_owned(), number(u64::from(self.floor))),
            ("next_order".to_owned(), number(self.next_order)),
        ]);
        // Written only when there is something to say. An agent that does not know the member reads past it.
        if !self.old_approvals.is_empty() {
            let rows = self.old_approvals.iter().map(|(identity, approvals)| {
                let approvals = approvals
                    .iter()
                    .map(|(id, version)| Value::Array(vec![Value::Str(id.as_str().to_owned()), number(*version)]));
                Value::Array(vec![
                    Value::Str(identity.update_id().as_str().to_owned()),
                    number(u64::from(identity.revision())),
                    Value::Array(approvals.collect()),
                ])
            });
            members.insert("old_approvals".to_owned(), Value::Array(rows.collect()));
        }
        seal_record(KIND_PATCH_JOURNAL, &json::to_canonical(&Value::Object(members)), MAX_JOURNAL_BYTES)
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let payload = open_record(KIND_PATCH_JOURNAL, raw, MAX_JOURNAL_BYTES, MAX_JOURNAL_BYTES).ok()?;
        let Value::Object(mut members) = json::parse(&payload, MAX_JOURNAL_BYTES).ok()? else { return None };
        let Some(Value::Array(rows)) = members.remove("entries") else { return None };
        let mut entries = BTreeMap::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [outcome, boot, policy, Value::Bool(running), nothing, Value::Bool(confirmed), order, ends @ ..] =
                row.as_slice()
            else {
                return None;
            };
            let [Value::Bool(outlived), Value::Bool(crossed)] = ends else { return None };
            let policy_sha256 =
                maybe(policy, |value| if let Value::Str(text) = value { Sha256Hex::parse(text).ok() } else { None })?;
            let entry = Entry {
                outcome: PatchOutcome { policy_sha256, ..read_outcome(outcome.clone()).ok()? },
                boot: maybe(boot, id)?,
                running: *running,
                nothing: small(nothing)?,
                confirmed: *confirmed,
                order: uint(order)?,
                outlived: *outlived,
                crossed: *crossed,
            };
            entries.insert(entry.outcome.outcome_id.clone(), entry);
        }
        let Some(Value::Array(rows)) = members.remove("tries") else { return None };
        let mut tries = BTreeMap::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [update_id, revision, installs, used_slot, refused_slot, refused, redone_slot] = row.as_slice() else {
                return None;
            };
            let identity = UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()?;
            let read = Tries {
                installs: small(installs)?,
                used_slot: maybe(used_slot, uint)?,
                refused_slot: maybe(refused_slot, uint)?,
                refused: small(refused)?,
                redone_slot: maybe(redone_slot, uint)?,
            };
            tries.insert(identity, read);
        }
        let mut old_approvals = BTreeMap::new();
        let rows = match members.remove("old_approvals") {
            None => Vec::new(),
            Some(Value::Array(rows)) => rows,
            Some(_) => return None,
        };
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [update_id, revision, Value::Array(approvals)] = row.as_slice() else { return None };
            let identity = UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()?;
            let approval = |value: &Value| {
                let Value::Array(pair) = value else { return None };
                let [decision, version] = pair.as_slice() else { return None };
                Some((id(decision)?, uint(version)?))
            };
            old_approvals.insert(identity, approvals.iter().map(approval).collect::<Option<Approvals>>()?);
        }
        let Some(Value::Array(rows)) = members.remove("watched") else { return None };
        let mut watched = BTreeMap::new();
        for row in rows {
            let Value::Array(row) = row else { return None };
            let [update_id, revision, Value::Str(kind), service] = row.as_slice() else { return None };
            let identity = UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()?;
            watched.insert(identity, PatchSource { kind: SourceKind::parse(kind)?, service_id: maybe(service, id)? });
        }
        Some(Self {
            entries,
            tries,
            old_approvals,
            watched,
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

    /// Whether one more operation can be written down. What an operator asks for leaves some room to the policy.
    pub fn has_room(&self, by_request: bool) -> bool {
        !self.is_full(if by_request { LEFT_BY_REQUESTS.saturating_add(1) } else { 1 })
    }

    /// Writes down what is about to start. `approvals` are those that cover the update now.
    pub fn intend(&mut self, outcome: PatchOutcome, boot: Option<&Id>, slot: Option<u64>, approvals: &Approvals) {
        self.next_order = self.next_order.saturating_add(1);
        let (install, identity) = (outcome.operation == OutcomeOperation::Install, outcome.identity.clone());
        let entry = Entry {
            outcome,
            boot: boot.cloned(),
            running: true,
            nothing: 0,
            confirmed: false,
            order: self.next_order,
            outlived: false,
            crossed: false,
        };
        if install {
            // Counted before it runs, so that a crash in the middle has used up an attempt and its slot.
            let tries = self.tries_mut(&identity);
            tries.used_slot = slot;
            tries.installs = tries.installs.saturating_add(1);
            if tries.installs >= MAX_INSTALL_TRIES {
                self.old_approvals.remove(&identity);
                if self.old_approvals.len() < MAX_FAILED && approvals.len() <= MAX_OLD_APPROVALS {
                    self.old_approvals.insert(identity.clone(), approvals.clone());
                }
            }
            self.installing_in = boot.cloned();
        }
        self.entries.insert(entry.outcome.outcome_id.clone(), entry);
    }

    /// Writes down an install or a download that an operator asked for. It uses up no attempt and no slot (`WU-142`).
    pub fn intend_asked(&mut self, outcome: PatchOutcome, boot: Option<&Id>) {
        let identity = outcome.identity.clone();
        let tries = self.tries.get(&identity).copied();
        let old = self.old_approvals.get(&identity).cloned();
        self.intend(outcome, boot, None, &Approvals::new());
        match tries {
            Some(tries) => self.tries.insert(identity.clone(), tries),
            None => self.tries.remove(&identity),
        };
        match old {
            Some(old) => self.old_approvals.insert(identity, old),
            None => self.old_approvals.remove(&identity),
        };
    }

    /// The installs of ours that wait for a restart.
    pub fn restart_pending(&self) -> impl Iterator<Item = UpdateIdentity> {
        let waits = |entry: &&Entry| {
            entry.outcome.operation == OutcomeOperation::Install && entry.outcome.state == OutcomeState::RestartPending
        };
        self.entries.values().filter(waits).map(|entry| entry.outcome.identity.clone())
    }

    /// The updates of which it is not settled yet whether they are installed. One that is being installed now may still fail,
    /// and a download says nothing of that.
    pub fn unsettled(&self) -> BTreeSet<Id> {
        let is_open = |entry: &&Entry| {
            entry.outcome.operation == OutcomeOperation::Install && !entry.running && entry.outcome.state.is_open()
        };
        self.entries.values().filter(is_open).map(|entry| entry.outcome.identity.update_id().clone()).collect()
    }

    /// The updates whose disappearance from the offer is to be followed up (`WU-34`).
    pub const fn watched(&self) -> &Watched {
        &self.watched
    }

    /// An install of ours accounts for this one.
    pub fn stop_watching(&mut self, identity: &UpdateIdentity) {
        self.watched.remove(identity);
    }

    /// What a complete scan offered, and which of the others are still to be looked for. `true` if anything changed.
    pub fn watch(&mut self, offered: &BTreeSet<UpdateIdentity>, source: &PatchSource, unsettled: Watched) -> bool {
        let mut watched: BTreeMap<_, _> = offered.iter().map(|identity| (identity.clone(), source.clone())).collect();
        for (identity, source) in unsettled {
            if watched.len() < MAX_WATCHED {
                watched.insert(identity, source);
            }
        }
        let changed = watched != self.watched;
        self.watched = watched;
        changed
    }

    /// Writes down what a scan found and OwnRMM did not do (`WU-34`). `false` if there is no room for it.
    pub fn observe(&mut self, outcome: PatchOutcome) -> bool {
        if self.entries.len() >= MAX_WITH_OBSERVED {
            return false;
        }
        self.next_order = self.next_order.saturating_add(1);
        let entry = Entry {
            outcome,
            boot: None,
            running: false,
            nothing: 0,
            confirmed: false,
            order: self.next_order,
            outlived: false,
            crossed: false,
        };
        self.entries.insert(entry.outcome.outcome_id.clone(), entry);
        true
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

    /// Gives a revision that has used up its attempts new ones, if one of these approvals was not there at the last
    /// (`WU-36`). `true` if it did. The slot in which it was tried stays used. Without a note of what was there nobody can
    /// say that one is new, and the update waits for its next revision.
    pub fn renew(&mut self, identity: &UpdateIdentity, approvals: &Approvals) -> bool {
        let is_new = self.old_approvals.get(identity).is_some_and(|old| !approvals.is_subset(old));
        let renewed = is_new && self.tries(identity).installs >= MAX_INSTALL_TRIES;
        if renewed {
            self.tries_mut(identity).installs = 0;
            self.old_approvals.remove(identity);
        }
        renewed
    }

    /// Whether an install of this revision, by whomever, still has to be checked. It is not tried again before that.
    pub fn has_open_install(&self, identity: &UpdateIdentity) -> bool {
        self.entries.values().any(|entry| entry.outcome.identity == *identity && entry.outcome.state.is_open())
    }

    /// Whether the machine waits for a restart of its own accord in this boot because of an install of ours (`WU-74`).
    pub fn waits_for_restart(&self) -> bool {
        let ours = |entry: &Entry| entry.outcome.operation == OutcomeOperation::Install;
        self.entries.values().any(|entry| ours(entry) && entry.outcome.state == OutcomeState::RestartPending)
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

    /// Whether the machine has booted since an install of ours that is still open.
    pub fn has_crossed(&self) -> bool {
        self.entries.values().any(|entry| entry.crossed && entry.outcome.state.is_open())
    }

    /// Whether a scan could settle an install of ours.
    pub fn has_work_for_a_scan(&self) -> bool {
        self.entries.values().any(|entry| !entry.was_observed() && entry.can_be_checked())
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
        // The machine may have booted. If a restart is due still, the first scan says so.
        for entry in self.entries.values_mut().filter(|entry| !entry.was_observed() && entry.waits_by_search()) {
            entry.set(OutcomeState::InstalledUnverified, now);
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
        // Where no boot is named, a search said that a restart is due, and a search says when it no longer is.
        let ours = |entry: &&mut Entry| entry.outcome.operation == OutcomeOperation::Install && entry.boot.is_some();
        for entry in self.entries.values_mut().filter(ours) {
            if entry.crossed || !entry.outcome.state.is_open() || same(entry.boot.as_ref()) {
                continue;
            }
            entry.crossed = true;
            changed = true;
            let next = entry.outcome.state.after_boot();
            if next != entry.outcome.state {
                entry.set(next, now);
            }
        }
        if self.installing_in.is_some() && !same(self.installing_in.as_ref()) {
            self.install_ended();
            changed = true;
        }
        changed
    }

    /// Takes what a search found for one revision (`WU-34`). `true` if anything changed. `settled` is false if Windows
    /// may still finish or take back what it did at the last boot, and `present` names this one, if anything does.
    pub fn on_search(
        &mut self,
        identity: &UpdateIdentity,
        quality: SearchQuality,
        finding: SearchFinding,
        settled: bool,
        present: Option<&Id>,
        now: ownrmm_proto::patch::Moment,
    ) -> bool {
        let still_running = self.installing_in.is_some();
        let (mut changed, mut worked) = (false, false);
        for entry in self.entries.values_mut() {
            if entry.outcome.identity != *identity || !entry.can_be_checked() {
                continue;
            }
            let positive = matches!(finding, SearchFinding::Installed | SearchFinding::RestartRequired);
            if entry.outlived && still_running && !positive {
                continue;
            }
            if !settled && (entry.crossed || entry.was_observed()) && finding != SearchFinding::RestartRequired {
                continue;
            }
            // One operation runs at a time, so a scan that has just ended began after every outcome that is here.
            let search = VerifyingSearch { quality, began_after_outcome: true, nothing_before: entry.nothing, finding };
            // Where a search said that a restart is due, the next one may say otherwise.
            let state = entry.outcome.state;
            let from = if entry.waits_by_search() { state.after_boot() } else { state };
            let next = match from.after_search(&search) {
                same if same == from => state,
                next => next,
            };
            if quality == SearchQuality::Clean {
                let nothing = finding == SearchFinding::Nothing;
                let count = if nothing { entry.nothing.saturating_add(1) } else { 0 };
                changed |= count != entry.nothing;
                entry.nothing = count;
            }
            if next != entry.outcome.state {
                entry.set(next, now);
                changed = true;
                worked |= next == OutcomeState::Verified && !entry.was_observed();
                if entry.crossed {
                    // The boot that is named there is over. If nothing names this one (`WU-114`), no boot can end the
                    // wait, and the next start of the agent does.
                    entry.boot = present.cloned();
                    entry.crossed = present.is_none();
                }
            }
        }
        if worked {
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
        let tries = &self.tries;
        self.old_approvals.retain(|identity, _| tries.contains_key(identity));
    }
}

impl Entry {
    /// Whether somebody else did it (`WU-34`).
    fn was_observed(&self) -> bool {
        self.outcome.operation == OutcomeOperation::Observed
    }

    /// Whether it waits for a restart because a search said so, in a boot that has no name.
    fn waits_by_search(&self) -> bool {
        self.outcome.state == OutcomeState::RestartPending && self.boot.is_none()
    }

    fn can_be_checked(&self) -> bool {
        self.outcome.operation != OutcomeOperation::Download
            && !self.running
            && self.outcome.state.is_open()
            && (self.outcome.state != OutcomeState::RestartPending || self.waits_by_search())
    }

    pub fn set(&mut self, state: OutcomeState, now: ownrmm_proto::patch::Moment) {
        self.outcome.state = state;
        self.outcome.changed = now;
        self.confirmed = false;
    }
}

const _: () = assert!(MAX_PATCH_OUTCOMES <= MAX_JOURNAL_ENTRIES);

pub(crate) fn can_read_patch_journal(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, PATCH_JOURNAL_PATH, MAX_JOURNAL_BYTES, |raw| Journal::decode(raw).ok_or(StoreError::Corrupt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SimulatedDriver;
    use crate::{clock::MonotonicClock as _, os::AgentDriver as _};
    use ownrmm_proto::inventory::InventoryTimeSource;
    use ownrmm_proto::json::MAX_INT;
    use ownrmm_proto::patch::Moment;

    fn id_of(n: usize) -> Id {
        let mut bytes = [0xab; 16];
        bytes[..8].copy_from_slice(&u64::try_from(n).expect("small").to_be_bytes());
        Id::from_bytes(bytes)
    }

    #[test]
    fn wu_116_a_journal_with_everything_at_its_limit_is_written_and_read_back() {
        let driver = SimulatedDriver::new(3);
        let _ = driver.clock.now_ms();
        let latest = u64::try_from(MAX_INT).expect("positive");
        let at = Moment { at_ms: latest, time_source: InventoryTimeSource::DeviceWallClock };
        let identity = |n| UpdateIdentity::new(id_of(n), i32::MAX.unsigned_abs()).expect("an identity");
        let approvals = |n: usize| -> Approvals { (0..n).map(|n| (id_of(n), latest)).collect() };
        let mut journal = Journal::default();
        for n in 0..MAX_JOURNAL_ENTRIES {
            let outcome = PatchOutcome {
                outcome_id: id_of(n),
                operation: OutcomeOperation::Install,
                identity: identity(n),
                state: OutcomeState::InstalledUnverified,
                started: at,
                changed: at,
                licence_accepted: true,
                hresult: Some(u32::MAX),
                policy_sha256: Some(Sha256Hex([0xff; 32])),
            };
            journal.tries_mut(&identity(n)).installs = MAX_INSTALL_TRIES - 1;
            journal.intend(outcome, Some(&id_of(1)), Some(latest), &approvals(MAX_OLD_APPROVALS));
            journal.tries_mut(&identity(n)).refused_slot = Some(latest);
            journal.tries_mut(&identity(n)).redone_slot = Some(latest);
        }
        let source = PatchSource { kind: SourceKind::MicrosoftUpdate, service_id: Some(id_of(2)) };
        let unsettled = (0..MAX_WATCHED + 1).map(|n| (identity(n), source.clone())).collect();
        journal.watch(&BTreeSet::new(), &source, unsettled);
        assert_eq!((journal.old_approvals.len(), journal.watched.len()), (MAX_FAILED, MAX_WATCHED));
        assert_eq!(journal.save(driver.storage(), driver.rng()), Ok(()));
        assert_eq!(Journal::open(driver.storage()).0, journal);

        // What is not remembered gives nothing new, and neither do more approvals than are kept.
        assert!(!journal.renew(&identity(MAX_FAILED), &approvals(1)));
        assert!(journal.renew(&identity(0), &approvals(MAX_OLD_APPROVALS + 1)));
        assert_eq!(journal.tries(&identity(0)).used_slot, Some(latest), "the slot stays used");
        // The approvals go with the tries.
        journal.tries_mut(&identity(MAX_JOURNAL_ENTRIES));
        journal.entries.clear();
        journal.forget_tries(|offered| *offered == identity(5));
        assert_eq!(journal.old_approvals.keys().collect::<Vec<_>>(), [&identity(5)]);
    }

    #[test]
    fn wu_146_a_server_that_asks_without_end_leaves_the_journal_to_the_policy() {
        let mut journal = Journal::default();
        let at = Moment { at_ms: 1, time_source: InventoryTimeSource::ServerEstimate };
        let mut counts = (0, 0);
        for n in 0..MAX_JOURNAL_ENTRIES {
            assert!(journal.has_room(false), "{n}");
            counts.0 += usize::from(journal.has_room(true));
            let id = |high: u8| {
                let mut bytes = [high; 16];
                bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
                Id::from_bytes(bytes)
            };
            let outcome = PatchOutcome {
                outcome_id: id(1),
                operation: OutcomeOperation::Install,
                identity: UpdateIdentity::new(id(2), 1).expect("a name"),
                state: OutcomeState::Failed,
                started: at,
                changed: at,
                licence_accepted: false,
                hresult: None,
                policy_sha256: None,
            };
            journal.intend_asked(outcome, None);
            counts.1 += 1;
        }
        assert_eq!(counts, (MAX_JOURNAL_ENTRIES - LEFT_BY_REQUESTS, MAX_JOURNAL_ENTRIES));
        assert!(!journal.has_room(false));
    }
}
