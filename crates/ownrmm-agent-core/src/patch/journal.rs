//! The journal of downloads and installs, and of what a scan found that OwnRMM did not install
//! (`docs/spec/patching.md`, `WU-34`, `WU-36`, `WU-38`, `WU-116`; `P3.1c`, `P3.1`).
//!
//! An intent is on disk before anything starts, and what became of it afterwards. The journal is a record of its own,
//! so that a damaged report cannot take it along, and the other way round.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::windows::SeenSlots;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{
    MAX_PATCH_OUTCOMES, Moment, OutcomeOperation, OutcomeState, PatchOutcome, PatchSource, SearchFinding,
    SearchQuality, SourceKind, UpdateIdentity, VerifyingSearch, read_outcome, write_outcome,
};

use super::{MAX_INT_U64, RawBoot, number};
use ownrmm_proto::restart::MAX_RESTARTS_A_DAY;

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
/// Most relations that are remembered, and most updates that are known to be installed (`WU-150`). One update can name up to
/// as many as this machine remembers to have been offered, and there is room for two of these beside the others.
const MAX_RELATIONS: usize = 5_000;
const MAX_REPLACING: usize = 1_024;
const MAX_VERIFIED: usize = 256;
/// Most times at which an install began, and for how long they are kept: as long as a missed window is looked for (`WU-70`).
const MAX_BEGAN: usize = 256;
const BEGAN_FOR_MS: u64 = 17 * 86_400_000;
/// Most installs of one revision that the policy starts (`WU-36`).
pub const MAX_INSTALL_TRIES: u8 = 3;
/// Consecutive qualifying `unreadable_only` scans before eligible updates proceed (`WU-64`, `Q-227`).
pub(super) const MAX_UNREADABLE_ONLY_SCANS: u8 = 3;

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

/// What the policy's part of the agent remembers (`WU-150`). Each member is left out of the file while it is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Notes {
    /// The slots that were seen open (`WU-69`).
    pub seen: SeenSlots,
    /// When an install began, whoever wanted it, by the server's time (`WU-70`).
    pub began: BTreeSet<u64>,
    /// Since when some update could have been installed, without a break, by the server's time (`WU-70`).
    pub ready_since_ms: Option<u64>,
    /// The windows of the policy, as a hash, and since when they are these.
    pub windows: Option<(Sha256Hex, u64)>,
}

/// A sign that Windows wants a restart before it goes on (`WU-152`, `WU-153`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sign {
    /// The boot in which it was seen last.
    boot: Id,
    /// It outlived a boot, so a restart does not help.
    used: bool,
    /// Whether the last search carried the warning. `None` if none has said anything since this is known.
    by_search: Option<bool>,
    /// `RebootRequiredBeforeInstallation` as it was read last. `None` if it was not read since this is known.
    by_property: Option<bool>,
}

impl Sign {
    /// Whether Windows says so now.
    fn is_there(&self) -> bool {
        self.by_search == Some(true) || self.by_property == Some(true)
    }

    /// Whether both have said that there is nothing. What was not read says nothing.
    fn is_gone(&self) -> bool {
        self.by_search == Some(false) && self.by_property == Some(false)
    }
}

/// What is kept of restarts (`WU-80`, `WU-153`). It belongs to the machine, and outlives a new enrollment but for the
/// snoozes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestartNotes {
    /// Snoozes that were used for this need.
    pub snoozes_used: u32,
    /// The end of the snooze that runs, by the server's time if it was known, and its length.
    pub snooze: Option<(Option<u64>, u64)>,
    /// Notices in a row that were lost (`WU-90`).
    pub lost: u32,
    /// The boot in which Windows was asked to restart. Nothing restarts by policy in it again.
    pub asked_in: Option<Id>,
    /// The journal was damaged, and nobody knows whether Windows was asked in this boot (`WU-116`).
    pub in_doubt: bool,
    /// That boot, once it has a name.
    pub doubted_in: Option<Id>,
    /// The boot that was seen last.
    pub boot: Option<Id>,
    /// The request of an operator for which Windows was asked to restart, and in which boot (`WU-177`). Until its end is
    /// written down.
    pub request: Option<(Id, Id)>,
    /// When requests to restart were taken up, by the machine's own clock (`WU-176`).
    pub taken_ms: Vec<u64>,
    /// The last time that Windows was asked to restart (`PR-304`). It says something of the tenant, so a new enrollment
    /// forgets it.
    pub last: Option<LastAsked>,
}

/// The last time that this agent asked Windows to restart, and in which boot (`PR-304`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastAsked {
    /// An operator had asked for it, and not the policy.
    pub by_request: bool,
    /// When.
    pub at: Moment,
    /// The boot in which it was.
    pub asked_in: Id,
    /// The first boot that was seen after that one, once it has a name.
    pub led_to: Option<Id>,
    /// Its time went by in the same boot (`WU-82`). Nobody knows why the machine starts after that.
    pub is_missed: bool,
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
    pub notes: Notes,
    pub restart: RestartNotes,
    /// The updates of whose installs one waited for a restart when the machine booted (`WU-153`, item 1). A later install of
    /// the same revision does not get a restart by policy again, until one has been verified.
    booted: BTreeSet<UpdateIdentity>,
    sign: Option<Sign>,
    /// What each update replaces, by identifier, as far as this machine was offered both (`WU-50`).
    replaces: BTreeMap<Id, BTreeSet<Id>>,
    /// When each row of `replaces` last changed. Older ones have smaller numbers.
    learned: BTreeMap<Id, u64>,
    /// The updates whose install was verified here and that replace something. Older ones have smaller numbers.
    verified: BTreeMap<UpdateIdentity, u64>,
    /// Consecutive qualifying `unreadable_only` scans (`WU-64`, `WU-150`, `Q-227`), `0..=3`.
    pub unreadable_only_scans: u8,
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

fn revision_value(identity: &UpdateIdentity) -> Value {
    Value::Array(vec![id_or_null(Some(identity.update_id())), number(u64::from(identity.revision()))])
}

fn read_last(value: &Value) -> Option<LastAsked> {
    let Value::Array(row) = value else { return None };
    let [Value::Bool(by_request), at, Value::Bool(is_estimate), asked_in, led_to, Value::Bool(is_missed)] =
        row.as_slice()
    else {
        return None;
    };
    let time_source =
        if *is_estimate { InventoryTimeSource::ServerEstimate } else { InventoryTimeSource::DeviceWallClock };
    let at = Moment { at_ms: uint(at)?, time_source };
    Some(LastAsked {
        by_request: *by_request,
        at,
        asked_in: id(asked_in)?,
        led_to: maybe(led_to, id)?,
        is_missed: *is_missed,
    })
}

fn read_revision(value: &Value) -> Option<UpdateIdentity> {
    let Value::Array(pair) = value else { return None };
    let [update_id, revision] = pair.as_slice() else { return None };
    UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()
}

fn id_or_null(value: Option<&Id>) -> Value {
    value.map_or(Value::Null, |id| Value::Str(id.as_str().to_owned()))
}

impl Journal {
    /// Opens the journal. One that is there and cannot be used is set aside, and then every revision has one attempt
    /// left (`WU-116`). The caller always starts in doubt, whatever this answers (`WU-31`).
    pub fn open(storage: &dyn Storage) -> (Self, Option<StorageError>) {
        // Nobody knows how many requests were taken up, so there is room for none (`WU-176`). A time that lies in the future
        // counts as now.
        let taken_ms = vec![MAX_INT_U64; usize::from(MAX_RESTARTS_A_DAY)];
        let restart = RestartNotes { in_doubt: true, taken_ms, ..RestartNotes::default() };
        let damaged = || Self { floor: MAX_INSTALL_TRIES - 1, restart: restart.clone(), ..Self::default() };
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
        self.encode_notes(&mut members);
        self.encode_restart(&mut members);
        seal_record(KIND_PATCH_JOURNAL, &json::to_canonical(&Value::Object(members)), MAX_JOURNAL_BYTES)
    }

    /// The members of `WU-150`. An older agent reads past them, and one that is empty is not written.
    fn encode_notes(&self, members: &mut BTreeMap<String, Value>) {
        let mut put = |name: &str, value: Vec<Value>| {
            if !value.is_empty() {
                members.insert(name.to_owned(), Value::Array(value));
            }
        };
        let text = |id: &Id| Value::Str(id.as_str().to_owned());
        let Notes { seen, began, ready_since_ms, windows } = &self.notes;
        put("seen_slots", seen.pairs().map(|(name, at)| Value::Array(vec![number(name), number(at)])).collect());
        put("installs_began", began.iter().map(|at| number(*at)).collect());
        put("ready_since", ready_since_ms.iter().map(|at| number(*at)).collect());
        let windows = windows.iter().flat_map(|(hash, since)| [Value::Str(hash.to_string()), number(*since)]);
        put("windows", windows.collect());
        let relations = self.replaces.iter().map(|(newer, older)| {
            let order = self.learned.get(newer).copied().unwrap_or(0);
            Value::Array(vec![text(newer), Value::Array(older.iter().map(text).collect()), number(order)])
        });
        put("replaces", relations.collect());
        let verified = self.verified.iter().map(|(identity, order)| {
            Value::Array(vec![text(identity.update_id()), number(u64::from(identity.revision())), number(*order)])
        });
        put("verified", verified.collect());
        if self.unreadable_only_scans > 0 {
            members.insert("unreadable_only_scans".to_owned(), number(u64::from(self.unreadable_only_scans)));
        }
    }

    fn decode_notes(&mut self, members: &mut BTreeMap<String, Value>) -> Option<()> {
        let mut take = |name: &str| match members.remove(name) {
            None => Some(Vec::new()),
            Some(Value::Array(rows)) => Some(rows),
            Some(_) => None,
        };
        let pair = |value: &Value| {
            let Value::Array(pair) = value else { return None };
            let [name, at] = pair.as_slice() else { return None };
            Some((uint(name)?, uint(at)?))
        };
        self.notes.seen = SeenSlots::from_pairs(take("seen_slots")?.iter().map(pair).collect::<Option<Vec<_>>>()?);
        self.notes.began = take("installs_began")?.iter().map(uint).collect::<Option<_>>()?;
        self.notes.ready_since_ms = match take("ready_since")?.as_slice() {
            [] => None,
            [at] => Some(uint(at)?),
            _ => return None,
        };
        self.notes.windows = match take("windows")?.as_slice() {
            [] => None,
            [Value::Str(hash), since] => Some((Sha256Hex::parse(hash).ok()?, uint(since)?)),
            _ => return None,
        };
        for row in take("replaces")? {
            let Value::Array(row) = row else { return None };
            let [newer, Value::Array(older), order] = row.as_slice() else { return None };
            self.replaces.insert(id(newer)?, older.iter().map(id).collect::<Option<_>>()?);
            self.learned.insert(id(newer)?, uint(order)?);
        }
        let verified = |value: &Value| {
            let Value::Array(row) = value else { return None };
            let [update_id, revision, order] = row.as_slice() else { return None };
            Some((UpdateIdentity::new(id(update_id)?, u32::try_from(uint(revision)?).ok()?).ok()?, uint(order)?))
        };
        self.verified = take("verified")?.iter().map(verified).collect::<Option<_>>()?;
        self.unreadable_only_scans = match members.remove("unreadable_only_scans") {
            None => 0,
            Some(value) => {
                let count = small(&value)?;
                (count <= MAX_UNREADABLE_ONLY_SCANS).then_some(count)?
            }
        };
        Some(())
    }

    /// One member for everything about restarts, and none while there is nothing to say.
    fn encode_restart(&self, members: &mut BTreeMap<String, Value>) {
        let RestartNotes { snoozes_used, snooze, lost, asked_in, in_doubt, doubted_in, boot, request, taken_ms, last } =
            &self.restart;
        let without_boot = RestartNotes { boot: boot.clone(), ..RestartNotes::default() };
        if self.restart == without_boot && self.booted.is_empty() && self.sign.is_none() {
            return;
        }
        let snooze = snooze.map_or(Value::Null, |(until, length)| Value::Array(vec![or_null(until), number(length)]));
        let sign = self.sign.as_ref().map_or(Value::Null, |sign| {
            let seen = [sign.by_search, sign.by_property].map(|seen| seen.map_or(Value::Null, Value::Bool));
            let first = [id_or_null(Some(&sign.boot)), Value::Bool(sign.used)];
            Value::Array(first.into_iter().chain(seen).collect())
        });
        let mut restart = vec![
            number(u64::from(*snoozes_used)),
            snooze,
            number(u64::from(*lost)),
            id_or_null(asked_in.as_ref()),
            Value::Bool(*in_doubt),
            Value::Array(self.booted.iter().map(revision_value).collect()),
            sign,
            id_or_null(doubted_in.as_ref()),
            id_or_null(boot.as_ref()),
        ];
        // Without a request there is no more to say, and an agent from before them reads it.
        if request.is_some() || !taken_ms.is_empty() || last.is_some() {
            let request = request.as_ref().map(|(job, boot)| vec![id_or_null(Some(job)), id_or_null(Some(boot))]);
            restart.push(request.map_or(Value::Null, Value::Array));
            restart.push(Value::Array(taken_ms.iter().map(|at| number(*at)).collect()));
        }
        if let Some(LastAsked { by_request, at, asked_in, led_to, is_missed }) = last {
            let is_estimate = at.time_source == InventoryTimeSource::ServerEstimate;
            let boots = [id_or_null(Some(asked_in)), id_or_null(led_to.as_ref())];
            let first = [Value::Bool(*by_request), number(at.at_ms), Value::Bool(is_estimate)];
            restart.push(Value::Array(first.into_iter().chain(boots).chain([Value::Bool(*is_missed)]).collect()));
        }
        members.insert("restart".to_owned(), Value::Array(restart));
    }

    fn decode_restart(&mut self, members: &mut BTreeMap<String, Value>) -> Option<()> {
        let Some(restart) = members.remove("restart") else { return Some(()) };
        let Value::Array(row) = restart else { return None };
        let [
            used,
            snooze,
            lost,
            asked_in,
            Value::Bool(in_doubt),
            Value::Array(booted),
            sign,
            doubted_in,
            boot,
            later @ ..,
        ] = row.as_slice()
        else {
            return None;
        };
        // What `P3.2d3` added. A journal of before has neither.
        // The last one came after them (`P3.2d5`).
        let (later, last) = match later {
            [first @ .., last] if first.len() == 2 => (first, Some(read_last(last)?)),
            _ => (later, None),
        };
        let (request, taken_ms) = match later {
            [] => (None, Vec::new()),
            [request, Value::Array(taken)] if taken.len() <= usize::from(MAX_RESTARTS_A_DAY) => {
                let pair = |value: &Value| {
                    let Value::Array(pair) = value else { return None };
                    let [job, boot] = pair.as_slice() else { return None };
                    Some((id(job)?, id(boot)?))
                };
                (maybe(request, pair)?, taken.iter().map(uint).collect::<Option<_>>()?)
            }
            _ => return None,
        };
        self.restart = RestartNotes {
            snoozes_used: u32::try_from(uint(used)?).ok()?,
            snooze: maybe(snooze, |value| {
                let Value::Array(pair) = value else { return None };
                let [until, length] = pair.as_slice() else { return None };
                Some((maybe(until, uint)?, uint(length)?))
            })?,
            lost: u32::try_from(uint(lost)?).ok()?,
            asked_in: maybe(asked_in, id)?,
            in_doubt: *in_doubt,
            doubted_in: maybe(doubted_in, id)?,
            boot: maybe(boot, id)?,
            request,
            taken_ms,
            last,
        };
        self.booted = booted.iter().map(read_revision).collect::<Option<_>>()?;
        self.sign = maybe(sign, |value| {
            let Value::Array(row) = value else { return None };
            let [boot, Value::Bool(used), by_search, by_property] = row.as_slice() else { return None };
            let seen = |value: &Value| maybe(value, |value| if let Value::Bool(is) = value { Some(*is) } else { None });
            Some(Sign { boot: id(boot)?, used: *used, by_search: seen(by_search)?, by_property: seen(by_property)? })
        })?;
        Some(())
    }

    /// An install of ours waits for a restart in this boot, and none of this revision has waited through one already
    /// (`WU-152`, item 1).
    pub fn needs_restart(&self, present: &Id) -> bool {
        self.waiting()
            .any(|entry| entry.boot.as_ref() == Some(present) && !self.booted.contains(&entry.outcome.identity))
    }

    /// An install of ours, or a sign that was seen in this boot, still asks for a restart after a boot (`WU-153`, items 1
    /// and 2).
    pub fn is_still_required(&self, present: Option<&Id>) -> bool {
        self.waiting().any(|entry| self.booted.contains(&entry.outcome.identity))
            || self.sign.as_ref().is_some_and(|sign| sign.used && sign.is_there() && Some(&sign.boot) == present)
    }

    fn waiting(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values().filter(|entry| {
            entry.outcome.operation == OutcomeOperation::Install && entry.outcome.state == OutcomeState::RestartPending
        })
    }

    /// Windows wants a restart first, and none has come since it says so (`WU-152`, item 2).
    pub fn has_sign(&self, present: &Id) -> bool {
        self.sign.as_ref().is_some_and(|sign| !sign.used && sign.boot == *present && sign.is_there())
    }

    /// A sign from an earlier boot has not yet been ruled out after a reboot (`WU-80`, `WU-83`).
    pub fn has_prior_boot_sign(&self, present: &Id) -> bool {
        self.sign.as_ref().is_some_and(|sign| sign.boot != *present && sign.is_there())
    }

    /// Takes what a search or the property says. `None` for what was not read this time. `true` if anything changed.
    pub fn see_sign(&mut self, present: &Id, by_search: Option<bool>, by_property: Option<bool>) -> bool {
        let before = self.sign.clone();
        if by_search == Some(true) || by_property == Some(true) {
            let new = || Sign { boot: present.clone(), used: false, by_search: None, by_property: None };
            let sign = self.sign.get_or_insert_with(new);
            // It was there before the boot, and is there after it.
            sign.used |= sign.boot != *present;
            sign.boot = present.clone();
        }
        if let Some(sign) = &mut self.sign {
            sign.by_search = by_search.or(sign.by_search);
            sign.by_property = by_property.or(sign.by_property);
        }
        // Until both were read as false it is remembered that a restart did not help (`WU-153`, item 2).
        self.sign.take_if(|sign| sign.is_gone());
        before != self.sign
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
        let mut journal = Self {
            entries,
            tries,
            old_approvals,
            watched,
            installing_in: maybe(members.get("installing_in")?, id)?,
            floor: small(members.get("floor")?)?,
            next_order: uint(members.get("next_order")?)?,
            ..Self::default()
        };
        journal.decode_notes(&mut members)?;
        journal.decode_restart(&mut members)?;
        Some(journal)
    }

    /// Forgets the device this agent was. What belongs to the machine stays (`WU-116`).
    pub fn forget_device(&mut self) {
        let restart = RestartNotes {
            asked_in: self.restart.asked_in.take(),
            in_doubt: self.restart.in_doubt,
            doubted_in: self.restart.doubted_in.take(),
            boot: self.restart.boot.take(),
            taken_ms: std::mem::take(&mut self.restart.taken_ms),
            ..RestartNotes::default()
        };
        let (installing_in, sign) = (self.installing_in.take(), self.sign.take());
        let booted = std::mem::take(&mut self.booted);
        *self = Self { installing_in, sign, booted, restart, floor: self.floor, ..Self::default() };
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

    /// What each update replaces, as far as it is remembered (`WU-50`).
    pub const fn replaces(&self) -> &BTreeMap<Id, BTreeSet<Id>> {
        &self.replaces
    }

    /// The updates whose install was verified here, and that still count (`WU-50`).
    pub fn verified(&self) -> BTreeSet<Id> {
        self.verified.keys().map(|identity| identity.update_id().clone()).collect()
    }

    fn note_verified(&mut self, identity: &UpdateIdentity) {
        self.next_order = self.next_order.saturating_add(1);
        self.verified.insert(identity.clone(), self.next_order);
    }

    /// The revisions that count as verified, and everything that they stand for.
    pub fn verified_and_replaced(&self) -> (Vec<UpdateIdentity>, BTreeSet<Id>) {
        (self.verified.keys().cloned().collect(), self.reached_from(&self.verified()))
    }

    /// Everything that these replace, directly or through others.
    fn reached_from(&self, newer: &BTreeSet<Id>) -> BTreeSet<Id> {
        let mut reached = BTreeSet::new();
        let mut open: Vec<&Id> = newer.iter().collect();
        while let Some(newer) = open.pop() {
            for older in self.replaces.get(newer).into_iter().flatten() {
                if reached.insert(older.clone()) {
                    open.push(older);
                }
            }
        }
        reached
    }

    /// Learns what a search says about what replaces what (`WU-50`). `offered` are the updates that it returned as missing,
    /// so none of them counts as verified any more, and neither do those that are `gone`. `true` if anything changed.
    ///
    /// **Nothing is forgotten because a search does not name it:** updates may be paused, or a server may offer nothing for a
    /// moment.
    pub fn learn(&mut self, offered: &BTreeMap<Id, BTreeSet<Id>>, gone: &BTreeSet<UpdateIdentity>) -> bool {
        let before = (self.replaces.clone(), self.verified.clone());
        for (newer, older) in offered.iter().filter(|(_, older)| !older.is_empty()) {
            let row = self.replaces.entry(newer.clone()).or_default();
            if !older.is_subset(row) {
                row.extend(older.iter().cloned());
                self.next_order = self.next_order.saturating_add(1);
                self.learned.insert(newer.clone(), self.next_order);
            }
        }
        self.verified.retain(|identity, _| !offered.contains_key(identity.update_id()) && !gone.contains(identity));

        let standing: BTreeSet<Id> = offered.keys().cloned().chain(self.unsettled()).collect();
        self.forget_what_is_covered(&standing);
        self.make_room(&standing);
        let (replaces, learned) = (&self.replaces, &mut self.learned);
        // One that replaces nothing stands for nothing.
        self.verified.retain(|identity, _| replaces.contains_key(identity.update_id()));
        learned.retain(|newer, _| replaces.contains_key(newer));
        before != (self.replaces.clone(), self.verified.clone())
    }

    /// Forgets the row of an update when everybody who replaces it names all that it replaces as well: each definition of
    /// Defender names every earlier one. The row of one that stands for itself is needed, unless it is verified and one that
    /// covers it is too.
    fn forget_what_is_covered(&mut self, standing: &BTreeSet<Id>) {
        let verified = self.verified();
        let is_covered = |(update, older): &(&Id, &BTreeSet<Id>)| {
            let mut namers = self.replaces.iter().filter(|(_, olds)| olds.contains(*update)).peekable();
            let is_needed = namers.peek().is_none() || standing.contains(*update);
            let mut by_verified = !verified.contains(*update);
            !is_needed
                && namers.all(|(newer, olds)| {
                    by_verified |= verified.contains(newer);
                    older.is_subset(olds)
                })
                && by_verified
        };
        let covered: Vec<Id> = self.replaces.iter().filter(is_covered).map(|(update, _)| update.clone()).collect();
        for update in covered {
            self.replaces.remove(&update);
        }
    }

    /// Lets rows go while there are more than there is room for: the oldest first, and those that a verified, an open
    /// or an offered update needs after all others.
    fn make_room(&mut self, standing: &BTreeSet<Id>) {
        let mut left: usize = self.replaces.values().map(BTreeSet::len).sum();
        if left > MAX_RELATIONS || self.replaces.len() > MAX_REPLACING {
            let mut needed: BTreeSet<Id> = standing.iter().cloned().chain(self.verified()).collect();
            needed.extend(self.reached_from(&needed));
            let age = |newer: &Id| (needed.contains(newer), self.learned.get(newer).copied().unwrap_or(0));
            let mut rows: Vec<Id> = self.replaces.keys().cloned().collect();
            rows.sort_by_key(age);
            for newer in rows {
                if left <= MAX_RELATIONS && self.replaces.len() <= MAX_REPLACING {
                    break;
                }
                left -= self.replaces.remove(&newer).map_or(0, |older| older.len());
            }
        }
        while self.verified.len() > MAX_VERIFIED {
            let oldest = self.verified.iter().min_by_key(|(_, order)| **order).map(|(identity, _)| identity.clone());
            let _ = oldest.and_then(|identity| self.verified.remove(&identity));
        }
    }

    /// An install begins now. Those that are too old to matter go (`WU-70`).
    pub fn install_began(&mut self, at_ms: u64) {
        self.notes.began.retain(|began| began.saturating_add(BEGAN_FOR_MS) >= at_ms);
        self.notes.began.insert(at_ms);
        while self.notes.began.len() > MAX_BEGAN {
            self.notes.began.pop_first();
        }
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
        if outcome.state == OutcomeState::Verified {
            self.note_verified(&outcome.identity);
        }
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

    /// Whether an install of OwnRMM's own of this revision has no final result yet (`WU-164`).
    pub fn has_open_own_install(&self, identity: &UpdateIdentity) -> bool {
        let ours = |entry: &Entry| entry.outcome.operation == OutcomeOperation::Install;
        self.entries
            .values()
            .any(|entry| ours(entry) && entry.outcome.identity == *identity && entry.outcome.state.is_open())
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
        if let RawBoot::Is(present) = present {
            changed |= self.restart_in(present);
        }
        // Where no boot is named, a search said that a restart is due, and a search says when it no longer is.
        let ours = |entry: &&mut Entry| entry.outcome.operation == OutcomeOperation::Install && entry.boot.is_some();
        for entry in self.entries.values_mut().filter(ours) {
            let still_waits = entry.outcome.state == OutcomeState::RestartPending;
            if (entry.crossed && !still_waits) || !entry.outcome.state.is_open() || same(entry.boot.as_ref()) {
                continue;
            }
            entry.crossed = true;
            changed = true;
            if entry.outcome.state == OutcomeState::RestartPending {
                self.booted.insert(entry.outcome.identity.clone());
                while self.booted.len() > MAX_JOURNAL_ENTRIES {
                    self.booted.pop_first();
                }
            }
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

    /// What is kept of a restart belongs to the boot in which Windows was asked, and the count of lost notices starts again
    /// (`WU-90`, `WU-153`).
    fn restart_in(&mut self, present: &Id) -> bool {
        let before = self.restart.clone();
        let notes = &mut self.restart;
        if std::mem::take(&mut notes.in_doubt) {
            // Whatever this boot is, Windows may have been asked in it.
            notes.doubted_in = Some(present.clone());
        }
        if notes.boot.as_ref().is_some_and(|boot| boot != present) {
            notes.lost = 0;
        }
        notes.boot = Some(present.clone());
        for asked in [&mut notes.asked_in, &mut notes.doubted_in] {
            asked.take_if(|asked| asked != present);
        }
        before != *notes
    }

    /// Whether nothing restarts by policy in this boot any more (`WU-82`, `WU-116`).
    pub fn is_closed(&self, present: &Id) -> bool {
        self.restart.in_doubt
            || [&self.restart.asked_in, &self.restart.doubted_in]
                .into_iter()
                .any(|closed| closed.as_ref() == Some(present))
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
        let (mut changed, mut worked, mut verified) = (false, false, false);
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
                verified |= next == OutcomeState::Verified;
                worked |= next == OutcomeState::Verified && !entry.was_observed();
                if entry.crossed {
                    // The boot that is named there is over. If nothing names this one (`WU-114`), no boot can end the
                    // wait, and the next start of the agent does. Before post-boot settling (`WU-34`, `WU-83`), keep
                    // `crossed` set so an early `RestartRequired` does not end the wait for a settled scan.
                    entry.boot = present.cloned();
                    entry.crossed = !settled || present.is_none();
                }
            }
        }
        if verified {
            self.note_verified(identity);
        }
        if worked {
            // It worked. If somebody removes it and it is offered again, that is a new beginning (`WU-36`).
            self.tries_mut(identity).installs = 0;
            self.booted.remove(identity);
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
        journal.notes.seen = SeenSlots::from_pairs((0..200).map(|n| (latest - n, latest)));
        journal.notes.began = (0..256).map(|n| latest - n).collect();
        journal.notes.ready_since_ms = Some(latest);
        journal.notes.windows = Some((Sha256Hex([0xff; 32]), latest));
        for n in 0..MAX_RELATIONS {
            journal.replaces.entry(id_of(n % MAX_REPLACING)).or_default().insert(id_of(10_000 + n));
        }
        journal.learned = (0..MAX_REPLACING).map(|n| (id_of(n), latest)).collect();
        journal.verified = (0..MAX_VERIFIED).map(|n| (identity(n), latest)).collect();
        journal.unreadable_only_scans = MAX_UNREADABLE_ONLY_SCANS;
        assert_eq!(journal.save(driver.storage(), driver.rng()), Ok(()));
        assert_eq!(Journal::open(driver.storage()).0, journal);

        // `Q-227`: corrupt `unreadable_only_scans > 3` is rejected and resets to 0 on open, and `forget_device` resets it.
        let mut bad_journal = Journal { unreadable_only_scans: MAX_UNREADABLE_ONLY_SCANS + 1, ..Journal::default() };
        let raw_bad = bad_journal.encode().expect("encode");
        assert!(Journal::decode(&raw_bad).is_none(), "values above 3 must fail decode");
        bad_journal.unreadable_only_scans = MAX_UNREADABLE_ONLY_SCANS;
        bad_journal.forget_device();
        assert_eq!(bad_journal.unreadable_only_scans, 0);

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

    /// What a search found: each update with those that it replaces.
    fn search(rows: &[(usize, &[usize])]) -> BTreeMap<Id, BTreeSet<Id>> {
        rows.iter().map(|(newer, older)| (id_of(*newer), older.iter().map(|n| id_of(*n)).collect())).collect()
    }

    fn revision(n: usize) -> UpdateIdentity {
        UpdateIdentity::new(id_of(n), 1).expect("a name")
    }

    #[test]
    fn wu_150_nothing_is_forgotten_because_a_search_does_not_name_it() {
        let (mut journal, none) = (Journal::default(), BTreeSet::new());
        assert!(journal.learn(&search(&[(1, &[]), (2, &[1]), (3, &[2])]), &none));
        journal.note_verified(&revision(3));
        for offered in [&[][..], &[(1, &[][..])], &[(7, &[])]] {
            assert!(!journal.learn(&search(offered), &none), "nothing new, nothing to write");
        }
        assert_eq!(journal.replaces(), &search(&[(2, &[1]), (3, &[2])]));
        assert_eq!(journal.verified_and_replaced(), (vec![revision(3)], BTreeSet::from([id_of(1), id_of(2)])));
        // One that is offered again is not there, also after it has gone from the offer.
        assert!(journal.learn(&search(&[(3, &[2])]), &none));
        assert!(!journal.learn(&search(&[(1, &[])]), &none));
        assert!(journal.verified().is_empty());
        // Neither is one that is no longer among what is installed.
        journal.note_verified(&revision(3));
        assert!(!journal.learn(&search(&[]), &BTreeSet::from([revision(4)])));
        assert!(journal.learn(&search(&[]), &BTreeSet::from([revision(3)])));
        assert!(journal.verified().is_empty());
        // One that replaces nothing is not kept.
        journal.note_verified(&revision(1));
        assert!(journal.learn(&search(&[]), &none));
        assert!(journal.verified().is_empty());
    }

    #[test]
    fn wu_150_a_new_definition_every_day_for_years_crowds_nothing_out() {
        let (mut journal, none) = (Journal::default(), BTreeSet::new());
        journal.learn(&search(&[(1, &[]), (3, &[1])]), &none);
        journal.note_verified(&revision(3));
        // Each names every earlier one, is installed by Windows, and is gone from the offer the next day.
        for day in 0..1_500 {
            let earlier: Vec<usize> = (10_000..10_000 + day).collect();
            journal.learn(&search(&[(1, &[]), (10_000 + day, &earlier)]), &none);
            journal.note_verified(&revision(10_000 + day));
        }
        journal.learn(&search(&[(1, &[])]), &none);
        assert_eq!(journal.replaces().len(), 2, "the newest definition stands for all of them");
        assert_eq!(journal.verified(), BTreeSet::from([id_of(3), id_of(11_499)]));
        assert_eq!(journal.reached_from(&BTreeSet::from([id_of(3)])), BTreeSet::from([id_of(1)]));
    }

    #[test]
    fn wu_150_a_row_that_somebody_needs_is_not_covered() {
        let (rows, none) = ([(2, &[1][..]), (3, &[1, 2])], BTreeSet::new());
        // Nobody needs the second: the third names all that it replaces.
        let mut journal = Journal::default();
        journal.learn(&search(&rows), &none);
        assert_eq!(journal.replaces().len(), 2, "both are on offer");
        journal.learn(&search(&[]), &none);
        assert_eq!(journal.replaces(), &search(&rows[1..]));
        // The second is there, and the third is not.
        let mut journal = Journal::default();
        journal.learn(&search(&rows), &none);
        journal.note_verified(&revision(2));
        journal.learn(&search(&[]), &none);
        assert_eq!((journal.replaces().len(), journal.verified()), (2, BTreeSet::from([id_of(2)])));
        // The fourth names the second alone, and reaches the first through it.
        let mut journal = Journal::default();
        journal.learn(&search(&[rows[0], rows[1], (4, &[2])]), &none);
        journal.learn(&search(&[]), &none);
        assert_eq!(journal.replaces().len(), 3);
        // Two that replace each other cover nobody, and nobody looks for ever.
        let mut journal = Journal::default();
        journal.learn(&search(&[(7, &[8]), (8, &[7])]), &none);
        journal.learn(&search(&[]), &none);
        assert_eq!((journal.replaces().len(), journal.reached_from(&BTreeSet::from([id_of(7)])).len()), (2, 2));
    }

    #[test]
    fn wu_150_when_there_is_no_room_the_oldest_that_nobody_needs_goes_first() {
        let (mut journal, none) = (Journal::default(), BTreeSet::new());
        journal.learn(&search(&[(3, &[2]), (2, &[1])]), &none);
        journal.note_verified(&revision(3));
        let many = |from: usize, count: usize| -> BTreeSet<Id> { (from..from + count).map(id_of).collect() };
        for (newer, from) in [(50_000, 10_000), (50_001, 20_000), (50_002, 30_000)] {
            journal.learn(&BTreeMap::from([(id_of(newer), many(from, 2_000))]), &none);
        }
        let kept: Vec<_> = journal.replaces().keys().cloned().collect();
        assert_eq!(kept, [id_of(2), id_of(3), id_of(50_001), id_of(50_002)]);

        let mut journal = Journal::default();
        let rows = (0..MAX_REPLACING + 5).map(|n| (id_of(1_000 + n), BTreeSet::from([id_of(90_000 + n)])));
        for row in rows {
            journal.learn(&BTreeMap::from([row]), &none);
        }
        assert_eq!(journal.replaces().len(), MAX_REPLACING);
        assert!(!journal.replaces().contains_key(&id_of(1_004)) && journal.replaces().contains_key(&id_of(1_005)));

        let mut journal = Journal::default();
        for n in 0..MAX_VERIFIED + 3 {
            journal.learn(&search(&[(1_000 + n, &[90_000 + n])]), &none);
            journal.note_verified(&revision(1_000 + n));
        }
        journal.learn(&search(&[]), &none);
        assert_eq!(journal.verified().len(), MAX_VERIFIED);
        assert!(!journal.verified().contains(&id_of(1_002)) && journal.verified().contains(&id_of(1_003)));
    }

    #[test]
    fn wu_150_what_somebody_else_installed_counts_as_verified_and_old_installs_go() {
        let mut journal = Journal::default();
        let at = Moment { at_ms: 1, time_source: InventoryTimeSource::ServerEstimate };
        let observed = |n, state| PatchOutcome {
            outcome_id: id_of(n),
            operation: OutcomeOperation::Observed,
            identity: UpdateIdentity::new(id_of(n), 1).expect("a name"),
            state,
            started: at,
            changed: at,
            licence_accepted: false,
            hresult: None,
            policy_sha256: None,
        };
        assert!(journal.observe(observed(1, OutcomeState::Verified)));
        assert!(journal.observe(observed(2, OutcomeState::RestartPending)));
        assert_eq!(journal.verified(), BTreeSet::from([id_of(1)]));

        let day = 86_400_000;
        for at in [100 * day, 110 * day, 117 * day] {
            journal.install_began(at);
        }
        assert_eq!(journal.notes.began.len(), 3, "seventeen days");
        journal.install_began(118 * day);
        assert_eq!(journal.notes.began, BTreeSet::from([110 * day, 117 * day, 118 * day]));
        for n in 0..1_000 {
            journal.install_began(118 * day + n);
        }
        assert_eq!(journal.notes.began.len(), MAX_BEGAN);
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
