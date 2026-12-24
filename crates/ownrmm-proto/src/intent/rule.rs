//! A rule, signed once for many runs (`SI-76` to `SI-86`): the statement, the times of a schedule, and the PC's record of
//! what ran.
//!
//! Nothing here knows a time zone. The statement carries the offsets from UTC for its whole life (`SI-78`), so the PC,
//! the signing tool and the server work out the same instants with the same few lines.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::script::{Action, Asked, Pc, SignedStatement, Target, attach, seal};
use super::trust::KeyList;
use super::{
    Field, KEY_LIST_LIFE_MS, Refusal, SIGNER_CLOCK_MS, STATEMENT_BYTES, WALL_CLOCK_MS, check_envelope, life_is_valid,
    open_with, write_payload,
};
use crate::alert::is_valid_alert_kind;
use crate::encoding::{FixedBytes, Id};
use crate::error::EncodeError;
use crate::sign::{Envelope, PublicKey, Purpose, SigningKey};

/// The `kind` of a rule's statement (`SI-76`).
pub(super) const KIND_RULE: &str = "rule";
/// The longest life of a rule's statement: 400 days, and the 10 minutes of [`SIGNER_CLOCK_MS`] (`SI-76`).
pub const RULE_LIFE_MS: u64 = KEY_LIST_LIFE_MS + SIGNER_CLOCK_MS;
/// The offsets of one schedule (`SI-77`).
pub const RULE_OFFSETS: usize = 16;
/// How long before the first slot's day the offsets begin at least, so that the one before a change is there (`SI-78`).
pub const RULE_OFFSETS_BEFORE_MS: u64 = 2 * 24 * 60 * 60 * 1000;
/// The shortest and the longest window of a slot, in seconds (`SI-77`).
pub const START_WITHIN_S: std::ops::RangeInclusive<u32> = 1_200..=2_678_400;
/// The least and the longest time between two runs that an alert set off, in seconds (`SI-77`).
pub const ALERT_GAP_S: std::ops::RangeInclusive<u32> = 300..=604_800;
/// How far a clock may be behind a slot that has begun: the estimate of the server's time can be a little behind
/// (`SI-81`, item 2).
const SLOT_EARLY_MS: u64 = 60 * 1000;
/// The rules that a PC remembers (`SI-82`).
pub const RULE_ENTRIES: usize = 512;
/// The runs that a PC remembers of one rule (`SI-82`).
pub const RULE_RUNS: usize = 100;

const MINUTE_MS: u64 = 60 * 1000;
const DAY_MS: u64 = 24 * 60 * MINUTE_MS;
const DAY_MIN: i64 = 24 * 60;
/// How long the last run still counts (`SI-82`, item 2): longer than a week, which is the longest gap and, but for a change
/// of the clock, the longest window.
const LAST_RUN_COUNTS_MS: u64 = 9 * DAY_MS;
/// How many local days around a moment are looked at: a week, and one for the offset on each side.
const DAYS_AROUND: i64 = 9;

/// From when on which offset from UTC holds (`SI-78`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtcOffset {
    /// The moment from which it holds, a whole minute.
    pub from_ms: u64,
    /// Minutes east of UTC: -720 to 840.
    pub utc_offset_min: i16,
}

/// The times of a schedule (`SI-77`, `SI-78`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTimes {
    /// The days, Monday first: 1 to 127.
    pub weekdays: u8,
    /// The minute of the local day: 0 to 1439.
    pub local_minute: u16,
    /// The offsets of the time zone for the statement's whole life, in ascending order.
    pub offsets: Vec<UtcOffset>,
    /// How long after a slot its run may start, if the next slot does not come first: 1,200 to 2,678,400 seconds.
    pub start_within_s: u32,
}

impl RuleTimes {
    fn is_valid(&self, signed_ms: u64) -> bool {
        (1..=127).contains(&self.weekdays)
            && self.local_minute < 1440
            && START_WITHIN_S.contains(&self.start_within_s)
            && (1..=RULE_OFFSETS).contains(&self.offsets.len())
            && self
                .offsets
                .first()
                .is_some_and(|first| first.from_ms.saturating_add(RULE_OFFSETS_BEFORE_MS) <= signed_ms)
            && self.offsets.windows(2).all(|pair| matches!(pair, [a, b] if a.from_ms < b.from_ms))
            && self
                .offsets
                .iter()
                .all(|offset| offset.from_ms % MINUTE_MS == 0 && (-720..=840).contains(&offset.utc_offset_min))
    }

    /// The slot of one local day, whether or not the schedule runs on it (`SI-78`): of a local time that occurs twice the
    /// second instant, and of one that does not occur the instant that the offset before the change gives.
    fn instant(&self, day: i64) -> Option<u64> {
        let local_min = day.checked_mul(DAY_MIN)?.checked_add(i64::from(self.local_minute))?;
        let mut before_gap = None;
        let mut held = None;
        for (index, offset) in self.offsets.iter().enumerate() {
            let minutes = local_min.checked_sub(i64::from(offset.utc_offset_min))?;
            let at_ms = minutes.checked_mul(i64::try_from(MINUTE_MS).ok()?)?;
            let begins = index == 0 || i64::try_from(offset.from_ms).is_ok_and(|from_ms| at_ms >= from_ms);
            if !begins {
                continue;
            }
            before_gap = Some(at_ms);
            let next = self.offsets.get(index + 1);
            if next.is_none_or(|next| i64::try_from(next.from_ms).is_ok_and(|from_ms| at_ms < from_ms)) {
                held = Some(at_ms);
            }
        }
        held.or(before_gap).and_then(|at_ms| u64::try_from(at_ms).ok())
    }

    /// The slots of the days around a moment, in ascending order.
    fn around(&self, now_ms: u64) -> impl Iterator<Item = u64> + '_ {
        let today = i64::try_from(now_ms / DAY_MS).unwrap_or(i64::MAX - DAYS_AROUND);
        (today - DAYS_AROUND..=today + DAYS_AROUND)
            // 1970-01-01 was a Thursday.
            .filter(|day| (self.weekdays >> (day + 3).rem_euclid(7)) & 1 == 1)
            .filter_map(|day| self.instant(day))
    }

    /// The latest slot that is not later than `now_ms`.
    #[must_use]
    pub fn latest(&self, now_ms: u64) -> Option<u64> {
        self.around(now_ms).filter(|slot| *slot <= now_ms).max()
    }

    /// The first slot that is later than `now_ms`.
    #[must_use]
    pub fn next(&self, now_ms: u64) -> Option<u64> {
        self.around(now_ms).filter(|slot| *slot > now_ms).min()
    }

    /// When the window of a slot ends (`SI-79`).
    #[must_use]
    pub fn window_ends(&self, slot_ms: u64) -> u64 {
        let end_ms = slot_ms.saturating_add(u64::from(self.start_within_s) * 1000);
        self.next(slot_ms).map_or(end_ms, |next| end_ms.min(next))
    }
}

/// What sets a rule off (`SI-77`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignedTrigger {
    /// Set times. The PC judges them by itself.
    Schedule(RuleTimes),
    /// The PC enrolled. That is the server's word (`SI-80`): it runs once under this rule.
    Enrollment {},
    /// An alert opened. That is the server's word (`SI-80`), so the two limits are what bounds it.
    Alert {
        /// The kind of alert, which is shown and never judged.
        alert_kind: String,
        /// The least time between two runs: 300 to 604,800 seconds.
        gap_s: u32,
        /// The most runs in any 24 hours: 1 to 100.
        runs_per_day: u32,
    },
}

impl SignedTrigger {
    fn is_valid(&self, signed_ms: u64) -> bool {
        match self {
            Self::Schedule(times) => times.is_valid(signed_ms),
            Self::Enrollment {} => true,
            Self::Alert { alert_kind, gap_s, runs_per_day } => {
                is_valid_alert_kind(alert_kind)
                    && ALERT_GAP_S.contains(gap_s)
                    && usize::try_from(*runs_per_day).is_ok_and(|runs| (1..=RULE_RUNS).contains(&runs))
            }
        }
    }
}

/// An operator allows one script to run whenever a rule is set off, within limits that the PC checks (`SI-76`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleStatement {
    /// The tenant.
    pub tenant_id: Id,
    /// The rule. The PC counts its runs by it.
    pub rule_id: Id,
    /// The one PC, or `None` for every PC of the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    /// `true` when it is for every PC of the tenant, also one that joins later. Never `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_pc: Option<bool>,
    /// When it was signed, by the signer's clock. The newest one counts (`SI-82`).
    pub signed_ms: u64,
    /// The end date.
    pub expires_ms: u64,
    /// What sets it off, and how often it may.
    pub trigger: SignedTrigger,
    /// What runs.
    pub action: Action,
}

impl RuleStatement {
    /// Signs it, as the operator's tool does. The server never holds the key.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not an operator's or the statement breaks a rule of `SI-76` to `SI-78`.
    pub fn sign(&self, key: &SigningKey) -> Result<Envelope, EncodeError> {
        seal(key, self.is_valid(), || self.to_payload())
    }

    /// This statement with a signature that was made somewhere else, as the server puts the two together again
    /// (`SI-50`, item 3).
    ///
    /// # Errors
    ///
    /// [`Refusal::Malformed`] when no such statement can be signed, and [`Refusal::BadSignature`] when the signature
    /// is not `key`'s over exactly this statement.
    pub fn with_signature(&self, key: &PublicKey, signature: &FixedBytes<64>) -> Result<Envelope, Refusal> {
        attach(key, signature, self.is_valid(), || self.to_payload())
    }

    /// Reads a rule's statement as the honest server does before a run (`MT-170`): signed by a key that the list names for
    /// scripts now. **It judges nothing else**: a PC does, with [`super::check_script`].
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of the first of rows 5 to 9 of `SI-30` that fails.
    pub fn read(envelope: &Envelope, keys: &KeyList) -> Result<Self, Refusal> {
        check_envelope(envelope, Purpose::Script, STATEMENT_BYTES)?;
        let opened = open_with(envelope, Purpose::Script, keys.script_keys())?;
        match SignedStatement::from_payload(opened.bytes)? {
            SignedStatement::Rule(rule) => Ok(rule),
            SignedStatement::Once(_) => Err(Refusal::Unsupported),
        }
    }

    pub(super) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        write_payload(self, Some(KIND_RULE), STATEMENT_BYTES)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.target.as_ref().is_none_or(Target::is_valid)
            && matches!((&self.target, self.every_pc), (Some(_), None) | (None, Some(true)))
            && life_is_valid(self.signed_ms, self.expires_ms, RULE_LIFE_MS)
            && self.trigger.is_valid(self.signed_ms)
            && self.action.is_valid()
            && self.action.secret_env.is_empty()
    }

    /// Row 15 of `SI-84`: whether an offer runs what was signed. The job's identifier and times are the server's word and
    /// bind nothing.
    pub(super) fn covers(&self, asked: &Asked<'_>) -> Result<(), Refusal> {
        if asked.salt.is_some() {
            return Err(Refusal::Mismatch(Field::SecretEnv));
        }
        let offered = Action::of(&asked.offer.script, asked.offer.timeout_s, asked.offer.output_cap_bytes, None)?;
        self.action.covers(&offered)
    }

    /// Rows 16 to 18 of `SI-84`: the run that this statement allows now. `accepted` is the run that was fixed when the PC
    /// accepted the job (`SI-79`, item 1), and `started` the one that this start has recorded already (`SI-85`).
    pub(super) fn run_now(
        &self,
        pc: &Pc<'_>,
        accepted: Option<&RuleRun>,
        started: Option<&RuleRun>,
    ) -> Result<RuleRun, Refusal> {
        let entry = pc.ledger.rules().get(&self.rule_id);
        if let Some(entry) = entry {
            // What was taken back covers every older statement, and says so (`SI-100`, item 2).
            if entry.withdrawn && self.signed_ms <= entry.signed_ms {
                return Err(Refusal::Withdrawn);
            }
            if self.signed_ms < entry.signed_ms {
                return Err(Refusal::Superseded);
            }
        }
        if pc.on_probation {
            return Err(Refusal::OnProbation);
        }
        let server_ms = pc.clocks.server_ms.ok_or(Refusal::NoTime)?;
        let wall_ms = pc.clocks.wall_ms;
        if server_ms.abs_diff(wall_ms) > SIGNER_CLOCK_MS {
            return Err(Refusal::ClocksDiffer);
        }
        if entry.is_none() && pc.ledger.rules().is_full() {
            return Err(Refusal::NoRoom);
        }
        let entry = entry.cloned().unwrap_or_default();
        // A start that is recorded finds its own run, or something else has taken its place.
        if started
            .is_some_and(|run| run.rule_id != self.rule_id || run.signed_ms != self.signed_ms || !entry.holds(run))
        {
            return Err(Refusal::AlreadyUsed);
        }
        let ran = |ran: Ran| RuleRun { rule_id: self.rule_id.clone(), signed_ms: self.signed_ms, ran };
        match &self.trigger {
            SignedTrigger::Schedule(times) => {
                let moment = Moment {
                    earlier_ms: server_ms.min(wall_ms),
                    // The floor can be a day ahead (`SI-24`).
                    later_ms: server_ms.max(wall_ms).max(pc.clocks.signed_floor_ms.saturating_sub(WALL_CLOCK_MS)),
                };
                if let Some(RuleRun { ran: Ran::Slot(slot_ms), .. }) = started {
                    return times.is_open(*slot_ms, &moment).map(|()| ran(Ran::Slot(*slot_ms)));
                }
                let first_ms = self.signed_ms.saturating_sub(SIGNER_CLOCK_MS);
                let fixed = match accepted {
                    Some(RuleRun { ran: Ran::Slot(slot_ms), .. }) => Some(*slot_ms),
                    _ => None,
                };
                let used_ms = entry.slot_ms;
                times
                    .free_slot(&moment, fixed, first_ms, used_ms, pc.ledger.mark_ms())
                    .map(|slot_ms| ran(Ran::Slot(slot_ms)))
            }
            SignedTrigger::Enrollment {} => {
                let key = FixedBytes(pc.device_key.to_bytes());
                if started.is_none() && entry.enrolled.as_ref() == Some(&key) {
                    return Err(Refusal::AlreadyUsed);
                }
                if self.signed_ms <= pc.ledger.mark_ms() {
                    return Err(Refusal::TooOld);
                }
                Ok(ran(Ran::Enrollment(key)))
            }
            SignedTrigger::Alert { alert_kind: _, gap_s, runs_per_day } => {
                if let Some(run) = started {
                    return Ok(run.clone());
                }
                if wall_ms <= pc.ledger.mark_ms() {
                    return Err(Refusal::NotYet);
                }
                let latest_ms = entry.runs.last().copied();
                let too_soon = latest_ms.is_some_and(|latest_ms| {
                    wall_ms < latest_ms.saturating_add(u64::from(*gap_s).saturating_mul(1000))
                });
                // A newer signature starts the count again, and not the gap (`SI-82`, item 1).
                let counted = if self.signed_ms > entry.signed_ms {
                    0
                } else {
                    entry.runs.iter().filter(|run_ms| run_ms.saturating_add(DAY_MS) > wall_ms).count()
                };
                if too_soon || usize::try_from(*runs_per_day).is_ok_and(|most| counted >= most) {
                    return Err(Refusal::TooOften);
                }
                Ok(ran(Ran::Alert(wall_ms)))
            }
        }
    }
}

/// The two clocks that agree, for a window (`SI-81`, item 2).
struct Moment {
    /// Both have reached it.
    earlier_ms: u64,
    /// One of them has, or the signed floor is a day past it.
    later_ms: u64,
}

impl RuleTimes {
    /// Whether a run of this slot may start now.
    fn is_open(&self, slot_ms: u64, moment: &Moment) -> Result<(), Refusal> {
        if moment.later_ms >= self.window_ends(slot_ms) {
            return Err(Refusal::OutsideTimes);
        }
        if moment.earlier_ms.saturating_add(SLOT_EARLY_MS) < slot_ms {
            let one_has = moment.later_ms.saturating_add(SLOT_EARLY_MS) >= slot_ms;
            return Err(if one_has { Refusal::NotYet } else { Refusal::OutsideTimes });
        }
        Ok(())
    }

    /// The slot that a run takes now: the one that was fixed when the job was accepted, or the earliest that is open and
    /// free (`SI-79`).
    fn free_slot(
        &self,
        moment: &Moment,
        fixed: Option<u64>,
        first_ms: u64,
        used_ms: u64,
        mark_ms: u64,
    ) -> Result<u64, Refusal> {
        let mut refusal = Refusal::OutsideTimes;
        let mut slots: Vec<u64> = match fixed {
            Some(slot_ms) => vec![slot_ms],
            None => self.around(moment.earlier_ms).collect(),
        };
        slots.sort_unstable();
        for slot_ms in slots {
            let judged = if let Err(why) = self.is_open(slot_ms, moment) {
                why
            } else if slot_ms < first_ms {
                Refusal::OutsideTimes
            } else if slot_ms <= used_ms {
                Refusal::AlreadyUsed
            } else if slot_ms <= mark_ms {
                Refusal::TooOld
            } else {
                return Ok(slot_ms);
            };
            // A slot that comes in a moment says more than one that is used, and that more than one that is not open.
            if judged != Refusal::OutsideTimes {
                refusal = judged;
            }
        }
        Err(refusal)
    }
}

/// What a run of a rule was (`SI-82`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ran {
    /// That of one slot of a schedule.
    Slot(u64),
    /// That of an alert, at this time by the PC's own clock.
    Alert(u64),
    /// The onboarding of the PC that has this key.
    Enrollment(FixedBytes<32>),
}

/// One run of a rule, as the PC counts it. It is fixed when the PC accepts the job, and kept with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRun {
    /// The rule.
    pub rule_id: Id,
    /// When the statement was signed that allows it.
    pub signed_ms: u64,
    /// Which run it is.
    pub ran: Ran,
}

/// An operator takes back a rule's statement and every older one (`SI-86`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawnRule {
    /// The rule.
    pub rule_id: Id,
    /// When the statement was signed.
    pub signed_ms: u64,
}

/// What a PC remembers of one rule (`SI-82`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleEntry {
    signed_ms: u64,
    withdrawn: bool,
    slot_ms: u64,
    runs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrolled: Option<FixedBytes<32>>,
}

impl RuleEntry {
    fn holds(&self, run: &RuleRun) -> bool {
        match &run.ran {
            Ran::Slot(slot_ms) => self.slot_ms == *slot_ms,
            Ran::Alert(run_ms) => self.runs.contains(run_ms),
            Ran::Enrollment(key) => self.enrolled.as_ref() == Some(key),
        }
    }

    /// Goes by a statement that is newer than what is known.
    fn renew(&mut self, signed_ms: u64) {
        if signed_ms > self.signed_ms {
            self.signed_ms = signed_ms;
            self.withdrawn = false;
            // The count starts again. The latest run still holds the gap.
            self.runs = self.runs.last().copied().into_iter().collect();
        }
    }

    fn add(&mut self, ran: &Ran) {
        match ran {
            Ran::Slot(slot_ms) => self.slot_ms = self.slot_ms.max(*slot_ms),
            Ran::Enrollment(key) => self.enrolled = Some(*key),
            Ran::Alert(run_ms) => {
                self.runs.push(*run_ms);
                self.runs.sort_unstable();
                // By the latest run and by no clock, so that one that went ahead and came back forgets nothing.
                let latest_ms = self.runs.last().copied().unwrap_or(0);
                self.runs.retain(|run_ms| *run_ms == latest_ms || run_ms.saturating_add(DAY_MS) > latest_ms);
                let over = self.runs.len().saturating_sub(RULE_RUNS);
                self.runs.drain(..over);
            }
        }
    }

    /// Whether a signature can be alive for which this entry still counts (`SI-82`, item 2).
    fn counts(&self, signed_floor_ms: u64) -> bool {
        let last_ms = self.runs.last().copied().unwrap_or(0).max(self.slot_ms);
        let until_ms = self.signed_ms.saturating_add(RULE_LIFE_MS).max(last_ms.saturating_add(LAST_RUN_COUNTS_MS));
        self.enrolled.is_some() || until_ms.saturating_add(WALL_CLOCK_MS) > signed_floor_ms
    }
}

/// The rules that a PC has run or that were taken back: a part of its ledger (`SI-82`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "BTreeMap<Id, RuleEntry>")]
pub struct RuleRuns(BTreeMap<Id, RuleEntry>);

impl TryFrom<BTreeMap<Id, RuleEntry>> for RuleRuns {
    type Error = &'static str;

    fn try_from(entries: BTreeMap<Id, RuleEntry>) -> Result<Self, Self::Error> {
        let ascending = |entry: &RuleEntry| entry.runs.windows(2).all(|pair| matches!(pair, [a, b] if a <= b));
        if entries.len() > RULE_ENTRIES
            || entries.values().any(|entry| entry.runs.len() > RULE_RUNS || !ascending(entry))
        {
            return Err("more than a record of rules holds");
        }
        Ok(Self(entries))
    }
}

impl RuleRuns {
    fn get(&self, rule_id: &Id) -> Option<&RuleEntry> {
        self.0.get(rule_id)
    }

    fn is_full(&self) -> bool {
        self.0.len() >= RULE_ENTRIES
    }

    pub(super) fn holds(&self, run: &RuleRun) -> bool {
        self.0.get(&run.rule_id).is_some_and(|entry| entry.holds(run))
    }

    /// The rules whose signature was taken back here, and up to which time (`SI-106`).
    pub fn taken_back(&self) -> impl Iterator<Item = (&Id, u64)> {
        self.0.iter().filter(|(_, entry)| entry.withdrawn).map(|(rule_id, entry)| (rule_id, entry.signed_ms))
    }

    /// How many rules it knows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it knows none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn entry(&mut self, rule_id: &Id) -> Option<&mut RuleEntry> {
        if self.is_full() && !self.0.contains_key(rule_id) {
            return None;
        }
        Some(self.0.entry(rule_id.clone()).or_default())
    }

    /// Records a run. `false`, with nothing changed, when there is no room for its rule.
    pub(super) fn record(&mut self, run: &RuleRun) -> bool {
        let Some(entry) = self.entry(&run.rule_id) else { return false };
        entry.renew(run.signed_ms);
        entry.add(&run.ran);
        true
    }

    /// Writes that a rule's statement was taken back. One that is newer stays good. `false` when there is no room.
    pub(super) fn withdraw(&mut self, withdrawn: &WithdrawnRule) -> bool {
        let Some(entry) = self.entry(&withdrawn.rule_id) else { return false };
        if withdrawn.signed_ms >= entry.signed_ms {
            entry.renew(withdrawn.signed_ms);
            entry.withdrawn = true;
        }
        true
    }

    pub(super) fn forget_ended(&mut self, signed_floor_ms: u64) {
        self.0.retain(|_, entry| entry.counts(signed_floor_ms));
    }

    /// Runs that are more than a day after the mark of a new record came from a clock that was far ahead (`SI-83`). What is
    /// nearer stays as it is: the clock of this moment may be the one that is wrong.
    pub(super) fn not_long_after(&mut self, mark_ms: u64) {
        let real = |run_ms: u64| if run_ms > mark_ms.saturating_add(WALL_CLOCK_MS) { mark_ms } else { run_ms };
        for entry in self.0.values_mut() {
            entry.slot_ms = real(entry.slot_ms);
            for run_ms in &mut entry.runs {
                *run_ms = real(*run_ms);
            }
            entry.runs.sort_unstable();
        }
    }
}
