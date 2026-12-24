//! Which statements a PC has used (`SI-26` to `SI-28`), and what it has run of each rule (`SI-82`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::rule::{RuleRun, RuleRuns};
use super::script::{Allowed, Authorized, TakenBack, Withdrawn};
use super::{Refusal, SIGNER_CLOCK_MS, WALL_CLOCK_MS};
use crate::encoding::{Id, Sha256Hex};

/// The entries a ledger holds (`SI-27`).
pub const LEDGER_ENTRIES: usize = 1024;
/// How far ahead of the wall clock the mark is set: 20 minutes. Ten are for a signer whose clock is ahead
/// (`SI-25`), and ten for a wall clock that is behind (`SI-5`).
pub const MARK_AHEAD_MS: u64 = 2 * SIGNER_CLOCK_MS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    signed_ms: u64,
    expires_ms: u64,
    withdrawn: bool,
}

/// The PC's own record of the statements it has used or that were taken back.
///
/// It is not the job journal, which the server's time can make forget (`PR-81`). The caller writes it to disk,
/// and waits until that is durable, before a process is created (`SI-28`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(try_from = "LedgerWire")]
pub struct Ledger {
    mark_ms: u64,
    entries: BTreeMap<Id, Entry>,
    #[serde(skip_serializing_if = "RuleRuns::is_empty")]
    rules: RuleRuns,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerWire {
    mark_ms: u64,
    entries: BTreeMap<Id, Entry>,
    #[serde(default)]
    rules: RuleRuns,
}

impl TryFrom<LedgerWire> for Ledger {
    type Error = &'static str;

    fn try_from(wire: LedgerWire) -> Result<Self, Self::Error> {
        if wire.entries.len() > LEDGER_ENTRIES {
            return Err("more entries than a ledger holds");
        }
        Ok(Self { mark_ms: wire.mark_ms, entries: wire.entries, rules: wire.rules })
    }
}

/// What a job uses up when it ends without a process (`SI-71`, `SI-86`). The agent keeps it with each job it accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Over {
    /// Its statement, which was for one run.
    Statement(Withdrawn),
    /// One run of its rule.
    Run(RuleRun),
}

/// A start that is in the ledger (`SI-28`). Later checks of the **same** start pass it to [`super::check_start`],
/// which allows the entry it made. It says nothing about the disk: the caller waits until the ledger is durable.
///
/// It belongs to the job's attempt (`PR-153`, item 1): the caller drops it when the attempt's nonce is spent or
/// discarded, and never writes it anywhere. It cannot be copied.
#[derive(Debug, PartialEq, Eq)]
pub struct Started {
    what: Used,
    payload_sha256: Sha256Hex,
}

/// The entry that a start has made.
#[derive(Debug, PartialEq, Eq)]
enum Used {
    /// That of a statement for one run.
    Once(Id),
    /// One run of a rule.
    Rule(RuleRun),
}

impl Started {
    /// The run of a rule that this start has recorded, if it is one, for exactly these signed bytes.
    pub(super) fn run_of(&self, payload_sha256: &Sha256Hex) -> Option<&RuleRun> {
        match &self.what {
            Used::Rule(run) if self.payload_sha256 == *payload_sha256 => Some(run),
            Used::Rule(_) | Used::Once(_) => None,
        }
    }

    /// Whether it has counted a run of a rule (`SI-86`).
    #[must_use]
    pub const fn is_of_rule(&self) -> bool {
        matches!(self.what, Used::Rule(_))
    }
}

impl Ledger {
    /// The mark: what was signed at or before it is refused.
    #[must_use]
    pub const fn mark_ms(&self) -> u64 {
        self.mark_ms
    }

    /// An enrolled PC joins the mode, joins it again, or starts a new record: it may have run scripts that this
    /// ledger does not hold, so it refuses what was signed until 20 minutes from now, by its own wall clock
    /// (`SI-5`). A PC that gets its anchor as it enrolls starts with [`Ledger::default`] and no mark.
    pub fn join_at(&mut self, wall_ms: u64) {
        self.raise_mark(wall_ms.saturating_add(MARK_AHEAD_MS));
    }

    /// The ledger of a new record, started while the old one can still be read (`SI-9`, item 5): it remembers what was
    /// used, and only the mark is set anew.
    #[must_use]
    pub fn into_new_record(self, wall_ms: u64) -> Self {
        let mut ledger = Self { mark_ms: 0, entries: self.entries, rules: self.rules };
        ledger.join_at(wall_ms);
        ledger.rules.not_long_after(ledger.mark_ms);
        ledger
    }

    /// Raises the mark. Within one record it never goes back.
    fn raise_mark(&mut self, mark_ms: u64) {
        self.mark_ms = self.mark_ms.max(mark_ms);
    }

    /// What it knows of rules (`SI-82`).
    #[must_use]
    pub const fn rules(&self) -> &RuleRuns {
        &self.rules
    }

    /// How many entries there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many statements for one run were taken back, or belonged to a job that ended without a process (`SI-106`).
    #[must_use]
    pub fn taken_back(&self) -> usize {
        self.entries.values().filter(|entry| entry.withdrawn).count()
    }

    /// Drops what the signed floor says has been over for a day (`SI-27`): a signer's clock can have put the floor that
    /// far ahead (`SI-25`). No other clock may be given here.
    pub fn forget_ended(&mut self, signed_floor_ms: u64) {
        self.entries.retain(|_, entry| entry.expires_ms.saturating_add(WALL_CLOCK_MS) > signed_floor_ms);
        self.rules.forget_ended(signed_floor_ms);
    }

    /// Row 15 of `SI-30`.
    pub(super) fn check(
        &self,
        statement_id: &Id,
        signed_ms: u64,
        payload_sha256: &Sha256Hex,
        started: Option<&Started>,
    ) -> Result<(), Refusal> {
        match (self.entries.get(statement_id), started) {
            (Some(entry), _) if entry.withdrawn => Err(Refusal::Withdrawn),
            // The one entry a start may find is its own, for the same signed bytes (`SI-28`, item 1).
            (Some(_), Some(started))
                if started.what == Used::Once(statement_id.clone()) && started.payload_sha256 == *payload_sha256 =>
            {
                Ok(())
            }
            (Some(_), _) => Err(Refusal::AlreadyUsed),
            // A start without its entry: another job's, or one that a full ledger has dropped.
            (None, Some(_)) => Err(Refusal::TooOld),
            (None, None) if signed_ms <= self.mark_ms => Err(Refusal::TooOld),
            (None, None) => Ok(()),
        }
    }

    /// Writes the entry of a script that is about to start: that of its statement, or of one run of its rule.
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadyUsed`], [`Refusal::Withdrawn`] or [`Refusal::TooOld`], the last also when the ledger is
    /// full and this statement is older than every entry (`SI-27`). [`Refusal::NoRoom`] for a rule. The script then does
    /// not start.
    pub fn use_once(&mut self, authorized: Authorized) -> Result<Started, Refusal> {
        let (allowed, payload_sha256) = authorized.into_parts();
        let what = match allowed {
            Allowed::Once(statement) => {
                self.write(&statement.statement_id, statement.signed_ms, statement.expires_ms)?;
                Used::Once(statement.statement_id)
            }
            Allowed::Rule(_, run) => {
                // The ledger may have changed since the check: a run that is there already gives no second start.
                if self.rules.holds(&run) {
                    return Err(Refusal::AlreadyUsed);
                }
                if !self.rules.record(&run) {
                    return Err(Refusal::NoRoom);
                }
                Used::Rule(run)
            }
        };
        Ok(Started { what, payload_sha256 })
    }

    /// Writes the entry of a statement that is used now and was not before.
    pub(super) fn write(&mut self, statement_id: &Id, signed_ms: u64, expires_ms: u64) -> Result<(), Refusal> {
        match self.entries.get(statement_id) {
            Some(entry) if entry.withdrawn => return Err(Refusal::Withdrawn),
            Some(_) => return Err(Refusal::AlreadyUsed),
            None => {}
        }
        if signed_ms <= self.mark_ms || !self.make_room(signed_ms) {
            return Err(Refusal::TooOld);
        }
        self.entries.insert(statement_id.clone(), Entry { signed_ms, expires_ms, withdrawn: false });
        Ok(())
    }

    /// Writes that a statement was taken back: by a withdrawal (`SI-21`), or by a `job.cancel` for a job that has
    /// not started (`SI-22`). An entry that is there keeps the later of each time (`SI-26`).
    pub fn withdraw(&mut self, withdrawn: &Withdrawn) {
        if let Some(entry) = self.entries.get_mut(&withdrawn.statement_id) {
            entry.signed_ms = entry.signed_ms.max(withdrawn.signed_ms);
            entry.expires_ms = entry.expires_ms.max(withdrawn.expires_ms);
            entry.withdrawn = true;
        } else if self.make_room(withdrawn.signed_ms) {
            let entry = Entry { signed_ms: withdrawn.signed_ms, expires_ms: withdrawn.expires_ms, withdrawn: true };
            self.entries.insert(withdrawn.statement_id.clone(), entry);
        } else {
            // Older than everything a full ledger remembers: the mark refuses it as surely as an entry would.
            self.raise_mark(withdrawn.signed_ms);
        }
    }

    /// Writes what an operator took back (`SI-21`, `SI-86`).
    ///
    /// # Errors
    ///
    /// [`Refusal::NoRoom`] when it is about a rule that is not known here and there is no room for it.
    pub fn take_back(&mut self, taken_back: &TakenBack) -> Result<(), Refusal> {
        match taken_back {
            TakenBack::Once(withdrawn) => self.withdraw(withdrawn),
            TakenBack::Rule(withdrawn) if !self.rules.withdraw(withdrawn) => return Err(Refusal::NoRoom),
            TakenBack::Rule(_) => {}
        }
        Ok(())
    }

    /// Writes that a job is over which never started (`SI-22`, `SI-71`, `SI-86`): its statement is used up, or it counts
    /// as a run of its rule. A rule for which there is no room is not remembered, and does not run either.
    pub fn over(&mut self, over: &Over) {
        match over {
            Over::Statement(withdrawn) => self.withdraw(withdrawn),
            Over::Run(run) => {
                self.rules.record(run);
            }
        }
    }

    /// Makes room for an entry signed at `signed_ms`, by dropping the one signed first and raising the mark to
    /// it. `false`, with nothing changed, when the new entry would be the one to drop.
    fn make_room(&mut self, signed_ms: u64) -> bool {
        if self.entries.len() < LEDGER_ENTRIES {
            return true;
        }
        let oldest = self.entries.iter().min_by_key(|(_, entry)| entry.signed_ms);
        let Some((id, oldest_ms)) = oldest.map(|(id, entry)| (id.clone(), entry.signed_ms)) else { return true };
        if signed_ms <= oldest_ms {
            return false;
        }
        self.entries.remove(&id);
        self.raise_mark(oldest_ms);
        true
    }
}
