//! Which statements a PC has used (`SI-26` to `SI-28`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::script::{Authorized, Withdrawn};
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerWire {
    mark_ms: u64,
    entries: BTreeMap<Id, Entry>,
}

impl TryFrom<LedgerWire> for Ledger {
    type Error = &'static str;

    fn try_from(wire: LedgerWire) -> Result<Self, Self::Error> {
        if wire.entries.len() > LEDGER_ENTRIES {
            return Err("more entries than a ledger holds");
        }
        Ok(Self { mark_ms: wire.mark_ms, entries: wire.entries })
    }
}

/// A start that is in the ledger (`SI-28`). Later checks of the **same** start pass it to [`super::check_start`],
/// which allows the entry it made. It says nothing about the disk: the caller waits until the ledger is durable.
///
/// It belongs to the job's attempt (`PR-153`, item 1): the caller drops it when the attempt's nonce is spent or
/// discarded, and never writes it anywhere. It cannot be copied.
#[derive(Debug, PartialEq, Eq)]
pub struct Started {
    statement_id: Id,
    payload_sha256: Sha256Hex,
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
        let mut ledger = Self { mark_ms: 0, entries: self.entries };
        ledger.join_at(wall_ms);
        ledger
    }

    /// Raises the mark. Within one record it never goes back.
    fn raise_mark(&mut self, mark_ms: u64) {
        self.mark_ms = self.mark_ms.max(mark_ms);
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

    /// Drops what the signed floor says has been over for a day (`SI-27`): a signer's clock can have put the floor that
    /// far ahead (`SI-25`). No other clock may be given here.
    pub fn forget_ended(&mut self, signed_floor_ms: u64) {
        self.entries.retain(|_, entry| entry.expires_ms.saturating_add(WALL_CLOCK_MS) > signed_floor_ms);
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
                if started.statement_id == *statement_id && started.payload_sha256 == *payload_sha256 =>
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

    /// Writes the entry of a script that is about to start.
    ///
    /// # Errors
    ///
    /// [`Refusal::AlreadyUsed`], [`Refusal::Withdrawn`] or [`Refusal::TooOld`], the last also when the ledger is
    /// full and this statement is older than every entry (`SI-27`). The script then does not start.
    pub fn use_once(&mut self, authorized: Authorized) -> Result<Started, Refusal> {
        let (statement, payload_sha256) = authorized.into_parts();
        self.write(&statement.statement_id, statement.signed_ms, statement.expires_ms)?;
        Ok(Started { statement_id: statement.statement_id, payload_sha256 })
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
