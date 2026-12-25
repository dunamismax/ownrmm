//! What a PC remembers about releases, whatever becomes of an update (`UP-3`), and what it says to an offer by it (`UP-6`).

use serde::{Deserialize, Serialize};

use super::{FAILED_SWAPS, NO_PREDECESSOR, RECORD_RETIRED_KEYS, RollbackReason, UpdateFailure, UpdateRefusal};
use crate::channel::{UpdateState, UpdateStatus};
use crate::encoding::{Id, Version};
use crate::error::{DecodeError, EncodeError};
use crate::json;
use crate::manifest::{ManifestError, ReleaseManifest, is_key_id, open_manifest};
use crate::sign::{Envelope, PublicKey};

/// The largest update record, before it is sealed.
pub const RECORD_BYTES: usize = 4 * 1024;

/// How an update ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The candidate proved itself and is the agent now (`UP-18`).
    Installed,
    /// The candidate stays because no copy of the predecessor could be trusted. It has proved nothing (`UP-23`).
    InstalledWithoutPredecessor,
    /// It ended before the candidate can have been started (`UP-21`, item 4).
    Failed(UpdateFailure),
    /// The predecessor was put back. It bars the version, whatever the reason (`UP-21`, item 1).
    RolledBack(RollbackReason),
}

impl Outcome {
    /// Whether it bars the version by itself. The fifth failure in a row does as well (`UP-7`).
    #[must_use]
    pub const fn bars(self) -> bool {
        matches!(self, Self::RolledBack(_))
    }

    /// The state in `update.status`.
    #[must_use]
    pub const fn state(self) -> UpdateState {
        match self {
            Self::Installed | Self::InstalledWithoutPredecessor => UpdateState::Installed,
            Self::Failed(_) => UpdateState::Failed,
            Self::RolledBack(_) => UpdateState::RolledBack,
        }
    }

    /// The reason in `update.status`.
    #[must_use]
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Installed => None,
            Self::InstalledWithoutPredecessor => Some(NO_PREDECESSOR),
            Self::Failed(why) => Some(why.reason()),
            Self::RolledBack(why) => Some(why.reason()),
        }
    }

    /// The report of it (`UP-30`).
    #[must_use]
    pub fn status(self, version: Version) -> UpdateStatus {
        UpdateStatus { version, state: self.state(), reason: self.reason().map(str::to_owned) }
    }
}

/// An offer that was refused, as `update.status` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedOffer {
    /// The version of the manifest, or `0.0.0` while nothing in it can be trusted (`UP-6`).
    pub version: Version,
    /// The name of the check that failed.
    pub reason: &'static str,
}

impl RefusedOffer {
    /// A refusal that names no version.
    #[must_use]
    pub const fn unnamed(reason: &'static str) -> Self {
        Self { version: Version::new(0, 0, 0), reason }
    }

    /// The report of it.
    #[must_use]
    pub fn status(self) -> UpdateStatus {
        UpdateStatus { version: self.version, state: UpdateState::Refused, reason: Some(self.reason.to_owned()) }
    }
}

/// The update record (`UP-3`). No rollback takes any of it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRecord {
    format: u32,
    retired_keys: Vec<String>,
    barred: Option<Version>,
    failed_swaps: u32,
    failed_highest: Option<Version>,
    proven: Option<Version>,
    last_transaction: Option<Id>,
    last_outcome: Option<UpdateStatus>,
}

impl Default for UpdateRecord {
    /// The record of a PC that has none: it has retired and barred nothing.
    fn default() -> Self {
        Self {
            format: 1,
            retired_keys: Vec::new(),
            barred: None,
            failed_swaps: 0,
            failed_highest: None,
            proven: None,
            last_transaction: None,
            last_outcome: None,
        }
    }
}

impl UpdateRecord {
    /// A new record in place of one that cannot be read. An administrator named the keys that are retired, `running` is the
    /// program that asks. `transaction` is the last one that is known, so that what is left of it does not look open.
    ///
    /// # Errors
    ///
    /// [`UpdateRefusal::RecordFull`] for more than 32 keys, or something that is not a key's identifier.
    pub fn started_anew(
        retired_keys: &[String],
        running: Version,
        transaction: Option<Id>,
    ) -> Result<Self, UpdateRefusal> {
        let mut record = Self { proven: Some(running), last_transaction: transaction, ..Self::default() };
        record.retire(retired_keys)?;
        Ok(record)
    }

    /// Reads a record.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for anything that [`Self::to_bytes`] would not have written. It then counts as unreadable: a
    /// record in which one thing is wrong is not believed in the rest.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let record: Self = json::decode(bytes, RECORD_BYTES)?;
        if record.is_well_formed() { Ok(record) } else { Err(DecodeError::Invalid) }
    }

    /// Writes it.
    ///
    /// # Errors
    ///
    /// [`EncodeError`], which its limits make impossible.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        json::encode(self, RECORD_BYTES)
    }

    fn is_well_formed(&self) -> bool {
        let ended = self.last_outcome.as_ref().is_none_or(|outcome| {
            matches!(outcome.state, UpdateState::Installed | UpdateState::Failed | UpdateState::RolledBack)
                && outcome.reason.as_ref().is_none_or(|reason| reason.len() <= 64)
        });
        self.format == 1
            && self.retired_keys.len() <= RECORD_RETIRED_KEYS
            && self.retired_keys.iter().all(|key| is_key_id(key))
            && self.retired_keys.is_sorted_by(|earlier, later| earlier < later)
            && self.failed_swaps < FAILED_SWAPS
            && (self.failed_swaps == 0) == self.failed_highest.is_none()
            && ended
    }

    /// The identifiers of the release keys that are retired here.
    #[must_use]
    pub fn retired_keys(&self) -> &[String] {
        &self.retired_keys
    }

    /// The highest version that this PC has rolled back from.
    #[must_use]
    pub const fn barred(&self) -> Option<Version> {
        self.barred
    }

    /// How many swaps in a row have failed (`UP-7`).
    #[must_use]
    pub const fn failed_swaps(&self) -> u32 {
        self.failed_swaps
    }

    /// The highest version that has worked on this PC (`PK-25`).
    #[must_use]
    pub const fn proven(&self) -> Option<Version> {
        self.proven
    }

    /// The last transaction that is over.
    #[must_use]
    pub const fn last_transaction(&self) -> Option<&Id> {
        self.last_transaction.as_ref()
    }

    /// The last outcome, for the report (`UP-30`).
    #[must_use]
    pub const fn last_outcome(&self) -> Option<&UpdateStatus> {
        self.last_outcome.as_ref()
    }

    /// Judges an offer by its manifest and by what this PC remembers, in the order of `UP-6`: from the envelope to the room
    /// for the keys that it retires. What comes before and after needs the PC itself.
    ///
    /// # Errors
    ///
    /// The [`RefusedOffer`] of the first check that failed.
    pub fn check(
        &self,
        envelope: &Envelope,
        trusted: &[PublicKey],
        installed: Version,
        target: &str,
    ) -> Result<ReleaseManifest, RefusedOffer> {
        let retired = |key_id: &str| self.retired_keys.iter().any(|retired| retired == key_id);
        // A retired key is never even tried, so that no later check can forget to ask.
        let held: Vec<PublicKey> = trusted.iter().filter(|key| !retired(&key.key_id())).copied().collect();
        let manifest = open_manifest(envelope, &held).map_err(|error| {
            let compiled_in = || trusted.iter().any(|key| key.key_id() == envelope.key_id);
            RefusedOffer::unnamed(match error {
                ManifestError::UntrustedKey if retired(&envelope.key_id) && compiled_in() => {
                    UpdateRefusal::RetiredKey.reason()
                }
                error => error.reason(),
            })
        })?;
        let named = |reason: &'static str| RefusedOffer { version: manifest.version, reason };
        manifest.fits(installed, target, &envelope.key_id).map_err(|error| named(error.reason()))?;
        if self.barred.is_some_and(|barred| manifest.version <= barred) {
            return Err(named(UpdateRefusal::PreviouslyFailed.reason()));
        }
        self.with_retired(&manifest.retired_keys).map_err(|refusal| named(refusal.reason()))?;
        Ok(manifest)
    }

    fn with_retired(&self, keys: &[String]) -> Result<Vec<String>, UpdateRefusal> {
        let mut all = self.retired_keys.clone();
        for key in keys {
            if !is_key_id(key) {
                return Err(UpdateRefusal::RecordFull);
            }
            if let Err(place) = all.binary_search(key) {
                all.insert(place, key.clone());
            }
        }
        if all.len() > RECORD_RETIRED_KEYS { Err(UpdateRefusal::RecordFull) } else { Ok(all) }
    }

    /// Retires these release keys on this PC. Nothing makes one good again.
    ///
    /// # Errors
    ///
    /// [`UpdateRefusal::RecordFull`]. The record is then as it was.
    pub fn retire(&mut self, keys: &[String]) -> Result<(), UpdateRefusal> {
        self.retired_keys = self.with_retired(keys)?;
        Ok(())
    }

    /// The PC has a new identity (`UP-3`). The last outcome was another device's, and is said no more. Everything else stays.
    pub fn forget_outcome(&mut self) {
        self.last_outcome = None;
    }

    /// This version has worked here (`UP-3`).
    pub fn prove(&mut self, version: Version) {
        self.proven = self.proven.max(Some(version));
    }

    /// Raises the bar, before a rollback begins (`UP-20`, item 1).
    pub fn bar(&mut self, version: Version) {
        self.barred = self.barred.max(Some(version));
    }

    /// An update ended before its transaction record was written. It counts as no swap, and the last transaction stays.
    pub fn never_prepared(&mut self, version: Version, why: UpdateFailure) {
        self.last_outcome = Some(Outcome::Failed(why).status(version));
    }

    /// An update is over (`UP-24`). To say so twice for one transaction changes nothing.
    pub fn end(&mut self, transaction: &Id, version: Version, outcome: Outcome) {
        if self.last_transaction.as_ref() == Some(transaction) {
            return;
        }
        match outcome {
            Outcome::Installed | Outcome::InstalledWithoutPredecessor => {
                (self.failed_swaps, self.failed_highest) = (0, None);
                if outcome == Outcome::Installed {
                    self.prove(version);
                }
            }
            Outcome::RolledBack(_) => self.bar(version),
            Outcome::Failed(UpdateFailure::Superseded) => {}
            Outcome::Failed(_) => {
                let highest = self.failed_highest.map_or(version, |highest| highest.max(version));
                if self.failed_swaps + 1 >= FAILED_SWAPS {
                    self.bar(highest);
                    (self.failed_swaps, self.failed_highest) = (0, None);
                } else {
                    (self.failed_swaps, self.failed_highest) = (self.failed_swaps + 1, Some(highest));
                }
            }
        }
        self.last_transaction = Some(transaction.clone());
        self.last_outcome = Some(outcome.status(version));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> Id {
        Id::from_bytes([byte; 16])
    }

    const fn version(minor: u16) -> Version {
        Version::new(1, minor, 0)
    }

    fn keys(count: usize) -> Vec<String> {
        (0..count).map(|number| format!("{number:016x}")).collect()
    }

    #[test]
    fn up_3_a_record_survives_the_disk_and_a_damaged_one_is_not_half_believed() {
        let mut record = UpdateRecord::default();
        assert_eq!(UpdateRecord::from_bytes(&record.to_bytes().expect("writes")).as_ref(), Ok(&record));
        record.retire(&keys(RECORD_RETIRED_KEYS)).expect("room");
        record.prove(Version::new(u16::MAX, u16::MAX, u16::MAX));
        record.end(&id(1), version(7), Outcome::Failed(UpdateFailure::Interrupted));
        record.end(&id(2), version(8), Outcome::RolledBack(RollbackReason::TimeoutWelcome));
        let bytes = record.to_bytes().expect("the fullest record fits");
        assert_eq!(UpdateRecord::from_bytes(&bytes).as_ref(), Ok(&record));
        let text = String::from_utf8(bytes).expect("text");
        for (from, to) in [
            ("\"format\":1", "\"format\":2"),
            ("\"failed_swaps\":1", "\"failed_swaps\":5"),
            ("\"failed_swaps\":1", "\"failed_swaps\":0"),
            ("\"rolled_back\"", "\"refused\""),
            ("0000000000000001", "0000000000000000"),
            ("0000000000000001", "000000000000000G"),
            ("{\"format\"", "{\"more\":1,\"format\""),
        ] {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text, "{from}");
            assert!(UpdateRecord::from_bytes(changed.as_bytes()).is_err(), "{to}");
        }
        assert!(UpdateRecord::from_bytes(b"").is_err());
    }

    #[test]
    fn up_3_a_thirty_third_retired_key_is_refused_and_none_is_dropped() {
        let mut record = UpdateRecord::default();
        record.retire(&keys(31)).expect("room");
        record.retire(&["ffffffffffffffff".to_owned()]).expect("the last place");
        let full = record.clone();
        assert_eq!(record.retire(&["fffffffffffffffe".to_owned()]), Err(UpdateRefusal::RecordFull));
        assert_eq!(record, full);
        record.retire(&keys(8)).expect("they are there already");
        assert_eq!(record, full);
    }

    #[test]
    fn up_3_up_21_the_bar_only_rises() {
        let mut record = UpdateRecord::default();
        record.end(&id(1), version(6), Outcome::RolledBack(RollbackReason::TimeoutConnect));
        assert_eq!(record.barred(), Some(version(6)));
        record.end(&id(2), version(9), Outcome::Installed);
        record.end(&id(3), version(5), Outcome::RolledBack(RollbackReason::Restarted));
        assert_eq!(record.barred(), Some(version(6)), "neither an installed release nor a lower one moves it");
        assert_eq!(record.proven(), Some(version(9)));
    }

    #[test]
    fn up_7_the_fifth_swap_in_a_row_bars_the_highest_and_the_count_begins_again() {
        let mut record = UpdateRecord::default();
        for (number, minor) in [(1, 6), (2, 8), (3, 7), (4, 6)] {
            record.end(&id(number), version(minor), Outcome::Failed(UpdateFailure::StopTimeout));
            assert_eq!((record.barred(), record.failed_swaps()), (None, u32::from(number)));
        }
        let four = record.clone();
        record.end(&id(9), version(9), Outcome::Failed(UpdateFailure::Superseded));
        assert_eq!((record.barred(), record.failed_swaps()), (None, 4), "a package that was faster is no failure");
        record.never_prepared(version(9), UpdateFailure::HashMismatch);
        assert_eq!((record.barred(), record.failed_swaps()), (None, 4), "nor is a download");
        record.end(&id(5), version(6), Outcome::Failed(UpdateFailure::Interrupted));
        assert_eq!((record.barred(), record.failed_swaps()), (Some(version(8)), 0));
        let mut other = four;
        other.end(&id(5), version(9), Outcome::Installed);
        assert_eq!((other.barred(), other.failed_swaps()), (None, 0));
    }

    #[test]
    fn up_24_one_transaction_ends_once_and_a_download_that_failed_does_not_hide_it() {
        let mut record = UpdateRecord::default();
        record.end(&id(1), version(6), Outcome::Failed(UpdateFailure::Interrupted));
        let once = record.clone();
        record.end(&id(1), version(6), Outcome::Failed(UpdateFailure::Interrupted));
        assert_eq!(record, once);
        record.never_prepared(version(7), UpdateFailure::Download);
        assert_eq!(record.last_transaction(), Some(&id(1)));
        let last = record.last_outcome().expect("an outcome");
        assert_eq!(
            (last.version, last.state, last.reason.as_deref()),
            (version(7), UpdateState::Failed, Some("download"))
        );
    }

    #[test]
    fn up_3_a_new_identity_forgets_the_outcome_and_nothing_else() {
        let mut record = UpdateRecord::default();
        record.retire(&keys(2)).expect("room");
        record.end(&id(1), version(6), Outcome::RolledBack(RollbackReason::Exited));
        record.forget_outcome();
        assert_eq!(record.last_outcome(), None);
        assert_eq!((record.barred(), record.last_transaction()), (Some(version(6)), Some(&id(1))));
        assert_eq!(record.retired_keys().len(), 2);
    }

    #[test]
    fn up_23_a_candidate_that_stays_for_want_of_another_is_not_proven() {
        let mut record = UpdateRecord::default();
        record.end(&id(1), version(6), Outcome::InstalledWithoutPredecessor);
        assert_eq!(record.proven(), None);
        assert_eq!(record.last_outcome().and_then(|last| last.reason.as_deref()), Some(NO_PREDECESSOR));
    }
}
