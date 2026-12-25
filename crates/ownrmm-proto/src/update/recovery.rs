//! What to do with an update that is found (`UP-25`), and what an agent is that starts beside one (`UP-26`). Pure: whoever
//! asks has looked at the disk, the registry and the services.

use super::{INSTALLER_WAIT_MS, Outcome, PREPARED_MS, RollbackReason, TransactionState, UpdateFailure};

/// Whether the PC has restarted since the update was prepared (`UP-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    /// The boot mark is there, and awake time has not gone back.
    Same,
    /// It has restarted.
    Another,
}

/// The program that is in the program's place, by its SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// The one that ran before the update.
    Predecessor,
    /// The release.
    Candidate,
    /// Something else.
    Other,
    /// Nothing.
    Nothing,
}

/// Windows Installer, as it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installer {
    /// It is not at work.
    Idle,
    /// It is at work.
    AtWork {
        /// The agent's program or its process is not as the recovery service left it.
        touched_the_agent: bool,
        /// How long this update has waited for the installer until now, in all.
        waited_ms: u64,
    },
}

/// An update as the recovery service finds it when it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    /// The update record has an outcome with this transaction's identifier.
    pub is_over: bool,
    /// The agent's service exists.
    pub agent_is_installed: bool,
    /// The transaction record's state, or `None` when it cannot be read or is gone.
    pub state: Option<TransactionState>,
    /// The outcome that a rollback will have, as the transaction record says since the first try.
    pub recorded: Option<Outcome>,
    /// Whether it is still the same boot.
    pub boot: Boot,
    /// The program in place.
    pub program: Program,
    /// Windows Installer.
    pub installer: Installer,
    /// The package left its note for this transaction, and the program in place is the one that the note names.
    pub package_took_over: bool,
    /// A copy of the predecessor is there that matches its SHA-256.
    pub has_a_copy: bool,
}

/// What the recovery service does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Deletes its own registration and ends. The update is over, or there is no agent any more.
    Leave,
    /// Moves nothing, and looks again from the beginning.
    WaitForInstaller,
    /// Goes on with the swap (`UP-14`), if [`SwapMoment::allows`] it.
    Swap,
    /// Goes on watching the candidate, with the same deadline (`UP-18`).
    Watch,
    /// Ends the update over the program in place (`UP-24`).
    End(Outcome),
    /// Puts the predecessor back (`UP-20`), and ends the update with this outcome then.
    PutBack(Outcome),
    /// Stops the agent's service and disables it (`UP-23`).
    Quarantine,
}

/// The table of `UP-25`, with what is asked before it and, where no copy of the predecessor is good, `UP-23`.
#[must_use]
pub fn recover(found: &Found) -> Step {
    use Program::{Candidate, Nothing, Other, Predecessor};
    use TransactionState::{Committed, Prepared, Probation, Quarantined, Restored, Restoring, Swapping};

    if found.is_over || !found.agent_is_installed {
        return Step::Leave;
    }
    match found.installer {
        Installer::AtWork { touched_the_agent: true, waited_ms } if waited_ms < INSTALLER_WAIT_MS => {
            return Step::WaitForInstaller;
        }
        // Before the installer is done the note means nothing: the installation can still fail.
        Installer::Idle if found.package_took_over => {
            return Step::End(Outcome::Failed(UpdateFailure::Superseded));
        }
        Installer::Idle | Installer::AtWork { .. } => {}
    }
    let interrupted = Outcome::Failed(UpdateFailure::Interrupted);
    let restarted = Outcome::RolledBack(RollbackReason::Restarted);
    let changed = Outcome::RolledBack(RollbackReason::ProgramChanged);
    let unreadable = Outcome::RolledBack(RollbackReason::RecordUnreadable);
    // A record in one of these states without its outcome says less than it should, so it counts as one that is damaged.
    let recorded = found.recorded.unwrap_or(unreadable);
    let step = match (found.state, found.boot, found.program) {
        (Some(Prepared), Boot::Same, Predecessor) => Step::Swap,
        (Some(Prepared | Swapping), _, Predecessor) => Step::End(interrupted),
        // Windows may have started it.
        (Some(Prepared | Swapping), _, Candidate) => Step::PutBack(restarted),
        (Some(Prepared | Swapping), _, Other | Nothing) => Step::PutBack(interrupted),
        (Some(Probation), Boot::Same, Candidate) => Step::Watch,
        (Some(Probation), Boot::Same, Predecessor) => Step::End(changed),
        (Some(Probation), Boot::Same, Other | Nothing) => Step::PutBack(changed),
        (Some(Probation), Boot::Another, Predecessor) => Step::End(restarted),
        (Some(Probation), Boot::Another, _) => Step::PutBack(restarted),
        (Some(Restoring | Restored | Quarantined), _, Predecessor) => Step::End(recorded),
        (Some(Restoring | Restored | Quarantined), _, _) => Step::PutBack(recorded),
        (Some(Committed), _, Candidate) => Step::End(Outcome::Installed),
        (Some(Committed), _, Predecessor) => Step::End(interrupted),
        (Some(Committed), _, Other | Nothing) => Step::PutBack(interrupted),
        (None, _, Predecessor) => Step::End(unreadable),
        (None, _, _) => Step::PutBack(unreadable),
    };
    match step {
        Step::PutBack(_) if !found.has_a_copy => {
            if found.program == Candidate {
                Step::End(Outcome::InstalledWithoutPredecessor)
            } else {
                Step::Quarantine
            }
        }
        step => step,
    }
}

/// The moment in which a swap would begin (`UP-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapMoment {
    /// The recovery service's own program, the second copy and the candidate match their SHA-256.
    pub programs_match: bool,
    /// How long ago `prepared` was written, in awake time.
    pub prepared_for_ms: u64,
    /// The agent's process that wrote it still runs.
    pub writer_runs: bool,
    /// Windows Installer is at work.
    pub installer_at_work: bool,
}

impl SwapMoment {
    /// Whether the swap may begin.
    ///
    /// # Errors
    ///
    /// Why the update ends instead. Nothing was swapped.
    pub const fn allows(self) -> Result<(), UpdateFailure> {
        if !self.programs_match {
            Err(UpdateFailure::NotPrepared)
        } else if self.prepared_for_ms > PREPARED_MS || !self.writer_runs || self.installer_at_work {
            Err(UpdateFailure::Interrupted)
        } else {
            Ok(())
        }
    }
}

/// What an agent finds of an update when it starts, and every 10 seconds after that (`UP-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sighting {
    /// The recovery service is registered.
    pub recovery_service: bool,
    /// There is a transaction record, readable or not.
    pub record: bool,
    /// Its state, if it can be read.
    pub state: Option<TransactionState>,
    /// The update record has the outcome of that transaction.
    pub is_over: bool,
    /// This process is the predecessor, by the SHA-256 in the service's command line or in the record.
    pub is_predecessor: bool,
}

/// What an agent is, beside an update (`UP-19`, `UP-24`, `UP-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// No update is open.
    #[default]
    NoUpdate,
    /// The predecessor beside an update that is not over: it works as always, and refuses updates.
    Beside,
    /// Whoever may be the candidate.
    Probation,
    /// The candidate, and the record says that it stays. What the server wants stored still waits.
    Committed,
    /// The candidate, and the record says that the predecessor comes back. It restarts the PC if an operator asks.
    Restoring,
}

impl Phase {
    /// Whether the update is not over and this may be the candidate: nothing newer than the predecessor knows is
    /// written, and nothing that the server sends is stored (`UP-2`, `UP-19`).
    #[must_use]
    pub const fn on_probation(self) -> bool {
        matches!(self, Self::Probation | Self::Committed | Self::Restoring)
    }

    /// Whether jobs and removals wait (`UP-19`).
    #[must_use]
    pub const fn holds_work(self) -> bool {
        matches!(self, Self::Probation | Self::Restoring)
    }

    /// Whether the agent restarts the PC when an operator asks.
    #[must_use]
    pub const fn may_restart(self) -> bool {
        !matches!(self, Self::Probation)
    }
}

/// What this agent is now. In doubt it is a candidate.
#[must_use]
pub const fn phase(sighting: &Sighting) -> Phase {
    if sighting.is_over || !(sighting.recovery_service || sighting.record) {
        Phase::NoUpdate
    } else if sighting.is_predecessor {
        Phase::Beside
    } else {
        match sighting.state {
            Some(TransactionState::Committed) => Phase::Committed,
            Some(TransactionState::Restoring) => Phase::Restoring,
            _ => Phase::Probation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOUND: Found = Found {
        is_over: false,
        agent_is_installed: true,
        state: Some(TransactionState::Probation),
        recorded: None,
        boot: Boot::Same,
        program: Program::Candidate,
        installer: Installer::Idle,
        package_took_over: false,
        has_a_copy: true,
    };

    #[test]
    fn up_25_an_update_that_is_over_and_an_agent_that_is_gone_come_before_everything() {
        let busy = Installer::AtWork { touched_the_agent: true, waited_ms: 0 };
        for found in [Found { is_over: true, ..FOUND }, Found { agent_is_installed: false, ..FOUND }] {
            assert_eq!(recover(&found), Step::Leave);
            assert_eq!(recover(&Found { installer: busy, package_took_over: true, ..found }), Step::Leave);
        }
    }

    #[test]
    fn up_25_the_installer_is_waited_for_only_when_it_touched_the_agent_and_not_for_ever() {
        let with = |touched_the_agent, waited_ms| {
            recover(&Found { installer: Installer::AtWork { touched_the_agent, waited_ms }, ..FOUND })
        };
        assert_eq!(with(true, 0), Step::WaitForInstaller);
        assert_eq!(with(true, INSTALLER_WAIT_MS - 1), Step::WaitForInstaller);
        assert_eq!(with(true, INSTALLER_WAIT_MS), Step::Watch);
        assert_eq!(with(false, 0), Step::Watch);
    }

    #[test]
    fn up_25_the_packages_note_counts_only_once_the_installer_is_done() {
        let note = Found { package_took_over: true, program: Program::Other, ..FOUND };
        assert_eq!(recover(&note), Step::End(Outcome::Failed(UpdateFailure::Superseded)));
        let waited = Installer::AtWork { touched_the_agent: true, waited_ms: INSTALLER_WAIT_MS };
        let still = Found { installer: waited, ..note };
        assert_eq!(recover(&still), Step::PutBack(Outcome::RolledBack(RollbackReason::ProgramChanged)));
    }

    #[test]
    fn up_25_a_rollback_without_its_recorded_outcome_bars() {
        let found = Found { state: Some(TransactionState::Restoring), ..FOUND };
        assert_eq!(recover(&found), Step::PutBack(Outcome::RolledBack(RollbackReason::RecordUnreadable)));
    }

    #[test]
    fn up_14_a_swap_begins_only_at_once_and_with_the_agent_that_prepared_it() {
        let good = SwapMoment {
            programs_match: true,
            prepared_for_ms: PREPARED_MS,
            writer_runs: true,
            installer_at_work: false,
        };
        assert_eq!(good.allows(), Ok(()));
        for (moment, why) in [
            (SwapMoment { programs_match: false, ..good }, UpdateFailure::NotPrepared),
            (SwapMoment { prepared_for_ms: PREPARED_MS + 1, ..good }, UpdateFailure::Interrupted),
            (SwapMoment { writer_runs: false, ..good }, UpdateFailure::Interrupted),
            (SwapMoment { installer_at_work: true, ..good }, UpdateFailure::Interrupted),
        ] {
            assert_eq!(moment.allows(), Err(why));
        }
    }

    #[test]
    fn up_26_whoever_may_be_the_candidate_behaves_like_one() {
        let nothing =
            Sighting { recovery_service: false, record: false, state: None, is_over: false, is_predecessor: false };
        assert_eq!(phase(&nothing), Phase::NoUpdate);
        let open = Sighting { record: true, state: Some(TransactionState::Probation), ..nothing };
        assert_eq!(phase(&open), Phase::Probation);
        assert_eq!(phase(&Sighting { recovery_service: true, ..nothing }), Phase::Probation, "the record is gone");
        assert_eq!(phase(&Sighting { state: None, ..open }), Phase::Probation, "the record cannot be read");
        assert_eq!(phase(&Sighting { is_over: true, ..open }), Phase::NoUpdate, "what is left is rubbish");
        assert_eq!(phase(&Sighting { is_predecessor: true, ..open }), Phase::Beside);
        for state in TransactionState::ALL {
            let phase = phase(&Sighting { state: Some(state), ..open });
            assert!(phase.on_probation(), "{state:?}");
            assert_eq!(phase.holds_work(), state != TransactionState::Committed, "{state:?}");
            let may_restart = matches!(state, TransactionState::Committed | TransactionState::Restoring);
            assert_eq!(phase.may_restart(), may_restart, "{state:?}");
        }
    }
}
