//! What refuses an update that an operator asks for by name (`docs/spec/patching.md`, `WU-141`).
//!
//! The agent judges a request with this, on what it holds itself. The server asks the same before it makes a job, on the
//! device's last report, so that an operator hears at once what the device would say. Only the agent's answer counts.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::install::InstallReason;
use ownrmm_proto::patch::{AttentionReason, OfferedUpdate, PatchDecision, UpdateIdentity, UpdateManager};

use crate::updates::{Decided, Evidence, UpdateSettings, decide};

/// What a request is judged by, beside the names.
#[derive(Debug, Clone, Copy)]
pub struct RequestFacts<'a> {
    /// The settings of the policy that is in force. Those of no policy only observe.
    pub settings: &'a UpdateSettings,
    /// Who else decides about updates on the machine (`WU-14`).
    pub manager: UpdateManager,
    /// Why Windows' update interface cannot be used, if it cannot: `wua_unavailable` or `wua_stuck`.
    pub interface: Option<InstallReason>,
    /// What the newest scan offers. `None` while there is none that is good enough: then only what no scan can change is
    /// judged.
    pub evidence: Option<&'a Evidence<'a>>,
    /// The updates that wait for a restart of the machine already.
    pub waiting_for_restart: &'a BTreeSet<UpdateIdentity>,
    /// Windows installs nothing more before the machine has restarted.
    pub restart_first: bool,
}

/// What becomes of one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameVerdict {
    /// It may go on to the checks of `WU-41`.
    May,
    /// Nothing is tried.
    Refused(InstallReason),
    /// A scan has to say first what is offered.
    NotYet,
}

/// Judges each name by the first line of `WU-141` that applies.
#[must_use]
pub fn judge_names(names: &[UpdateIdentity], facts: &RequestFacts<'_>) -> BTreeMap<UpdateIdentity, NameVerdict> {
    let for_all = refuses_all(facts);
    let decided = facts.evidence.filter(|_| for_all.is_none()).map(|evidence| decide(facts.settings, evidence));
    let judge = |name: &UpdateIdentity| match (for_all, &decided, facts.evidence) {
        (Some(reason), ..) => NameVerdict::Refused(reason),
        (None, Some(decided), Some(evidence)) => {
            let offered = evidence.offered.iter().map(|offer| offer.update).find(|update| update.identity == *name);
            one(name, offered, decided.get(name), facts).map_or(NameVerdict::May, NameVerdict::Refused)
        }
        _ if facts.waiting_for_restart.contains(name) => NameVerdict::Refused(InstallReason::RestartFirst),
        _ => NameVerdict::NotYet,
    };
    names.iter().map(|name| (name.clone(), judge(name))).collect()
}

/// Lines 1 to 4.
fn refuses_all(facts: &RequestFacts<'_>) -> Option<InstallReason> {
    if !facts.settings.enforce {
        return Some(InstallReason::Observe);
    }
    if !matches!(facts.manager, UpdateManager::None | UpdateManager::SourceOnly) {
        return Some(InstallReason::ManagedElsewhere);
    }
    if facts.interface.is_some() {
        return facts.interface;
    }
    facts.settings.minimum_free_disk_mb.is_none().then_some(InstallReason::UnknownSetting)
}

/// Lines 5 to 12.
fn one(
    name: &UpdateIdentity,
    offered: Option<&OfferedUpdate>,
    decided: Option<&Decided>,
    facts: &RequestFacts<'_>,
) -> Option<InstallReason> {
    if facts.waiting_for_restart.contains(name) {
        return Some(InstallReason::RestartFirst);
    }
    let (Some(offered), Some(decided)) = (offered, decided) else { return Some(InstallReason::NotOffered) };
    if !decided.may_be_asked_for() {
        return Some(match decided.decision {
            PatchDecision::Held => InstallReason::Held,
            PatchDecision::Declined => InstallReason::Declined,
            PatchDecision::Superseded => InstallReason::Superseded,
            _ => InstallReason::Excluded,
        });
    }
    if facts.restart_first {
        return Some(InstallReason::RestartFirst);
    }
    let needs_a_person = match offered.attention {
        // Attempts of the policy do not count here, and room is looked at right before the install.
        None | Some(AttentionReason::RepeatedFailure | AttentionReason::LowDisk) => false,
        Some(AttentionReason::LicenceTerms) => !facts.settings.accept_licences,
        Some(AttentionReason::UserInput | AttentionReason::HiddenLocally) => true,
    };
    needs_a_person.then_some(InstallReason::NeedsAttention)
}
