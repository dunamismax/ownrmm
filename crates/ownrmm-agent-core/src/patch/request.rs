//! Installing what an operator asks for by name (`docs/spec/patching.md`, `WU-92`, `WU-140` to `WU-147`; `P3.2b5`).
//!
//! [`judge_request`] is the one place that says whether a request may do anything. What it allows goes the way of every
//! other install: the same search, the same checks on the live update, the same intent (`WU-41`, `work.rs`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{Evidence, NameVerdict, Offer, RequestFacts, UpdateSettings, judge_names};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::install::{InstallAnswer, InstallEnd, InstallReason};
use ownrmm_proto::job::expired_at;
use ownrmm_proto::patch::{
    BlockedReason, OperationKind, PatchReport, PatchSnapshot, UpdateIdentity, WorkerAction, WorkerState,
};

use super::work::{FRESH_SCAN_MS, PatchPermission, RunningWork};
use super::{PatchEngine, UNAVAILABLE};
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;

/// Whether this build can install by name. No build that ships can, before `P3.2d` (`WU-147`).
pub const INSTALLS_BY_NAME: bool = cfg!(any(test, feature = "lab-install"));

/// A request that the agent has taken up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallRequest {
    /// Its job.
    pub job_id: Id,
    /// The names, ascending.
    pub updates: Vec<UpdateIdentity>,
    /// When it ends, by the server's time.
    pub expires_ms: u64,
    /// An operator has taken it back since.
    pub cancelled: bool,
}

/// A request, and the policy that is in force. The settings of an agent without a policy only observe.
#[derive(Debug, Clone, Copy)]
pub struct RequestInput<'a> {
    /// The request.
    pub request: &'a InstallRequest,
    /// The hash of the verified policy, if there is one.
    pub policy_sha256: Option<Sha256Hex>,
    /// What it says about updates.
    pub settings: &'a UpdateSettings,
}

/// How far the request has come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Asked {
    job_id: Id,
    answers: BTreeMap<UpdateIdentity, InstallEnd>,
    /// It has asked for the scan that it needs.
    pub(super) scanned: bool,
    /// What stands in its way now.
    pub(super) blocked: Option<BlockedReason>,
    /// Windows installs nothing more before a restart.
    pub(super) restart_first: bool,
    /// Until when it rests, because the journal has no room for it. The policy does not rest with it.
    pub(super) rest_until_ms: u64,
}

impl Asked {
    pub(super) const fn job_id(&self) -> &Id {
        &self.job_id
    }
}

/// What the agent knows of the machine when it judges.
struct Machine<'a> {
    report: Option<&'a PatchReport>,
    /// The list of the newest scan, if that scan is good enough.
    offered: Option<&'a PatchSnapshot>,
    interface: Option<InstallReason>,
    waiting_for_restart: &'a BTreeSet<UpdateIdentity>,
    unsettled: &'a BTreeSet<Id>,
    /// Of these something could not be read (`WU-64`).
    unreadable: &'a BTreeSet<UpdateIdentity>,
    replaces: &'a BTreeMap<Id, BTreeSet<Id>>,
    verified: &'a BTreeSet<Id>,
    restart_first: bool,
    now_ms: u64,
}

/// What came of judging it.
struct Judged {
    refused: BTreeMap<UpdateIdentity, InstallReason>,
    /// For the names that nothing refuses. Without any, a scan has to come first or there is nothing left to do.
    permission: Option<PatchPermission>,
}

/// Judges a request for these names, by what the agent holds itself (`WU-140`, `WU-141`). Nothing else in the agent gives a
/// permission for a request. Of the request it takes the names alone, and its caller has looked at the time.
///
/// **A signature would be asked for here,** if a request ever needs one: the offer has room for it (`PR-230`, item 5).
fn judge_request(names: &[UpdateIdentity], input: &RequestInput<'_>, machine: &Machine<'_>) -> Judged {
    let offered: Option<Vec<Offer<'_>>> = machine.offered.map(|snapshot| {
        let updates = snapshot.updates.iter();
        updates.map(|update| Offer { update, unreadable: machine.unreadable.contains(&update.identity) }).collect()
    });
    let evidence = offered.as_ref().zip(machine.offered).map(|(offered, snapshot)| Evidence {
        offered,
        source: snapshot.source.kind,
        replaces: machine.replaces,
        verified: machine.verified,
        unsettled: machine.unsettled,
        now_ms: Some(machine.now_ms),
    });
    let facts = RequestFacts {
        settings: input.settings,
        manager: machine.report.map_or(ownrmm_proto::patch::UpdateManager::Unknown, |report| report.manager),
        interface: machine.interface,
        evidence: evidence.as_ref(),
        waiting_for_restart: machine.waiting_for_restart,
        restart_first: machine.restart_first,
    };
    // Before the first scan nobody has looked who manages the machine. The scan comes first then, and says so.
    let verdicts =
        if machine.report.is_none() && input.settings.enforce { BTreeMap::new() } else { judge_names(names, &facts) };
    let (mut refused, mut may) = (BTreeMap::new(), BTreeSet::new());
    for (name, verdict) in verdicts {
        match verdict {
            NameVerdict::May => {
                may.insert(name);
            }
            NameVerdict::Refused(reason) => {
                refused.insert(name, reason);
            }
            NameVerdict::NotYet => {}
        }
    }
    let permission = match (INSTALLS_BY_NAME, input.policy_sha256, input.settings.minimum_free_disk_mb) {
        (true, Some(policy), Some(free_mb)) if input.settings.enforce => {
            Some(PatchPermission::by_request(policy, input.settings, free_mb, may))
        }
        _ => None,
    };
    Judged { refused, permission }
}

impl PatchEngine {
    /// What the request that runs came to, once each of its names has an answer (`PR-232`). In the order of the names.
    #[must_use]
    pub fn request_answers(&self, request: &InstallRequest) -> Option<Vec<InstallAnswer>> {
        let asked = self.asked.as_ref().filter(|asked| asked.job_id == request.job_id)?;
        let answer = |update: &UpdateIdentity| {
            Some(InstallAnswer { update: update.clone(), end: asked.answers.get(update)?.clone() })
        };
        request.updates.iter().map(answer).collect()
    }

    /// Whether the newest scan is one that a request can go by (`WU-141`).
    pub(super) fn has_fresh_scan(&self, now: u64) -> bool {
        let last = if self.restart_only { Some(self.restart_scan_ms) } else { self.last_full_scan_ms };
        last.is_some_and(|at| now.saturating_sub(at) <= FRESH_SCAN_MS)
    }

    /// Answers the names that have come to an end, and gives what the others may do (`WU-140` to `WU-143`).
    pub(super) fn meet_request(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        input: Option<RequestInput<'_>>,
        now: u64,
    ) -> Option<PatchPermission> {
        let Some(input) = input else {
            self.asked = None;
            self.stop_download_of_request(driver, now);
            return None;
        };
        let request = input.request;
        if self.asked.as_ref().is_none_or(|asked| asked.job_id != request.job_id) {
            self.asked = Some(Asked {
                job_id: request.job_id.clone(),
                answers: BTreeMap::new(),
                scanned: false,
                blocked: None,
                restart_first: false,
                rest_until_ms: 0,
            });
        }
        // An install that began has its answer when it ends, or when nobody can wait for that any more.
        let runs = self.install_of_request();
        let hangs = matches!(self.worker.state(), WorkerState::Aborting | WorkerState::Stuck);
        if let Some((update, outcome_id)) = runs.clone().filter(|_| request.cancelled || hangs) {
            self.answer(&update, InstallEnd::Began(outcome_id));
        }
        let left: Vec<UpdateIdentity> = {
            let answers = self.asked.as_ref().map(|asked| &asked.answers);
            let has_none = |update: &&UpdateIdentity| {
                answers.is_some_and(|answers| !answers.contains_key(*update))
                    && runs.as_ref().is_none_or(|(running, _)| running != *update)
            };
            request.updates.iter().filter(has_none).cloned().collect()
        };
        let server_now_ms = estimator.estimate_ms(now);
        let over = if request.cancelled {
            Some(InstallReason::Cancelled)
        } else {
            server_now_ms.filter(|at| expired_at(request.expires_ms, *at)).map(|_| InstallReason::OutOfTime)
        };
        if let Some(reason) = over {
            let blocked = self.asked.as_ref().and_then(|asked| asked.blocked);
            let blocked = blocked.filter(|_| reason == InstallReason::OutOfTime).map(|why| why.as_str().to_owned());
            for update in left {
                self.answer(
                    &update,
                    InstallEnd::NotTried { reason: reason.as_str().to_owned(), blocked: blocked.clone() },
                );
            }
            self.stop_download_of_request(driver, now);
            return None;
        }
        // `WU-143`: with no idea of the time nothing begins, and nothing is over.
        let Some(server_now_ms) = server_now_ms else {
            self.note_blocked_request(Some(BlockedReason::ClockUncertain));
            return None;
        };

        let fresh = self.has_fresh_scan(now);
        let mut waiting_for_restart = self.waiting_for_restart.clone();
        waiting_for_restart.extend(self.journal.restart_pending());
        let (unsettled, verified) = (self.journal.unsettled(), self.journal.verified());
        let report = self.state.report.as_ref();
        let machine = Machine {
            report,
            offered: report.and_then(|report| report.snapshot.as_ref()).filter(|_| fresh),
            interface: self.interface_problem(),
            waiting_for_restart: &waiting_for_restart,
            unsettled: &unsettled,
            unreadable: &self.state.unreadable,
            replaces: self.journal.replaces(),
            verified: &verified,
            restart_first: self.restart_only || self.asked.as_ref().is_some_and(|asked| asked.restart_first),
            now_ms: server_now_ms,
        };
        let Judged { refused, permission } = judge_request(&left, &input, &machine);
        for (update, reason) in refused {
            self.answer(&update, InstallEnd::NotTried { reason: reason.as_str().to_owned(), blocked: None });
        }
        let is_open =
            |update: &UpdateIdentity| self.asked.as_ref().is_some_and(|asked| !asked.answers.contains_key(update));
        permission.filter(|_| request.updates.iter().any(is_open))
    }

    /// Line 3 of `WU-141`.
    fn interface_problem(&self) -> Option<InstallReason> {
        if self.worker.state() == WorkerState::Stuck || self.look_hangs {
            return Some(InstallReason::WuaStuck);
        }
        let attempt = self.state.report.as_ref().and_then(|report| report.attempt.as_ref())?;
        let failed = attempt.result == ownrmm_proto::patch::ScanResult::Failed;
        let missing = failed && attempt.hresult.is_some_and(|code| UNAVAILABLE.contains(&code));
        missing.then_some(InstallReason::WuaUnavailable)
    }

    /// The install that runs for the request, and its outcome.
    fn install_of_request(&self) -> Option<(UpdateIdentity, Id)> {
        let work =
            self.work.as_ref().filter(|work| self.is_for_request(work) && work.kind == OperationKind::Install)?;
        work.started.first().cloned()
    }

    /// Whether this is done for the request that runs. An operation can outlive the request that it was begun for.
    pub(super) fn is_for_request(&self, work: &RunningWork) -> bool {
        work.for_job.is_some() && work.for_job.as_ref() == self.asked.as_ref().map(|asked| &asked.job_id)
    }

    /// Nobody waits any more for what is being downloaded for the request.
    fn stop_download_of_request(&mut self, driver: &mut dyn AgentDriver, now: u64) {
        let Some(work) = &mut self.work else { return };
        let is_wanted = work.for_job.is_none() || work.kind != OperationKind::Download || work.cancelled;
        if is_wanted || work.started.is_empty() || self.worker.cancel(now) != WorkerAction::RequestAbort {
            return;
        }
        work.cancelled = true;
        let number = work.number;
        if let Some(backend) = driver.patch_backend() {
            backend.request_abort(number);
        }
    }

    /// Gives a name its answer. The first one counts.
    pub(super) fn answer(&mut self, update: &UpdateIdentity, end: InstallEnd) {
        if let Some(asked) = &mut self.asked {
            asked.answers.entry(update.clone()).or_insert(end);
        }
    }

    /// Gives a name the reason why nothing is tried.
    pub(super) fn answer_refused(&mut self, update: &UpdateIdentity, reason: InstallReason) {
        self.answer(update, InstallEnd::NotTried { reason: reason.as_str().to_owned(), blocked: None });
    }

    pub(super) const fn note_blocked_request(&mut self, blocked: Option<BlockedReason>) {
        if let Some(asked) = &mut self.asked {
            asked.blocked = blocked;
        }
    }
}
