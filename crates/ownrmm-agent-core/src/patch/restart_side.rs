//! What the restart needs to know of the updates, and what the updates leave alone for it (`docs/spec/patching.md`,
//! `WU-74`, `WU-152` to `WU-154`, `WU-158`; `P3.2d2`).
//!
//! This engine knows the needs, the boot and whether Windows is at work. It decides nothing about a restart: that is
//! [`crate::restart`].

use ownrmm_proto::encoding::Id;
use ownrmm_proto::patch::{
    OperationKind, PatchControl, PatchReport, RestartCause, RestartProblem, RestartReport, RestartState,
};

use super::journal::RestartNotes;
use super::{MINUTE_MS, PatchEngine, RawBoot, RawEnvironment};
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;

/// How long a look that names the boot is not asked for again.
const NAME_AGAIN_MS: u64 = 15 * MINUTE_MS;

/// What the policy's part of the updates may still begin (`WU-154`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Hold {
    /// Everything.
    #[default]
    Nothing,
    /// Everything but a new download.
    Downloads,
    /// Nothing that changes the machine. Scans go on, and so does what an operator asked for.
    Work,
    /// Nothing at all. What an operator asked for goes on.
    All,
}

/// Whether a restart is needed, as far as this engine knows (`WU-152`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestartNeed {
    /// A need of OwnRMM's own that has not outlived a boot.
    pub is_ours: bool,
    /// One that has (`WU-153`).
    pub is_still_required: bool,
    /// None of either kind is left, and that is known (`WU-75`).
    pub is_gone: bool,
    /// The present boot, if it has a name.
    pub boot: Option<Id>,
    /// Nothing restarts by policy in this boot any more (`WU-82`, `WU-116`).
    pub is_closed: bool,
    /// The policy enforces, and nobody else decides here (`WU-15`).
    pub is_in_control: bool,
}

/// How the restart stands, for the report (`WU-75`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartView {
    /// Where it stands.
    pub state: RestartState,
    /// The end of the notice or the snooze, by the server's time.
    pub until_ms: Option<u64>,
    /// Snoozes used.
    pub snoozes_used: u32,
    /// What went wrong.
    pub problem: Option<RestartProblem>,
}

impl Default for RestartView {
    fn default() -> Self {
        Self { state: RestartState::Pending, until_ms: None, snoozes_used: 0, problem: None }
    }
}

/// A look at the machine that the restart asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// Whether Windows is installing something, right before a restart (`WU-79`, item 1).
    Busy,
    /// The boot is to get a name (`WU-152`).
    Name,
}

#[derive(Debug, Default)]
pub(super) struct RestartSide {
    pub(super) hold: Hold,
    pub(super) has_ready_work: bool,
    pub(super) has_scan_due: bool,
    view: RestartView,
    boot: Option<Id>,
    /// A sign was seen in a boot without a name: by the search, by the property.
    unnamed_sign: (Option<bool>, Option<bool>),
    wanted: Option<Look>,
    asked: Option<Look>,
    /// What the last look for it found.
    is_busy: Option<Option<bool>>,
    name_again_mono_ms: u64,
}

impl RestartSide {
    pub(super) const fn wants_look(&self) -> bool {
        self.wanted.is_some()
    }

    /// Whether the report must not wait for its minute (`WU-98`).
    pub(super) const fn is_urgent(&self) -> bool {
        matches!(self.view.state, RestartState::Restarting)
    }

    /// Puts how the restart stands into a report. A need of somebody else's is always `pending` (`WU-74`).
    pub(super) const fn say(&self, report: &mut RestartReport) {
        if let RestartReport::Needed(needed) = report {
            let is_ours = matches!(needed.cause, RestartCause::Ownrmm | RestartCause::Operator);
            let view = if is_ours { self.view } else { NOTHING };
            needed.state = view.state;
            needed.until_ms = view.until_ms;
            needed.snoozes_used = view.snoozes_used;
            needed.problem = view.problem;
        }
    }
}

const NOTHING: RestartView =
    RestartView { state: RestartState::Pending, until_ms: None, snoozes_used: 0, problem: None };

impl PatchEngine {
    /// What this engine knows of the need for a restart now.
    #[must_use]
    pub fn restart_need(&self) -> RestartNeed {
        let boot = self.restart.boot.clone();
        let has_sign = boot.as_ref().is_some_and(|boot| self.journal.has_sign(boot));
        let waits = boot.as_ref().is_some_and(|boot| self.journal.needs_restart(boot));
        let control = self.state.report.as_ref().map(|report| self.control(report));
        let is_still_required = self.journal.is_still_required(boot.as_ref());
        RestartNeed {
            is_gone: boot.is_some() && !waits && !has_sign && !is_still_required,
            // A sign counts while something could be installed but for it (`WU-152`, item 2).
            is_ours: waits || (has_sign && self.journal.notes.ready_since_ms.is_some()),
            is_still_required,
            is_closed: boot.as_ref().is_none_or(|boot| self.journal.is_closed(boot)),
            boot,
            is_in_control: self.enforces() && control == Some(PatchControl::Enforce),
        }
    }

    /// The operation that runs, and whether an operator asked for it.
    #[must_use]
    pub fn runs(&self) -> Option<(OperationKind, bool)> {
        if self.worker.is_inheriting() {
            // An install of an earlier process, of which nobody knows yet whether it goes on (`WU-31`).
            return Some((OperationKind::Install, false));
        }
        let kind = self.worker.current_kind()?;
        Some((kind, self.work.as_ref().is_some_and(|work| work.for_job.is_some())))
    }

    /// Whether the policy has something that it can begin now and that a notice waits for (`WU-154`, item 1).
    #[must_use]
    pub const fn has_ready_work(&self) -> bool {
        self.restart.has_ready_work || self.restart.has_scan_due
    }

    /// Says what the policy's part may still begin.
    pub const fn hold(&mut self, hold: Hold) {
        if matches!(hold, Hold::All) {
            self.restart.has_ready_work = false;
        }
        self.restart.hold = hold;
    }

    /// What is kept of restarts.
    #[must_use]
    pub const fn restart_notes(&self) -> &RestartNotes {
        &self.journal.restart
    }

    /// Keeps it. `false` if it is not on the disk now; it is tried again, and nothing may rely on it meanwhile.
    pub fn keep_restart_notes(&mut self, driver: &dyn AgentDriver, notes: RestartNotes) -> bool {
        if self.journal.restart == notes && self.plan.save_mono_ms.is_none() {
            return true;
        }
        self.journal.restart = notes;
        self.save_journal(driver)
    }

    /// Whether some need is OwnRMM's own, also one that has outlived a boot (`WU-74`).
    pub(super) fn has_own_need(&self) -> bool {
        let need = self.restart_need();
        self.journal.waits_for_restart() || need.is_ours || need.is_still_required
    }

    /// Whether the last report names somebody else's need, or none, while there is one of ours.
    fn says_too_little(&self) -> bool {
        let says_ours = |report: &PatchReport| {
            let RestartReport::Needed(needed) = &report.restart else { return false };
            matches!(needed.cause, RestartCause::Ownrmm | RestartCause::Operator)
        };
        self.state.report.as_ref().is_some_and(|report| !says_ours(report)) && self.has_own_need()
    }

    /// Tells how the restart stands. A change makes a new report (`WU-98`).
    pub fn tell_restart(
        &mut self,
        driver: &dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        view: RestartView,
        now: u64,
    ) {
        if self.restart.view != view || self.says_too_little() {
            self.restart.view = view;
            if self.state.report.is_some() {
                self.publish(driver, estimator, now);
            }
        }
    }

    /// Whether the latest report was sent on this connection, or the server has it.
    #[must_use]
    pub fn is_told(&self) -> bool {
        self.state.confirmed || self.in_flight.is_some()
    }

    /// Asks whether Windows is installing something. [`Self::is_windows_busy`] has the answer.
    pub const fn ask_whether_busy(&mut self) {
        // A look that runs already began before the question, and answers nothing.
        (self.restart.is_busy, self.restart.asked) = (None, None);
        self.restart.wanted = Some(Look::Busy);
    }

    /// The answer, once it is there. One that could not be read counts as busy (`WU-41`, item 4).
    #[must_use]
    pub fn is_windows_busy(&self) -> Option<bool> {
        self.restart.is_busy.map(|busy| busy != Some(false))
    }

    /// Starts the look that the restart wants.
    pub(super) fn begin_restart_look(&mut self, driver: &mut dyn AgentDriver) {
        let Some(look) = self.restart.wanted.take() else { return };
        self.restart.asked = Some(look);
        match look {
            Look::Busy => self.start_look(driver, true),
            Look::Name => {
                self.looking = driver.patch_backend().is_some_and(super::PatchBackend::name_boot);
                self.look_began_ms = self.awake_ms;
            }
        }
    }

    /// Takes what a look, a scan or a prepared install says about the boot.
    pub(super) fn see_environment(&mut self, driver: &dyn AgentDriver, env: &RawEnvironment) {
        if self.restart.asked.take() == Some(Look::Busy) {
            self.restart.is_busy = Some(env.busy);
        }
        match &env.boot {
            RawBoot::Is(boot) => self.restart.boot = Some(boot.clone()),
            RawBoot::Absent => self.restart.boot = None,
            // What could not be read says nothing new.
            RawBoot::Unreadable => {}
        }
        let (by_search, by_property) = std::mem::take(&mut self.restart.unnamed_sign);
        if by_search.is_some() || by_property.is_some() {
            self.see_sign(driver, by_search, by_property);
        }
    }

    /// Takes what a search or the property says about a restart that Windows wants first (`WU-152`, item 2).
    pub(super) fn see_sign(&mut self, driver: &dyn AgentDriver, by_search: Option<bool>, by_property: Option<bool>) {
        let Some(boot) = self.restart.boot.clone() else {
            let (search, property) = &mut self.restart.unnamed_sign;
            (*search, *property) = (by_search.or(*search), by_property.or(*property));
            // Without a name nothing restarts, so a policy that enforces has the boot named.
            let now = driver.mono_clock().now_ms();
            let is_sign = *search == Some(true) || *property == Some(true);
            if is_sign && self.enforces() && now >= self.restart.name_again_mono_ms {
                self.restart.name_again_mono_ms = now.saturating_add(NAME_AGAIN_MS);
                self.restart.wanted = Some(Look::Name);
            }
            return;
        };
        if self.journal.see_sign(&boot, by_search, by_property) {
            self.save_journal(driver);
        }
    }
}
