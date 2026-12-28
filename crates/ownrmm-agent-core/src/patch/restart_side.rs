//! What the restart needs to know of the updates, and what the updates leave alone for it (`docs/spec/patching.md`,
//! `WU-74`, `WU-152` to `WU-154`, `WU-158`; `P3.2d2`).
//!
//! This engine knows the needs, the boot and whether Windows is at work. It decides nothing about a restart: that is
//! [`crate::restart`].

use ownrmm_policy::{NoticeRules, UpdateSettings};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::patch::{
    LastRestart, LastRestartKind, LastRestartResult, OperationKind, PatchControl, PatchReport, PeopleCount,
    RestartCause, RestartProblem, RestartReport, RestartState, UpdateManager, WorkerState,
};
use ownrmm_proto::restart::{MAX_RESTARTS_A_DAY, RestartReason, notice_fits};

use super::journal::{LastAsked, RestartNotes};
use super::{MAX_INT_U64, MINUTE_MS, PatchEngine, RawBoot, RawEnvironment};
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;

/// How long a look that names the boot is not asked for again.
const NAME_AGAIN_MS: u64 = 15 * MINUTE_MS;
/// How long a request that was taken up counts (`WU-176`).
const DAY_MS: u64 = 24 * 60 * MINUTE_MS;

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
    /// It is the restart that an operator asked for.
    pub by_request: bool,
    /// How many people are there, signed in and away. Only for a request (`PR-303`).
    pub people: Option<PeopleCount>,
    /// How many requests this agent would take up now, if it takes any (`WU-176`).
    pub left: Option<u8>,
}

/// What the policy in force says of a request to restart (`WU-172`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartJudgement {
    /// Nobody knows yet who manages updates here.
    NotYet,
    /// It is refused.
    Refused(RestartReason),
    /// It may go on, with this notice.
    Allowed(NoticeRules),
}

impl Default for RestartView {
    fn default() -> Self {
        Self {
            state: RestartState::Pending,
            until_ms: None,
            snoozes_used: 0,
            problem: None,
            by_request: false,
            people: None,
            left: None,
        }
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
    /// A look has said something of the boot since this process started.
    has_looked: bool,
    /// Whether the machine itself wants a restart, as it was read last.
    pub(super) machine_wants: Option<bool>,
    /// What the last look for it found.
    is_busy: Option<Option<bool>>,
    name_again_mono_ms: u64,
}

impl RestartSide {
    pub(super) const fn wants_look(&self) -> bool {
        self.wanted.is_some()
    }

    /// Whether a request of an operator runs, as it was told last.
    pub(super) const fn is_requested(&self) -> bool {
        self.view.by_request
    }

    /// How many requests are left, as it was told last.
    pub(super) const fn left(&self) -> Option<u8> {
        self.view.left
    }

    /// Whether the report must not wait for its minute (`WU-98`).
    pub(super) const fn is_urgent(&self) -> bool {
        matches!(self.view.state, RestartState::Restarting)
    }

    /// Puts how the restart stands into a report. A need of somebody else's is always `pending` (`WU-74`).
    pub(super) fn say(&self, report: &mut RestartReport) {
        if let RestartReport::Needed(needed) = report {
            let is_ours = matches!(needed.cause, RestartCause::Ownrmm | RestartCause::Operator);
            let view = if is_ours { self.view } else { RestartView::default() };
            needed.people = if matches!(needed.cause, RestartCause::Operator) { view.people } else { None };
            needed.state = view.state;
            needed.until_ms = view.until_ms;
            needed.snoozes_used = view.snoozes_used;
            needed.problem = view.problem;
        }
    }
}

impl PatchEngine {
    /// What this engine knows of the need for a restart now.
    #[must_use]
    pub fn restart_need(&self) -> RestartNeed {
        let boot = self.restart.boot.clone();
        let has_sign = boot.as_ref().is_some_and(|boot| self.journal.has_sign(boot));
        let waits = boot.as_ref().is_some_and(|boot| self.journal.needs_restart(boot));
        let control = self.state.report.as_ref().map(|report| self.control(report));
        let is_still_required = self.journal.is_still_required(boot.as_ref());
        let settling =
            self.has_to_look_after_boot() || boot.as_ref().is_some_and(|boot| self.journal.has_prior_boot_sign(boot));
        RestartNeed {
            is_gone: boot.is_some() && !settling && !waits && !has_sign && !is_still_required,
            // A sign counts while something could be installed but for it (`WU-152`, item 2).
            is_ours: waits || (has_sign && self.journal.notes.ready_since_ms.is_some()),
            is_still_required,
            is_closed: boot.as_ref().is_none_or(|boot| self.journal.is_closed(boot)),
            boot,
            is_in_control: self.enforces() && control == Some(PatchControl::Enforce),
        }
    }

    /// What the policy says of a request to restart now (`WU-93`, `WU-172`, `Q-240`). `suppress`, the windows and the
    /// battery do not count, and neither does an operation that hangs.
    #[must_use]
    pub fn judge_restart(&self) -> RestartJudgement {
        if !self.has_verified_policy() {
            // Never fail open before a verified policy arrives or when `windows_update` is omitted in signed-script
            // mode (`PF-4`, `Q-240`).
            return RestartJudgement::NotYet;
        }
        if let Some(settings) = self.policy_settings()
            && self.has_policy()
            && !settings.enforce
        {
            return RestartJudgement::Refused(RestartReason::Observe);
        }
        let Some(report) = self.state.report.as_ref() else { return RestartJudgement::NotYet };
        // The manager itself, and not `control`: that says first that Windows Update is off or hangs, which hides this.
        if matches!(report.manager, UpdateManager::Elsewhere | UpdateManager::Unknown) {
            return RestartJudgement::Refused(RestartReason::ManagedElsewhere);
        }
        let notice = match self.policy_settings() {
            Some(settings) => match &settings.restarts.notice {
                Some(notice) => notice.clone(),
                None => return RestartJudgement::Refused(RestartReason::UnknownSetting),
            },
            // Verified policy with no `windows_update` family outside signed-script mode (`Q-240`).
            None => UpdateSettings::builtin_notice(),
        };
        if !notice_fits(notice.minutes) {
            // The longest life of a request has no room for it (`WU-174`).
            return RestartJudgement::Refused(RestartReason::NoticeTooLong);
        }
        RestartJudgement::Allowed(notice)
    }

    /// How the restart stands, as it was told last.
    #[must_use]
    pub const fn restart_view(&self) -> RestartView {
        self.restart.view
    }

    /// Windows Update hangs: an operation neither ended nor stopped, or a look has no answer (`WU-28`, `WU-29`). While an
    /// install of an earlier process may still run, a look that hangs proves nothing about it (`WU-31`).
    #[must_use]
    pub fn is_stuck(&self) -> bool {
        self.worker.state() == WorkerState::Stuck || (self.look_hangs && !self.worker.is_inheriting())
    }

    /// Whether Windows may still finish or take back an install of before the boot (`WU-175`).
    #[must_use]
    pub fn is_settling(&self) -> bool {
        self.has_to_look_after_boot()
    }

    /// Whether the machine has booted since this boot, if a look has said that yet. A boot without a name is a new one.
    #[must_use]
    pub fn has_booted_since(&self, boot: &Id) -> Option<bool> {
        self.restart.has_looked.then(|| self.restart.boot.as_ref() != Some(boot))
    }

    /// Reads the name of the boot, and gives it one, without the thread of Windows Update, because that one hangs or has said
    /// nothing yet (`WU-114`).
    pub fn name_boot_apart(&mut self, driver: &mut dyn AgentDriver) {
        if let Some(boot) = driver.patch_backend().map(super::PatchBackend::name_boot_apart) {
            self.take_boot(&boot);
        }
    }

    fn take_boot(&mut self, boot: &RawBoot) {
        self.restart.has_looked |= !matches!(boot, RawBoot::Unreadable);
        match boot {
            RawBoot::Is(boot) => self.restart.boot = Some(boot.clone()),
            RawBoot::Absent => self.restart.boot = None,
            // What could not be read says nothing new.
            RawBoot::Unreadable => {}
        }
    }

    /// Has the boot named, because a request waits for that (`WU-114`).
    pub fn want_boot_name(&mut self, now: u64) {
        if self.restart.has_looked && self.restart.boot.is_none() && now >= self.restart.name_again_mono_ms {
            self.restart.name_again_mono_ms = now.saturating_add(NAME_AGAIN_MS);
            self.restart.wanted = Some(Look::Name);
        }
    }

    /// How many requests may still be taken up now, by the machine's own clock (`WU-176`). What lies in the future after a
    /// change of that clock becomes now, and is written down so.
    pub fn restarts_left(&mut self, driver: &dyn AgentDriver) -> u8 {
        let now_ms = driver.wall_clock().unix_ms().min(MAX_INT_U64);
        if self.journal.restart.taken_ms.iter().any(|at| *at > now_ms) {
            let mut notes = self.journal.restart.clone();
            notes.taken_ms.iter_mut().for_each(|at| *at = (*at).min(now_ms));
            self.keep_restart_notes(driver, notes);
        }
        let taken = self.journal.restart.taken_ms.iter().filter(|at| now_ms.saturating_sub(**at) < DAY_MS).count();
        MAX_RESTARTS_A_DAY.saturating_sub(u8::try_from(taken).unwrap_or(u8::MAX))
    }

    /// Writes down that one more is taken up. `false` if it cannot be, and then it is not.
    pub fn take_restart(&mut self, driver: &dyn AgentDriver) -> bool {
        let now_ms = driver.wall_clock().unix_ms().min(MAX_INT_U64);
        let before = self.journal.restart.clone();
        let mut notes = before.clone();
        notes.taken_ms.retain(|at| now_ms.saturating_sub(*at) < DAY_MS);
        notes.taken_ms.push(now_ms);
        if self.keep_restart_notes(driver, notes) {
            return true;
        }
        self.keep_restart_notes(driver, before);
        false
    }

    /// The end of the request is written down, so the note of it can go (`WU-177`).
    pub fn forget_request(&mut self, driver: &dyn AgentDriver) {
        if self.journal.restart.request.is_some() {
            let notes = RestartNotes { request: None, ..self.journal.restart.clone() };
            self.keep_restart_notes(driver, notes);
        }
    }

    /// Notes which boot followed the last restart that was OwnRMM's own, once that boot has a name (`PR-304`).
    pub fn follow_last_restart(&mut self, driver: &dyn AgentDriver) {
        let Some(last) = &self.journal.restart.last else { return };
        let Some(boot) = self.restart.boot.clone().filter(|boot| self.restart.has_looked && *boot != last.asked_in)
        else {
            return;
        };
        if last.led_to.is_none() {
            let last = LastAsked { led_to: Some(boot), ..last.clone() };
            let notes = RestartNotes { last: Some(last), ..self.journal.restart.clone() };
            self.keep_restart_notes(driver, notes);
        }
    }

    /// Writes down that the last restart did not come in its time, if this is still the boot in which Windows was asked.
    pub fn miss_last_restart(&mut self, driver: &dyn AgentDriver) {
        let Some(last) = &self.journal.restart.last else { return };
        if !last.is_missed && self.restart.has_looked && self.restart.boot.as_ref() == Some(&last.asked_in) {
            let last = LastAsked { is_missed: true, ..last.clone() };
            let notes = RestartNotes { last: Some(last), ..self.journal.restart.clone() };
            self.keep_restart_notes(driver, notes);
        }
    }

    /// The last restart that was OwnRMM's own, as far as this agent can tell now (`PR-304`). While nobody knows the boot, the
    /// report keeps what it says.
    pub(super) fn say_last_restart(&self, report: &mut PatchReport) {
        let Some(last) = &self.journal.restart.last else {
            report.last_restart = None;
            return;
        };
        if !self.restart.has_looked {
            return;
        }
        let present = self.restart.boot.as_ref();
        let is_same_boot = present == Some(&last.asked_in);
        if is_same_boot && self.restart.view.state == RestartState::Restarting {
            // It is on its way, and the report says that.
            report.last_restart = None;
            return;
        }
        // A boot without a name is a new one. The first one after ours gets its name soon.
        let started_again = match &last.led_to {
            _ if is_same_boot => None,
            _ if last.is_missed => Some(true),
            led_to => led_to.as_ref().map(|led_to| present != Some(led_to)),
        };
        let is_unseen = is_same_boot || last.is_missed;
        report.last_restart = Some(LastRestart {
            kind: if last.by_request { LastRestartKind::Request } else { LastRestartKind::Policy },
            asked: last.at,
            result: if is_unseen { LastRestartResult::NotObserved } else { LastRestartResult::Restarted },
            started_again,
        });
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
        self.state.report.as_ref().is_some_and(|report| !says_ours(report))
            && !self.restart.view.by_request
            && self.has_own_need()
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
        self.take_boot(&env.boot);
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
