//! Restarting the machine by policy (`docs/spec/patching.md`, `WU-72` to `WU-83`, `WU-91`, `WU-133`, `WU-152` to
//! `WU-160`; `P3.2d2`).
//!
//! **Nobody who is signed in is restarted without the notice that their policy promises.** There is one place that asks the
//! operating system for a restart, [`RestartEngine::call`], and the five steps of `WU-158` are the one way to it. Whatever
//! is not known leads to no restart.
//!
//! A build that ships has no policy to act on ([`crate::patch::ACTS_ON_POLICY`]) and so never comes here (`WU-136`).

use ownrmm_policy::RestartRules;
use ownrmm_policy::windows::Open;
use ownrmm_proto::patch::{MAX_SNOOZES, RestartProblem, RestartState};
use ownrmm_proto::policy::{AwaySessions, RestartPolicy};

use crate::clock::ServerTimeEstimator;
use crate::notice::{Kept, NoticeContent, NoticeEngine, NoticeKind, NoticeOrder, Verdict, Withdrawn, verdict};
use crate::os::{AgentDriver, LogEvent};
use crate::patch::{Hold, PatchEngine, RestartNeed, RestartNotes, RestartView};

const MINUTE_MS: u64 = 60_000;
/// None restarts by policy so soon after the agent's start (`WU-79`): Windows may still finish what it does after a boot.
const SETTLE_MS: u64 = 30 * MINUTE_MS;
/// How long the policy's own work may keep a notice waiting (`WU-154`, item 3).
const PATIENCE_MS: u64 = 4 * 60 * MINUTE_MS;
/// How long nothing of the policy's own work may have been left when a notice starts. In the turn in which a scan ends,
/// nobody knows yet what it allows.
const QUIET_MS: u64 = 10_000;
/// What must be left of a window beside the notice when it starts (`WU-74`).
const WINDOW_SPARE_MS: u64 = 5 * MINUTE_MS;
/// Two looks of the loop further apart than this: the machine slept (`WU-154`, item 6).
const GAP_MS: u64 = 2 * MINUTE_MS;
/// How long the report has to get on its way, and the answer to the last question (`WU-158`, steps 2 and 3).
const STEP_MS: u64 = 5_000;
/// How long steps 2 and 3 may take together, whatever short thing holds them up (`WU-154`, item 5).
const SHORT_MS: u64 = MINUTE_MS;
/// How often the last question is asked, if writing takes long (`WU-158`, step 4).
const MAX_QUESTIONS: u8 = 3;
/// How long an accepted restart has until it counts as not seen (`WU-82`).
const UNSEEN_MS: u64 = 10 * MINUTE_MS;

/// What the agent's loop knows at this moment. All of it is read in the turn in which it is used.
#[derive(Debug)]
pub struct Moment<'a> {
    /// What the policy in force says of restarts, if the agent acts on one.
    pub rules: Option<&'a RestartRules>,
    /// The window that is open now, by every clock that counts (`WU-71`, `PF-27`).
    pub window: Option<Open>,
    /// The need, and the boot.
    pub need: RestartNeed,
    /// A script, a terminal, an operator's install, a removal or the agent's own update runs (`WU-79`, item 2).
    pub is_at_work: bool,
    /// A policy cycle runs, which is over soon.
    pub is_briefly_at_work: bool,
    /// The agent's own update is not over, so nobody gets a notice (`WU-134`).
    pub is_changing: bool,
    /// The machine lives on its battery (`WU-155`).
    pub on_battery: bool,
    /// There is a connection on which the report can go.
    pub is_connected: bool,
}

/// The last question (`WU-158`, step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    /// Its number (`WU-133`).
    question: u64,
    /// When step 2 began.
    began_ms: u64,
    /// When it was asked, by the monotonic clock and in awake time.
    since: (u64, u64),
    /// How often it was asked.
    times: u8,
}

/// Where the last steps are (`WU-158`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// None has begun.
    None,
    /// Step 2: the report is on its way, and then Windows is asked whether it is busy.
    Telling { began_ms: u64, has_asked: bool },
    /// Step 3: a new look at everybody was asked for.
    Asking(Asked),
    /// Windows accepted, at this awake time.
    Accepted { at_ms: u64 },
}

/// The restart, as the agent's loop has it.
#[derive(Debug)]
pub struct RestartEngine {
    notices: NoticeEngine,
    step: Step,
    /// When this process first looked, in awake time.
    started_ms: Option<u64>,
    /// The last look, by the monotonic clock and by the awake one.
    looked: Option<(u64, u64)>,
    /// How long only the policy's own work has stood in the way.
    waited_ms: u64,
    /// When some of it was seen last, by the monotonic clock.
    worked_ms: Option<u64>,
    /// The end of the notice as it was reported: in awake time, and by the server's.
    until: Option<(u64, u64)>,
    /// Windows refused, and the wait after that is not over.
    was_refused: bool,
    /// The third notice was given to the thread (`WU-157`).
    is_warning: bool,
}

/// What stands in the way of a notice now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InTheWay {
    Nothing,
    /// The policy, the time, the boot, the window or the battery.
    Rules,
    /// Something that the policy did not begin.
    Work,
    /// A lost notice or a snooze.
    Rest,
    /// What the policy itself does or can begin (`WU-154`, item 1).
    OwnWork,
}

impl RestartEngine {
    /// Goes on with what the journal kept (`WU-80`).
    #[must_use]
    pub fn open(notes: &RestartNotes, now: u64) -> Self {
        let kept = Kept { snoozes_used: notes.snoozes_used, snooze: notes.snooze, lost: notes.lost };
        Self {
            notices: NoticeEngine::from_kept(kept, now),
            step: Step::None,
            started_ms: None,
            looked: None,
            waited_ms: 0,
            worked_ms: None,
            until: None,
            was_refused: false,
            is_warning: false,
        }
    }

    /// The device is revoked, and nothing restarts by policy. Its notice is lost like any other, and the snooze and the wait
    /// go on, so that whoever revokes it and takes it back gains nothing (`WU-159`).
    pub fn pause(&mut self, driver: &mut dyn AgentDriver, patch: &mut PatchEngine) {
        match self.step {
            Step::Accepted { at_ms } if driver.awake_ms().saturating_sub(at_ms) < UNSEEN_MS => return,
            Step::Accepted { .. } => self.notices.withdraw(driver, Withdrawn::Slept),
            _ => self.notices.withdraw(driver, Withdrawn::Lost),
        }
        self.step = Step::None;
        self.take_warning_away(driver);
        patch.hold(Hold::Nothing);
        self.keep(driver, patch);
    }

    /// This is another device from now on: whatever is on the screen goes, and so does what this engine knew of the last one
    /// (`WU-116`). A restart that Windows has accepted stays on its way.
    pub fn stand_down(&mut self, driver: &mut dyn AgentDriver, patch: &PatchEngine) {
        if matches!(self.step, Step::Accepted { .. }) {
            return;
        }
        let new = Self::open(patch.restart_notes(), driver.mono_clock().now_ms());
        self.notices.withdraw(driver, Withdrawn::Slept);
        self.take_warning_away(driver);
        *self = Self { started_ms: self.started_ms, ..new };
    }

    /// Whether a restart is on its way, so that nothing begins that changes the machine.
    #[must_use]
    pub const fn holds_machine(&self) -> bool {
        !matches!(self.step, Step::None)
    }

    /// How long the loop may wait.
    #[must_use]
    pub fn looks_again_in(&self) -> Option<u64> {
        if self.holds_machine() { Some(200) } else { self.notices.looks_again_in() }
    }

    /// Goes on. Never waits.
    pub fn tick(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        patch: &mut PatchEngine,
        moment: &Moment<'_>,
    ) {
        let (now, awake) = (driver.mono_clock().now_ms(), driver.awake_ms());
        let server_now_ms = estimator.estimate_ms(now);
        let started = *self.started_ms.get_or_insert(awake);
        self.notices.meet_time(server_now_ms);
        let (last, last_awake) = self.looked.replace((now, awake)).unwrap_or((now, awake));
        let passed = now.saturating_sub(last);
        if passed.max(awake.saturating_sub(last_awake)) > GAP_MS && self.notices.is_noticing() {
            // Nobody knows what the screen showed. Everybody gets a new notice (`WU-154`, item 6).
            self.notices.withdraw(driver, Withdrawn::Slept);
            self.step = Step::None;
        }
        if let Step::Accepted { at_ms } = self.step {
            if awake.saturating_sub(at_ms) < UNSEEN_MS {
                patch.hold(Hold::All);
                return;
            }
            // `WU-82`: it was accepted and not seen. From here on the note in the journal speaks.
            self.notices.withdraw(driver, Withdrawn::Slept);
            self.step = Step::None;
        }
        let asked_in = &patch.restart_notes().asked_in;
        if asked_in.is_some() && *asked_in == moment.need.boot {
            self.warn(driver, moment.is_changing);
            // Windows may restart at any moment, so the policy changes nothing before the next boot (`WU-157`).
            patch.hold(Hold::Work);
            let problem = Some(RestartProblem::RestartNotObserved);
            patch.tell_restart(driver, estimator, RestartView { problem, ..RestartView::default() }, now);
            return;
        }
        self.is_warning = false;

        if moment.need.is_gone {
            self.notices.withdraw(driver, Withdrawn::NoNeed);
            (self.step, self.was_refused, self.waited_ms) = (Step::None, false, 0);
        }
        if patch.runs().is_some() || patch.has_ready_work() {
            self.worked_ms = Some(now);
        }
        let is_settled = awake.saturating_sub(started) >= SETTLE_MS;
        let order = self.order(moment, awake).filter(|_| is_settled && server_now_ms.is_some());
        let in_the_way = self.in_the_way(patch, moment, order.is_some(), now, server_now_ms);
        let hold = match (order, in_the_way) {
            (Some(order), InTheWay::Nothing) => {
                self.notices.tick(driver, order.clone(), moment.window.is_some(), server_now_ms);
                if self.notices.is_over() {
                    self.last_steps(driver, estimator, patch, moment, &order, now);
                } else {
                    self.step = Step::None;
                }
                match self.notices.stands().0 {
                    // Somebody is away, or nobody is there and no window is open. The updates go on meanwhile.
                    Verdict::Away | Verdict::Nobody if !self.notices.is_over() => {
                        self.waited_ms = 0;
                        Hold::Nothing
                    }
                    _ => {
                        if self.notices.is_noticing() {
                            self.waited_ms = 0;
                        }
                        if self.notices.rests(now, server_now_ms) { Hold::Nothing } else { Hold::All }
                    }
                }
            }
            (_, InTheWay::OwnWork) => {
                self.waited_ms = self.waited_ms.saturating_add(passed);
                self.notices.withdraw(driver, Withdrawn::Slept);
                if self.waited_ms >= PATIENCE_MS { Hold::All } else { Hold::Downloads }
            }
            (_, InTheWay::Rest) => Hold::Nothing,
            _ => {
                self.notices.withdraw(driver, Withdrawn::Lost);
                self.step = Step::None;
                Hold::Nothing
            }
        };
        patch.hold(hold);
        if !self.notices.has_lost() {
            self.was_refused = false;
        }
        self.keep(driver, patch);
        let view = self.view(&moment.need, awake, server_now_ms);
        patch.tell_restart(driver, estimator, view, now);
    }

    /// The notice that the policy promises, if it allows a restart now but for the people and the work (`WU-74`, `WU-79`).
    fn order(&self, moment: &Moment<'_>, awake: u64) -> Option<NoticeOrder> {
        let need = &moment.need;
        let may = need.is_ours && need.is_in_control && !need.is_closed && !moment.is_changing && !moment.on_battery;
        let rules = moment.rules.filter(|_| may)?;
        let notice = rules.notice.as_ref()?;
        match rules.policy {
            RestartPolicy::Suppress => return None,
            RestartPolicy::Notify => {}
            RestartPolicy::WindowOnly => {
                let left_ms = moment.window?.left_ms;
                // The notice has to end before the window does (`WU-78`).
                let needed_ms = if self.notices.is_over() {
                    0
                } else {
                    let whole_ms = notice.minutes.saturating_mul(MINUTE_MS);
                    self.notices.left_ms(awake).unwrap_or(whole_ms)
                };
                let spare_ms = if self.notices.is_noticing() { 0 } else { WINDOW_SPARE_MS };
                if left_ms < needed_ms.saturating_add(spare_ms) {
                    return None;
                }
            }
        }
        let has_snoozes = rules.policy == RestartPolicy::Notify;
        Some(NoticeOrder {
            kind: NoticeKind::Policy,
            message: notice.message.clone(),
            seconds: u32::try_from(notice.minutes.saturating_mul(60)).ok()?,
            snooze_minutes: u32::try_from(notice.snooze_minutes).ok()?,
            // `WU-74`: in a window there is none.
            snooze_limit: if has_snoozes { u32::try_from(notice.snooze_limit).ok()? } else { 0 },
            waits_for_away: rules.away_sessions == AwaySessions::Wait,
        })
    }

    fn in_the_way(
        &self,
        patch: &PatchEngine,
        moment: &Moment<'_>,
        has_order: bool,
        now: u64,
        server_now_ms: Option<u64>,
    ) -> InTheWay {
        if !has_order {
            return InTheWay::Rules;
        }
        // Once a notice is on the screen, only its end asks what else runs (`WU-154`, item 5).
        if self.notices.is_noticing() {
            return InTheWay::Nothing;
        }
        if moment.is_at_work || moment.is_briefly_at_work {
            return InTheWay::Work;
        }
        if self.notices.rests(now, server_now_ms) {
            return InTheWay::Rest;
        }
        let is_quiet = self.worked_ms.is_none_or(|worked| now.saturating_sub(worked) >= QUIET_MS);
        if patch.runs().is_some() || (self.waited_ms < PATIENCE_MS && !is_quiet) {
            return InTheWay::OwnWork;
        }
        InTheWay::Nothing
    }

    /// Steps 2 to 5 of `WU-158`. The round has ended well, by facts that answered a question asked after its end (step 1).
    fn last_steps(
        &mut self,
        driver: &mut dyn AgentDriver,
        estimator: &ServerTimeEstimator,
        patch: &mut PatchEngine,
        moment: &Moment<'_>,
        order: &NoticeOrder,
        now: u64,
    ) {
        if moment.is_at_work {
            return self.fail(driver);
        }
        match self.step {
            Step::None => {
                self.step = Step::Telling { began_ms: now, has_asked: false };
                let view = RestartView { state: RestartState::Restarting, ..self.plain_view() };
                patch.tell_restart(driver, estimator, view, now);
            }
            Step::Telling { began_ms, has_asked } => {
                let waited = now.saturating_sub(began_ms);
                if waited >= SHORT_MS {
                    return self.fail(driver);
                }
                let is_told = !moment.is_connected || patch.is_told() || waited >= STEP_MS;
                if !is_told || moment.is_briefly_at_work || patch.runs().is_some() {
                    // Whatever Windows says before this is over is old by then.
                    self.step = Step::Telling { began_ms, has_asked: false };
                    return;
                }
                match patch.is_windows_busy().filter(|_| has_asked) {
                    Some(false) => self.ask(driver, began_ms, 1),
                    None if has_asked => {}
                    _ => {
                        patch.ask_whether_busy();
                        self.step = Step::Telling { began_ms, has_asked: true };
                    }
                }
            }
            Step::Asking(asked) => {
                let Asked { question, began_ms, since: (since_ms, _), .. } = asked;
                if moment.is_briefly_at_work || patch.runs().is_some() {
                    // It is over soon. Everything is asked again then.
                    self.step = Step::Telling { began_ms, has_asked: false };
                    return;
                }
                let awake = driver.awake_ms();
                let facts = driver.notice_backend().and_then(|backend| backend.facts());
                let facts = facts.filter(|facts| facts.answers >= question);
                match verdict(facts.as_ref(), order.seconds, awake) {
                    Verdict::Unknown if now.saturating_sub(since_ms) < STEP_MS => {}
                    Verdict::Unknown => self.fail(driver),
                    end @ (Verdict::Agreed | Verdict::RanOut | Verdict::Nobody) => {
                        let is_alone = end == Verdict::Nobody;
                        let Some(facts) = facts.filter(|_| !is_alone || moment.window.is_some()) else {
                            return self.fail(driver);
                        };
                        self.call(driver, patch, moment, (facts.looked_ms, is_alone), asked);
                    }
                    // Somebody came, left or answered in the last second. The round goes on, and sees to it.
                    _ => {
                        self.step = Step::None;
                        self.notices.go_on();
                    }
                }
            }
            Step::Accepted { .. } => {}
        }
    }

    fn ask(&mut self, driver: &mut dyn AgentDriver, began_ms: u64, times: u8) {
        let question = driver.notice_backend().map_or(u64::MAX, |backend| backend.ask());
        // Read here, because writing the note may have taken long since this turn began.
        let since = (driver.mono_clock().now_ms(), driver.awake_ms());
        self.step = Step::Asking(Asked { question, began_ms, since, times });
    }

    /// The end of step 4, and step 5. **The one place that restarts the machine.** Everything that `Moment` holds was read in
    /// this turn of the loop, and [`Self::order`] has judged it. `looked` is when the look began that says that everybody had
    /// their time, in awake time, and whether nobody is there. `last` is the question that it answers.
    fn call(
        &mut self,
        driver: &mut dyn AgentDriver,
        patch: &mut PatchEngine,
        moment: &Moment<'_>,
        looked: (u64, bool),
        last: Asked,
    ) {
        let (looked_ms, is_alone) = looked;
        let notes = patch.restart_notes().clone();
        let asked = RestartNotes { asked_in: moment.need.boot.clone(), ..notes.clone() };
        // `WU-153`, item 3: without the note a crash could restart the machine twice.
        if asked.asked_in.is_none() || !patch.keep_restart_notes(driver, asked) {
            patch.keep_restart_notes(driver, notes);
            return self.fail(driver);
        }
        // The age of the look by the clock that counts sleep: what the machine slept since the question comes on top.
        let (awake, (asked_ms, asked_awake_ms)) = (driver.awake_ms(), last.since);
        let passed = driver.mono_clock().now_ms().saturating_sub(asked_ms);
        let slept = passed.saturating_sub(awake.saturating_sub(asked_awake_ms));
        if awake.saturating_sub(looked_ms).saturating_add(slept) > STEP_MS {
            // Writing took long, or the machine slept, and somebody can have signed in meanwhile.
            patch.keep_restart_notes(driver, notes);
            if last.times < MAX_QUESTIONS {
                self.ask(driver, last.began_ms, last.times + 1);
            } else {
                self.fail(driver);
            }
            return;
        }
        match driver.restart_machine(!is_alone) {
            Ok(()) => {
                driver.log().record(LogEvent::Restart { result: "accepted", error: None });
                self.step = Step::Accepted { at_ms: driver.awake_ms() };
                self.notices.ended_well();
            }
            Err(error) => {
                driver.log().record(LogEvent::Restart { result: "refused", error: Some(error) });
                patch.keep_restart_notes(driver, notes);
                self.fail(driver);
                self.was_refused = true;
            }
        }
    }

    /// Nothing restarts, the notices go, and the next one waits (`WU-158`, `WU-90`).
    fn fail(&mut self, driver: &mut dyn AgentDriver) {
        self.step = Step::None;
        self.notices.lose(driver);
    }

    /// Shows the third notice, once for each logon (`WU-157`).
    fn warn(&mut self, driver: &mut dyn AgentDriver, is_changing: bool) {
        if is_changing {
            return self.take_warning_away(driver);
        }
        let Some(backend) = driver.notice_backend() else { return };
        if !std::mem::replace(&mut self.is_warning, true) {
            backend.show(&NoticeContent::accepted(), false);
        }
    }

    fn take_warning_away(&mut self, driver: &mut dyn AgentDriver) {
        if std::mem::take(&mut self.is_warning)
            && let Some(backend) = driver.notice_backend()
        {
            backend.withdraw();
        }
    }

    /// Writes down what has to outlive this process (`WU-80`).
    fn keep(&self, driver: &dyn AgentDriver, patch: &mut PatchEngine) {
        let Kept { snoozes_used, snooze, lost } = self.notices.kept();
        let notes = RestartNotes { snoozes_used, snooze, lost, ..patch.restart_notes().clone() };
        if *patch.restart_notes() != notes {
            patch.keep_restart_notes(driver, notes);
        }
    }

    fn plain_view(&self) -> RestartView {
        let snoozes_used = self.notices.kept().snoozes_used.min(MAX_SNOOZES);
        RestartView { snoozes_used, ..RestartView::default() }
    }

    /// How the restart stands, for the report (`WU-75`).
    fn view(&mut self, need: &RestartNeed, awake: u64, server_now_ms: Option<u64>) -> RestartView {
        let plain = self.plain_view();
        if self.holds_machine() {
            return RestartView { state: RestartState::Restarting, ..plain };
        }
        if self.notices.is_shown() {
            // Said once for each deadline, or the report would change with every look.
            let deadline = self.notices.stands().1;
            if self.until.map(|(deadline, _)| deadline) != deadline {
                self.until = deadline
                    .zip(server_now_ms)
                    .map(|(deadline, now)| (deadline, now.saturating_add(deadline.saturating_sub(awake))));
            }
            let until_ms = self.until.map(|(_, until)| until);
            return RestartView { state: RestartState::Noticing, until_ms, ..plain };
        }
        self.until = None;
        if let Some(until_ms) = self.notices.snooze() {
            return RestartView { state: RestartState::Snoozed, until_ms, ..plain };
        }
        let problem = if need.is_still_required && !need.is_ours {
            Some(RestartProblem::StillRequired)
        } else if self.was_refused {
            Some(RestartProblem::RestartRefused)
        } else if self.notices.has_lost() {
            Some(RestartProblem::NoticeFailed)
        } else if self.notices.stands().0 == Verdict::Away {
            Some(RestartProblem::SessionAway)
        } else {
            None
        };
        RestartView { problem, ..plain }
    }
}
