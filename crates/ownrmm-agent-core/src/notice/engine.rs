//! What the agent's loop makes of a round (`WU-76` to `WU-78`, `WU-80`, `WU-90`, `WU-133`, `WU-156`, `WU-160`).
//!
//! **It restarts nothing.** It says how a round stands. [`crate::restart`] puts that beside the policy, the windows and
//! the journal, and makes every check once more.

use super::{NoticeContent, NoticeFacts, NoticeKind, SeatState};
use crate::os::{AgentDriver, LogEvent};

const MINUTE_MS: u64 = 60_000;
/// The first wait after a notice that was lost, and the longest (`WU-90`).
const FIRST_RETRY_MS: u64 = 15 * MINUTE_MS;
const LONGEST_RETRY_MS: u64 = 4 * 60 * MINUTE_MS;
/// How long nobody may know how a round stands before it has failed (`WU-133`).
const UNKNOWN_FOR_MS: u64 = MINUTE_MS;
/// How often the loop looks while there is an order.
const LOOK_EVERY_MS: u64 = 500;

/// How a round stands. Only [`Self::Agreed`] and [`Self::RanOut`] keep the promise of `WU-73`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nobody knows. Nothing restarts.
    Unknown,
    /// Somebody is away, and nobody has a notice (`WU-77`).
    Away,
    /// Nobody is signed in, so there is nobody to ask.
    Nobody,
    /// The notices run.
    Waiting,
    /// Somebody asked for later, which counts for everybody (`WU-76`).
    Snoozed,
    /// Somebody has no notice, for this reason (`WU-90`).
    Failed(&'static str),
    /// Everybody answered *Restart now*.
    Agreed,
    /// Everybody else had the full time.
    RanOut,
}

impl Verdict {
    const fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Away => "session_away",
            Self::Nobody => "nobody",
            Self::Waiting => "noticing",
            Self::Snoozed => "snoozed",
            Self::Failed(_) => "notice_failed",
            Self::Agreed => "agreed",
            Self::RanOut => "ran_out",
        }
    }
}

/// How a round stands at `now_ms`, in awake time. `seconds` is the time that each person was promised.
#[must_use]
pub fn verdict(facts: Option<&NoticeFacts>, seconds: u32, now_ms: u64) -> Verdict {
    let Some(facts) = facts.filter(|facts| facts.are_fresh(now_ms)) else { return Verdict::Unknown };
    if facts.is_away {
        return Verdict::Away;
    }
    let states = || facts.seats.iter().map(|seat| seat.state);
    if states().any(|state| state == SeatState::Snoozed) {
        return Verdict::Snoozed;
    }
    if let Some(fault) =
        states().find_map(|state| if let SeatState::Failed(fault) = state { Some(fault) } else { None })
    {
        return Verdict::Failed(fault.name());
    }
    if facts.seats.is_empty() {
        return Verdict::Nobody;
    }
    if states().all(|state| state == SeatState::RestartNow) {
        return Verdict::Agreed;
    }
    if states().any(|state| matches!(state, SeatState::Starting | SeatState::Ending)) {
        return Verdict::Waiting;
    }
    let is_over = deadline(facts, seconds).is_some_and(|deadline| now_ms >= deadline);
    if is_over { Verdict::RanOut } else { Verdict::Waiting }
}

/// `WU-76`: one deadline for all, the full time after the last of them was shown. In awake time.
fn deadline(facts: &NoticeFacts, seconds: u32) -> Option<u64> {
    let shown = |seat: &super::SeatFacts| if let SeatState::Shown { at_ms } = seat.state { Some(at_ms) } else { None };
    let last = facts.seats.iter().filter_map(shown).max()?;
    Some(last.saturating_add(u64::from(seconds) * 1_000))
}

/// A notice that is due, and what the policy promises with it (`WU-73`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeOrder {
    /// Whose restart it is.
    pub kind: NoticeKind,
    /// The policy's text.
    pub message: String,
    /// The time that everybody has, in seconds.
    pub seconds: u32,
    /// How long a snooze lasts, in minutes.
    pub snooze_minutes: u32,
    /// How many snoozes there are.
    pub snooze_limit: u32,
    /// `away_sessions` at `wait` (`WU-77`).
    pub waits_for_away: bool,
}

impl NoticeOrder {
    /// What the window says after `used` snoozes. When none is left it offers none.
    fn content(&self, used: u32) -> NoticeContent {
        NoticeContent {
            kind: self.kind,
            message: self.message.clone(),
            seconds: self.seconds,
            snooze_minutes: if used < self.snooze_limit { self.snooze_minutes } else { 0 },
        }
    }
}

/// Why a notice goes before its end (`WU-90`, `WU-160`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawn {
    /// The need is gone, and with it what belongs to it (`WU-80`).
    NoNeed,
    /// Anything that no person has done. Such a notice was lost, and the next one waits.
    Lost,
    /// The PC slept or stood still. Everybody gets a new one at once.
    Slept,
}

/// Why nobody is asked now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rest {
    /// A notice was lost. Until then, in the monotonic clock.
    Lost { until_mono_ms: u64 },
    /// Somebody asked for later (`WU-156`).
    Snoozed {
        /// The end by the PC's own clock. `None` in an agent that has started since.
        until_mono_ms: Option<u64>,
        /// The end by the server's time, if that was known.
        until_ms: Option<u64>,
        length_ms: u64,
        /// When this agent first looked at it.
        since_mono_ms: u64,
    },
}

impl Rest {
    /// Whether it is over: for a snooze by both clocks, or by the one that is known (`WU-156`).
    fn is_over(self, now: u64, server_now_ms: Option<u64>) -> bool {
        match self {
            Self::Lost { until_mono_ms } => now >= until_mono_ms,
            Self::Snoozed { until_mono_ms, until_ms, length_ms, since_mono_ms } => {
                let by_server = until_ms.zip(server_now_ms).map(|(until, now)| now >= until);
                let whole_again = now >= since_mono_ms.saturating_add(length_ms);
                match until_mono_ms {
                    Some(until) => now >= until && by_server.unwrap_or(true),
                    None => by_server.unwrap_or(whole_again),
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Nothing is ordered, or it waits for something else of the agent.
    Idle,
    Noticing,
    Resting(Rest),
    /// The round has ended as it should, and the notices are still on the screen (`WU-91`).
    Over,
}

/// The snoozes and the lost notices of a need, as the journal keeps them (`WU-80`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Kept {
    /// Snoozes that were used.
    pub snoozes_used: u32,
    /// The end of the snooze that runs, by the server's time if it was known, and its length.
    pub snooze: Option<(Option<u64>, u64)>,
    /// Notices in a row that were lost.
    pub lost: u32,
}

/// The notices as the agent's loop has them.
#[derive(Debug)]
pub struct NoticeEngine {
    order: Option<NoticeOrder>,
    state: State,
    /// Snoozes of this need.
    used: u32,
    /// Rounds in a row that were lost.
    lost: u32,
    /// Somebody had a notice in this round, or was about to get one.
    was_shown: bool,
    /// When this round ends, in awake time, as it was known last. `None` while somebody has their whole time before them.
    ends_ms: Option<u64>,
    /// Something is known of this round. Until then somebody may be about to get a notice.
    has_facts: bool,
    /// Since when nobody knows how the round stands, in the monotonic clock.
    unknown_since_ms: Option<u64>,
    /// The question that has to be answered before the end of a round counts (`WU-133`).
    asked: Option<u64>,
    /// How the round stood at the last look, and when it ends, in awake time.
    last: (Verdict, Option<u64>),
    /// What was logged last.
    said: Option<(Verdict, usize, usize, usize)>,
}

impl Default for NoticeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl NoticeEngine {
    /// Nothing is ordered.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            order: None,
            state: State::Idle,
            used: 0,
            lost: 0,
            was_shown: false,
            has_facts: false,
            ends_ms: None,
            unknown_since_ms: None,
            asked: None,
            last: (Verdict::Unknown, None),
            said: None,
        }
    }

    /// Goes on with what the journal kept (`WU-80`). A notice that was on the screen is gone.
    #[must_use]
    pub fn from_kept(kept: Kept, now: u64) -> Self {
        let snoozed = |(until_ms, length_ms)| {
            State::Resting(Rest::Snoozed { until_mono_ms: None, until_ms, length_ms, since_mono_ms: now })
        };
        Self {
            used: kept.snoozes_used,
            lost: kept.lost,
            state: kept.snooze.map_or(State::Idle, snoozed),
            ..Self::new()
        }
    }

    /// What the journal has to keep now.
    #[must_use]
    pub const fn kept(&self) -> Kept {
        let snooze = match self.state {
            State::Resting(Rest::Snoozed { until_ms, length_ms, .. }) => Some((until_ms, length_ms)),
            _ => None,
        };
        Kept { snoozes_used: self.used, snooze, lost: self.lost }
    }

    /// Whether a process of a notice may be there (`UP-13`, `WU-134`).
    pub fn is_open(driver: &mut dyn AgentDriver) -> bool {
        let awake = driver.awake_ms();
        driver.notice_backend().is_some_and(|backend| backend.is_open(awake))
    }

    /// How long the loop may wait, if there is an order.
    #[must_use]
    pub fn looks_again_in(&self) -> Option<u64> {
        self.order.is_some().then_some(LOOK_EVERY_MS)
    }

    /// Whether somebody has a notice on the screen now, or gets one, or nobody knows (`WU-154`, item 4).
    #[must_use]
    pub const fn is_noticing(&self) -> bool {
        matches!(self.state, State::Over)
            || (matches!(self.state, State::Noticing) && (self.was_shown || !self.has_facts))
    }

    /// Whether somebody is known to have one, or to get one.
    #[must_use]
    pub const fn is_shown(&self) -> bool {
        self.is_noticing() && self.has_facts
    }

    /// Whether the round has ended as it should. The notices stay until [`Self::withdraw`].
    #[must_use]
    pub const fn is_over(&self) -> bool {
        matches!(self.state, State::Over)
    }

    /// A snooze ends no later than its whole length from now. If the server's time was ahead when it began and is right
    /// again, its end would lie far away (`WU-156`).
    pub fn meet_time(&mut self, server_now_ms: Option<u64>) {
        if let State::Resting(Rest::Snoozed { until_ms: Some(until_ms), length_ms, .. }) = &mut self.state
            && let Some(now) = server_now_ms
        {
            *until_ms = (*until_ms).min(now.saturating_add(*length_ms));
        }
    }

    /// Whether nobody is to be asked before a wait or a snooze is over.
    #[must_use]
    pub fn rests(&self, now: u64, server_now_ms: Option<u64>) -> bool {
        matches!(self.state, State::Resting(rest) if !rest.is_over(now, server_now_ms))
    }

    /// Whether the snooze runs, and its end by the server's time.
    #[must_use]
    pub const fn snooze(&self) -> Option<Option<u64>> {
        if let State::Resting(Rest::Snoozed { until_ms, .. }) = self.state { Some(until_ms) } else { None }
    }

    /// How the round stood at the last look, and when it ends, in awake time. [`Verdict::Unknown`] without a round.
    #[must_use]
    pub const fn stands(&self) -> (Verdict, Option<u64>) {
        self.last
    }

    /// How long this round still lasts at most. `None` if that is not known, or somebody has the whole time before them.
    #[must_use]
    pub const fn left_ms(&self, awake: u64) -> Option<u64> {
        match (self.last.0, self.ends_ms) {
            (Verdict::Agreed, _) => Some(0),
            (_, Some(ends_ms)) => Some(ends_ms.saturating_sub(awake)),
            _ => None,
        }
    }

    /// The last notice was lost, and the next one waits (`WU-90`).
    #[must_use]
    pub const fn has_lost(&self) -> bool {
        matches!(self.state, State::Resting(Rest::Lost { .. }))
    }

    /// Goes on with the notices. `order` is what is due now, and `may_be_alone` says that a round ends well also when nobody
    /// is signed in, because a window is open (`WU-74`). Never waits.
    ///
    /// An order that differs from the last one takes the notices away, and they were lost (`WU-90`). To take them away for
    /// another reason there is [`Self::withdraw`].
    pub fn tick(
        &mut self,
        driver: &mut dyn AgentDriver,
        order: NoticeOrder,
        may_be_alone: bool,
        server_now_ms: Option<u64>,
    ) {
        let now = driver.mono_clock().now_ms();
        if driver.notice_backend().is_none() {
            return;
        }
        if self.order.as_ref().is_some_and(|last| *last != order) {
            self.withdraw(driver, Withdrawn::Lost);
        }
        self.order = Some(order.clone());
        match self.state {
            State::Idle => self.begin(driver, &order),
            State::Resting(rest) if rest.is_over(now, server_now_ms) => self.begin(driver, &order),
            State::Noticing => self.follow(driver, &order, may_be_alone, server_now_ms, now),
            State::Resting(_) | State::Over => {}
        }
    }

    /// Takes every notice away (`WU-91`). Does nothing if there is none, but for a need that is gone.
    pub fn withdraw(&mut self, driver: &mut dyn AgentDriver, why: Withdrawn) {
        self.order = None;
        let had_one = matches!(self.state, State::Noticing | State::Over);
        match why {
            Withdrawn::NoNeed => {
                (self.used, self.lost) = (0, 0);
                self.stop(driver, State::Idle);
            }
            // Also one of which nothing is known yet: its process may have started (`WU-159`, item 4).
            Withdrawn::Lost if self.is_noticing() => self.lose(driver),
            Withdrawn::Lost | Withdrawn::Slept if had_one => self.stop(driver, State::Idle),
            Withdrawn::Lost | Withdrawn::Slept => {}
        }
    }

    /// The end of the round did not count after all: somebody came or answered since (`WU-160`). The round goes on.
    pub const fn go_on(&mut self) {
        if matches!(self.state, State::Over) {
            self.state = State::Noticing;
            (self.unknown_since_ms, self.asked) = (None, None);
        }
    }

    /// Something went wrong after the round had ended well. The notices go, and the next one waits (`WU-90`).
    pub fn lose(&mut self, driver: &mut dyn AgentDriver) {
        let now = driver.mono_clock().now_ms();
        let wait = FIRST_RETRY_MS.saturating_mul(1 << self.lost.min(8)).min(LONGEST_RETRY_MS);
        self.lost = self.lost.saturating_add(1);
        self.stop(driver, State::Resting(Rest::Lost { until_mono_ms: now.saturating_add(wait) }));
    }

    fn begin(&mut self, driver: &mut dyn AgentDriver, order: &NoticeOrder) {
        if let Some(backend) = driver.notice_backend() {
            backend.show(&order.content(self.used), order.waits_for_away);
            (self.state, self.has_facts, self.ends_ms) = (State::Noticing, false, None);
        }
    }

    fn stop(&mut self, driver: &mut dyn AgentDriver, next: State) {
        if matches!(self.state, State::Noticing | State::Over)
            && let Some(backend) = driver.notice_backend()
        {
            backend.withdraw();
        }
        self.state = next;
        (self.unknown_since_ms, self.asked, self.said) = (None, None, None);
        (self.was_shown, self.last, self.ends_ms) = (false, (Verdict::Unknown, None), None);
    }

    fn follow(
        &mut self,
        driver: &mut dyn AgentDriver,
        order: &NoticeOrder,
        may_be_alone: bool,
        server_now_ms: Option<u64>,
        now: u64,
    ) {
        let awake = driver.awake_ms();
        let facts = driver.notice_backend().and_then(|backend| backend.facts());
        let mut verdict = verdict(facts.as_ref(), order.seconds, awake);
        self.last = (verdict, facts.as_ref().and_then(|facts| deadline(facts, order.seconds)));
        if verdict == Verdict::Unknown {
            if now.saturating_sub(*self.unknown_since_ms.get_or_insert(now)) >= UNKNOWN_FOR_MS {
                verdict = Verdict::Failed("unknown");
            }
        } else {
            self.unknown_since_ms = None;
            // While somebody is away nobody has a notice, and none is lost.
            self.was_shown = facts.as_ref().is_some_and(|facts| !facts.seats.is_empty());
            self.has_facts = true;
            let seats = facts.as_ref().map(|facts| facts.seats.as_slice()).unwrap_or_default();
            if seats.iter().any(|seat| seat.state == SeatState::Starting) {
                self.ends_ms = None;
            } else {
                // Whoever signs out, or a list that fails, does not give anybody more time.
                self.ends_ms = self.last.1.or(self.ends_ms);
            }
        }
        let ends = matches!(verdict, Verdict::Agreed | Verdict::RanOut) || (verdict == Verdict::Nobody && may_be_alone);
        if ends {
            // `WU-133`: such an end counts only if everything was looked at once more after it was seen.
            let asked = match self.asked {
                Some(asked) => asked,
                None => driver.notice_backend().map_or(u64::MAX, |backend| backend.ask()),
            };
            self.asked = Some(asked);
            if facts.as_ref().is_none_or(|facts| facts.answers < asked) {
                return;
            }
        } else {
            self.asked = None;
        }
        self.say(driver, verdict, facts.as_ref());
        match verdict {
            Verdict::Snoozed => {
                (self.used, self.lost) = (self.used.saturating_add(1), 0);
                let length_ms = u64::from(order.snooze_minutes) * MINUTE_MS;
                let rest = Rest::Snoozed {
                    until_mono_ms: Some(now.saturating_add(length_ms)),
                    until_ms: server_now_ms.map(|at| at.saturating_add(length_ms)),
                    length_ms,
                    since_mono_ms: now,
                };
                self.stop(driver, State::Resting(rest));
            }
            Verdict::Failed(_) => self.lose(driver),
            // The notices stay for the last look (`WU-91`).
            _ if ends => self.state = State::Over,
            _ => {}
        }
    }

    /// The round has ended well, and what followed did too. The waits begin again at the shortest (`WU-90`).
    pub const fn ended_well(&mut self) {
        self.lost = 0;
    }

    /// Logs what has changed, in numbers and fixed words.
    fn say(&mut self, driver: &dyn AgentDriver, verdict: Verdict, facts: Option<&NoticeFacts>) {
        let seats = facts.map(|facts| facts.seats.as_slice()).unwrap_or_default();
        let count = |is: fn(SeatState) -> bool| seats.iter().filter(|seat| is(seat.state)).count();
        let shown = count(|state| matches!(state, SeatState::Shown { .. }));
        let agreed = count(|state| state == SeatState::RestartNow);
        let now = (verdict, seats.len(), shown, agreed);
        if verdict != Verdict::Unknown && self.said != Some(now) {
            self.said = Some(now);
            let fault = if let Verdict::Failed(fault) = verdict { Some(fault) } else { None };
            driver.log().record(LogEvent::Notice {
                state: verdict.name(),
                people: seats.len(),
                shown,
                agreed,
                snoozes_used: self.used,
                fault,
            });
        }
    }
}
