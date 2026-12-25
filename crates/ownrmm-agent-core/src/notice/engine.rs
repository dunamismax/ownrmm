//! What the agent's loop makes of a round (`WU-76` to `WU-78`, `WU-90`, `WU-133`, `WU-136`).
//!
//! **It restarts nothing.** It says how a round stands, and `P3.2d` puts that beside the policy, the windows and the
//! journal (`WU-75`, `WU-79`, `WU-80`).

use super::{NoticeContent, NoticeFacts, NoticeKind, SeatState};
use crate::os::{AgentDriver, LogEvent};
use crate::store::VerifiedPolicy;

const MINUTE_MS: u64 = 60_000;
/// The first wait after a notice that failed, and the longest (`WU-90`).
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
    // `WU-76`: one deadline for all, the full time after the last of them was shown.
    let last =
        states().filter_map(|state| if let SeatState::Shown { at_ms } = state { Some(at_ms) } else { None }).max();
    let is_over = last.is_some_and(|last| now_ms.saturating_sub(last) >= u64::from(seconds) * 1_000);
    if is_over { Verdict::RanOut } else { Verdict::Waiting }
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
    /// What the agent's verified policy asks for now. **Nothing, always,** until `P3.2d` opens the door (`WU-136`).
    #[must_use]
    pub const fn from_policy(_policy: Option<&VerifiedPolicy>) -> Option<Self> {
        None
    }

    /// Reads `lab-notice.json` (`WU-136`). A shipped agent does not have this function.
    #[cfg(any(test, feature = "lab-install"))]
    #[must_use]
    pub fn from_lab_file(raw: &[u8]) -> Option<Self> {
        use ownrmm_proto::json::{self, Value};
        let Ok(Value::Object(mut members)) = json::parse(raw, 4 * 1024) else { return None };
        let mut number = |name: &str| match members.remove(name) {
            Some(Value::Int(number)) => u32::try_from(number).ok(),
            _ => None,
        };
        let (seconds, snooze_minutes, snooze_limit) =
            (number("seconds")?, number("snooze_minutes")?, number("snooze_limit")?);
        let Some(Value::Str(message)) = members.remove("message") else { return None };
        let Some(Value::Bool(waits_for_away)) = members.remove("waits_for_away") else { return None };
        let order = Self { kind: NoticeKind::Policy, message, seconds, snooze_minutes, snooze_limit, waits_for_away };
        (members.is_empty() && order.content(0).is_valid()).then_some(order)
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Nothing is ordered, or it waits for something else of the agent.
    Idle,
    Noticing,
    /// Until then nobody is asked, in the monotonic clock.
    Resting(u64),
    /// The round is over, and what follows is not this step's.
    Over,
}

/// The notices as the agent's loop has them.
#[derive(Debug)]
pub struct NoticeEngine {
    order: Option<NoticeOrder>,
    state: State,
    /// Snoozes of this need. `P3.2d` keeps them in the journal (`WU-80`).
    used: u32,
    /// Rounds in a row that failed.
    failed: u32,
    /// Since when nobody knows how the round stands, in the monotonic clock.
    unknown_since_ms: Option<u64>,
    /// The question that has to be answered before the end of a round counts (`WU-133`).
    asked: Option<u64>,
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
        Self { order: None, state: State::Idle, used: 0, failed: 0, unknown_since_ms: None, asked: None, said: None }
    }

    /// Whether a process of a notice may be there (`UP-13`, `WU-134`).
    pub fn is_open(driver: &mut dyn AgentDriver) -> bool {
        let awake = driver.awake_ms();
        driver.notice_backend().is_some_and(|backend| backend.is_open(awake))
    }

    /// How long the loop may wait, if there is an order.
    #[must_use]
    pub fn looks_again_in(&self) -> Option<u64> {
        // Nothing wakes the loop when the lab's file changes.
        let waits_for_the_lab = cfg!(feature = "lab-install");
        let has_work = self.order.is_some() && self.state != State::Over;
        (has_work || waits_for_the_lab).then_some(LOOK_EVERY_MS)
    }

    /// Goes on with the notices. `order` is what is due now, and `is_held` says that an update of the agent goes first
    /// (`WU-134`). Never waits.
    pub fn tick(&mut self, driver: &mut dyn AgentDriver, order: Option<NoticeOrder>, is_held: bool) {
        let now = driver.mono_clock().now_ms();
        let awake = driver.awake_ms();
        if driver.notice_backend().is_none() {
            return;
        }
        if order != self.order || (is_held && self.state == State::Noticing) {
            if order.is_none() {
                // The need is gone, and with it what belongs to it (`WU-80`).
                (self.used, self.failed) = (0, 0);
            }
            // `WU-75`, `WU-80`: a snooze goes on, and so does the wait after a failure, whatever the notice says next.
            let next = match self.state {
                State::Resting(until) if order.is_some() => State::Resting(until),
                _ => State::Idle,
            };
            self.order = order;
            self.stop(driver, next);
        }
        let Some(order) = self.order.clone() else { return };
        match self.state {
            State::Idle if !is_held => self.begin(driver, &order),
            State::Resting(until) if now >= until && !is_held => self.begin(driver, &order),
            State::Noticing => self.follow(driver, &order, now, awake),
            State::Idle | State::Resting(_) | State::Over => {}
        }
    }

    fn begin(&mut self, driver: &mut dyn AgentDriver, order: &NoticeOrder) {
        if let Some(backend) = driver.notice_backend() {
            backend.show(&order.content(self.used), order.waits_for_away);
            self.state = State::Noticing;
        }
    }

    fn stop(&mut self, driver: &mut dyn AgentDriver, next: State) {
        if self.state == State::Noticing
            && let Some(backend) = driver.notice_backend()
        {
            backend.withdraw();
        }
        self.state = next;
        (self.unknown_since_ms, self.asked, self.said) = (None, None, None);
    }

    fn follow(&mut self, driver: &mut dyn AgentDriver, order: &NoticeOrder, now: u64, awake: u64) {
        let facts = driver.notice_backend().and_then(|backend| backend.facts());
        let mut verdict = verdict(facts.as_ref(), order.seconds, awake);
        if verdict == Verdict::Unknown {
            if now.saturating_sub(*self.unknown_since_ms.get_or_insert(now)) >= UNKNOWN_FOR_MS {
                verdict = Verdict::Failed("unknown");
            }
        } else {
            self.unknown_since_ms = None;
        }
        if !matches!(verdict, Verdict::Agreed | Verdict::RanOut) {
            self.asked = None;
        } else {
            // `WU-133`: such an end counts only if everything was looked at once more after it was seen.
            let asked = match self.asked {
                Some(asked) => asked,
                None => driver.notice_backend().map_or(u64::MAX, |backend| backend.ask()),
            };
            self.asked = Some(asked);
            if facts.as_ref().is_none_or(|facts| facts.answers < asked) {
                return;
            }
        }
        self.say(driver, verdict, facts.as_ref());
        match verdict {
            Verdict::Unknown | Verdict::Away | Verdict::Nobody | Verdict::Waiting => {}
            Verdict::Snoozed => {
                self.used = self.used.saturating_add(1);
                self.failed = 0;
                self.stop(driver, State::Resting(now.saturating_add(u64::from(order.snooze_minutes) * MINUTE_MS)));
            }
            Verdict::Failed(_) => {
                let wait = FIRST_RETRY_MS.saturating_mul(1 << self.failed.min(8)).min(LONGEST_RETRY_MS);
                self.failed = self.failed.saturating_add(1);
                self.stop(driver, State::Resting(now.saturating_add(wait)));
            }
            Verdict::Agreed | Verdict::RanOut => {
                // Nothing follows in this step. `P3.2d` keeps the notices until the call of `WU-82` (`WU-91`).
                self.failed = 0;
                self.stop(driver, State::Over);
            }
        }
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
