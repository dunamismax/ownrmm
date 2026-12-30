//! What a target of a rollout is, and what each thing that happens makes of it (`docs/spec/self-update.md`, `UP-32` to
//! `UP-41`). It holds no SQL and reads no clock: `rollouts.rs` stores what is decided here.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use ownrmm_proto::channel::{UpdateState, UpdateStatus};
use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::update::{NO_PREDECESSOR, UpdateRefusal};

/// The most offers of one version to one PC in one rollout (`UP-39`).
pub const ROLLOUT_OFFERS: u8 = 3;
/// The longest waiting time that a rollout may have (`UP-33`): 168 hours.
pub const ROLLOUT_WAITING_MAX_MS: u64 = 168 * 60 * 60 * 1_000;

/// The times of `UP-28`, `UP-29`, `UP-33`, `UP-34` and `UP-38`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutTimes {
    /// How long a place is held for an outcome (`UP-29`: 8 hours).
    pub offer_life_ms: u64,
    /// The least time between an offer and the next one after a failure (`UP-28`: 24 hours).
    pub next_offer_ms: u64,
    /// The least time between two offers to one PC (`UP-38`: 10 minutes).
    pub ask_again_ms: u64,
    /// The time after which a PC that said `busy` is asked again (`UP-34`, item 4: 30 minutes).
    pub busy_again_ms: u64,
    /// How long after a `hello` its last outcome has come for certain (`UP-37`, item 2: 30 seconds).
    pub settle_ms: u64,
    /// How long a connection lasts before a PC that runs the version without an offer counts as `installed` (`UP-34`, item 5:
    /// 10 minutes). It is longer than a probation can be.
    pub steady_ms: u64,
    /// How old the last sign of a target may be when a ring opens (`UP-33`, item 4: 7 days).
    pub fresh_ms: u64,
}

impl Default for RolloutTimes {
    fn default() -> Self {
        const MINUTE: u64 = 60 * 1_000;
        const HOUR: u64 = 60 * MINUTE;
        Self {
            offer_life_ms: 8 * HOUR,
            next_offer_ms: 24 * HOUR,
            ask_again_ms: 10 * MINUTE,
            busy_again_ms: 30 * MINUTE,
            settle_ms: 30 * 1_000,
            steady_ms: 10 * MINUTE,
            fresh_ms: 7 * 24 * HOUR,
        }
    }
}

macro_rules! stored_names {
    ($(#[$meta:meta])* $kind:ident { $($(#[$doc:meta])* $variant:ident = $name:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $kind {
            $($(#[$doc])* $variant),+
        }

        impl $kind {
            /// Every one.
            pub const ALL: &[Self] = &[$(Self::$variant),+];

            /// Its stored name, which the API uses too.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),+
                }
            }

            /// The one with this name.
            #[must_use]
            pub fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|one| one.as_str() == text)
            }
        }
    };
}

stored_names! {
    /// The state of a target (`UP-34`), or that it was passed over (`UP-32`, item 3).
    TargetState {
        /// No offer has gone out.
        Waiting = "waiting",
        /// It has an offer, and a place.
        Offered = "offered",
        /// It runs the version, and said so.
        Installed = "installed",
        /// The update ended before the new program could start, or the PC could not take it for the moment.
        Failed = "failed",
        /// The PC refused the release itself.
        Refused = "refused",
        /// Nothing was heard for as long as an update can take.
        Missing = "missing",
        /// It went back to the old version.
        RolledBack = "rolled_back",
        /// It had the version, and later a lower one.
        WentBack = "went_back",
        /// The version can never be offered to it.
        PassedOver = "passed_over",
    }
}

stored_names! {
    /// Why a PC is passed over (`UP-32`, item 3).
    PassedOver {
        /// It runs a higher version.
        Newer = "newer",
        /// A lower release has to come first.
        TooOld = "too_old",
        /// The rollout has no program for its processor.
        NoProgram = "no_program",
        /// Its agent does not speak `update.v1`.
        ByHand = "by_hand",
    }
}

stored_names! {
    /// What a PC said to the last offer (`UP-38`, `PR-226`).
    Answer {
        /// It has begun.
        Began = "began",
        /// It is at an update already.
        Busy = "busy",
    }
}

/// What the server knows about a target when something happens to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its state.
    pub state: TargetState,
    /// The reason of a `failed`, `refused`, `rolled_back` or `passed_over`.
    pub reason: Option<String>,
    /// How many offers count (`UP-39`).
    pub offers: u8,
    /// When its place was taken.
    pub offered_at_ms: Option<u64>,
    /// When the last offer was sent.
    pub asked_at_ms: Option<u64>,
    /// What it said to that one.
    pub answer: Option<Answer>,
    /// Since when it runs the version, as far as the server knows.
    pub installed_at_ms: Option<u64>,
    /// The state, and its reason, for which somebody set it aside (`UP-35`).
    pub aside_for: Option<(TargetState, Option<String>)>,
}

impl Target {
    /// One to which nothing has happened.
    #[must_use]
    pub const fn new(state: TargetState) -> Self {
        Self {
            state,
            reason: None,
            offers: 0,
            offered_at_ms: None,
            asked_at_ms: None,
            answer: None,
            installed_at_ms: None,
            aside_for: None,
        }
    }
}

/// The program of a rollout for one kind of PC, as it was at the start (`UP-32`, item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutProgram {
    /// Its SHA-256.
    pub sha256: Sha256Hex,
    /// The lowest version that can take it (`PR-97`).
    pub min_version: Version,
}

/// What the server knows of a PC when a rollout begins, and when it looks whether the PC gets an offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pc {
    /// The version of its last `hello`, or of its enrollment.
    pub running: Option<Version>,
    /// The target of its last `hello` (`MT-191`).
    pub target: Option<String>,
    /// Whether its agent announced `update.v1` then.
    pub speaks: Option<bool>,
    /// What it rolled back from (`MT-179`).
    pub barred: Option<Version>,
    /// The version that it kept only because there was nothing to go back to (`UP-23`), by its last outcome.
    pub kept: Option<Version>,
}

impl Pc {
    /// What it is to a rollout of `version` (`UP-32`, items 3 and 4). What was not heard yet is not guessed.
    ///
    /// # Errors
    ///
    /// Why the version can never be offered to it.
    pub fn stands(
        &self,
        version: Version,
        programs: &BTreeMap<String, RolloutProgram>,
    ) -> Result<TargetState, PassedOver> {
        match self.running.map(|running| running.cmp(&version)) {
            Some(Ordering::Greater) => return Err(PassedOver::Newer),
            Some(Ordering::Equal) if self.kept == Some(version) => return Ok(TargetState::RolledBack),
            Some(Ordering::Equal) => return Ok(TargetState::Installed),
            Some(Ordering::Less) | None => {}
        }
        if self.barred.is_some_and(|barred| barred >= version) {
            return Ok(TargetState::RolledBack);
        }
        if self.speaks == Some(false) {
            return Err(PassedOver::ByHand);
        }
        if let Some(target) = &self.target {
            let program = programs.get(target).ok_or(PassedOver::NoProgram)?;
            if self.running.is_some_and(|running| running < program.min_version) {
                return Err(PassedOver::TooOld);
            }
        }
        Ok(TargetState::Waiting)
    }
}

/// What the worker knows when it looks at a PC that is connected and speaks `update.v1` (`UP-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// When this connection began with its first `hello`.
    pub hello_at_ms: u64,
    /// What [`Pc::stands`] says of the PC.
    pub stands: Result<TargetState, PassedOver>,
    /// Whether the rollout runs and is not stopped, the PC's ring is open and the store has its program.
    pub is_open: bool,
    /// Whether one of the places is free.
    pub has_place: bool,
    /// Now.
    pub now_ms: u64,
}

/// What to send to a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing.
    Leave,
    /// An offer, which takes a place.
    Offer,
    /// The offer again, on the place that it has (`UP-38`).
    Repeat,
}

const fn is_past(at_ms: Option<u64>, wait_ms: u64, now_ms: u64) -> bool {
    match at_ms {
        Some(at_ms) => at_ms.saturating_add(wait_ms) <= now_ms,
        None => true,
    }
}

impl Target {
    /// What a PC is at the start of a rollout (`UP-32`).
    #[must_use]
    pub fn at_start(stands: Result<TargetState, PassedOver>, times: &RolloutTimes, now_ms: u64) -> Self {
        let mut target = Self::new(stands.unwrap_or(TargetState::PassedOver));
        target.reason = stands.err().map(|why| why.as_str().to_owned());
        if target.state == TargetState::Installed {
            // It can be in the probation of an update that began before this rollout.
            target.installed_at_ms = Some(now_ms.saturating_add(times.steady_ms));
        }
        target
    }

    /// Gives it a state. A place ends with `offered`. What somebody said about it counts while it is tried again, and for
    /// what they said it about (`UP-35`).
    fn become_(&mut self, state: TargetState, reason: Option<String>) {
        let is_tried = matches!(state, TargetState::Waiting | TargetState::Offered);
        if let Some((aside, why)) = &mut self.aside_for {
            // The reason of a fault can come after the fault: a second rollout knows the bar, and the PC tells why later.
            let was_unnamed = why.is_none() && self.state == state && self.reason.is_none();
            if *aside == state && was_unnamed {
                why.clone_from(&reason);
            } else if !is_tried && (*aside, &*why) != (state, &reason) {
                self.aside_for = None;
            }
        }
        self.state = state;
        self.reason = reason;
        self.answer = None;
    }

    fn installed(&mut self, now_ms: u64) {
        self.become_(TargetState::Installed, None);
        self.installed_at_ms = Some(now_ms);
    }

    /// Whether nothing was heard for as long as an update can take: it is `missing` then (`UP-29`, `MT-190`, item 2).
    pub fn on_time(&mut self, times: &RolloutTimes, now_ms: u64) {
        if self.state == TargetState::Offered && is_past(self.offered_at_ms, times.offer_life_ms, now_ms) {
            if self.answer == Some(Answer::Busy) {
                // `UP-39`: a PC that is always busy does not take a place again and again.
                self.offers = self.offers.saturating_add(1).min(ROLLOUT_OFFERS);
            }
            self.become_(TargetState::Missing, None);
        }
    }

    /// The first `hello` of a connection came (`UP-32`, item 3; `UP-34`).
    pub fn on_hello(&mut self, version: Version, running: Version, speaks: bool) {
        let is_by_hand = self.reason.as_deref() == Some(PassedOver::ByHand.as_str());
        match self.state {
            TargetState::Installed if running < version => self.become_(TargetState::WentBack, None),
            TargetState::PassedOver if is_by_hand && speaks => self.become_(TargetState::Waiting, None),
            _ => {}
        }
    }

    /// An `update.status` came (`UP-34`, `PR-226`). `running` is the version of this connection's `hello`, `barred` what the
    /// PC has rolled back from by now, and `answers` says that the status answers the offer of this rollout.
    pub fn on_status(
        &mut self,
        version: Version,
        running: Version,
        barred: Option<Version>,
        status: &UpdateStatus,
        answers: bool,
        now_ms: u64,
    ) {
        let names_it = status.version == version;
        let has_it = running >= version;
        let reason = status.reason.clone();
        let has_offer = self.state == TargetState::Offered;
        let is_target = self.state != TargetState::PassedOver;
        match status.state {
            UpdateState::Downloading if answers && has_offer => {
                self.answer = Some(Answer::Began);
                // It is a new try, whose time begins with it (`UP-38`).
                self.offered_at_ms = self.asked_at_ms;
            }
            UpdateState::Refused if answers && has_offer => self.refused(reason),
            UpdateState::RolledBack if names_it && is_target => self.become_(TargetState::RolledBack, reason),
            UpdateState::Installed if names_it && is_target && reason.as_deref() == Some(NO_PREDECESSOR) => {
                self.become_(TargetState::RolledBack, reason);
            }
            // One that went back or refused has the version by somebody's hand, which item 5 finds.
            UpdateState::Installed
                if names_it
                    && has_it
                    && matches!(
                        self.state,
                        TargetState::Waiting | TargetState::Offered | TargetState::Failed | TargetState::Missing
                    ) =>
            {
                self.installed(now_ms);
            }
            // The package has put it there. Item 5 finds it.
            UpdateState::Failed if names_it && has_it && has_offer => self.become_(TargetState::Waiting, None),
            UpdateState::Failed
                if names_it
                    && !has_it
                    && matches!(
                        self.state,
                        TargetState::Waiting | TargetState::Offered | TargetState::Missing | TargetState::Failed
                    ) =>
            {
                self.become_(TargetState::Failed, reason);
            }
            _ => {}
        }
        if !has_it && barred.is_some_and(|barred| barred >= version) && self.state != TargetState::RolledBack {
            self.become_(TargetState::RolledBack, None);
        }
    }

    fn refused(&mut self, reason: Option<String>) {
        let is_any =
            |refusals: &[UpdateRefusal]| refusals.iter().any(|refusal| reason.as_deref() == Some(refusal.reason()));
        if is_any(&[UpdateRefusal::Busy]) {
            // It is at an update already, so this was no new try.
            self.offers = self.offers.saturating_sub(1);
            self.answer = Some(Answer::Busy);
        } else if is_any(&[UpdateRefusal::PreviouslyFailed]) {
            self.become_(TargetState::RolledBack, reason);
        } else if is_any(&[UpdateRefusal::TooOften, UpdateRefusal::DiskFull, UpdateRefusal::RecordUnreadable]) {
            self.become_(TargetState::Failed, reason);
        } else {
            self.become_(TargetState::Refused, reason);
        }
    }

    /// What to do about it now (`UP-34`, item 5; `UP-37` to `UP-39`). It may have changed although nothing is sent.
    pub fn next_step(&mut self, moment: &Moment, times: &RolloutTimes) -> Step {
        let now_ms = moment.now_ms;
        self.on_time(times, now_ms);
        if !is_past(Some(moment.hello_at_ms), times.settle_ms, now_ms) {
            return Step::Leave;
        }
        match moment.stands {
            // It has a lower version now, and its `hello` came before this rollout could hear it (`UP-33`, item 2).
            Ok(TargetState::Waiting) | Err(PassedOver::TooOld | PassedOver::NoProgram | PassedOver::ByHand)
                if self.state == TargetState::Installed =>
            {
                self.become_(TargetState::WentBack, None);
                return Step::Leave;
            }
            Ok(TargetState::RolledBack) => {
                if self.state != TargetState::RolledBack {
                    self.become_(TargetState::RolledBack, None);
                }
                return Step::Leave;
            }
            Ok(TargetState::Installed) | Err(PassedOver::Newer) => {
                let is_found = matches!(
                    self.state,
                    TargetState::Waiting
                        | TargetState::Failed
                        | TargetState::Missing
                        | TargetState::Refused
                        | TargetState::WentBack
                );
                if is_found && is_past(Some(moment.hello_at_ms), times.steady_ms, now_ms) {
                    self.installed(now_ms);
                }
                return Step::Leave;
            }
            Err(why) => {
                if self.state == TargetState::Waiting {
                    self.become_(TargetState::PassedOver, Some(why.as_str().to_owned()));
                }
                return Step::Leave;
            }
            Ok(_) => {}
        }
        if !moment.is_open || self.offers >= ROLLOUT_OFFERS {
            return Step::Leave;
        }
        let step = match self.state {
            TargetState::Offered if self.is_forgotten(moment, times) => Step::Repeat,
            TargetState::Waiting if moment.has_place => Step::Offer,
            TargetState::Failed | TargetState::Missing
                if moment.has_place && is_past(self.asked_at_ms, times.next_offer_ms, now_ms) =>
            {
                Step::Offer
            }
            _ => Step::Leave,
        };
        if step == Step::Leave {
            return step;
        }
        if step == Step::Offer {
            self.become_(TargetState::Offered, None);
            self.offered_at_ms = Some(now_ms);
        }
        self.offers += 1;
        self.asked_at_ms = Some(now_ms);
        self.answer = None;
        step
    }

    /// Whether the PC may know nothing of its offer any more (`UP-38`).
    fn is_forgotten(&self, moment: &Moment, times: &RolloutTimes) -> bool {
        let wait = if self.answer == Some(Answer::Busy) { times.busy_again_ms } else { times.ask_again_ms };
        // One that has begun and has not connected anew is at it.
        let is_at_it =
            self.answer == Some(Answer::Began) && self.asked_at_ms.is_some_and(|asked| moment.hello_at_ms <= asked);
        !is_at_it && is_past(self.asked_at_ms, wait, moment.now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: Version = Version::new(1, 3, 0);
    const OLD: Version = Version::new(1, 2, 0);
    const TIMES: RolloutTimes = RolloutTimes {
        offer_life_ms: 8 * 3_600_000,
        next_offer_ms: 24 * 3_600_000,
        ask_again_ms: 600_000,
        busy_again_ms: 1_800_000,
        settle_ms: 30_000,
        steady_ms: 600_000,
        fresh_ms: 7 * 24 * 3_600_000,
    };
    const NOW: u64 = 1_800_000_000_000;

    fn said(version: Version, state: UpdateState, reason: Option<&str>) -> UpdateStatus {
        UpdateStatus { version, state, reason: reason.map(str::to_owned) }
    }

    /// A PC on the old version whose connection is an hour old, when everything speaks for an offer.
    fn moment(now_ms: u64) -> Moment {
        Moment {
            hello_at_ms: now_ms - 3_600_000,
            stands: Ok(TargetState::Waiting),
            is_open: true,
            has_place: true,
            now_ms,
        }
    }

    fn offered(now_ms: u64) -> Target {
        let mut target = Target::new(TargetState::Waiting);
        assert_eq!(target.next_step(&moment(now_ms), &TIMES), Step::Offer);
        assert_eq!((target.state, target.offers, target.asked_at_ms), (TargetState::Offered, 1, Some(now_ms)));
        target
    }

    #[test]
    fn up_29_up_33_the_times_are_those_of_the_rules() {
        assert_eq!(RolloutTimes::default(), TIMES);
        assert_eq!((ROLLOUT_OFFERS, ROLLOUT_WAITING_MAX_MS), (3, 604_800_000));
    }

    #[test]
    fn up_32_what_a_pc_is_at_the_start() {
        let min_version = Version::new(1, 0, 0);
        let program = RolloutProgram { sha256: Sha256Hex::of(b"x"), min_version };
        let programs = BTreeMap::from([("x64".to_owned(), program)]);
        let known =
            Pc { running: Some(OLD), target: Some("x64".to_owned()), speaks: Some(true), barred: None, kept: None };
        let stands = |pc: &Pc| pc.stands(V, &programs);
        assert_eq!(stands(&known), Ok(TargetState::Waiting));
        // What was not heard yet is not guessed.
        let unheard = Pc { running: None, target: None, speaks: None, barred: None, kept: None };
        assert_eq!(stands(&unheard), Ok(TargetState::Waiting));
        let runs = |running| Pc { running: Some(running), ..known.clone() };
        assert_eq!(stands(&runs(V)), Ok(TargetState::Installed));
        assert_eq!(stands(&runs(Version::new(1, 3, 1))), Err(PassedOver::Newer));
        assert_eq!(stands(&runs(Version::new(0, 9, 9))), Err(PassedOver::TooOld));
        assert_eq!(stands(&runs(min_version)), Ok(TargetState::Waiting));
        assert_eq!(stands(&Pc { target: Some("arm64".to_owned()), ..known.clone() }), Err(PassedOver::NoProgram));
        assert_eq!(stands(&Pc { speaks: Some(false), ..known.clone() }), Err(PassedOver::ByHand));
        // Item 4: a bar at or above the version says more than anything but the version that runs.
        for barred in [V, Version::new(2, 0, 0)] {
            let pc = Pc { barred: Some(barred), speaks: Some(false), ..known.clone() };
            assert_eq!(stands(&pc), Ok(TargetState::RolledBack));
            assert_eq!(stands(&Pc { running: Some(V), ..pc }), Ok(TargetState::Installed));
        }
        assert_eq!(stands(&Pc { barred: Some(OLD), ..known.clone() }), Ok(TargetState::Waiting));
        // It runs the version only because the old program was damaged: a new rollout knows that as well.
        assert_eq!(stands(&Pc { kept: Some(V), ..runs(V) }), Ok(TargetState::RolledBack));
        assert_eq!(stands(&Pc { kept: Some(OLD), ..runs(V) }), Ok(TargetState::Installed));

        // One that has the version can be in a probation that began before the rollout.
        let there = Target::at_start(Ok(TargetState::Installed), &TIMES, NOW);
        assert_eq!(there.installed_at_ms, Some(NOW + 600_000));
        let over = Target::at_start(Err(PassedOver::TooOld), &TIMES, NOW);
        assert_eq!((over.state, over.reason.as_deref()), (TargetState::PassedOver, Some("too_old")));
    }

    #[test]
    fn up_37_an_offer_goes_out_only_when_everything_holds() {
        for (what, held) in [
            ("a hello that is too new", Moment { hello_at_ms: NOW - 29_999, ..moment(NOW) }),
            ("no place", Moment { has_place: false, ..moment(NOW) }),
            ("not open", Moment { is_open: false, ..moment(NOW) }),
        ] {
            let mut target = Target::new(TargetState::Waiting);
            assert_eq!(target.next_step(&held, &TIMES), Step::Leave, "{what}");
            assert_eq!(target, Target::new(TargetState::Waiting), "{what}");
        }
        for state in [TargetState::Installed, TargetState::Refused, TargetState::RolledBack, TargetState::WentBack] {
            let mut target = Target::new(state);
            assert_eq!(target.next_step(&moment(NOW), &TIMES), Step::Leave, "{state:?}");
        }
    }

    #[test]
    fn up_27_a_pc_with_a_bar_is_rolled_back_whatever_it_was() {
        let barred = Moment { stands: Ok(TargetState::RolledBack), ..moment(NOW) };
        for state in [
            TargetState::Waiting,
            TargetState::Offered,
            TargetState::Failed,
            TargetState::Missing,
            TargetState::Installed,
            TargetState::PassedOver,
        ] {
            let mut target = Target { offered_at_ms: Some(NOW), asked_at_ms: Some(NOW), ..Target::new(state) };
            assert_eq!(target.next_step(&barred, &TIMES), Step::Leave);
            assert_eq!(target.state, TargetState::RolledBack);
        }
        // Also when the PC speaks of another version (`UP-34`, item 1).
        let mut target = Target::new(TargetState::Waiting);
        let higher = Version::new(1, 4, 0);
        let status = said(higher, UpdateState::RolledBack, Some("timeout_ack"));
        target.on_status(V, OLD, Some(higher), &status, false, NOW);
        assert_eq!(target.state, TargetState::RolledBack);
        // It was passed over on the probation of the higher one, and went back below this one.
        let mut target = Target::at_start(Err(PassedOver::Newer), &TIMES, NOW);
        target.on_status(V, OLD, Some(higher), &status, false, NOW);
        assert_eq!(target.state, TargetState::RolledBack);
    }

    #[test]
    fn up_33_a_lower_version_that_no_hello_told_of_is_found() {
        for stands in [Ok(TargetState::Waiting), Err(PassedOver::ByHand), Err(PassedOver::TooOld)] {
            let mut target = Target { installed_at_ms: Some(5), ..Target::new(TargetState::Installed) };
            assert_eq!(target.next_step(&Moment { stands, ..moment(NOW) }, &TIMES), Step::Leave);
            assert_eq!(target.state, TargetState::WentBack);
        }
        let mut there = Target { installed_at_ms: Some(5), ..Target::new(TargetState::Installed) };
        for stands in [Ok(TargetState::Installed), Err(PassedOver::Newer)] {
            there.next_step(&Moment { stands, ..moment(NOW) }, &TIMES);
            assert_eq!((there.state, there.installed_at_ms), (TargetState::Installed, Some(5)));
        }
    }

    #[test]
    fn up_34_each_outcome_makes_the_state_of_the_table() {
        let after = |status: UpdateStatus, running, answers| {
            let mut target = offered(NOW);
            target.on_status(V, running, None, &status, answers, NOW + 1);
            target
        };
        let is = |target: Target| (target.state, target.reason);
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(is(after(said(V, UpdateState::Installed, None), V, false)), (TargetState::Installed, None));
        // Item 2: with an old version in the `hello` it is one that the PC repeats.
        assert_eq!(is(after(said(V, UpdateState::Installed, None), OLD, false)), (TargetState::Offered, None));
        assert_eq!(
            is(after(said(V, UpdateState::Installed, Some("no_predecessor")), V, false)),
            (TargetState::RolledBack, some("no_predecessor"))
        );
        assert_eq!(
            is(after(said(V, UpdateState::RolledBack, Some("timeout_ack")), OLD, false)),
            (TargetState::RolledBack, some("timeout_ack"))
        );
        assert_eq!(
            is(after(said(V, UpdateState::Failed, Some("download")), OLD, false)),
            (TargetState::Failed, some("download"))
        );
        // The package put it there meanwhile.
        assert_eq!(is(after(said(V, UpdateState::Failed, Some("superseded")), V, false)), (TargetState::Waiting, None));
        // Another version says nothing about this one.
        for state in [UpdateState::Installed, UpdateState::RolledBack, UpdateState::Failed] {
            assert_eq!(is(after(said(OLD, state, None), OLD, false)), (TargetState::Offered, None));
        }
        // A refusal often names no version, and counts only as the answer.
        let unnamed = Version::new(0, 0, 0);
        for (reason, state) in [
            ("retired_key", TargetState::Refused),
            ("untrusted_key", TargetState::Refused),
            ("record_full", TargetState::Refused),
            ("a_reason_of_2031", TargetState::Refused),
            ("too_often", TargetState::Failed),
            ("disk_full", TargetState::Failed),
            ("record_unreadable", TargetState::Failed),
            ("previously_failed", TargetState::RolledBack),
        ] {
            let refusal = said(unnamed, UpdateState::Refused, Some(reason));
            assert_eq!(is(after(refusal.clone(), OLD, true)), (state, some(reason)));
            assert_eq!(is(after(refusal, OLD, false)), (TargetState::Offered, None));
        }
    }

    #[test]
    fn up_34_what_ended_for_good_stays_so() {
        let mut target = offered(NOW);
        target.on_status(V, OLD, Some(V), &said(V, UpdateState::RolledBack, Some("exited")), false, NOW);
        for state in [UpdateState::Failed, UpdateState::Installed, UpdateState::Downloading] {
            for running in [OLD, V] {
                target.on_status(V, running, None, &said(V, state, None), true, NOW);
                assert_eq!(target.state, TargetState::RolledBack);
            }
        }
        let mut refused = Target::new(TargetState::Refused);
        refused.on_status(V, OLD, None, &said(V, UpdateState::Failed, None), false, NOW);
        assert_eq!(refused.state, TargetState::Refused);
        // A repeated `installed` lifts no stop in the same second: item 5 looks for 10 minutes.
        for state in [TargetState::WentBack, TargetState::Refused] {
            let mut target = Target::new(state);
            target.on_status(V, V, None, &said(V, UpdateState::Installed, None), false, NOW);
            assert_eq!(target.state, state);
        }
        // An installed one can still go back.
        let mut there = Target::new(TargetState::Installed);
        there.on_status(V, OLD, Some(V), &said(V, UpdateState::RolledBack, Some("exited")), false, NOW);
        assert_eq!(there.state, TargetState::RolledBack);
    }

    #[test]
    fn up_34_a_pc_that_has_the_version_is_found_after_ten_minutes_and_not_on_probation() {
        let on_it = |hello_at_ms| Moment { hello_at_ms, stands: Ok(TargetState::Installed), ..moment(NOW) };
        for state in [TargetState::Waiting, TargetState::Failed, TargetState::Missing, TargetState::Refused] {
            let mut target = Target::new(state);
            assert_eq!(target.next_step(&on_it(NOW - 599_999), &TIMES), Step::Leave);
            assert_eq!(target.state, state);
            assert_eq!(target.next_step(&on_it(NOW - 600_000), &TIMES), Step::Leave);
            assert_eq!((target.state, target.installed_at_ms), (TargetState::Installed, Some(NOW)));
        }
        // With an offer only its outcome says so.
        let mut target = offered(NOW - 3_000_000);
        assert_eq!(target.next_step(&on_it(NOW - 2_000_000), &TIMES), Step::Leave);
        assert_eq!(target.state, TargetState::Offered);
        // It went back, and has it again: the waiting time begins anew.
        let mut target = Target { installed_at_ms: Some(5), ..Target::new(TargetState::Installed) };
        target.on_hello(V, OLD, true);
        assert_eq!(target.state, TargetState::WentBack);
        target.on_hello(V, V, true);
        assert_eq!(target.state, TargetState::WentBack);
        assert_eq!(target.next_step(&on_it(NOW - 600_000), &TIMES), Step::Leave);
        assert_eq!((target.state, target.installed_at_ms), (TargetState::Installed, Some(NOW)));
    }

    #[test]
    fn up_32_by_hand_ends_with_an_agent_that_can() {
        let mut target = Target::at_start(Err(PassedOver::ByHand), &TIMES, NOW);
        target.on_hello(V, OLD, false);
        assert_eq!(target.state, TargetState::PassedOver);
        target.on_hello(V, OLD, true);
        assert_eq!((target.state, target.reason), (TargetState::Waiting, None));
        let mut newer = Target::at_start(Err(PassedOver::Newer), &TIMES, NOW);
        newer.on_hello(V, OLD, true);
        assert_eq!(newer.state, TargetState::PassedOver);
    }

    #[test]
    fn up_38_a_pc_that_restarted_is_asked_again_on_its_own_place() {
        // It began, and its connection lives: nothing is repeated, however long it takes.
        let mut target = offered(NOW);
        target.on_status(V, OLD, None, &said(V, UpdateState::Downloading, None), true, NOW);
        let later = NOW + 5 * 3_600_000;
        let same = Moment { hello_at_ms: NOW - 1, has_place: false, ..moment(later) };
        assert_eq!(target.next_step(&same, &TIMES), Step::Leave);
        // It connects anew, with nothing to say.
        let anew = |now_ms| Moment { hello_at_ms: later, has_place: false, ..moment(now_ms) };
        assert_eq!(target.next_step(&anew(later + 29_999), &TIMES), Step::Leave);
        let held = Moment { is_open: false, ..anew(later + 30_000) };
        assert_eq!(target.next_step(&held, &TIMES), Step::Leave, "a stop or a pause holds for this as well");
        assert_eq!(target.next_step(&anew(later + 30_000), &TIMES), Step::Repeat);
        assert_eq!((target.offers, target.offered_at_ms, target.asked_at_ms), (2, Some(NOW), Some(later + 30_000)));

        // `busy`: it is at it still, and that was no new try.
        let mut busy = target.clone();
        busy.on_status(V, OLD, None, &said(V, UpdateState::Refused, Some("busy")), true, later + 30_100);
        assert_eq!((busy.state, busy.offers, busy.offered_at_ms), (TargetState::Offered, 1, Some(NOW)));
        assert_eq!(busy.next_step(&anew(later + 30_000 + 1_799_999), &TIMES), Step::Leave);
        assert_eq!(busy.clone().next_step(&anew(later + 30_000 + 1_800_000), &TIMES), Step::Repeat);
        // Its 8 hours go on, and are used up as one offer.
        busy.on_time(&TIMES, NOW + 8 * 3_600_000);
        assert_eq!((busy.state, busy.offers), (TargetState::Missing, 2));

        // A new try has 8 hours of its own.
        target.on_status(V, OLD, None, &said(V, UpdateState::Downloading, None), true, later + 30_100);
        assert_eq!(target.offered_at_ms, Some(later + 30_000));
        target.on_time(&TIMES, NOW + 8 * 3_600_000);
        assert_eq!(target.state, TargetState::Offered);

        // The third is the last: its place is held to the end.
        assert_eq!(
            target.next_step(&Moment { hello_at_ms: later + 700_000, ..moment(later + 800_000) }, &TIMES),
            Step::Repeat
        );
        assert_eq!(target.offers, 3);
        assert_eq!(
            target.next_step(&Moment { hello_at_ms: later + 900_000, ..moment(later + 9_000_000) }, &TIMES),
            Step::Leave
        );
        assert_eq!(target.state, TargetState::Offered);
    }

    #[test]
    fn up_38_an_offer_without_an_answer_is_repeated_after_ten_minutes() {
        let mut target = offered(NOW);
        let same = |now_ms| Moment { hello_at_ms: NOW - 3_600_000, ..moment(now_ms) };
        assert_eq!(target.next_step(&same(NOW + 599_999), &TIMES), Step::Leave);
        assert_eq!(target.next_step(&same(NOW + 600_000), &TIMES), Step::Repeat);
    }

    #[test]
    fn up_28_up_39_three_offers_a_day_apart_and_no_more() {
        let mut target = offered(NOW);
        let day = 24 * 3_600_000;
        for (n, at) in [(1, NOW), (2, NOW + day), (3, NOW + 2 * day)] {
            assert_eq!((target.state, target.offers), (TargetState::Offered, n));
            // The same words each time: the server counts offers (`UP-30`).
            target.on_status(V, OLD, None, &said(V, UpdateState::Failed, Some("download")), false, at + 60_000);
            assert_eq!(target.state, TargetState::Failed);
            assert_eq!(target.next_step(&moment(at + day - 1), &TIMES), Step::Leave);
            let next = target.next_step(&moment(at + day), &TIMES);
            assert_eq!(next, if n < 3 { Step::Offer } else { Step::Leave });
        }
        assert_eq!((target.state, target.offers), (TargetState::Failed, 3));
    }

    #[test]
    fn up_29_silence_is_missing_and_a_late_outcome_still_counts() {
        let mut target = offered(NOW);
        target.on_time(&TIMES, NOW + 8 * 3_600_000 - 1);
        assert_eq!(target.state, TargetState::Offered);
        target.on_time(&TIMES, NOW + 8 * 3_600_000);
        assert_eq!((target.state, target.offers), (TargetState::Missing, 1));
        target.on_status(V, V, None, &said(V, UpdateState::Installed, None), false, NOW + 9 * 3_600_000);
        assert_eq!(target.state, TargetState::Installed);
    }

    #[test]
    fn up_35_a_word_counts_for_the_fault_that_it_was_given_for() {
        let aside = |state, cause: Option<&str>| Target {
            aside_for: Some((state, cause.map(str::to_owned))),
            reason: cause.map(str::to_owned),
            asked_at_ms: Some(NOW),
            ..Target::new(state)
        };
        let failed = |reason| said(V, UpdateState::Failed, Some(reason));
        // The same fault again, or progress, leaves it.
        let mut target = aside(TargetState::Failed, Some("download"));
        target.on_status(V, OLD, None, &failed("download"), false, NOW);
        assert!(target.aside_for.is_some());
        assert_eq!(target.next_step(&moment(NOW + 24 * 3_600_000), &TIMES), Step::Offer);
        assert!(target.aside_for.is_some());
        // Another reason, or another fault, takes it away.
        let mut other = target.clone();
        other.on_status(V, OLD, None, &failed("self_check"), false, NOW);
        assert_eq!((other.state, other.aside_for), (TargetState::Failed, None));
        target.on_status(V, OLD, Some(V), &said(V, UpdateState::RolledBack, Some("exited")), false, NOW);
        assert_eq!((target.state, target.aside_for), (TargetState::RolledBack, None));
        // A reason that comes later is no other fault.
        let mut known = aside(TargetState::RolledBack, None);
        known.on_status(V, OLD, Some(V), &said(V, UpdateState::RolledBack, Some("exited")), false, NOW);
        assert_eq!(known.aside_for, Some((TargetState::RolledBack, Some("exited".to_owned()))));
        // It gets the version at last, and has to pass like any other.
        let mut late = aside(TargetState::Failed, Some("download"));
        late.on_status(V, V, None, &said(V, UpdateState::Installed, None), false, NOW);
        assert_eq!((late.state, late.aside_for), (TargetState::Installed, None));
        let mut there = aside(TargetState::Installed, None);
        there.on_hello(V, OLD, true);
        assert_eq!((there.state, there.aside_for), (TargetState::WentBack, None));
    }
}
