//! When a maintenance window is open (`docs/spec/patching.md`, `WU-65` to `WU-71`; `PF-27`).
//!
//! Everything here works on elapsed milliseconds since 1970 and on one answer from the operating system: how far the
//! device's local clock is from UTC at an instant ([`LocalClock`]). No instant is ever asked for by its local time.
//! So a time that does not occur, or occurs twice, is found by looking and not by trusting a conversion.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::policy::{MaintenanceWindow, Weekday};

const MINUTE_MS: i64 = 60_000;
const DAY_MS: i64 = 86_400_000;
/// No zone is further from UTC than 14 hours. An offset beyond this is none.
const MAX_OFFSET_MINUTES: i32 = 15 * 60;
/// How far to look for the next window, and back for one that was missed (`WU-70`).
const LOOK_DAYS: i64 = 15;
/// How many days on either side of today can hold a slot that is open now, or one that a change of zone moves.
const NEAR_DAYS: i64 = 2;
/// The most that is said of the time that is left, because windows that follow each other for ever have no end (`WU-66`).
const MOST_LEFT_MS: u64 = 2 * 86_400_000;
/// Most slots that are remembered (`WU-69`).
pub const MAX_SEEN_SLOTS: usize = 128;

/// The device's time zone as it is now (`WU-68`).
pub trait LocalClock {
    /// How many minutes the local clock is ahead of UTC at this instant. `None` if it could not be read, and then no
    /// window is open.
    fn offset_minutes(&self, utc_ms: u64) -> Option<i32>;
}

/// One date of one window (`WU-65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slot {
    /// Its start, included.
    pub start_ms: u64,
    /// Its end, excluded.
    pub end_ms: u64,
    /// Its name: its local date and start time, in minutes from 1970-01-01 00:00 on the local clock (`WU-69`).
    pub name: u64,
}

/// A window that is open now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    /// The slot in use: the open one that began first (`WU-66`).
    pub slot: Slot,
    /// How long the open period still lasts, through the slots that follow without a gap.
    pub left_ms: u64,
}

/// The slots that this machine has seen open, each by its name and the instant at which it began (`WU-69`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeenSlots(BTreeMap<u64, u64>);

impl SeenSlots {
    /// The slots, as they were kept.
    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let mut seen = Self(pairs.into_iter().collect());
        seen.shorten();
        seen
    }

    /// Each slot's name and start, to keep them.
    pub fn pairs(&self) -> impl Iterator<Item = (u64, u64)> {
        self.0.iter().map(|(name, start_ms)| (*name, *start_ms))
    }

    /// Whether the slot was open before at another instant, which only a change of time zone does.
    fn used_elsewhere(&self, slot: &Slot) -> bool {
        self.0.get(&slot.name).is_some_and(|start_ms| *start_ms != slot.start_ms)
    }

    fn shorten(&mut self) {
        while self.0.len() > MAX_SEEN_SLOTS {
            self.0.pop_first();
        }
    }
}

fn signed(ms: u64) -> Option<i64> {
    // Far beyond any date, and it leaves room for every sum below.
    i64::try_from(ms).ok().filter(|ms| *ms <= i64::MAX / 4)
}

fn offset_ms(clock: &dyn LocalClock, utc_ms: i64) -> Option<i64> {
    let minutes = clock.offset_minutes(u64::try_from(utc_ms).ok()?)?;
    (-MAX_OFFSET_MINUTES..=MAX_OFFSET_MINUTES).contains(&minutes).then(|| i64::from(minutes) * MINUTE_MS)
}

/// The first instant at which the local clock shows `local_ms`, or `None` if it never does or any offset cannot be
/// read (`WU-67`, `WU-68`).
fn instant(clock: &dyn LocalClock, local_ms: i64) -> Option<i64> {
    let reach = i64::from(MAX_OFFSET_MINUTES) * MINUTE_MS;
    let early = offset_ms(clock, local_ms - reach)?;
    let late = offset_ms(clock, local_ms + reach)?;
    let mut start: Option<i64> = None;
    let mut check = |offset: i64| -> Option<()> {
        let candidate = local_ms - offset;
        if offset_ms(clock, candidate)? == offset {
            start = Some(start.map_or(candidate, |earlier| earlier.min(candidate)));
        }
        Some(())
    };
    check(early)?;
    if late != early {
        check(late)?;
    }
    start
}

/// The day of the week of a date, counted in days from 1970-01-01, a Thursday.
fn weekday(day: i64) -> Option<Weekday> {
    Weekday::ALL.get(usize::try_from((day + 3).rem_euclid(7)).ok()?).copied()
}

/// The slots that begin on the local dates from `first` to `last`, ordered by start.
fn slots(windows: &[MaintenanceWindow], clock: &dyn LocalClock, first: i64, last: i64) -> Vec<Slot> {
    // Windows that begin at the same time on one date are one slot, with the longer length (`WU-66`).
    let mut lengths: BTreeMap<i64, i64> = BTreeMap::new();
    for day in first.max(0)..=last {
        let Some(weekday) = weekday(day) else { continue };
        for window in windows.iter().filter(|window| window.days().contains(&weekday)) {
            let length = lengths.entry(day * DAY_MS + i64::from(window.start_minute()) * MINUTE_MS).or_insert(0);
            *length = (*length).max(i64::from(window.length_minutes()) * MINUTE_MS);
        }
    }
    let slot = |(local_ms, length): (i64, i64)| {
        let start_ms = instant(clock, local_ms)?;
        Some(Slot {
            start_ms: u64::try_from(start_ms).ok()?,
            end_ms: u64::try_from(start_ms + length).ok()?,
            name: u64::try_from(local_ms / MINUTE_MS).ok()?,
        })
    };
    let mut slots: Vec<Slot> = lengths.into_iter().filter_map(slot).collect();
    slots.sort();
    slots
}

/// The local date of an instant, in days from 1970-01-01.
fn local_day(clock: &dyn LocalClock, now_ms: u64) -> Option<i64> {
    let now_ms = signed(now_ms)?;
    Some((now_ms + offset_ms(clock, now_ms)?).div_euclid(DAY_MS))
}

/// The window that is open now, and `seen` takes note of every slot that is (`WU-66`, `WU-69`, `WU-71`).
///
/// `now_ms` is the agent's estimate of the server's time, and `None` while that is uncertain. Then no window is open.
/// `wall_ms` is the machine's own wall clock in signed-script mode, and `None` outside it. In the mode only a slot counts
/// that is open by both, and what is left is the smaller of the two (`PF-27`).
#[must_use]
pub fn open(
    windows: &[MaintenanceWindow],
    clock: &dyn LocalClock,
    now_ms: Option<u64>,
    wall_ms: Option<u64>,
    seen: &mut SeenSlots,
) -> Option<Open> {
    let now_ms = now_ms?;
    let wall_ms = wall_ms.unwrap_or(now_ms);
    let today = local_day(clock, now_ms)?;
    let near: Vec<Slot> = slots(windows, clock, today - NEAR_DAYS, today + NEAR_DAYS)
        .into_iter()
        .filter(|slot| !seen.used_elsewhere(slot))
        .collect();
    let is_open = |slot: &&Slot| [now_ms, wall_ms].iter().all(|at| (slot.start_ms..slot.end_ms).contains(at));
    let in_use = near.iter().find(is_open).copied();

    seen.0.retain(|name, _| {
        let day = i64::try_from(*name).unwrap_or(i64::MAX).div_euclid(DAY_MS / MINUTE_MS);
        day.abs_diff(today) <= NEAR_DAYS.unsigned_abs()
    });
    seen.0.extend(near.iter().filter(is_open).map(|slot| (slot.name, slot.start_ms)));
    seen.shorten();

    let slot = in_use?;
    // Slots are in the order of their starts, so one pass follows the period to its end.
    let end_ms = near.iter().fold(
        slot.end_ms,
        |end_ms, next| {
            if next.start_ms <= end_ms { end_ms.max(next.end_ms) } else { end_ms }
        },
    );
    Some(Open { slot, left_ms: end_ms.saturating_sub(now_ms.max(wall_ms)).min(MOST_LEFT_MS) })
}

/// The next slot that starts after now, or the one in use (`WU-70`).
#[must_use]
pub fn next(windows: &[MaintenanceWindow], clock: &dyn LocalClock, now_ms: u64, seen: &SeenSlots) -> Option<Slot> {
    let today = local_day(clock, now_ms)?;
    slots(windows, clock, today - NEAR_DAYS, today + LOOK_DAYS)
        .into_iter()
        .find(|slot| now_ms < slot.end_ms && !seen.used_elsewhere(slot))
}

/// The latest slot that passed unused (`WU-70`). From `since_ms` on some update was eligible without a break and the
/// windows were these, so a slot that began earlier does not count. `began` has the times at which an install began, of
/// whatever update. Every slot that was open then was used.
#[must_use]
pub fn missed(
    windows: &[MaintenanceWindow],
    clock: &dyn LocalClock,
    now_ms: u64,
    since_ms: u64,
    began: &BTreeSet<u64>,
    seen: &SeenSlots,
) -> Option<Slot> {
    let today = local_day(clock, now_ms)?;
    slots(windows, clock, today - LOOK_DAYS, today + NEAR_DAYS).into_iter().rfind(|slot| {
        let is_used = began.range(slot.start_ms..slot.end_ms).next().is_some();
        slot.end_ms <= now_ms && slot.start_ms >= since_ms && !is_used && !seen.used_elsewhere(slot)
    })
}

/// The longest time without a gap that these windows give in a week, in minutes and at most two days (`WU-119`). A change of
/// clock is left out: this is for a warning, and no slot is judged by it.
pub(crate) fn longest_period_minutes(windows: &[MaintenanceWindow]) -> u64 {
    const DAY: u64 = 1_440;
    let mut slots: Vec<(u64, u64)> = Vec::new();
    // Two weeks, so that a period over the end of the first is whole.
    for (day, weekday) in (0..).zip(Weekday::ALL.iter().chain(Weekday::ALL)) {
        for window in windows.iter().filter(|window| window.days().contains(weekday)) {
            let start = day * DAY + u64::from(window.start_minute());
            slots.push((start, start + u64::from(window.length_minutes())));
        }
    }
    slots.sort_unstable();
    let (mut longest, mut period) = (0, (0, 0));
    for (start, end) in slots {
        period = if start <= period.1 { (period.0, period.1.max(end)) } else { (start, end) };
        longest = longest.max(period.1 - period.0);
    }
    longest.min(MOST_LEFT_MS / MINUTE_MS.unsigned_abs())
}
