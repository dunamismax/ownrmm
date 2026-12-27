//! Maintenance windows in the device's local time (`docs/spec/patching.md`, `WU-65` to `WU-71`; `PF-27`).
//!
//! The zones are written out as the instants at which their offset changes, so no test depends on the machine it runs on.

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeSet;

use ownrmm_policy::windows::{LocalClock, MAX_SEEN_SLOTS, Open, SeenSlots, Slot, missed, next, open};
use ownrmm_proto::policy::{MaintenanceWindow, Weekday};
use proptest::prelude::*;

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// The first offset, and each later one with the instant from which it holds.
struct Zone(i32, Vec<(u64, i32)>);

impl LocalClock for Zone {
    fn offset_minutes(&self, utc_ms: u64) -> Option<i32> {
        Some(self.1.iter().rev().find(|(from, _)| *from <= utc_ms).map_or(self.0, |(_, offset)| *offset))
    }
}

/// A zone that cannot be read.
struct Broken;

impl LocalClock for Broken {
    fn offset_minutes(&self, _utc_ms: u64) -> Option<i32> {
        None
    }
}

/// Milliseconds since 1970 of a UTC time.
fn utc(year: u64, month: u64, day: u64, hour: u64, minute: u64) -> u64 {
    let leap = |y: u64| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let years: u64 = (1970..year).map(|y| if leap(y) { 366 } else { 365 }).sum();
    let february = if leap(year) { 29 } else { 28 };
    let lengths = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let months: u64 = lengths.iter().take(usize::try_from(month - 1).expect("a month")).sum();
    (years + months + day - 1) * DAY + hour * HOUR + minute * MINUTE
}

fn berlin() -> Zone {
    Zone(60, vec![(utc(2026, 3, 29, 1, 0), 120), (utc(2026, 10, 25, 1, 0), 60)])
}

fn new_york() -> Zone {
    Zone(-300, vec![(utc(2026, 3, 8, 7, 0), -240), (utc(2026, 11, 1, 6, 0), -300)])
}

fn sydney() -> Zone {
    Zone(660, vec![(utc(2026, 4, 4, 16, 0), 600), (utc(2026, 10, 3, 16, 0), 660)])
}

fn window(days: &[Weekday], hour: u16, minute: u16, hours: u16) -> MaintenanceWindow {
    MaintenanceWindow::new(days.iter().copied(), hour * 60 + minute, hours * 60).expect("a window")
}

fn at(windows: &[MaintenanceWindow], zone: &dyn LocalClock, now: u64) -> Option<Open> {
    open(windows, zone, Some(now), None, &mut SeenSlots::default())
}

/// The slot that starts next after `now`, as its start and end.
fn upcoming(windows: &[MaintenanceWindow], zone: &dyn LocalClock, now: u64) -> Option<(u64, u64)> {
    next(windows, zone, now, &SeenSlots::default()).map(|slot| (slot.start_ms, slot.end_ms))
}

/// Checks both edges of a slot: open from its start, included, to its end, excluded.
fn is_exactly(windows: &[MaintenanceWindow], zone: &dyn LocalClock, start: u64, end: u64) {
    assert_eq!(at(windows, zone, start - 1), None);
    let opened = at(windows, zone, start).expect("open at its start");
    assert_eq!((opened.slot.start_ms, opened.slot.end_ms, opened.left_ms), (start, end, end - start));
    assert_eq!(at(windows, zone, end - 1).expect("open to its end").left_ms, 1);
    assert_eq!(at(windows, zone, end), None);
}

#[test]
fn wu_65_a_window_is_in_local_time_and_belongs_to_the_date_on_which_it_starts() {
    let friday = [window(&[Weekday::Friday], 23, 0, 4)];
    // 2026-07-03 is a Friday. Its last three hours are on Saturday.
    is_exactly(&friday, &berlin(), utc(2026, 7, 3, 21, 0), utc(2026, 7, 4, 1, 0));
    is_exactly(&friday, &new_york(), utc(2026, 7, 4, 3, 0), utc(2026, 7, 4, 7, 0));
    is_exactly(&friday, &sydney(), utc(2026, 7, 3, 13, 0), utc(2026, 7, 3, 17, 0));
    // Friday's window is not open early on Friday, which would be Thursday's.
    assert_eq!(at(&friday, &berlin(), utc(2026, 7, 2, 23, 30)), None);
    // The length is 24 hours at most.
    is_exactly(&[window(&[Weekday::Sunday], 0, 0, 24)], &berlin(), utc(2026, 7, 4, 22, 0), utc(2026, 7, 5, 22, 0));
}

#[test]
fn wu_66_and_wu_67_a_window_survives_both_changes_of_clock_north_and_south() {
    let sunday = [window(&[Weekday::Sunday], 2, 30, 4)];
    // Berlin, 29 March: 02:30 does not occur. The window is skipped, and the next one is a week later.
    let before = utc(2026, 3, 28, 12, 0);
    assert_eq!(upcoming(&sunday, &berlin(), before), Some((utc(2026, 4, 5, 0, 30), utc(2026, 4, 5, 4, 30))));
    for minutes in 0..(24 * 60) {
        assert_eq!(at(&sunday, &berlin(), utc(2026, 3, 28, 23, 0) + minutes * MINUTE), None);
    }
    // 25 October: 02:30 occurs twice. The first counts, and the second is nothing new.
    is_exactly(&sunday, &berlin(), utc(2026, 10, 25, 0, 30), utc(2026, 10, 25, 4, 30));
    let slot = at(&sunday, &berlin(), utc(2026, 10, 25, 1, 30)).expect("open at the second 02:30");
    assert_eq!(slot.slot.start_ms, utc(2026, 10, 25, 0, 30));
    // The same in the south, where the seasons are the other way round.
    is_exactly(&sunday, &sydney(), utc(2026, 4, 4, 15, 30), utc(2026, 4, 4, 19, 30));
    assert_eq!(
        upcoming(&sunday, &sydney(), utc(2026, 10, 3, 0, 0)),
        Some((utc(2026, 10, 10, 15, 30), utc(2026, 10, 10, 19, 30)))
    );
    // A window over midnight on those nights is neither longer nor shorter.
    let saturday = [window(&[Weekday::Saturday], 23, 0, 8)];
    is_exactly(&saturday, &berlin(), utc(2026, 3, 28, 22, 0), utc(2026, 3, 29, 6, 0));
    is_exactly(&saturday, &berlin(), utc(2026, 10, 24, 21, 0), utc(2026, 10, 25, 5, 0));
    is_exactly(&saturday, &sydney(), utc(2026, 4, 4, 12, 0), utc(2026, 4, 4, 20, 0));
    is_exactly(&saturday, &sydney(), utc(2026, 10, 3, 13, 0), utc(2026, 10, 3, 21, 0));
}

#[test]
fn wu_67_berlin_counts_only_the_first_0230_and_skips_the_spring_gap() {
    let zone = berlin();
    let first = utc(2026, 10, 25, 0, 30);
    let second = utc(2026, 10, 25, 1, 30);
    let following = utc(2026, 11, 1, 1, 30);
    for (hours, late) in [(1, utc(2026, 10, 25, 1, 40)), (4, utc(2026, 10, 25, 5, 0))] {
        let sunday = [window(&[Weekday::Sunday], 2, 30, hours)];
        let length = u64::from(hours) * HOUR;
        let end = first + length;
        let seen = SeenSlots::default();
        is_exactly(&sunday, &zone, first, end);
        let slot = Slot { start_ms: first, end_ms: end, name: utc(2026, 10, 25, 2, 30) / MINUTE };
        assert_eq!(next(&sunday, &zone, first - 1, &seen), Some(slot));
        assert_eq!(at(&sunday, &zone, second), (hours == 4).then_some(Open { slot, left_ms: 3 * HOUR }));
        assert_eq!(at(&sunday, &zone, late), None);
        assert_eq!(upcoming(&sunday, &zone, late), Some((following, following + length)));
        assert_eq!(missed(&sunday, &zone, end, first, &BTreeSet::new(), &seen), Some(slot));
        // Normal winter Sunday a week later still has exact boundaries.
        is_exactly(&sunday, &zone, following, following + length);

        // Spring gap on 29 March: 02:30 does not occur, so no slot opens or is missed.
        let before_spring = utc(2026, 3, 28, 12, 0);
        let april = utc(2026, 4, 5, 0, 30);
        assert_eq!(upcoming(&sunday, &zone, before_spring), Some((april, april + length)));
        for hour in [0, 1] {
            assert_eq!(at(&sunday, &zone, utc(2026, 3, 29, hour, 30)), None);
        }
        assert_eq!(missed(&sunday, &zone, utc(2026, 3, 29, 12, 0), before_spring, &BTreeSet::new(), &seen), None);
        // Normal summer Sunday a week later has exact boundaries.
        is_exactly(&sunday, &zone, april, april + length);
    }
}

// WU-68. Only one reading is unavailable or out of range. Every observation time other than `fault_at` stays readable.
fn check_uncertain_berlin_start(hours: u16, late: u64, fault_at: u64, fault_offset: Option<i32>) {
    struct FaultAt(Zone, u64, Option<i32>);

    impl LocalClock for FaultAt {
        fn offset_minutes(&self, utc_ms: u64) -> Option<i32> {
            if utc_ms == self.1 { self.2 } else { self.0.offset_minutes(utc_ms) }
        }
    }

    let zone = FaultAt(berlin(), fault_at, fault_offset);
    let sunday = [window(&[Weekday::Sunday], 2, 30, hours)];
    let first = utc(2026, 10, 25, 0, 30);
    let second = utc(2026, 10, 25, 1, 30);
    let following = utc(2026, 11, 1, 1, 30);
    let length = u64::from(hours) * HOUR;
    let seen = SeenSlots::default();
    let mut observed = SeenSlots::default();
    let early_probe = utc(2026, 10, 24, 11, 30);
    let late_probe = utc(2026, 10, 25, 17, 30);
    assert_eq!(zone.offset_minutes(early_probe), if fault_at == early_probe { fault_offset } else { Some(120) });
    assert_eq!(zone.offset_minutes(first), if fault_at == first { fault_offset } else { Some(120) });
    assert_eq!(zone.offset_minutes(late_probe), if fault_at == late_probe { fault_offset } else { Some(60) });
    assert_eq!(zone.offset_minutes(second), if fault_at == second { fault_offset } else { Some(60) });
    assert_eq!(zone.offset_minutes(late), Some(60));
    // At this point a slot starting at the second 02:30 would still be open.
    let opened = open(&sunday, &zone, Some(late), None, &mut observed);
    let future = next(&sunday, &zone, first - 1, &seen);
    let past = missed(&sunday, &zone, second + length, first, &BTreeSet::new(), &seen);
    let valid = Slot { start_ms: following, end_ms: following + length, name: utc(2026, 11, 1, 2, 30) / MINUTE };
    assert_eq!((opened, observed, future, past), (None, seen, Some(valid), None));
    for now in [first - 1, first, first + 1, second - 1, second, second + 1, second + length - 1, second + length] {
        assert_eq!(at(&sunday, &zone, now), None);
    }
    // No other date is lost.
    is_exactly(&sunday, &zone, following, following + length);
}

#[test]
fn wu_68_berlin_one_hour_without_the_earlier_probe() {
    check_uncertain_berlin_start(1, utc(2026, 10, 25, 1, 40), utc(2026, 10, 24, 11, 30), None);
}

#[test]
fn wu_68_berlin_one_hour_without_the_earlier_candidate() {
    check_uncertain_berlin_start(1, utc(2026, 10, 25, 1, 40), utc(2026, 10, 25, 0, 30), None);
}

#[test]
fn wu_68_berlin_four_hours_without_the_earlier_probe() {
    check_uncertain_berlin_start(4, utc(2026, 10, 25, 5, 0), utc(2026, 10, 24, 11, 30), None);
}

#[test]
fn wu_68_berlin_four_hours_without_the_earlier_candidate() {
    check_uncertain_berlin_start(4, utc(2026, 10, 25, 5, 0), utc(2026, 10, 25, 0, 30), None);
}

#[test]
fn wu_68_berlin_rejects_out_of_range_earlier_offset() {
    for (hours, late) in [(1, utc(2026, 10, 25, 1, 40)), (4, utc(2026, 10, 25, 5, 0))] {
        for fault_at in [utc(2026, 10, 24, 11, 30), utc(2026, 10, 25, 0, 30)] {
            for bad in [15 * 60 + 1, -(15 * 60 + 1)] {
                check_uncertain_berlin_start(hours, late, fault_at, Some(bad));
            }
        }
    }
}

#[test]
fn wu_68_berlin_without_the_later_probe_or_candidate() {
    for (hours, late) in [(1, utc(2026, 10, 25, 1, 40)), (4, utc(2026, 10, 25, 5, 0))] {
        for fault_at in [utc(2026, 10, 25, 17, 30), utc(2026, 10, 25, 1, 30)] {
            for fault_offset in [None, Some(15 * 60 + 1)] {
                check_uncertain_berlin_start(hours, late, fault_at, fault_offset);
            }
        }
    }

    // Normal Sunday (5 April 2026): losing either probe alone also yields no slot for that date, without losing 12 April.
    struct UnreadableAt(Zone, u64);

    impl LocalClock for UnreadableAt {
        fn offset_minutes(&self, utc_ms: u64) -> Option<i32> {
            if utc_ms == self.1 { None } else { self.0.offset_minutes(utc_ms) }
        }
    }

    let april = utc(2026, 4, 5, 0, 30);
    let next_week = utc(2026, 4, 12, 0, 30);
    for hours in [1, 4] {
        let sunday = [window(&[Weekday::Sunday], 2, 30, hours)];
        let length = u64::from(hours) * HOUR;
        for missing_probe in [utc(2026, 4, 4, 11, 30), utc(2026, 4, 5, 17, 30)] {
            let zone = UnreadableAt(berlin(), missing_probe);
            assert_eq!(at(&sunday, &zone, april), None);
            assert_eq!(at(&sunday, &zone, april + 1), None);
            assert_eq!(upcoming(&sunday, &zone, april - 1), Some((next_week, next_week + length)));
            assert_eq!(missed(&sunday, &zone, april + length, april, &BTreeSet::new(), &SeenSlots::default()), None);
            is_exactly(&sunday, &zone, next_week, next_week + length);
        }
    }
}

#[test]
fn wu_68_odd_zones_are_found_by_looking() {
    let every_day = |hour, minute| [window(Weekday::ALL, hour, minute, 1)];
    // Lord Howe Island moves by half an hour: 02:00 to 02:30 on 4 October 2026.
    let lord_howe = Zone(660, vec![(utc(2026, 4, 4, 15, 0), 630), (utc(2026, 10, 3, 15, 30), 660)]);
    let evening = utc(2026, 10, 3, 6, 0);
    assert_eq!(upcoming(&every_day(2, 15), &lord_howe, evening).expect("a slot").0, utc(2026, 10, 4, 15, 15));
    assert_eq!(upcoming(&every_day(2, 30), &lord_howe, evening).expect("a slot").0, utc(2026, 10, 3, 15, 30));
    assert_eq!(
        upcoming(&every_day(1, 45), &lord_howe, utc(2026, 4, 4, 6, 0)).expect("a slot").0,
        utc(2026, 4, 4, 14, 45)
    );
    // Cairo changes at midnight, so that day has no 00:00.
    let cairo = Zone(120, vec![(utc(2026, 4, 23, 22, 0), 180)]);
    assert_eq!(upcoming(&every_day(0, 0), &cairo, utc(2026, 4, 23, 12, 0)).expect("a slot").0, utc(2026, 4, 24, 21, 0));
    // Samoa left out 30 December 2011, a Friday, whole.
    let samoa = Zone(-600, vec![(utc(2011, 12, 30, 10, 0), 840)]);
    let friday = [window(&[Weekday::Friday], 12, 0, 2)];
    assert_eq!(upcoming(&friday, &samoa, utc(2011, 12, 29, 0, 0)).expect("a slot").0, utc(2012, 1, 5, 22, 0));
    // A slot of the day before runs through the day that is not there, and is still found.
    let thursday = [window(&[Weekday::Thursday], 23, 0, 24)];
    is_exactly(&thursday, &samoa, utc(2011, 12, 30, 9, 0), utc(2011, 12, 31, 9, 0));
}

#[test]
fn wu_68_a_zone_that_cannot_be_read_opens_nothing() {
    let always = [window(Weekday::ALL, 0, 0, 24)];
    let now = utc(2026, 7, 3, 12, 0);
    assert!(at(&always, &Zone(0, vec![]), now).is_some());
    // Fifteen hours is more than any zone has, and is still taken for one.
    let window = [window(&[Weekday::Friday], 0, 0, 1)];
    is_exactly(&window, &Zone(15 * 60, vec![]), utc(2026, 7, 2, 9, 0), utc(2026, 7, 2, 10, 0));
    is_exactly(&window, &Zone(-15 * 60, vec![]), utc(2026, 7, 3, 15, 0), utc(2026, 7, 3, 16, 0));
    for zone in [&Broken as &dyn LocalClock, &Zone(15 * 60 + 1, vec![]), &Zone(i32::MIN, vec![])] {
        assert_eq!(at(&always, zone, now), None);
        assert_eq!(next(&always, zone, now, &SeenSlots::default()), None);
        assert_eq!(missed(&always, zone, now, 0, &BTreeSet::new(), &SeenSlots::default()), None);
    }
    for now in [0, 1, u64::MAX, i64::MAX.unsigned_abs()] {
        let _ = at(&always, &berlin(), now);
        let _ = upcoming(&always, &new_york(), now);
        let _ = missed(&always, &new_york(), now, 0, &BTreeSet::new(), &SeenSlots::default());
    }
}

#[test]
fn wu_66_overlapping_windows_are_one_period_and_each_slot_is_used_in_its_turn() {
    let windows = [window(&[Weekday::Friday], 22, 0, 4), window(&[Weekday::Saturday], 1, 0, 4)];
    let zone = Zone(0, vec![]);
    let friday = utc(2026, 7, 3, 22, 0);
    // At 22:30 the period already runs to 05:00, and at 01:45 Friday's slot is still the one in use.
    let early = at(&windows, &zone, friday + HOUR / 2).expect("open");
    assert_eq!((early.slot.start_ms, early.left_ms), (friday, 6 * HOUR + HOUR / 2));
    let late = at(&windows, &zone, friday + 225 * MINUTE).expect("open");
    assert_eq!((late.slot, late.left_ms), (early.slot, 195 * MINUTE));
    // From 02:00 on it is Saturday's.
    let then = at(&windows, &zone, friday + 4 * HOUR).expect("open");
    assert_eq!((then.slot.start_ms, then.left_ms), (friday + 3 * HOUR, 3 * HOUR));
    assert_ne!(then.slot.name, late.slot.name);

    // Windows that follow each other without a gap are one period too, a new slot each day, and what is left has an end.
    let always = [window(Weekday::ALL, 0, 0, 24)];
    let days: BTreeSet<u64> =
        (0..5).map(|day| at(&always, &zone, friday + day * DAY).expect("open")).map(|open| open.slot.name).collect();
    assert_eq!(days.len(), 5);
    assert_eq!(at(&always, &zone, friday).expect("open").left_ms, 2 * DAY);

    // Two windows that begin together are one slot with the longer length.
    let together = [window(&[Weekday::Friday], 22, 0, 1), window(&[Weekday::Friday], 22, 0, 3)];
    is_exactly(&together, &zone, friday, friday + 3 * HOUR);
}

#[test]
fn wu_69_a_change_of_time_zone_gives_no_window_twice() {
    let friday = [window(&[Weekday::Friday], 23, 0, 4)];
    let mut seen = SeenSlots::default();
    let start = utc(2026, 7, 3, 21, 0);
    let mut look = |zone: &Zone, now| open(&friday, zone, Some(now), None, &mut seen).map(|open| open.slot);
    let slot = look(&berlin(), start + HOUR / 2).expect("open in Berlin");
    // West: it closes at once, and New York's 23:00 of the same Friday is the same slot, which was used.
    let in_new_york = utc(2026, 7, 4, 3, 0);
    assert_eq!(look(&new_york(), start + HOUR / 2 + 1), None);
    // Back within the window: it is open as it was.
    assert_eq!(look(&berlin(), start + HOUR), Some(slot));
    assert_eq!(look(&new_york(), in_new_york), None);
    assert_eq!(look(&new_york(), in_new_york + 3 * HOUR), None);
    // A week later is another Friday, and what is remembered is not reported as a window.
    let week = look(&new_york(), in_new_york + 7 * DAY).expect("next Friday");
    assert_eq!(week.start_ms, in_new_york + 7 * DAY);

    // It counts nowhere else either, also after the agent was started again.
    let mut seen = SeenSlots::default();
    assert!(open(&friday, &berlin(), Some(start), None, &mut seen).is_some());
    let kept = SeenSlots::from_pairs(seen.pairs());
    assert_eq!(kept, seen);
    let upcoming = next(&friday, &new_york(), start + HOUR, &kept).expect("a window");
    assert_eq!(upcoming.start_ms, in_new_york + 7 * DAY);
    let after = in_new_york + 5 * HOUR;
    assert_eq!(missed(&friday, &new_york(), after, start, &BTreeSet::new(), &kept), None);

    // Every slot that is open is noted, not only the one in use. A slot that was used does not make a period longer.
    let two = [window(&[Weekday::Friday], 22, 0, 2), window(&[Weekday::Friday], 23, 0, 4)];
    let mut seen = SeenSlots::default();
    let both = open(&two, &berlin(), Some(start + HOUR / 2), None, &mut seen).expect("open");
    assert_eq!((both.slot.start_ms, seen.pairs().count()), (start - HOUR, 2));
    assert_eq!(open(&two, &new_york(), Some(in_new_york + HOUR / 2), None, &mut seen), None);
    let mut only_second = SeenSlots::from_pairs(seen.pairs().filter(|(_, start_ms)| *start_ms == start));
    let first = open(&two, &new_york(), Some(in_new_york - HOUR / 2), None, &mut only_second).expect("the first slot");
    assert_eq!(first.left_ms, HOUR + HOUR / 2);

    // Nobody saw Berlin's window on this machine, so New York's is its first.
    assert!(at(&friday, &new_york(), in_new_york).is_some());
    // East: the window that was open is over, and one that lies ahead comes sooner.
    let mut seen = SeenSlots::default();
    assert!(open(&friday, &new_york(), Some(in_new_york), None, &mut seen).is_some());
    assert_eq!(open(&friday, &sydney(), Some(in_new_york), None, &mut seen), None);
    // Another zone with the same time changes nothing.
    let madrid = berlin();
    let mut seen = SeenSlots::default();
    assert!(open(&friday, &berlin(), Some(start), None, &mut seen).is_some());
    assert!(open(&friday, &madrid, Some(start + 1), None, &mut seen).is_some());
}

#[test]
fn wu_69_what_is_remembered_has_a_bound() {
    let many = SeenSlots::from_pairs((0..1_000).map(|name| (name, name)));
    assert_eq!(many.pairs().count(), MAX_SEEN_SLOTS);
    assert_eq!(many.pairs().next(), Some((872, 872)), "the latest stay");
    // What lies more than two days back or ahead is forgotten at the next look.
    let always = [window(Weekday::ALL, 0, 0, 24)];
    let mut seen = many;
    let zone = Zone(0, vec![]);
    let now = utc(2026, 7, 3, 12, 0);
    for day in 0..10 {
        assert!(open(&always, &zone, Some(now + day * DAY), None, &mut seen).is_some());
        assert_eq!(seen.pairs().count(), usize::try_from(day + 1).expect("small").min(3), "today and two days back");
    }
}

#[test]
fn wu_70_nothing_is_caught_up_and_a_missed_window_is_named() {
    let sunday = [window(&[Weekday::Sunday], 2, 0, 3)];
    let zone = berlin();
    let (start, end) = (utc(2026, 7, 5, 0, 0), utc(2026, 7, 5, 3, 0));
    // Asleep from Saturday on: it wakes ten minutes before the end, or five minutes after it.
    assert_eq!(at(&sunday, &zone, end - 10 * MINUTE).expect("open").left_ms, 10 * MINUTE);
    let late = end + 5 * MINUTE;
    assert_eq!(at(&sunday, &zone, late), None);
    assert_eq!(upcoming(&sunday, &zone, late), Some((start + 7 * DAY, end + 7 * DAY)));
    assert_eq!(upcoming(&sunday, &zone, start + HOUR), Some((start, end)), "the one that is open");

    let none = BTreeSet::new();
    let seen = SeenSlots::default();
    let slot = missed(&sunday, &zone, late, start, &none, &seen).expect("missed");
    assert_eq!((slot.start_ms, slot.end_ms), (start, end));
    // Not before it is over, not if an update became eligible or a window was made after it began, and not if it was used.
    assert_eq!(missed(&sunday, &zone, end, start, &none, &seen), Some(slot));
    assert_eq!(missed(&sunday, &zone, end - 1, start, &none, &seen), None);
    assert_eq!(missed(&sunday, &zone, late, start + 1, &none, &seen), None);
    for (began, expected) in [(start - 1, Some(slot)), (start, None), (end - 1, None), (end, Some(slot))] {
        assert_eq!(missed(&sunday, &zone, late, start, &BTreeSet::from([began]), &seen), expected);
    }
    // The latest one is named.
    let two_weeks = late + 7 * DAY;
    assert_eq!(missed(&sunday, &zone, two_weeks, 0, &none, &seen).expect("missed").start_ms, start + 7 * DAY);
}

#[test]
fn wu_71_without_a_certain_time_or_a_window_nothing_is_open() {
    let always = [window(Weekday::ALL, 0, 0, 24)];
    let mut seen = SeenSlots::default();
    assert_eq!(open(&always, &berlin(), None, None, &mut seen), None);
    assert_eq!(open(&always, &berlin(), None, Some(utc(2026, 7, 3, 12, 0)), &mut seen), None);
    assert_eq!(seen, SeenSlots::default());
    assert_eq!(at(&[], &berlin(), utc(2026, 7, 3, 12, 0)), None);
    assert_eq!(upcoming(&[], &berlin(), utc(2026, 7, 3, 12, 0)), None);
}

#[test]
fn pf_27_in_signed_script_mode_the_wall_clock_has_to_agree() {
    let sunday = [window(&[Weekday::Sunday], 2, 0, 3)];
    let start = utc(2026, 7, 5, 0, 0);
    let both = |windows: &[MaintenanceWindow], server, wall| {
        open(windows, &berlin(), Some(server), Some(wall), &mut SeenSlots::default())
    };
    let ten_past = start + 10 * MINUTE;
    // The smaller of the two times that are left counts, whichever clock is ahead.
    assert_eq!(both(&sunday, ten_past, start + 40 * MINUTE).expect("open").left_ms, 140 * MINUTE);
    assert_eq!(both(&sunday, start + 40 * MINUTE, ten_past).expect("open").left_ms, 140 * MINUTE);
    // Saturday evening, the same hour a week later, and Tuesday at eleven.
    for wall in
        [start - 3 * HOUR, start + 7 * DAY + 10 * MINUTE, start + 2 * DAY + 9 * HOUR, start - 1, start + 3 * HOUR]
    {
        assert_eq!(both(&sunday, ten_past, wall), None);
    }
    // Two windows that overlap: the one that both clocks have open is in use.
    let windows = [window(&[Weekday::Friday], 22, 0, 4), window(&[Weekday::Saturday], 1, 0, 4)];
    let friday = utc(2026, 7, 3, 20, 0);
    let opened = both(&windows, friday + 238 * MINUTE, friday + 245 * MINUTE).expect("open");
    assert_eq!((opened.slot.start_ms, opened.left_ms), (friday + 3 * HOUR, 175 * MINUTE));
}

proptest! {
    /// Against the plain meaning of the rule: a slot starts at the first minute at which the local clock shows its time.
    #[test]
    fn wu_66_to_wu_68_agree_with_a_search_minute_by_minute(
        zone in 0_usize..3,
        around in 0_usize..2,
        shift in -2_880_i64..2_880,
        hour in 0_u16..24,
        minute in 0_u16..60,
        length in 60_u16..=1_440,
        days in prop::collection::btree_set(prop::sample::select(Weekday::ALL.to_vec()), 1..=7),
    ) {
        let zone = [berlin(), new_york(), sydney()].into_iter().nth(zone).expect("a zone");
        let change = zone.1.get(around).expect("a change").0;
        let now = change.saturating_add_signed(shift * 60_000);
        let window = MaintenanceWindow::new(days.iter().copied(), hour * 60 + minute, length).expect("a window");
        let local = |utc_ms: u64| {
            let offset = i64::from(zone.offset_minutes(utc_ms).expect("an offset")) * 60_000;
            utc_ms.saturating_add_signed(offset)
        };
        let mut names = BTreeSet::new();
        let mut expected: Vec<Slot> = Vec::new();
        for start_ms in ((now - 4 * DAY)..=now).step_by(60_000) {
            let shown = local(start_ms);
            let weekday = Weekday::ALL[usize::try_from((shown / DAY + 3) % 7).expect("a day")];
            let matches = days.contains(&weekday) && shown % DAY / MINUTE == u64::from(hour * 60 + minute);
            if matches && names.insert(shown / MINUTE) {
                let end_ms = start_ms + u64::from(length) * MINUTE;
                expected.push(Slot { start_ms, end_ms, name: shown / MINUTE });
            }
        }
        let expected = expected.into_iter().find(|slot| now < slot.end_ms);
        let found = at(std::slice::from_ref(&window), &zone, now).map(|open| open.slot);
        prop_assert_eq!(found, expected);
    }
}
