//! How far the machine's local clock is from UTC (`docs/spec/patching.md`, `WU-68`; `P3.2d1`), and whether it lives on its
//! battery (`WU-151`, `WU-155`).
//!
//! Only one question is put to Windows: what the local clock shows at an instant. The zone is read once for each look at the
//! windows and never kept, so a change of zone counts at the next look.

#![expect(unsafe_code, reason = "Win32 calls for the time zone live under crates/ownrmm-agent/src/os/")]

use std::mem;

use ownrmm_agent_core::os::LocalClock;
use ownrmm_agent_core::patch::lives_on_battery;
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation, SystemTimeToFileTime,
    SystemTimeToTzSpecificLocalTime, SystemTimeToTzSpecificLocalTimeEx, TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION,
};

/// 1970-01-01 in the 100-nanosecond steps that Windows counts from 1601.
const EPOCH: u64 = 116_444_736_000_000_000;
const STEPS_A_MS: u64 = 10_000;
const MINUTE_MS: i64 = 60_000;

/// The time zone that was set when it was read. Without one, no instant has a local time.
pub(super) struct ZoneClock(Option<DYNAMIC_TIME_ZONE_INFORMATION>);

impl ZoneClock {
    pub(super) fn read() -> Self {
        // SAFETY: the structure is plain data, for which zeroes are a valid value.
        let mut zone: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { mem::zeroed() };
        // SAFETY: `zone` is a valid place for the answer.
        let state = unsafe { GetDynamicTimeZoneInformation(&mut zone) };
        Self((state != TIME_ZONE_ID_INVALID).then_some(zone))
    }

    /// What the local clock shows at this instant, read as if it were UTC.
    fn local_ms(&self, utc_ms: u64) -> Option<u64> {
        let zone = self.0.as_ref()?;
        let steps = utc_ms.checked_mul(STEPS_A_MS)?.checked_add(EPOCH)?;
        let time = FILETIME {
            dwLowDateTime: u32::try_from(steps & u64::from(u32::MAX)).ok()?,
            dwHighDateTime: u32::try_from(steps >> 32).ok()?,
        };
        // With the flag, Windows goes by the dates in the structure alone, and without dates there is no summer time.
        // `SystemTimeToTzSpecificLocalTimeEx` looks at the rules of each year all the same, and so adds an hour where
        // somebody has turned summer time off (seen on Windows 10, 11 and Server 2019, 2026-12-25).
        let fixed = zone.DynamicDaylightTimeDisabled.then_some(TIME_ZONE_INFORMATION {
            Bias: zone.Bias,
            StandardName: zone.StandardName,
            StandardDate: zone.StandardDate,
            StandardBias: zone.StandardBias,
            DaylightName: zone.DaylightName,
            DaylightDate: zone.DaylightDate,
            DaylightBias: zone.DaylightBias,
        });
        // SAFETY: both are plain data, for which zeroes are a valid value.
        let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) = unsafe { (mem::zeroed(), mem::zeroed()) };
        let mut shown = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        // SAFETY: every pointer is to a live value of the type that the call wants, and none is kept.
        let is_read = unsafe {
            FileTimeToSystemTime(&time, &mut utc) != 0
                && match &fixed {
                    Some(fixed) => SystemTimeToTzSpecificLocalTime(fixed, &utc, &mut local) != 0,
                    None => SystemTimeToTzSpecificLocalTimeEx(zone, &utc, &mut local) != 0,
                }
                && SystemTimeToFileTime(&local, &mut shown) != 0
        };
        let steps = (u64::from(shown.dwHighDateTime) << 32) | u64::from(shown.dwLowDateTime);
        steps.checked_sub(EPOCH).filter(|_| is_read).map(|steps| steps / STEPS_A_MS)
    }
}

impl LocalClock for ZoneClock {
    fn offset_minutes(&self, utc_ms: u64) -> Option<i32> {
        let ahead = i64::try_from(self.local_ms(utc_ms)?).ok()? - i64::try_from(utc_ms).ok()?;
        // Every zone of Windows differs by whole minutes. Anything else is no answer.
        (ahead % MINUTE_MS == 0).then(|| i32::try_from(ahead / MINUTE_MS).ok()).flatten()
    }
}

/// Whether the machine lives on its battery (`WU-151`). One that cannot be asked is not held back.
pub(super) fn is_on_battery() -> bool {
    // SAFETY: plain data, for which zeroes are a valid value.
    let mut status: SYSTEM_POWER_STATUS = unsafe { mem::zeroed() };
    // SAFETY: `status` is a valid place for the answer.
    let is_read = unsafe { GetSystemPowerStatus(&mut status) } != 0;
    is_read && lives_on_battery(status.ACLineStatus, status.BatteryFlag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Time::EnumDynamicTimeZoneInformation;

    /// The zone with this name, as Windows knows it.
    fn zone(name: &str) -> ZoneClock {
        for index in 0.. {
            // SAFETY: plain data, for which zeroes are a valid value.
            let mut zone: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { mem::zeroed() };
            // SAFETY: `zone` is a valid place for the answer.
            assert_eq!(unsafe { EnumDynamicTimeZoneInformation(index, &mut zone) }, 0, "no zone is called {name}");
            let end = zone.TimeZoneKeyName.iter().position(|unit| *unit == 0).expect("terminated");
            if String::from_utf16_lossy(&zone.TimeZoneKeyName[..end]) == name {
                return ZoneClock(Some(zone));
            }
        }
        unreachable!("the list has an end")
    }

    #[test]
    fn wu_68_windows_says_what_the_local_clock_shows_on_both_sides_of_each_change() {
        // 2026-03-29 and 2026-10-25, 01:00 UTC, in Berlin. 2026-10-04 and 2026-04-05, 16:00 UTC the day before, in Sydney.
        for (name, at_ms, before, after) in [
            ("W. Europe Standard Time", 1_774_746_000_000, 60, 120),
            ("W. Europe Standard Time", 1_792_890_000_000, 120, 60),
            ("AUS Eastern Standard Time", 1_791_043_200_000, 600, 660),
            ("AUS Eastern Standard Time", 1_775_318_400_000, 660, 600),
        ] {
            let zone = zone(name);
            assert_eq!(zone.offset_minutes(at_ms - 1), Some(before), "{name} before {at_ms}");
            assert_eq!(zone.offset_minutes(at_ms), Some(after), "{name} from {at_ms}");
        }
        assert_eq!(zone("India Standard Time").offset_minutes(1_774_746_000_123), Some(330));
        assert_eq!(zone("Newfoundland Standard Time").offset_minutes(1_767_225_600_000), Some(-210));
    }

    #[test]
    fn wu_68_with_fixed_dates_the_zone_itself_says_everything_and_without_dates_there_is_no_summer_time() {
        let (winter_ms, summer_ms) = (1_768_000_000_000, 1_783_000_000_000);
        // The same zone with other values, and with the flag.
        let changed = |change: fn(&mut DYNAMIC_TIME_ZONE_INFORMATION)| {
            let mut zone = zone("W. Europe Standard Time").0.expect("a zone");
            zone.DynamicDaylightTimeDisabled = true;
            change(&mut zone);
            let clock = ZoneClock(Some(zone));
            (clock.offset_minutes(winter_ms), clock.offset_minutes(summer_ms))
        };
        assert_eq!(changed(|_| ()), (Some(60), Some(120)), "fixed dates are dates");
        assert_eq!(
            changed(|zone| zone.StandardBias = -30),
            (Some(90), Some(120)),
            "standard time has a bias of its own"
        );
        let without_dates = |zone: &mut DYNAMIC_TIME_ZONE_INFORMATION| {
            (zone.StandardDate.wMonth, zone.DaylightDate.wMonth) = (0, 0);
        };
        assert_eq!(changed(without_dates), (Some(60), Some(60)), "somebody has turned it off");
        let and_a_bias = |zone: &mut DYNAMIC_TIME_ZONE_INFORMATION| {
            (zone.StandardDate.wMonth, zone.DaylightDate.wMonth) = (0, 0);
            zone.StandardBias = -30;
        };
        // "This member is ignored if a value for the StandardDate member is not supplied" (S-61).
        assert_eq!(changed(and_a_bias), (Some(60), Some(60)));
    }

    #[test]
    fn wu_68_the_machines_own_zone_can_be_read_and_none_has_no_time() {
        let offset = ZoneClock::read().offset_minutes(1_797_900_000_000).expect("this machine has a zone");
        assert!((-15 * 60..=15 * 60).contains(&offset), "{offset}");
        assert_eq!(ZoneClock(None).offset_minutes(1_797_900_000_000), None);
        assert_eq!(ZoneClock::read().offset_minutes(u64::MAX), None);
    }

    /// For a lab machine: set its zone with `tzutil /s`, and compare what this prints.
    #[test]
    #[ignore = "prints this machine's own zone: set OWNRMM_ZONE_LOOK=1 and pass --ignored --nocapture"]
    fn wu_68_look_at_this_machines_zone_on_both_sides_of_each_change() {
        if std::env::var_os("OWNRMM_ZONE_LOOK").is_none() {
            return;
        }
        let zone = ZoneClock::read();
        for at_ms in [1_774_746_000_000, 1_792_890_000_000, 1_791_043_200_000, 1_775_318_400_000] {
            println!("{at_ms} {:?} {:?}", zone.offset_minutes(at_ms - 1), zone.offset_minutes(at_ms));
        }
        let since_1970 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("after 1970");
        println!("now {:?}", zone.offset_minutes(u64::try_from(since_1970.as_millis()).expect("in range")));
    }
}
