//! Times as the tool writes them: always UTC, and always said to be.

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Year, month and day of a time (Howard Hinnant's `civil_from_days`, for days since 1970).
fn civil(ms: u64) -> (u64, u64, u64) {
    let days = ms / DAY_MS + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    (year_of_era + era * 400 + u64::from(month <= 2), month, day)
}

/// `2026-12-23`.
pub fn date(ms: u64) -> String {
    let (year, month, day) = civil(ms);
    format!("{year:04}-{month:02}-{day:02}")
}

/// `2026-12-23 14:05 UTC`.
pub fn moment(ms: u64) -> String {
    let minutes = ms / 60_000 % (24 * 60);
    format!("{} {:02}:{:02} UTC", date(ms), minutes / 60, minutes % 60)
}

/// `Thursday 2026-12-24 02:00`: a time as the clocks show it where the offset from UTC is this one.
pub fn local(ms: u64, utc_offset_min: i16) -> String {
    let shown = ms.saturating_add_signed(i64::from(utc_offset_min) * 60_000);
    let minutes = shown / 60_000 % (24 * 60);
    // 1970-01-01 was a Thursday.
    let day = usize::try_from((shown / DAY_MS + 3) % 7).ok().and_then(|day| WEEKDAYS.get(day)).unwrap_or(&"");
    format!("{day} {} {:02}:{:02}", date(shown), minutes / 60, minutes % 60)
}

/// `UTC+05:30`.
pub fn offset(utc_offset_min: i16) -> String {
    let sign = if utc_offset_min < 0 { '-' } else { '+' };
    let minutes = utc_offset_min.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

/// The days of a week, from Monday.
pub const WEEKDAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

/// `25 hours`: a length in the largest unit that gives it exactly.
pub fn length(seconds: u32) -> String {
    let (count, unit) = [(86_400, "day"), (3_600, "hour"), (60, "minute")]
        .into_iter()
        .find(|(each, _)| seconds != 0 && seconds.is_multiple_of(*each))
        .map_or((seconds, "second"), |(each, unit)| (seconds / each, unit));
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// `in 3 days`, `in 5 hours` or `in 12 minutes`, to the nearest. The exact time always stands beside it.
pub fn span(ms: u64) -> String {
    let minutes = ms.saturating_add(30_000) / 60_000;
    let (count, unit) = match minutes {
        0..120 => (minutes, "minute"),
        120..2_880 => (minutes.saturating_add(30) / 60, "hour"),
        _ => (minutes.saturating_add(720) / 1_440, "day"),
    };
    format!("in {count} {unit}{}", if count == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_the_calendars() {
        for (ms, written) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_782_400_000, "2000-02-29 00:00 UTC"),
            (1_798_034_700_000, "2026-12-23 14:05 UTC"),
            (1_830_297_599_999, "2027-12-31 23:59 UTC"),
            (4_107_542_400_000, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(moment(ms), written);
        }
        for (ms, written) in [
            (0, "in 0 minutes"),
            (60_000, "in 1 minute"),
            (3 * 3_600_000, "in 3 hours"),
            (3 * DAY_MS, "in 3 days"),
            (3 * DAY_MS - 90_000, "in 3 days"),
            (DAY_MS, "in 24 hours"),
        ] {
            assert_eq!(span(ms), written);
        }
        for (ms, minutes, written, zone) in [
            (1_798_034_700_000, 60, "Wednesday 2026-12-23 15:05", "UTC+01:00"),
            (1_798_034_700_000, -600, "Wednesday 2026-12-23 04:05", "UTC-10:00"),
            (1_798_034_700_000, 840, "Thursday 2026-12-24 04:05", "UTC+14:00"),
            (1_798_034_700_000, -210, "Wednesday 2026-12-23 10:35", "UTC-03:30"),
        ] {
            assert_eq!((local(ms, minutes).as_str(), offset(minutes).as_str()), (written, zone));
        }
        for (seconds, written) in
            [(90_000, "25 hours"), (86_400, "1 day"), (300, "5 minutes"), (61, "61 seconds"), (0, "0 seconds")]
        {
            assert_eq!(length(seconds), written);
        }
    }

    #[test]
    fn tm_45_span_saturates_at_u64_max() {
        let out = span(u64::MAX);
        assert!(out.starts_with("in ") && out.ends_with(" days"), "{out}");
    }
}
