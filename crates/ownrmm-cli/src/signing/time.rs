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

/// `in 3 days`, `in 5 hours` or `in 12 minutes`, to the nearest. The exact time always stands beside it.
pub fn span(ms: u64) -> String {
    let minutes = (ms + 30_000) / 60_000;
    let (count, unit) = match minutes {
        0..120 => (minutes, "minute"),
        120..2_880 => ((minutes + 30) / 60, "hour"),
        _ => ((minutes + 720) / 1_440, "day"),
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
    }
}
