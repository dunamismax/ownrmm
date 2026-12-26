//! The safety net of the hold on Windows' own updating, as text (`docs/spec/patching.md`, `WU-163`, `WU-166`): the
//! scheduled task that gives Windows its updates back when the agent no longer can, and what a policy file names.
//!
//! No part of it comes from a server or a user. It is tested on every system, and run on Windows.

#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt::Write as _;

use ownrmm_agent_core::patch::{GroupPolicyValue, HeldValue, Wrote};

/// The folder of the task, and its name.
pub const TASK_FOLDER: &str = "OwnRMM";
/// The task's whole path.
pub const TASK_PATH: &str = r"\OwnRMM\Give Windows Updates back";

const AU_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
const CONTROL_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const DAY_MS: u64 = 86_400_000;

/// What the task does. Each value goes only while it holds what the agent wrote, and the task goes once none is left. It
/// runs again the next day otherwise.
fn arguments(system: &str, wrote: &Wrote) -> String {
    let is_ours = |which: &HeldValue| {
        let (name, data) = (which.name(), which.data());
        format!(r#"{system}\reg.exe query "{AU_KEY}" /v {name} | {system}\findstr.exe /r /c:"REG_DWORD  *0x{data:x}$""#)
    };
    let mut line = String::from("/d /s /c \"");
    for which in wrote {
        let _ = write!(line, r#"({} && {system}\reg.exe delete "{AU_KEY}" /v {} /f) & "#, is_ours(which), which.name());
    }
    let any = wrote.iter().map(is_ours).collect::<Vec<_>>().join(" || ");
    // `reg.exe` says the same when a value is not there and when it cannot read at all. So it has to read something that is
    // always there before the task may go.
    let control = format!(r#"{system}\reg.exe query "{CONTROL_KEY}" /v CurrentBuild"#);
    let _ = write!(line, r#"({any}) || ({control} && {system}\schtasks.exe /delete /tn "{TASK_PATH}" /f)""#);
    line
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The task in Windows' own form. `system` is the folder of Windows' own programs.
#[must_use]
pub fn task_xml(system: &str, at_ms: u64, wrote: &Wrote) -> String {
    let at = write_time(at_ms);
    let (command, arguments) = (escaped(&format!(r"{system}\cmd.exe")), escaped(&arguments(system, wrote)));
    format!(
        r#"<?xml version="1.0"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Author>OwnRMM</Author><Description>Lets Windows update this PC by itself again if the OwnRMM agent no longer runs. A running agent moves the time of this task ahead. Do not delete it while the agent is installed.</Description></RegistrationInfo>
<Triggers><CalendarTrigger><StartBoundary>{at}</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>
<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><Enabled>true</Enabled><ExecutionTimeLimit>PT10M</ExecutionTimeLimit></Settings>
<Actions Context="Author"><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions>
</Task>"#
    )
}

/// Whether only `SYSTEM` and Administrators can change what this describes: a security descriptor in Windows' own text, with
/// its owner and its access list. Any user can make a folder and a task in the scheduler, and what a user has made stays
/// theirs when `SYSTEM` writes over it (`WU-163`). What cannot be read here is not ours.
#[must_use]
pub fn is_the_systems(sddl: &str) -> bool {
    const SYSTEM: [&str; 4] = ["SY", "BA", "S-1-5-18", "S-1-5-32-544"];
    let Some((head, list)) = sddl.split_once("D:") else { return false };
    let owner = head.strip_prefix("O:").map(|rest| rest.split_once("G:").map_or(rest, |(owner, _)| owner));
    let Some((_, entries)) = list.split_once('(') else { return false };
    let Some(entries) = entries.strip_suffix(')') else { return false };
    owner.is_some_and(|owner| SYSTEM.contains(&owner))
        && entries.split(")(").all(|entry| match *entry.split(';').collect::<Vec<_>>().as_slice() {
            // Whoever else is named may read, and nothing more.
            ["A", _, rights, _, _, who] => SYSTEM.contains(&who) || rights == "FR",
            _ => false,
        })
}

/// Whether the task runs as `SYSTEM`, from its own form. Only an administrator can register one that does.
#[must_use]
pub fn runs_as_system(xml: &str) -> bool {
    let mut users = xml.split("<UserId>").skip(1);
    users.next().is_some_and(|rest| rest.starts_with("S-1-5-18</UserId>")) && users.next().is_none()
}

/// When the task runs first, from its own form. `None` if that is not to be found.
#[must_use]
pub fn task_time(xml: &str) -> Option<u64> {
    let (_, rest) = xml.split_once("<StartBoundary>")?;
    read_time(rest.split_once('<')?.0)
}

/// A UTC time as `2026-12-26T04:05:06Z`. The days are counted as H. Hinnant's `civil_from_days` does.
fn write_time(ms: u64) -> String {
    // The scheduler knows years of four digits.
    let ms = ms.min(253_402_300_799_000);
    let (days, seconds) = (ms / DAY_MS + 719_468, ms % DAY_MS / 1_000);
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3_600, seconds / 60 % 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Reads a time with its distance from UTC. Windows keeps the task's in the PC's own zone, whatever it was given:
/// `2027-02-09T01:01:21-05:00`. One without a distance could mean any hour.
fn read_time(text: &str) -> Option<u64> {
    let (time, offset) = if let Some(time) = text.strip_suffix('Z') {
        (time, 0)
    } else {
        let (time, sign, offset) = [('+', 1), ('-', -1)].into_iter().find_map(|(mark, sign)| {
            // The day has a hyphen as well, so only what follows the time of day counts.
            let place = text.find('T')?;
            let at = text.get(place..)?.find(mark)? + place;
            Some((text.get(..at)?, sign, text.get(at + 1..)?))
        })?;
        let (hours, minutes) = offset.split_once(':')?;
        (time, sign * (hours.parse::<i64>().ok()? * 3_600_000 + minutes.parse::<i64>().ok()? * 60_000))
    };
    // It may have parts of a second.
    let time = time.split_once('.').map_or(time, |(whole, _)| whole);
    let digits: Vec<u64> = time.split(['-', 'T', ':']).map(str::parse).collect::<Result<_, _>>().ok()?;
    let [year, month @ 1..=12, day @ 1..=31, hour @ 0..=23, minute @ 0..=59, second @ 0..=59] = *digits.as_slice()
    else {
        return None;
    };
    if !(1970..=9_999).contains(&year) {
        return None;
    }
    let (year, shifted) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year % 400 * 365 + year % 400 / 4 - year % 400 / 100 + day_of_year;
    let days = (year / 400 * 146_097 + day_of_era).checked_sub(719_468)?;
    let local_ms = days * DAY_MS + (hour * 3_600 + minute * 60 + second) * 1_000;
    local_ms.checked_add_signed(-offset)
}

/// The key of the two values, as a policy file names it.
const POLICY_FILE_KEY: &str = r"software\policies\microsoft\windows\windowsupdate\au";
const REG_DWORD: u32 = 4;

/// Reads the settings of a policy file one after the other.
struct Settings<'a>(&'a [u8]);

impl<'a> Settings<'a> {
    fn take(&mut self, most: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(most)?;
        self.0 = rest;
        Some(taken)
    }

    fn mark(&mut self, wanted: u8) -> Option<()> {
        (self.take(2)? == [wanted, 0]).then_some(())
    }

    fn number(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// A text up to its zero, in lowercase.
    fn text(&mut self) -> Option<String> {
        let mut units = Vec::new();
        loop {
            match u16::from_le_bytes(self.take(2)?.try_into().ok()?) {
                0 => return Some(String::from_utf16_lossy(&units).to_lowercase()),
                unit => units.push(unit),
            }
        }
    }

    /// `[key;value;type;size;data]`: the key, the value, the type and the data.
    fn next(&mut self) -> Option<(String, String, u32, &'a [u8])> {
        self.mark(b'[')?;
        let key = self.text()?;
        self.mark(b';')?;
        let value = self.text()?;
        self.mark(b';')?;
        let kind = self.number()?;
        self.mark(b';')?;
        let size = usize::try_from(self.number()?).ok()?;
        self.mark(b';')?;
        let data = self.take(size)?;
        self.mark(b']')?;
        Some((key, value, kind, data))
    }
}

/// What a policy file of Windows (`Registry.pol`, S-64) says of a value: the last word counts. The outer `None` is a file
/// that is none, or that ends in the middle.
#[must_use]
pub fn policy_file_says(file: &[u8], which: HeldValue) -> Option<Option<GroupPolicyValue>> {
    let mut settings = Settings(file.strip_prefix(b"PReg\x01\0\0\0")?);
    let mut says = None;
    while !settings.0.is_empty() {
        let (key, value, kind, data) = settings.next()?;
        if key != POLICY_FILE_KEY {
            continue;
        }
        if value == which.name().to_ascii_lowercase() {
            says = Some(match <[u8; 4]>::try_from(data) {
                Ok(bytes) if kind == REG_DWORD => GroupPolicyValue::Sets(u32::from_le_bytes(bytes)),
                _ => GroupPolicyValue::Other,
            });
        } else if value.starts_with("**")
            && (!value.starts_with("**del.") || value.ends_with(&which.name().to_lowercase()))
        {
            // An order to delete it, or everything here.
            says = Some(GroupPolicyValue::Other);
        }
    }
    Some(says)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = r"C:\Windows\System32";

    #[test]
    fn wu_163_only_what_no_user_can_change_is_a_way_back() {
        for ours in [
            "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
            "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
            "O:S-1-5-32-544G:S-1-5-18D:AI(A;ID;0x1f019f;;;BA)(A;ID;0x1f019f;;;SY)(A;;FR;;;SY)",
        ] {
            assert!(is_the_systems(ours), "{ours}");
        }
        const USER: &str = "S-1-5-21-1-2-3-1002";
        for theirs in [
            // As Windows 10 describes a folder and a task that an ordinary user made. The task was then written over by SYSTEM.
            format!(
                "O:{USER}G:{USER}D:AI(A;CIID;FA;;;BA)(A;CIID;FA;;;SY)(A;CIID;FW;;;AU)(A;ID;FA;;;{USER})(A;OICIIOID;FA;;;CO)"
            ),
            format!("O:{USER}G:{USER}D:(A;ID;0x1f019f;;;BA)(A;ID;0x1f019f;;;SY)(A;ID;FA;;;{USER})(A;;FR;;;{USER})"),
            // The owner alone is enough, and so is a right to write alone.
            format!("O:{USER}D:P(A;;FA;;;SY)(A;;FA;;;BA)"),
            "O:SYG:SYD:AI(A;CIID;FA;;;SY)(A;CIID;FW;;;AU)".to_owned(),
            "O:BAD:P(A;;FA;;;SY)(A;OICIIO;FA;;;CO)".to_owned(),
            // No list lets everybody do everything. The rest is not understood.
            "O:BAD:NO_ACCESS_CONTROL".to_owned(),
            "O:BAD:P".to_owned(),
            "O:BA".to_owned(),
            "D:P(A;;FA;;;SY)".to_owned(),
            "O:BAD:P(A;;FA;;;SY".to_owned(),
            "O:BAD:P(XA;;FR;;;BU;(a==1))".to_owned(),
            String::new(),
        ] {
            assert!(!is_the_systems(&theirs), "{theirs}");
        }
        let both: Wrote = HeldValue::ALL.into_iter().collect();
        let own = task_xml(SYSTEM, 0, &both);
        assert!(runs_as_system(&own));
        assert!(!runs_as_system(&own.replace("S-1-5-18", USER)));
        assert!(!runs_as_system(&own.replace("S-1-5-18", "S-1-5-180")));
        assert!(!runs_as_system(&own.replace("</Principals>", "<UserId>S-1-5-18</UserId></Principals>")));
        assert!(!runs_as_system(""));
    }

    #[test]
    fn wu_163_the_task_removes_what_the_agent_wrote_and_then_itself() {
        let both: Wrote = HeldValue::ALL.into_iter().collect();
        let line = arguments(SYSTEM, &both);
        let expected = concat!(
            r#"/d /s /c "(C:\Windows\System32\reg.exe query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate"#,
            r#" | C:\Windows\System32\findstr.exe /r /c:"REG_DWORD  *0x0$" && C:\Windows\System32\reg.exe delete "#,
            r#""HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /f) & "#,
        );
        assert!(line.starts_with(expected), "{line}");
        let end = concat!(
            r#") || (C:\Windows\System32\reg.exe query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild"#,
            r#" && C:\Windows\System32\schtasks.exe /delete /tn "\OwnRMM\Give Windows Updates back" /f)""#,
        );
        assert!(line.ends_with(end), "{line}");
        // One that is somebody else's is not named at all.
        let one = arguments(SYSTEM, &[HeldValue::AuOptions].into_iter().collect());
        assert!(!one.contains("NoAutoUpdate") && one.contains("0x2$"), "{one}");
        let xml = task_xml(SYSTEM, 1_798_257_435_534, &both);
        assert!(xml.contains("<StartWhenAvailable>true</StartWhenAvailable>") && xml.contains("&amp;&amp;"), "{xml}");
        assert_eq!(task_time(&xml), Some(1_798_257_435_000));
    }

    #[test]
    fn wu_163_a_time_comes_back_as_it_was() {
        for (ms, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400_000, "2000-02-29T00:00:00Z"),
            (1_798_257_435_000, "2026-12-26T03:57:15Z"),
            (4_107_542_399_000, "2100-02-28T23:59:59Z"),
            (253_402_300_799_000, "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!((write_time(ms).as_str(), read_time(text)), (text, Some(ms)));
        }
        for day in 0..200_000_u64 {
            assert_eq!(read_time(&write_time(day * DAY_MS + 1_000)), Some(day * DAY_MS + 1_000));
        }
        assert_eq!(write_time(u64::MAX), "9999-12-31T23:59:59Z");
        // As Windows gives it back, in the zone of the PC.
        for (text, ms) in [
            ("2027-02-09T01:01:21-05:00", 1_802_152_881_000),
            ("2027-02-09T06:01:21Z", 1_802_152_881_000),
            ("2027-02-09T11:31:21+05:30", 1_802_152_881_000),
            ("2027-02-09T06:01:21.1234567+00:00", 1_802_152_881_000),
        ] {
            assert_eq!(read_time(text), Some(ms), "{text}");
        }
        // The zones that are furthest from UTC, and quarters of an hour.
        for (text, ms) in [
            ("2027-02-09T20:01:21+14:00", 1_802_152_881_000),
            ("2027-02-08T18:01:21-12:00", 1_802_152_881_000),
            ("2027-02-09T11:46:21+05:45", 1_802_152_881_000),
            ("2027-02-09T02:31:21-03:30", 1_802_152_881_000),
            // Across the turn of a year, and the first moment that there is.
            ("2027-01-01T13:59:59+14:00", 1_798_761_599_000),
            ("1970-01-01T14:00:00+14:00", 0),
        ] {
            assert_eq!(read_time(text), Some(ms), "{text}");
        }
        assert_eq!(read_time("1970-01-01T00:00:00+14:00"), None);
        // Berlin, 2027-03-28: the clock goes from 02:00 to 03:00. A second apart, and an hour apart on the wall.
        let (before, after) = (read_time("2027-03-28T01:59:59+01:00"), read_time("2027-03-28T03:00:00+02:00"));
        assert_eq!(after.zip(before).map(|(after, before)| after - before), Some(1_000));
        // Berlin, 2027-10-31: 02:30 comes twice, and the distance from UTC says which one it is.
        let (first, second) = (read_time("2027-10-31T02:30:00+02:00"), read_time("2027-10-31T02:30:00+01:00"));
        assert_eq!(second.zip(first).map(|(second, first)| second - first), Some(3_600_000));
        for bad in [
            "2027-02-09T06:01:21",
            "2027-02-09T06:01:21-05",
            "",
            "2026-12-26",
            "2026-13-26T03:57:15Z",
            "2026-12-26T03:57:15",
            "1969-12-31T00:00:00Z",
        ] {
            assert_eq!(read_time(bad), None, "{bad}");
        }
    }

    fn file(settings: &[(&str, &str, u32, &[u8])]) -> Vec<u8> {
        let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let mut raw = b"PReg\x01\0\0\0".to_vec();
        for (key, value, kind, data) in settings {
            raw.extend(wide(&format!("[{key}\0;{value}\0;")));
            raw.extend(kind.to_le_bytes());
            raw.extend(wide(";"));
            raw.extend(u32::try_from(data.len()).expect("few").to_le_bytes());
            raw.extend(wide(";"));
            raw.extend(*data);
            raw.extend(wide("]"));
        }
        raw
    }

    const AU: &str = r"Software\Policies\Microsoft\Windows\WindowsUpdate\AU";

    #[test]
    fn wu_166_a_policy_file_says_what_it_sets() {
        use GroupPolicyValue::{Other, Sets};
        let two: &[u8] = &[2, 0, 0, 0];
        let says = |settings: &[(&str, &str, u32, &[u8])]| policy_file_says(&file(settings), HeldValue::AuOptions);
        assert_eq!(says(&[]), Some(None));
        assert_eq!(says(&[(AU, "AUOptions", 4, two)]), Some(Some(Sets(2))));
        assert_eq!(says(&[(&AU.to_uppercase(), "auoptions", 4, two)]), Some(Some(Sets(2))));
        assert_eq!(says(&[(AU, "AUOptions", 4, &[4, 0, 0, 0])]), Some(Some(Sets(4))));
        // Another value, another key, another type, and data that looks like a setting.
        assert_eq!(says(&[(AU, "NoAutoUpdate", 4, two), (r"Software\Other", "AUOptions", 4, two)]), Some(None));
        assert_eq!(says(&[(AU, "AUOptions", 1, two)]), Some(Some(Other)));
        let trick = file(&[(AU, "AUOptions", 4, two)]);
        assert_eq!(says(&[(r"Software\Other", "Text", 1, &trick)]), Some(None));
        // Orders to delete: this one, another one, all of them. The last word counts.
        assert_eq!(says(&[(AU, "**del.AUOptions", 1, &[32, 0, 0, 0])]), Some(Some(Other)));
        assert_eq!(says(&[(AU, "**del.NoAutoUpdate", 1, &[32, 0, 0, 0])]), Some(None));
        assert_eq!(says(&[(AU, "**delvals.", 1, &[32, 0, 0, 0])]), Some(Some(Other)));
        assert_eq!(says(&[(AU, "**delvals.", 1, &[]), (AU, "AUOptions", 4, two)]), Some(Some(Sets(2))));
    }

    #[test]
    fn wu_166_a_policy_file_that_is_cut_or_is_none_says_nothing() {
        let whole = file(&[(AU, "AUOptions", 4, &[2, 0, 0, 0])]);
        for length in (0..whole.len()).filter(|length| *length != 8) {
            assert_eq!(policy_file_says(&whole[..length], HeldValue::AuOptions), None, "{length}");
        }
        for at in 0..8 {
            let mut other = whole.clone();
            other[at] ^= 0x20;
            assert_eq!(policy_file_says(&other, HeldValue::AuOptions), None);
        }
        // A size that no file has.
        let mut huge = whole;
        let place = huge.len() - 12;
        huge[place..place + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(policy_file_says(&huge, HeldValue::AuOptions), None);
    }
}
