//! Verified Microsoft Windows servicing lifecycle and commercial ESU evaluation
//! (`docs/spec/patching.md`, `WU-101`, `WU-102`; `docs/spec/patching-lifecycle-sources.md`).
//!
//! Pure, deterministic, zero I/O, zero system clock. Every date in [`WINDOWS_LIFECYCLE_ROWS`] and
//! [`WINDOWS_10_ESU_YEARS`] was fetched directly from primary Microsoft Learn pages on
//! [`LIFECYCLE_VERIFIED_DATE`]. Unrecognized releases, editions, or builds fail closed to
//! [`ServicingStatus::UnknownServicing`].

use ownrmm_proto::encoding::OsFamily;
use ownrmm_proto::inventory::{EsuReadiness, EsuStatus};

/// Version identifier for the embedded Microsoft lifecycle table (`WU-101`).
pub const LIFECYCLE_TABLE_VERSION: &str = "2026-12-29.1";

/// Date on which every primary Microsoft Learn page behind this table was fetched and verified (`WU-101`).
pub const LIFECYCLE_VERIFIED_DATE: &str = "2026-12-29";

const MS_PER_HOUR: u64 = 3_600_000;
const MS_PER_DAY: u64 = 86_400_000;
const WIN11_FIRST_BUILD: u32 = 22_000;
const WIN10_22H2_BUILD: u32 = 19_045;

/// A Gregorian calendar date (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CalendarDate {
    /// Four-digit year (e.g. `2026`).
    pub year: i32,
    /// Month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
}

impl CalendarDate {
    /// Constructs a calendar date.
    #[must_use]
    pub const fn new(year: i32, month: u8, day: u8) -> Self {
        Self { year, month, day }
    }

    /// Returns whether this calendar date is a valid Gregorian date in `1970..=2199`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        if self.year < 1970 || self.year > 2199 || self.month < 1 || self.month > 12 {
            return false;
        }
        let max_day = days_in_month(self.year, self.month);
        self.day >= 1 && self.day <= max_day
    }

    /// Days since Unix epoch (`1970-01-01`), using Howard Hinnant's civil-from-days algorithm.
    #[must_use]
    pub const fn days_since_epoch(self) -> i64 {
        let y = if self.month <= 2 { self.year as i64 - 1 } else { self.year as i64 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let m = self.month as i64;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Day of week (`0 = Sunday`, `1 = Monday`, ..., `6 = Saturday`).
    #[must_use]
    pub const fn weekday_sun0(self) -> u8 {
        // 1970-01-01 was Thursday (4).
        let d = (self.days_since_epoch() + 4).rem_euclid(7);
        d as u8
    }

    /// Returns the immediately following calendar day.
    #[must_use]
    pub const fn next_day(self) -> Self {
        let max_day = days_in_month(self.year, self.month);
        if self.day < max_day {
            Self { year: self.year, month: self.month, day: self.day + 1 }
        } else if self.month < 12 {
            Self { year: self.year, month: self.month + 1, day: 1 }
        } else {
            Self { year: self.year + 1, month: 1, day: 1 }
        }
    }
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Returns the day-of-month of the `nth` (`1`-indexed) Sunday of `(year, month)`.
const fn nth_sunday_of_month(year: i32, month: u8, nth: u8) -> u8 {
    let first_dow = CalendarDate::new(year, month, 1).weekday_sun0();
    let offset = (7 - first_dow) % 7;
    1 + offset + (nth - 1) * 7
}

/// Returns whether `00:00:00.000` local Pacific Time (`America/Los_Angeles`) on `date` is in PDT (`UTC-7`).
///
/// Under the US Energy Policy Act of 2005 (effective 2007 onward, covering every Windows 10/11/Server release):
/// - PDT (`UTC-7`) begins on the second Sunday of March at `02:00` local time (`10:00 UTC`), so `00:00` on
///   that Sunday is still PST (`UTC-8`), and `00:00` on the following Monday is PDT (`UTC-7`).
/// - PST (`UTC-8`) resumes on the first Sunday of November at `02:00` local time (`09:00 UTC`), so `00:00` on
///   that Sunday is still PDT (`UTC-7`), and `00:00` on the following Monday is PST (`UTC-8`).
#[must_use]
pub const fn is_pacific_midnight_dst(date: CalendarDate) -> bool {
    let march_second_sun = nth_sunday_of_month(date.year, 3, 2);
    let nov_first_sun = nth_sunday_of_month(date.year, 11, 1);
    match date.month {
        1 | 2 | 12 => false,
        4..=10 => true,
        3 => date.day > march_second_sun,
        11 => date.day <= nov_first_sun,
        _ => false,
    }
}

/// Returns the Unix timestamp in milliseconds for `00:00:00.000` local Pacific Time (`America/Los_Angeles`)
/// on `date` (`WU-101`).
#[must_use]
pub const fn start_of_day_pacific_ms(date: CalendarDate) -> u64 {
    let days = date.days_since_epoch();
    let utc_midnight_ms = (days as u64).saturating_mul(MS_PER_DAY);
    let offset_hours: u64 = if is_pacific_midnight_dst(date) { 7 } else { 8 };
    utc_midnight_ms.saturating_add(offset_hours * MS_PER_HOUR)
}

/// Returns the exclusive Unix-millisecond upper bound for the end of `date` in Pacific Time (`America/Los_Angeles`):
/// `00:00:00.000` PT of `date.next_day()` (`WU-101`).
///
/// A timestamp `now_ms` falls within `date` (serviced through `23:59:59.999` PT on `date`) iff
/// `now_ms < end_of_day_pacific_exclusive_ms(date)`.
#[must_use]
pub const fn end_of_day_pacific_exclusive_ms(date: CalendarDate) -> u64 {
    start_of_day_pacific_ms(date.next_day())
}

/// Windows product family in the lifecycle table (`WU-101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsProduct {
    /// Windows 10 client (GA or LTSC).
    Windows10,
    /// Windows 11 client (GA or LTSC).
    Windows11,
    /// Windows Server LTSC.
    WindowsServer,
}

impl WindowsProduct {
    /// Canonical snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows10 => "windows_10",
            Self::Windows11 => "windows_11",
            Self::WindowsServer => "windows_server",
        }
    }
}

/// Exact Windows edition group governing servicing end dates (`WU-101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EditionGroup {
    /// Windows Home (`Core`, `CoreSingleLanguage`, etc.).
    Home,
    /// Windows Pro, Pro Education, and Pro for Workstations (`Professional*`).
    Pro,
    /// Windows Enterprise, IoT Enterprise (GA), and Enterprise multi-session (`ServerRdsh`).
    Enterprise,
    /// Windows Education (`Education`, `EducationN`).
    Education,
    /// Windows Enterprise LTSC (`EnterpriseS*`).
    Ltsc,
    /// Windows IoT Enterprise LTSC (`IoTEnterpriseS*`).
    IotLtsc,
    /// Windows Server Standard / Datacenter LTSC (`ServerStandard*`, `ServerDatacenter*`).
    Server,
}

impl EditionGroup {
    /// Canonical snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
            Self::Education => "education",
            Self::Ltsc => "ltsc",
            Self::IotLtsc => "iot_ltsc",
            Self::Server => "server",
        }
    }

    /// Maps an exact Windows registry `EditionID` (`HKLM\...\CurrentVersion\EditionID`) to its edition group.
    ///
    /// Trims ASCII whitespace and compares exact names case-insensitively (never substring matching).
    /// Returns `None` for any unrecognized or empty edition (`WU-101`).
    #[must_use]
    pub fn from_edition_id(edition_id: &str) -> Option<Self> {
        let trimmed = edition_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "core"
            | "coren"
            | "coresinglelanguage"
            | "corecountryspecific"
            | "cloud"
            | "cloudn"
            | "cloudedition"
            | "cloudeditionn" => Some(Self::Home),
            "professional"
            | "professionaln"
            | "professionalworkstation"
            | "professionalworkstations"
            | "professionalworkstationn"
            | "professionalworkstationsn"
            | "professionaleducation"
            | "professionaleducationn"
            | "professionalcountryspecific"
            | "professionalsinglelanguage" => Some(Self::Pro),
            "enterprise" | "enterprisen" | "enterpriseeval" | "enterpriseneval" | "enterpriseg" | "enterprisegn"
            | "iotenterprise" | "iotenterprisek" | "serverrdsh" => Some(Self::Enterprise),
            "education" | "educationn" => Some(Self::Education),
            "enterprises" | "enterprisesn" | "enterpriseseval" | "enterprisesneval" => Some(Self::Ltsc),
            "iotenterprises" | "iotenterprisesk" | "iotenterpriseseval" => Some(Self::IotLtsc),
            "serverstandard"
            | "serverstandardcore"
            | "serverstandardcor"
            | "serverstandardeval"
            | "serverdatacenter"
            | "serverdatacentercore"
            | "serverdatacentercor"
            | "serverdatacentereval" => Some(Self::Server),
            _ => None,
        }
    }
}

/// One verified row in the embedded Microsoft lifecycle table (`WU-101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleRow {
    /// Windows product family.
    pub product: WindowsProduct,
    /// Exact edition group.
    pub edition_group: EditionGroup,
    /// Feature/release version label (e.g. `"22H2"`, `"26H2"`, `"2024"`, `"2025"`).
    pub version: &'static str,
    /// Exact Windows OS build number (e.g. `19045`, `26300`, `28000`, `17763`).
    pub build: u32,
    /// Inclusive last calendar day of Microsoft security updates in Pacific Time (`America/Los_Angeles`).
    pub servicing_end: CalendarDate,
    /// Primary Microsoft Learn source URL verified on [`Self::read_date`].
    pub source_url: &'static str,
    /// Date on which [`Self::source_url`] was fetched and compared (`YYYY-MM-DD`).
    pub read_date: &'static str,
}

/// One verified Windows 10 `22H2` commercial ESU program year (`WU-102`, `S-37`, `S-76`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EsuYearRow {
    /// Program year (`1`, `2`, or `3`).
    pub year: u8,
    /// Inclusive start calendar date in Pacific Time.
    pub start: CalendarDate,
    /// Inclusive end calendar date in Pacific Time.
    pub end: CalendarDate,
    /// Canonical lowercase Windows Software Licensing commercial Activation ID UUID (`S-37`).
    pub activation_id: &'static str,
    /// Primary Microsoft Learn source URL.
    pub source_url: &'static str,
    /// Date verified (`YYYY-MM-DD`).
    pub read_date: &'static str,
}

const URL_W10_HP: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro";
const URL_W10_EE: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education";
const URL_W10_LTSC19: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2019";
const URL_W10_IOT19: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2019";
const URL_W10_LTSC21: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021";
const URL_W10_IOT21: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2021";
const URL_W11_HP: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro";
const URL_W11_EE: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education";
const URL_W11_SUP: &str = "https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client";
const URL_W11_LTSC24: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-ltsc-2024";
const URL_W11_IOT24: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-11-iot-enterprise-ltsc-2024";
const URL_WS_2019: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019";
const URL_WS_2022: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022";
const URL_WS_2025: &str = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025";
const URL_ESU_FAQ: &str = "https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates";

macro_rules! row {
    ($product:ident, $edition:ident, $ver:literal, $build:literal, ($y:literal, $m:literal, $d:literal), $url:expr) => {
        LifecycleRow {
            product: WindowsProduct::$product,
            edition_group: EditionGroup::$edition,
            version: $ver,
            build: $build,
            servicing_end: CalendarDate::new($y, $m, $d),
            source_url: $url,
            read_date: LIFECYCLE_VERIFIED_DATE,
        }
    };
}

/// Complete verified Windows servicing lifecycle table (`D-26` floor and later; `docs/spec/patching-lifecycle-sources.md`).
pub const WINDOWS_LIFECYCLE_ROWS: &[LifecycleRow] = &[
    // Windows 10 General Availability Channel (1809 through 22H2)
    row!(Windows10, Home, "1809", 17763, (2020, 11, 10), URL_W10_HP),
    row!(Windows10, Pro, "1809", 17763, (2020, 11, 10), URL_W10_HP),
    row!(Windows10, Enterprise, "1809", 17763, (2021, 5, 11), URL_W10_EE),
    row!(Windows10, Education, "1809", 17763, (2021, 5, 11), URL_W10_EE),
    row!(Windows10, Home, "1903", 18362, (2020, 12, 8), URL_W10_HP),
    row!(Windows10, Pro, "1903", 18362, (2020, 12, 8), URL_W10_HP),
    row!(Windows10, Enterprise, "1903", 18362, (2020, 12, 8), URL_W10_EE),
    row!(Windows10, Education, "1903", 18362, (2020, 12, 8), URL_W10_EE),
    row!(Windows10, Home, "1909", 18363, (2021, 5, 11), URL_W10_HP),
    row!(Windows10, Pro, "1909", 18363, (2021, 5, 11), URL_W10_HP),
    row!(Windows10, Enterprise, "1909", 18363, (2022, 5, 10), URL_W10_EE),
    row!(Windows10, Education, "1909", 18363, (2022, 5, 10), URL_W10_EE),
    row!(Windows10, Home, "2004", 19041, (2021, 12, 14), URL_W10_HP),
    row!(Windows10, Pro, "2004", 19041, (2021, 12, 14), URL_W10_HP),
    row!(Windows10, Enterprise, "2004", 19041, (2021, 12, 14), URL_W10_EE),
    row!(Windows10, Education, "2004", 19041, (2021, 12, 14), URL_W10_EE),
    row!(Windows10, Home, "20H2", 19042, (2022, 5, 10), URL_W10_HP),
    row!(Windows10, Pro, "20H2", 19042, (2022, 5, 10), URL_W10_HP),
    row!(Windows10, Enterprise, "20H2", 19042, (2023, 5, 9), URL_W10_EE),
    row!(Windows10, Education, "20H2", 19042, (2023, 5, 9), URL_W10_EE),
    row!(Windows10, Home, "21H1", 19043, (2022, 12, 13), URL_W10_HP),
    row!(Windows10, Pro, "21H1", 19043, (2022, 12, 13), URL_W10_HP),
    row!(Windows10, Enterprise, "21H1", 19043, (2022, 12, 13), URL_W10_EE),
    row!(Windows10, Education, "21H1", 19043, (2022, 12, 13), URL_W10_EE),
    row!(Windows10, Home, "21H2", 19044, (2023, 6, 13), URL_W10_HP),
    row!(Windows10, Pro, "21H2", 19044, (2023, 6, 13), URL_W10_HP),
    row!(Windows10, Enterprise, "21H2", 19044, (2024, 6, 11), URL_W10_EE),
    row!(Windows10, Education, "21H2", 19044, (2024, 6, 11), URL_W10_EE),
    row!(Windows10, Home, "22H2", 19045, (2025, 10, 14), URL_W10_HP),
    row!(Windows10, Pro, "22H2", 19045, (2025, 10, 14), URL_W10_HP),
    row!(Windows10, Enterprise, "22H2", 19045, (2025, 10, 14), URL_W10_EE),
    row!(Windows10, Education, "22H2", 19045, (2025, 10, 14), URL_W10_EE),
    // Windows 10 LTSC / IoT LTSC
    row!(Windows10, Ltsc, "2019", 17763, (2029, 1, 9), URL_W10_LTSC19),
    row!(Windows10, IotLtsc, "2019", 17763, (2029, 1, 9), URL_W10_IOT19),
    row!(Windows10, Ltsc, "2021", 19044, (2027, 1, 12), URL_W10_LTSC21),
    row!(Windows10, IotLtsc, "2021", 19044, (2032, 1, 13), URL_W10_IOT21),
    // Windows 11 General Availability Channel (21H2 through 26H2, including 26H1 build 28000)
    row!(Windows11, Home, "21H2", 22000, (2023, 10, 10), URL_W11_HP),
    row!(Windows11, Pro, "21H2", 22000, (2023, 10, 10), URL_W11_HP),
    row!(Windows11, Enterprise, "21H2", 22000, (2024, 10, 8), URL_W11_EE),
    row!(Windows11, Education, "21H2", 22000, (2024, 10, 8), URL_W11_EE),
    row!(Windows11, Home, "22H2", 22621, (2024, 10, 8), URL_W11_HP),
    row!(Windows11, Pro, "22H2", 22621, (2024, 10, 8), URL_W11_HP),
    row!(Windows11, Enterprise, "22H2", 22621, (2025, 10, 14), URL_W11_EE),
    row!(Windows11, Education, "22H2", 22621, (2025, 10, 14), URL_W11_EE),
    row!(Windows11, Home, "23H2", 22631, (2025, 11, 11), URL_W11_HP),
    row!(Windows11, Pro, "23H2", 22631, (2025, 11, 11), URL_W11_HP),
    row!(Windows11, Enterprise, "23H2", 22631, (2026, 11, 10), URL_W11_EE),
    row!(Windows11, Education, "23H2", 22631, (2026, 11, 10), URL_W11_EE),
    row!(Windows11, Home, "24H2", 26100, (2026, 10, 13), URL_W11_HP),
    row!(Windows11, Pro, "24H2", 26100, (2026, 10, 13), URL_W11_HP),
    row!(Windows11, Enterprise, "24H2", 26100, (2027, 10, 12), URL_W11_EE),
    row!(Windows11, Education, "24H2", 26100, (2027, 10, 12), URL_W11_EE),
    row!(Windows11, Home, "25H2", 26200, (2027, 10, 12), URL_W11_HP),
    row!(Windows11, Pro, "25H2", 26200, (2027, 10, 12), URL_W11_HP),
    row!(Windows11, Enterprise, "25H2", 26200, (2028, 10, 10), URL_W11_EE),
    row!(Windows11, Education, "25H2", 26200, (2028, 10, 10), URL_W11_EE),
    row!(Windows11, Home, "26H1", 28000, (2028, 3, 14), URL_W11_HP),
    row!(Windows11, Pro, "26H1", 28000, (2028, 3, 14), URL_W11_HP),
    row!(Windows11, Enterprise, "26H1", 28000, (2029, 3, 13), URL_W11_EE),
    row!(Windows11, Education, "26H1", 28000, (2029, 3, 13), URL_W11_EE),
    row!(Windows11, Home, "26H2", 26300, (2028, 10, 10), URL_W11_SUP),
    row!(Windows11, Pro, "26H2", 26300, (2028, 10, 10), URL_W11_SUP),
    row!(Windows11, Enterprise, "26H2", 26300, (2029, 10, 9), URL_W11_EE),
    row!(Windows11, Education, "26H2", 26300, (2029, 10, 9), URL_W11_EE),
    // Windows 11 LTSC / IoT LTSC
    row!(Windows11, Ltsc, "2024", 26100, (2029, 10, 9), URL_W11_LTSC24),
    row!(Windows11, IotLtsc, "2024", 26100, (2034, 10, 10), URL_W11_IOT24),
    // Windows Server LTSC (2019, 2022, 2025)
    row!(WindowsServer, Server, "2019", 17763, (2029, 1, 9), URL_WS_2019),
    row!(WindowsServer, Server, "2022", 20348, (2031, 10, 14), URL_WS_2022),
    row!(WindowsServer, Server, "2025", 26100, (2034, 11, 14), URL_WS_2025),
];

/// Verified Windows 10 `22H2` commercial ESU program years (`WU-102`, `S-37`, `S-76`).
pub const WINDOWS_10_ESU_YEARS: &[EsuYearRow] = &[
    EsuYearRow {
        year: 1,
        start: CalendarDate::new(2025, 10, 15),
        end: CalendarDate::new(2026, 10, 13),
        activation_id: "f520e45e-7413-4a34-a497-d2765967d094",
        source_url: URL_ESU_FAQ,
        read_date: LIFECYCLE_VERIFIED_DATE,
    },
    EsuYearRow {
        year: 2,
        start: CalendarDate::new(2026, 10, 14),
        end: CalendarDate::new(2027, 10, 12),
        activation_id: "1043add5-23b1-4afb-9a0f-64343c8f3f8d",
        source_url: URL_ESU_FAQ,
        read_date: LIFECYCLE_VERIFIED_DATE,
    },
    EsuYearRow {
        year: 3,
        start: CalendarDate::new(2027, 10, 13),
        end: CalendarDate::new(2028, 10, 10),
        activation_id: "83d49986-add3-41d7-ba33-87c7bfb5c0fb",
        source_url: URL_ESU_FAQ,
        read_date: LIFECYCLE_VERIFIED_DATE,
    },
];

/// Input facts describing a device's OS release and ESU entitlement (`WU-101`, `WU-102`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicingInput<'a> {
    /// OS family reported in inventory or `hello.os`.
    pub os_family: OsFamily,
    /// Product name (e.g. `"Microsoft Windows 11 Pro"`, `"Microsoft Windows Server 2019 Standard"`).
    pub os_name: &'a str,
    /// OS build string (e.g. `"19045"` or `"19045.6456"`).
    pub build: &'a str,
    /// Optional `DisplayVersion` / `ReleaseId` string from `os` inventory (e.g. `"22H2"`, `"24H2"`, `"21H2"`).
    pub display_version: Option<&'a str>,
    /// Registry `EditionID` (e.g. `"Professional"`, `"EnterpriseS"`, `"IoTEnterpriseS"`, `"ServerStandard"`).
    pub edition: &'a str,
    /// Commercial Windows 10 ESU licence record from `readiness.esu` (`IN-11`), if inventory has been received.
    pub esu: Option<&'a EsuReadiness>,
}

/// Why a device's servicing state could not be established (`WU-101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnknownServicingReason {
    /// Not a Windows machine.
    NonWindows,
    /// Empty or unrecognized Windows `EditionID`.
    UnknownEdition,
    /// Empty or non-numeric OS build string.
    UnknownBuild,
    /// Reported product name, edition, `display_version`, and build contradict each other.
    ContradictoryMetadata,
    /// Valid edition and build, but no verified lifecycle row matches this release.
    UnmatchedRelease,
}

/// Why a device is classified as out of Microsoft servicing (`WU-101`, `WU-102`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutOfServicingReason {
    /// Standard/mainstream/extended lifecycle ended and commercial ESU does not apply to this release/edition.
    LifecycleEnded,
    /// Windows 10 `22H2` commercial ESU-eligible edition past `2025-10-14` PT, without valid commercial ESU coverage
    /// for the current ESU year (or after all 3 ESU years ended).
    EsuNotCovered {
        /// Current commercial ESU year (`Some(1..=3)`) if inside the 3-year ESU program, or `None` after Year 3.
        current_esu_year: Option<u8>,
        /// Status reported by `readiness.esu`, if any.
        observed_status: Option<EsuStatus>,
        /// Licence year reported by `readiness.esu`, if any.
        observed_year: Option<u8>,
    },
}

/// Overall Microsoft servicing status for a device at a given timestamp (`WU-101`, `WU-102`, `WU-104`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServicingStatus {
    /// Serviced under standard/mainstream/extended lifecycle through `ends_at_ms` (exclusive).
    Serviced,
    /// Serviced under Windows 10 `22H2` commercial ESU for `year` (`1..=3`).
    EsuCovered {
        /// Covered ESU year (`1`, `2`, or `3`).
        year: u8,
    },
    /// Past the end of applicable Microsoft servicing (never shown as `current`, `WU-104`).
    OutOfServicing(OutOfServicingReason),
    /// Could not be matched against a verified lifecycle row (never assumed serviced; `WU-101`, `WU-104`).
    UnknownServicing(UnknownServicingReason),
}

/// Full deterministic result of [`evaluate_servicing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicingAssessment {
    /// Servicing classification at `now_ms`.
    pub status: ServicingStatus,
    /// Matched lifecycle table row, if any.
    pub matched_row: Option<&'static LifecycleRow>,
    /// Exclusive Unix-ms timestamp when current coverage ends (standard lifecycle end or covered ESU year end).
    pub coverage_ends_exclusive_ms: Option<u64>,
    /// Matched commercial ESU year row, when `status` is [`ServicingStatus::EsuCovered`].
    pub matched_esu_year: Option<&'static EsuYearRow>,
}

/// Parses the leading decimal OS build number (`"19045"` or `"19045.6456"` -> `Some(19045)`).
#[must_use]
pub fn parse_build_number(build: &str) -> Option<u32> {
    let trimmed = build.trim();
    if trimmed.is_empty() {
        return None;
    }
    let head = trimmed.split('.').next()?;
    if head.is_empty() || !head.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    head.parse::<u32>().ok().filter(|n| *n > 0)
}

/// Checks whether a non-empty `display_version` is consistent with the matched lifecycle row
/// (`docs/spec/patching-lifecycle-sources.md`, section 4).
fn display_version_consistent(row: &LifecycleRow, display_version: Option<&str>) -> bool {
    let Some(raw) = display_version.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let dv = raw.to_ascii_uppercase();
    match (row.product, row.edition_group, row.build) {
        (WindowsProduct::Windows10, EditionGroup::Ltsc | EditionGroup::IotLtsc, 17763) => {
            matches!(dv.as_str(), "1809" | "2019")
        }
        (WindowsProduct::Windows10, EditionGroup::Ltsc | EditionGroup::IotLtsc, 19044) => {
            matches!(dv.as_str(), "21H2" | "2021" | "2009")
        }
        (WindowsProduct::Windows10, _, 19042..=19045) => dv == row.version.to_ascii_uppercase() || dv == "2009",
        (WindowsProduct::Windows11, EditionGroup::Ltsc | EditionGroup::IotLtsc, 26100) => {
            matches!(dv.as_str(), "24H2" | "2024")
        }
        (WindowsProduct::WindowsServer, EditionGroup::Server, 17763) => matches!(dv.as_str(), "1809" | "2019"),
        (WindowsProduct::WindowsServer, EditionGroup::Server, 20348) => matches!(dv.as_str(), "21H2" | "2022"),
        (WindowsProduct::WindowsServer, EditionGroup::Server, 26100) => matches!(dv.as_str(), "24H2" | "2025"),
        _ => dv == row.version.to_ascii_uppercase(),
    }
}

/// Checks whether `os_name` contradicts the matched product family.
fn os_name_contradicts(product: WindowsProduct, os_name: &str) -> bool {
    let lower = os_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    match product {
        WindowsProduct::WindowsServer => lower.contains("windows 10") || lower.contains("windows 11"),
        WindowsProduct::Windows10 => lower.contains("server") || lower.contains("windows 11"),
        WindowsProduct::Windows11 => lower.contains("server") || lower.contains("windows 10"),
    }
}

/// Returns the active Windows 10 `22H2` commercial ESU year row at `now_ms`, if `now_ms` falls within Years 1–3.
#[must_use]
pub fn active_windows_10_esu_year(now_ms: u64) -> Option<&'static EsuYearRow> {
    WINDOWS_10_ESU_YEARS.iter().find(|row| {
        let start_ms = start_of_day_pacific_ms(row.start);
        let end_exclusive_ms = end_of_day_pacific_exclusive_ms(row.end);
        now_ms >= start_ms && now_ms < end_exclusive_ms
    })
}

/// Evaluates whether a Windows device is serviced, ESU-covered, out of servicing, or unknown at `now_ms`
/// (`WU-101`, `WU-102`).
#[must_use]
pub fn evaluate_servicing(input: &ServicingInput<'_>, now_ms: u64) -> ServicingAssessment {
    let unknown = |reason| ServicingAssessment {
        status: ServicingStatus::UnknownServicing(reason),
        matched_row: None,
        coverage_ends_exclusive_ms: None,
        matched_esu_year: None,
    };

    if input.os_family != OsFamily::Windows {
        return unknown(UnknownServicingReason::NonWindows);
    }
    let Some(edition_group) = EditionGroup::from_edition_id(input.edition) else {
        return unknown(UnknownServicingReason::UnknownEdition);
    };
    let Some(build) = parse_build_number(input.build) else {
        return unknown(UnknownServicingReason::UnknownBuild);
    };

    let product = if edition_group == EditionGroup::Server {
        WindowsProduct::WindowsServer
    } else if build >= WIN11_FIRST_BUILD {
        WindowsProduct::Windows11
    } else {
        WindowsProduct::Windows10
    };

    if os_name_contradicts(product, input.os_name) {
        return unknown(UnknownServicingReason::ContradictoryMetadata);
    }

    let Some(row) = WINDOWS_LIFECYCLE_ROWS
        .iter()
        .find(|row| row.product == product && row.edition_group == edition_group && row.build == build)
    else {
        return unknown(UnknownServicingReason::UnmatchedRelease);
    };

    if !display_version_consistent(row, input.display_version) {
        return unknown(UnknownServicingReason::ContradictoryMetadata);
    }

    let end_exclusive_ms = end_of_day_pacific_exclusive_ms(row.servicing_end);
    if now_ms < end_exclusive_ms {
        return ServicingAssessment {
            status: ServicingStatus::Serviced,
            matched_row: Some(row),
            coverage_ends_exclusive_ms: Some(end_exclusive_ms),
            matched_esu_year: None,
        };
    }

    // Commercial ESU applies exclusively to Windows 10 22H2 (19045) in Pro, Enterprise, or Education (`WU-102`, `S-76`).
    let esu_eligible_release = product == WindowsProduct::Windows10
        && build == WIN10_22H2_BUILD
        && matches!(edition_group, EditionGroup::Pro | EditionGroup::Enterprise | EditionGroup::Education);

    if !esu_eligible_release {
        return ServicingAssessment {
            status: ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded),
            matched_row: Some(row),
            coverage_ends_exclusive_ms: Some(end_exclusive_ms),
            matched_esu_year: None,
        };
    }

    let current_esu = active_windows_10_esu_year(now_ms);
    if let (Some(esu_row), Some(esu)) = (current_esu, input.esu) {
        let activation_matches =
            esu.activation_id.as_ref().is_some_and(|id| id.as_str().eq_ignore_ascii_case(esu_row.activation_id));
        if esu.applicable
            && esu.status == EsuStatus::Activated
            && esu.licensed_year == Some(esu_row.year)
            && activation_matches
        {
            return ServicingAssessment {
                status: ServicingStatus::EsuCovered { year: esu_row.year },
                matched_row: Some(row),
                coverage_ends_exclusive_ms: Some(end_of_day_pacific_exclusive_ms(esu_row.end)),
                matched_esu_year: Some(esu_row),
            };
        }
    }

    ServicingAssessment {
        status: ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered {
            current_esu_year: current_esu.map(|r| r.year),
            observed_status: input.esu.map(|e| e.status),
            observed_year: input.esu.and_then(|e| e.licensed_year),
        }),
        matched_row: Some(row),
        coverage_ends_exclusive_ms: Some(end_exclusive_ms),
        matched_esu_year: None,
    }
}
