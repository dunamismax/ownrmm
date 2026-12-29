# Windows Update servicing lifecycle: what Microsoft's documentation says

The record behind [patching.md](patching.md) (`WU-101`, `WU-102`, section 16 item 11): what each primary Microsoft Learn lifecycle and release-health page said on **2026-12-29**, with each page's exact URL, `ms.date` and `updated_at` metadata, and the verified table compiled into `crates/ownrmm-policy/src/servicing.rs` (`LIFECYCLE_TABLE_VERSION = "2026-12-29.1"`).

How it was made:

- Every row below was fetched directly from `https://learn.microsoft.com/en-us/...` over HTTPS on **2026-12-29** and extracted programmatically from the HTML tables and `<local-time>` attributes. Nothing was typed from memory (`AGENTS.md`, section 8; `D-25`).
- Microsoft's lifecycle product pages explicitly state: *"Support dates are shown in the Pacific Time Zone (PT) - Redmond, WA, USA"* and emit `<local-time timezone="America/Los_Angeles" format="date" datetime="...">` attributes in UTC that convert to the end of that Pacific calendar day (`23:59:59` PT, i.e., `06:59:59` UTC next day during PDT / `UTC-7`, or `07:59:59` UTC next day during PST / `UTC-8`). `WU-101` therefore treats a release with end date `YYYY-MM-DD` as serviced through `23:59:59.999` Pacific Time (`America/Los_Angeles`) on that date (strictly before `00:00:00.000` PT of the following day).
- Where Microsoft's pages disagree with each other, the discrepancy is recorded verbatim in [Discrepancies between pages](#discrepancies-between-pages).
- Where a product/edition/build is absent from this table or lacks an unambiguous primary date, `ownrmm-policy::servicing` returns `UnknownServicing` and never assumes the device is serviced (`WU-101`).

## 1. Sources fetched on 2026-12-29

| ID | Page | `ms.date` | `updated_at` | URL |
| --- | --- | --- | --- | --- |
| S-24 | Lifecycle: Windows 10 Home and Pro | 2024-09-17 | 2024-09-17 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro` |
| S-34 | Windows 10 release information | 2026-12-11 | 2026-12-12 | `https://learn.microsoft.com/en-us/windows/release-health/release-information` |
| S-35 | Supported versions of Windows client | 2026-09-29 | 2026-12-18 | `https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client` |
| S-36 | Extended Security Updates for Windows 10 | 2026-11-10 | 2026-11-12 | `https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates` |
| S-37 | Enable Extended Security Updates | 2026-04-21 | 2026-04-22 | `https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates` |
| S-38 | Windows Server release information | 2026-12-11 | 2026-12-12 | `https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info` |
| S-66 | Lifecycle: Windows 10 Enterprise and Education | 2024-11-01 | 2024-11-01 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education` |
| S-67 | Lifecycle: Windows 10 Enterprise LTSC 2019 | 2022-10-25 | 2022-10-25 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2019` |
| S-68 | Lifecycle: Windows 10 IoT Enterprise LTSC 2019 | 2022-10-25 | 2024-01-24 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2019` |
| S-69 | Lifecycle: Windows 10 Enterprise LTSC 2021 | 2022-11-02 | 2026-11-11 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021` |
| S-70 | Lifecycle: Windows 10 IoT Enterprise LTSC 2021 | 2022-11-02 | 2022-11-02 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2021` |
| S-71 | Lifecycle: Windows 11 Home and Pro | 2024-09-18 | 2026-09-29 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro` |
| S-72 | Lifecycle: Windows 11 Enterprise and Education | 2024-09-18 | 2026-10-06 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education` |
| S-73 | Lifecycle: Windows 11 Enterprise LTSC 2024 | 2025-04-17 | 2025-04-17 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-ltsc-2024` |
| S-74 | Lifecycle: Windows 11 IoT Enterprise LTSC 2024 | 2025-04-17 | 2025-04-17 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-11-iot-enterprise-ltsc-2024` |
| S-75 | Lifecycle: Windows Server 2019, 2022, 2025 | 2024-06-04 / 2024-11-04 | 2024-06-04 / 2025-07-08 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019`, `windows-server-2022`, `windows-server-2025` |
| S-76 | Lifecycle FAQ: Extended Security Updates (ESU) | 2026-12-04 | 2026-12-23 | `https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates` |
| S-77 | Windows 11 release information | 2026-12-11 | 2026-12-12 | `https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information` |

## 2. Verified Windows servicing table (`D-26` floor and later)

All dates are inclusive Pacific Time (`America/Los_Angeles`) calendar end dates.

### 2.1 Windows 10 General Availability Channel (builds `17763`–`19045`, `S-24`, `S-34`, `S-35`, `S-66`)

| Product | Edition group | Version | OS build | Servicing end (PT) | Source |
| --- | --- | --- | --- | --- | --- |
| Windows 10 | Home, Pro | 1809 | 17763 | 2020-11-10 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 1809 | 17763 | 2021-05-11 | S-66, S-34 |
| Windows 10 | Home, Pro | 1903 | 18362 | 2020-12-08 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 1903 | 18362 | 2020-12-08 | S-66, S-34 |
| Windows 10 | Home, Pro | 1909 | 18363 | 2021-05-11 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 1909 | 18363 | 2022-05-10 | S-66, S-34 |
| Windows 10 | Home, Pro | 2004 | 19041 | 2021-12-14 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 2004 | 19041 | 2021-12-14 | S-66, S-34 |
| Windows 10 | Home, Pro | 20H2 | 19042 | 2022-05-10 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 20H2 | 19042 | 2023-05-09 | S-66, S-34 |
| Windows 10 | Home, Pro | 21H1 | 19043 | 2022-12-13 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 21H1 | 19043 | 2022-12-13 | S-66, S-34 |
| Windows 10 | Home, Pro | 21H2 | 19044 | 2023-06-13 | S-24, S-34 |
| Windows 10 | Enterprise, Education | 21H2 | 19044 | 2024-06-11 | S-66, S-34 |
| Windows 10 | Home, Pro | 22H2 | 19045 | 2025-10-14 | S-24, S-34, S-35 |
| Windows 10 | Enterprise, Education | 22H2 | 19045 | 2025-10-14 | S-66, S-34, S-35 |

### 2.2 Windows 10 LTSC and IoT LTSC (`S-34`, `S-35`, `S-67`–`S-70`)

| Product | Edition group | Version | OS build | Mainstream end (PT) | Extended / servicing end (PT) | Source |
| --- | --- | --- | --- | --- | --- | --- |
| Windows 10 | LTSC | 2019 (1809) | 17763 | 2024-01-09 | 2029-01-09 | S-67, S-34, S-35 |
| Windows 10 | IoT LTSC | 2019 (1809) | 17763 | 2024-01-09 | 2029-01-09 | S-68, S-34, S-35 |
| Windows 10 | LTSC | 2021 (21H2) | 19044 | 2027-01-12 | 2027-01-12 | S-69, S-34, S-35 |
| Windows 10 | IoT LTSC | 2021 (21H2) | 19044 | 2027-01-12 | 2032-01-13 | S-70, S-34, S-35 |

*Note on Windows 10 Enterprise LTSC 2021 ESU (`S-69`, updated `2026-11-11`):* `S-69` now lists a separate paid ESU program for Windows 10 Enterprise LTSC 2021 (`ESU Year 1`: `2027-01-13` to `2028-01-11`; `ESU Year 2`: `2028-01-12` to `2029-01-09`; `ESU Year 3`: `2029-01-10` to `2030-01-08`). OwnRMM's `IN-11` collector reads only the three Windows 10 `22H2` commercial ESU Activation IDs (`S-37`) and marks LTSC as `esu.applicable = false`. Therefore OwnRMM evaluates Windows 10 Enterprise LTSC 2021 strictly against its `2027-01-12` servicing end date until LTSC 2021 ESU Activation IDs are documented and collected (`WU-102`).

### 2.3 Windows 11 General Availability Channel (`S-35`, `S-71`, `S-72`, `S-77`)

| Product | Edition group | Version | OS build | Servicing end (PT) | Source |
| --- | --- | --- | --- | --- | --- |
| Windows 11 | Home, Pro | 21H2 | 22000 | 2023-10-10 | S-71, S-77 |
| Windows 11 | Enterprise, Education | 21H2 | 22000 | 2024-10-08 | S-72, S-77 |
| Windows 11 | Home, Pro | 22H2 | 22621 | 2024-10-08 | S-71, S-77 |
| Windows 11 | Enterprise, Education | 22H2 | 22621 | 2025-10-14 | S-72, S-77 |
| Windows 11 | Home, Pro | 23H2 | 22631 | 2025-11-11 | S-71, S-77 |
| Windows 11 | Enterprise, Education | 23H2 | 22631 | 2026-11-10 | S-72, S-77 |
| Windows 11 | Home, Pro | 24H2 | 26100 | 2026-10-13 | S-71, S-77 |
| Windows 11 | Enterprise, Education | 24H2 | 26100 | 2027-10-12 | S-72, S-35, S-77 |
| Windows 11 | Home, Pro | 25H2 | 26200 | 2027-10-12 | S-71, S-35, S-77 |
| Windows 11 | Enterprise, Education | 25H2 | 26200 | 2028-10-10 | S-72, S-35, S-77 |
| Windows 11 | Home, Pro | 26H1 | 28000 | 2028-03-14 | S-71, S-35, S-77 |
| Windows 11 | Enterprise, Education | 26H1 | 28000 | 2029-03-13 | S-72, S-35, S-77 |
| Windows 11 | Home, Pro | 26H2 | 26300 | 2028-10-10* | S-35, S-77 (see discrepancy below) |
| Windows 11 | Enterprise, Education | 26H2 | 26300 | 2029-10-09 | S-72, S-35, S-77 |

*Note on OS build numbering:* Windows 11 `26H1` is OS build `28000` while `26H2` is OS build `26300`. Matching therefore uses exact OS build numbers, never numeric range inequalities.

### 2.4 Windows 11 LTSC and IoT LTSC (`S-35`, `S-73`, `S-74`, `S-77`)

| Product | Edition group | Version | OS build | Mainstream end (PT) | Extended / servicing end (PT) | Source |
| --- | --- | --- | --- | --- | --- | --- |
| Windows 11 | LTSC | 2024 (24H2) | 26100 | 2029-10-09 | 2029-10-09 | S-73, S-35, S-77 |
| Windows 11 | IoT LTSC | 2024 (24H2) | 26100 | 2029-10-09 | 2034-10-10 | S-74, S-35, S-77 |

### 2.5 Windows Server LTSC (`D-26` floor and later; `S-38`, `S-75`)

| Product | Edition group | Version | OS build | Mainstream end (PT) | Extended / servicing end (PT) | Source |
| --- | --- | --- | --- | --- | --- | --- |
| Windows Server | Server | 2019 (1809) | 17763 | 2024-01-09 | 2029-01-09 | S-75, S-38 |
| Windows Server | Server | 2022 | 20348 | 2026-10-13 | 2031-10-14 | S-75, S-38 |
| Windows Server | Server | 2025 | 26100 | 2029-11-13 | 2034-11-14 | S-75, S-38 |

## 3. Windows 10 Commercial ESU years (`S-36`, `S-37`, `S-76`)

Per `S-76` (*Lifecycle FAQ: Extended Security Updates*, `updated_at: 2026-12-23`, Table 1, footnote `***`: *"The editions that qualify for the Windows 10 ESU include Enterprise, Education, and Pro in Commercial use"*), commercial ESU applies only to Windows 10 `22H2` (`19045`) in edition groups `Pro`, `Enterprise`, and `Education` (never `Home`, `LTSC`, or `IoT LTSC`). Each ESU year runs from `00:00:00` PT on the day after the previous period ends through `23:59:59.999` PT on its end date:

| ESU year | Coverage start (PT, inclusive) | Coverage end (PT, inclusive) | Commercial Activation ID (`S-37`) |
| --- | --- | --- | --- |
| Year 1 | 2025-10-15 | 2026-10-13 | `f520e45e-7413-4a34-a497-d2765967d094` |
| Year 2 | 2026-10-14 | 2027-10-12 | `1043add5-23b1-4afb-9a0f-64343c8f3f8d` |
| Year 3 | 2027-10-13 | 2028-10-10 | `83d49986-add3-41d7-ba33-87c7bfb5c0fb` |

## 4. Exact `EditionID` mapping and metadata validation (`WU-101`)

Windows `read_windows_os_detail()` reads `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EditionID` into `OsDetail.edition`. Matching trims ASCII whitespace and compares exact strings case-insensitively (never substring matching). Unlisted or empty values return `UnknownServicing`:

| Edition group | Exact `EditionID` values (case-insensitive) |
| --- | --- |
| `home` | `Core`, `CoreN`, `CoreSingleLanguage`, `CoreCountrySpecific`, `Cloud`, `CloudN`, `CloudEdition`, `CloudEditionN` |
| `pro` | `Professional`, `ProfessionalN`, `ProfessionalWorkstation`, `ProfessionalWorkstations`, `ProfessionalWorkstationN`, `ProfessionalWorkstationsN`, `ProfessionalEducation`, `ProfessionalEducationN`, `ProfessionalCountrySpecific`, `ProfessionalSingleLanguage` |
| `enterprise` | `Enterprise`, `EnterpriseN`, `EnterpriseEval`, `EnterpriseNEval`, `EnterpriseG`, `EnterpriseGN`, `IoTEnterprise`, `IoTEnterpriseK`, `ServerRdsh` |
| `education` | `Education`, `EducationN` |
| `ltsc` | `EnterpriseS`, `EnterpriseSN`, `EnterpriseSEval`, `EnterpriseSNEval` |
| `iot_ltsc` | `IoTEnterpriseS`, `IoTEnterpriseSK`, `IoTEnterpriseSEval` |
| `server` | `ServerStandard`, `ServerStandardCore`, `ServerStandardCor`, `ServerStandardEval`, `ServerDatacenter`, `ServerDatacenterCore`, `ServerDatacenterCor`, `ServerDatacenterEval` |

*Contradiction rules (fail closed to `UnknownServicing`):*

- `os_family` must be `OsFamily::Windows`.
- `build` parses the leading decimal integer (accepting `"19045"` or `"19045.6456"`, rejecting empty/non-numeric).
- `edition_group == Server` matches only `WindowsServer` rows and fails closed if `os_name` names `"Windows 10"` or `"Windows 11"`; client edition groups match only `Windows10` (`build < 22000`) or `Windows11` (`build >= 22000`) rows and fail closed if `os_name` contains `"Server"` (excluding `"ServerRdsh"` edition itself, which is Windows Enterprise multi-session).
- `display_version` (when `Some` and non-empty, trimmed ASCII case-insensitive):
  - on Windows 10 GA (`17763`–`19045`): must match the row's version (`1809`..`22H2`) OR Windows' legacy `ReleaseId` `"2009"` on builds `19042`–`19045`;
  - on Windows 10 LTSC (`17763` -> `"1809"` or `"2019"`; `19044` -> `"21H2"`, `"2021"`, or `"2009"`);
  - on Windows 11 GA (`22000`–`28000`): must match the row's exact version (`21H2`, `22H2`, `23H2`, `24H2`, `25H2`, `26H1`, `26H2`);
  - on Windows 11 LTSC (`26100`): must match `"24H2"` or `"2024"`;
  - on Windows Server LTSC (`17763` -> `"1809"` or `"2019"`; `20348` -> `"21H2"` or `"2022"`; `26100` -> `"24H2"` or `"2025"`).
  Any other `display_version` value fails closed to `UnknownServicing`.
- *Pacific Time DST rule:* US Pacific Time (`America/Los_Angeles`) switches from PST (`UTC-8`) to PDT (`UTC-7`) on the second Sunday of March at `02:00` local time (`10:00 UTC`), and from PDT (`UTC-7`) back to PST (`UTC-8`) on the first Sunday of November at `02:00` local time (`09:00 UTC`). The inclusive end of calendar day `YYYY-MM-DD` in PT is strictly before `00:00:00.000` PT of the following calendar day `next_day`: therefore a Saturday immediately before a DST transition Sunday still ends at `00:00:00` Sunday PT using Saturday's offset (`UTC-8` on spring-forward weekend, `UTC-7` on fall-back weekend), while the transition Sunday itself ends at `00:00:00` Monday PT using the post-transition offset.

## 5. Discrepancies between pages

- **Windows 11 Home and Pro Version 26H2 end date (`S-71` vs `S-35` / `S-77`):** `S-71` (`lifecycle/products/windows-11-home-and-pro`, `updated_at: 2026-09-29`) encodes Version 26H2's end date as `<local-time timezone="America/Los_Angeles" datetime="10/10/2028 6:59:59 AM">`, which converts to Monday `2028-10-09 23:59:59` PDT (`UTC-7`). Both newer December 2026 release-health pages (`S-35`, `updated_at: 2026-12-18`, and `S-77`, `updated_at: 2026-12-12`) explicitly list `2028-10-10` (Tuesday, October 2028 Patch Tuesday, matching every other Windows 11 GA end date). OwnRMM's table uses `2028-10-10` from `S-35`/`S-77` and records `S-71`'s raw timestamp here.
- **Windows 11 Enterprise and Education Version 26H2 raw timestamp (`S-72`):** `S-72` (`updated_at: 2026-10-06`) encodes Version 26H2's end date as `10/9/2029 8:00:00 AM` UTC (`2029-10-09 01:00:00` PDT) rather than `10/10/2029 6:59:59 AM` UTC; the Pacific calendar date (`2029-10-09`, Tuesday) agrees identically with `S-35` and `S-77`.
