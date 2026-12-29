//! Pure unit tests for Microsoft Windows lifecycle servicing and ESU evaluation (`WU-101`, `WU-102`).

#![expect(clippy::expect_used, reason = "test fixtures use valid static UUIDs")]

use std::collections::BTreeSet;

use ownrmm_policy::{
    CalendarDate, EditionGroup, LIFECYCLE_TABLE_VERSION, LIFECYCLE_VERIFIED_DATE, OutOfServicingReason, ServicingInput,
    ServicingStatus, UnknownServicingReason, WINDOWS_10_ESU_YEARS, WINDOWS_LIFECYCLE_ROWS, WindowsProduct,
    active_windows_10_esu_year, end_of_day_pacific_exclusive_ms, evaluate_servicing, is_pacific_midnight_dst,
    parse_build_number, start_of_day_pacific_ms,
};
use ownrmm_proto::encoding::{Id, OsFamily};
use ownrmm_proto::inventory::{EsuReadiness, EsuStatus};

const HOUR_MS: u64 = 3_600_000;

fn utc_ms(year: i32, month: u8, day: u8, hour: u64, min: u64, sec: u64, ms: u64) -> u64 {
    let days = CalendarDate::new(year, month, day).days_since_epoch();
    (days as u64) * 86_400_000 + hour * HOUR_MS + min * 60_000 + sec * 1_000 + ms
}

fn esu(applicable: bool, status: EsuStatus, year: Option<u8>, id: Option<&str>) -> EsuReadiness {
    EsuReadiness {
        applicable,
        status,
        licensed_year: year,
        activation_id: id.map(|s| Id::parse(s).expect("valid UUID")),
        detail: None,
    }
}

#[test]
fn wu_101_lifecycle_table_is_versioned_dated_unique_and_valid() {
    assert!(!LIFECYCLE_TABLE_VERSION.is_empty());
    assert_eq!(LIFECYCLE_VERIFIED_DATE, "2026-12-29");
    let mut keys = BTreeSet::new();
    for row in WINDOWS_LIFECYCLE_ROWS {
        assert!(row.servicing_end.is_valid(), "invalid end date on {:?}", row);
        assert!(row.source_url.starts_with("https://learn.microsoft.com/en-us/"));
        assert_eq!(row.read_date, LIFECYCLE_VERIFIED_DATE);
        assert!(keys.insert((row.product, row.edition_group, row.build)), "duplicate lifecycle key for {:?}", row);
    }
    assert_eq!(WINDOWS_10_ESU_YEARS.len(), 3);
    for (idx, row) in WINDOWS_10_ESU_YEARS.iter().enumerate() {
        assert_eq!(row.year, u8::try_from(idx + 1).expect("year"));
        assert!(row.start.is_valid());
        assert!(row.end.is_valid());
        assert!(row.start < row.end);
        assert!(Id::parse(row.activation_id).is_ok());
        assert!(row.source_url.starts_with("https://learn.microsoft.com/en-us/"));
        assert_eq!(row.read_date, LIFECYCLE_VERIFIED_DATE);
    }
    // Contiguous ESU coverage with zero gap after Windows 10 22H2 end (2025-10-14 PT).
    assert_eq!(
        end_of_day_pacific_exclusive_ms(CalendarDate::new(2025, 10, 14)),
        start_of_day_pacific_ms(WINDOWS_10_ESU_YEARS[0].start)
    );
    assert_eq!(
        end_of_day_pacific_exclusive_ms(WINDOWS_10_ESU_YEARS[0].end),
        start_of_day_pacific_ms(WINDOWS_10_ESU_YEARS[1].start)
    );
    assert_eq!(
        end_of_day_pacific_exclusive_ms(WINDOWS_10_ESU_YEARS[1].end),
        start_of_day_pacific_ms(WINDOWS_10_ESU_YEARS[2].start)
    );
}

#[test]
fn wu_101_pacific_time_dst_boundaries_spring_forward_and_fall_back() {
    // 2026: 2nd Sunday of March is 2026-03-08; 1st Sunday of November is 2026-11-01.
    // Saturday 2026-03-07 ends at 00:00:00 Sunday 2026-03-08 PST (UTC-8 -> 08:00:00Z).
    assert!(!is_pacific_midnight_dst(CalendarDate::new(2026, 3, 7)));
    assert!(!is_pacific_midnight_dst(CalendarDate::new(2026, 3, 8)));
    assert!(is_pacific_midnight_dst(CalendarDate::new(2026, 3, 9)));
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2026, 3, 7)), utc_ms(2026, 3, 8, 8, 0, 0, 0));
    // Transition Sunday 2026-03-08 ends at 00:00:00 Monday 2026-03-09 PDT (UTC-7 -> 07:00:00Z).
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2026, 3, 8)), utc_ms(2026, 3, 9, 7, 0, 0, 0));

    // Fall back: Saturday 2026-10-31 ends at 00:00:00 Sunday 2026-11-01 PDT (UTC-7 -> 07:00:00Z).
    assert!(is_pacific_midnight_dst(CalendarDate::new(2026, 10, 31)));
    assert!(is_pacific_midnight_dst(CalendarDate::new(2026, 11, 1)));
    assert!(!is_pacific_midnight_dst(CalendarDate::new(2026, 11, 2)));
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2026, 10, 31)), utc_ms(2026, 11, 1, 7, 0, 0, 0));
    // Transition Sunday 2026-11-01 ends at 00:00:00 Monday 2026-11-02 PST (UTC-8 -> 08:00:00Z).
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2026, 11, 1)), utc_ms(2026, 11, 2, 8, 0, 0, 0));

    // Key lifecycle dates:
    // 2025-10-14 (PDT -> ends 2025-10-15T07:00:00Z)
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2025, 10, 14)), utc_ms(2025, 10, 15, 7, 0, 0, 0));
    // 2026-11-10 (PST -> ends 2026-11-11T08:00:00Z)
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2026, 11, 10)), utc_ms(2026, 11, 11, 8, 0, 0, 0));
    // 2027-01-12 (PST -> ends 2027-01-13T08:00:00Z)
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2027, 1, 12)), utc_ms(2027, 1, 13, 8, 0, 0, 0));
    // Leap day 2028-02-29 -> next day 2028-03-01 (PST -> 08:00:00Z)
    assert_eq!(end_of_day_pacific_exclusive_ms(CalendarDate::new(2028, 2, 29)), utc_ms(2028, 3, 1, 8, 0, 0, 0));
}

#[test]
fn wu_101_shared_builds_distinguish_exact_editions() {
    let dec_2026 = utc_ms(2026, 12, 29, 12, 0, 0, 0);

    // Build 17763: Win10 1809 Pro (ended 2020) vs Win10 LTSC 2019 (ends 2029) vs Server 2019 (ends 2029).
    let w10_1809_pro = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 10 Pro",
            build: "17763.9625",
            display_version: Some("1809"),
            edition: "Professional",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(w10_1809_pro.status, ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded));

    let w10_ltsc_2019 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 10 Enterprise LTSC 2019",
            build: "17763",
            display_version: Some("1809"),
            edition: "EnterpriseS",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(w10_ltsc_2019.status, ServicingStatus::Serviced);
    assert_eq!(w10_ltsc_2019.matched_row.expect("row").edition_group, EditionGroup::Ltsc);

    let ws_2019 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows Server 2019 Standard",
            build: "17763",
            display_version: Some("1809"),
            edition: "ServerStandard",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(ws_2019.status, ServicingStatus::Serviced);
    assert_eq!(ws_2019.matched_row.expect("row").product, WindowsProduct::WindowsServer);

    // Build 19044: LTSC 2021 ends 2027-01-12 PT, IoT LTSC 2021 ends 2032-01-13 PT.
    let after_ltsc21 = utc_ms(2027, 1, 13, 8, 0, 0, 0);
    let ltsc_2021 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 10 Enterprise LTSC 2021",
            build: "19044",
            display_version: Some("21H2"),
            edition: "EnterpriseS",
            esu: None,
        },
        after_ltsc21,
    );
    assert_eq!(ltsc_2021.status, ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded));

    let iot_ltsc_2021 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 10 IoT Enterprise LTSC 2021",
            build: "19044",
            display_version: Some("21H2"),
            edition: "IoTEnterpriseS",
            esu: None,
        },
        after_ltsc21,
    );
    assert_eq!(iot_ltsc_2021.status, ServicingStatus::Serviced);

    // Build 26100: Win11 24H2 Pro (ended 2026-10-13) vs Win11 24H2 Enterprise (ends 2027-10-12)
    // vs Win11 LTSC 2024 (2029-10-09) vs Win11 IoT LTSC 2024 (2034-10-10) vs Server 2025 (2034-11-14).
    let w11_24h2_pro = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 11 Pro",
            build: "26100",
            display_version: Some("24H2"),
            edition: "Professional",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(w11_24h2_pro.status, ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded));

    let w11_24h2_ent = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 11 Enterprise",
            build: "26100",
            display_version: Some("24H2"),
            edition: "Enterprise",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(w11_24h2_ent.status, ServicingStatus::Serviced);

    let ws_2025 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows Server 2025 Datacenter",
            build: "26100",
            display_version: Some("24H2"),
            edition: "ServerDatacenter",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(ws_2025.status, ServicingStatus::Serviced);
    assert_eq!(ws_2025.matched_row.expect("row").version, "2025");

    // Windows Server 2022 reports registry DisplayVersion "21H2" on build 20348.
    let ws_2022 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows Server 2022 Standard",
            build: "20348",
            display_version: Some("21H2"),
            edition: "ServerStandard",
            esu: None,
        },
        dec_2026,
    );
    assert_eq!(ws_2022.status, ServicingStatus::Serviced);
    assert_eq!(ws_2022.matched_row.expect("row").version, "2022");
}

#[test]
fn wu_101_windows_11_26h1_build_28000_and_26h2_build_26300_exact_match() {
    // 26H1 Home/Pro ends 2028-03-14 PT (2028-03-15T07:00:00Z PDT); 26H2 Home/Pro ends 2028-10-10 PT.
    let after_26h1_hp = utc_ms(2028, 3, 15, 7, 0, 0, 0);
    let r_26h1 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 11 Pro",
            build: "28000",
            display_version: Some("26H1"),
            edition: "Professional",
            esu: None,
        },
        after_26h1_hp,
    );
    assert_eq!(r_26h1.status, ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded));

    let r_26h2 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 11 Pro",
            build: "26300",
            display_version: Some("26H2"),
            edition: "Professional",
            esu: None,
        },
        after_26h1_hp,
    );
    assert_eq!(r_26h2.status, ServicingStatus::Serviced);
}

#[test]
fn wu_101_unknown_and_contradictory_inputs_fail_closed() {
    let now = utc_ms(2026, 12, 29, 0, 0, 0, 0);

    // Non-Windows
    assert_eq!(
        evaluate_servicing(
            &ServicingInput {
                os_family: OsFamily::Linux,
                os_name: "Ubuntu",
                build: "26300",
                display_version: None,
                edition: "Professional",
                esu: None,
            },
            now
        )
        .status,
        ServicingStatus::UnknownServicing(UnknownServicingReason::NonWindows)
    );

    // Unknown edition (e.g. Azure Stack HCI / ServerTurbine / empty / fabricated)
    for bad_edition in ["", "ServerTurbine", "ServerAzureStackHCICor", "EnterpriseCustom", "Pro"] {
        assert_eq!(
            evaluate_servicing(
                &ServicingInput {
                    os_family: OsFamily::Windows,
                    os_name: "Microsoft Windows 11",
                    build: "26300",
                    display_version: Some("26H2"),
                    edition: bad_edition,
                    esu: None,
                },
                now
            )
            .status,
            ServicingStatus::UnknownServicing(UnknownServicingReason::UnknownEdition),
            "edition {bad_edition:?} must fail closed"
        );
    }

    // Unmatched future/unknown build
    assert_eq!(
        evaluate_servicing(
            &ServicingInput {
                os_family: OsFamily::Windows,
                os_name: "Microsoft Windows 11 Pro",
                build: "29999",
                display_version: Some("27H2"),
                edition: "Professional",
                esu: None,
            },
            now
        )
        .status,
        ServicingStatus::UnknownServicing(UnknownServicingReason::UnmatchedRelease)
    );

    // Contradictory display_version on build 19045
    assert_eq!(
        evaluate_servicing(
            &ServicingInput {
                os_family: OsFamily::Windows,
                os_name: "Microsoft Windows 10 Pro",
                build: "19045",
                display_version: Some("24H2"),
                edition: "Professional",
                esu: None,
            },
            now
        )
        .status,
        ServicingStatus::UnknownServicing(UnknownServicingReason::ContradictoryMetadata)
    );

    // Legacy ReleaseId "2009" on build 19045 is accepted (not contradictory).
    let legacy_2009 = evaluate_servicing(
        &ServicingInput {
            os_family: OsFamily::Windows,
            os_name: "Microsoft Windows 10 Pro",
            build: "19045",
            display_version: Some("2009"),
            edition: "Professional",
            esu: None,
        },
        utc_ms(2025, 10, 15, 6, 59, 59, 999),
    );
    assert_eq!(legacy_2009.status, ServicingStatus::Serviced);

    // Contradictory product name (Server name with client edition)
    assert_eq!(
        evaluate_servicing(
            &ServicingInput {
                os_family: OsFamily::Windows,
                os_name: "Microsoft Windows Server 2025",
                build: "26100",
                display_version: Some("24H2"),
                edition: "Professional",
                esu: None,
            },
            now
        )
        .status,
        ServicingStatus::UnknownServicing(UnknownServicingReason::ContradictoryMetadata)
    );

    assert_eq!(parse_build_number("19045.6456"), Some(19045));
    assert_eq!(parse_build_number(""), None);
    assert_eq!(parse_build_number("abc"), None);
    assert_eq!(parse_build_number("0"), None);
}

#[test]
fn wu_102_windows_10_esu_commercial_coverage_and_boundaries() {
    let y1_id = "f520e45e-7413-4a34-a497-d2765967d094";
    let y2_id = "1043add5-23b1-4afb-9a0f-64343c8f3f8d";
    let y3_id = "83d49986-add3-41d7-ba33-87c7bfb5c0fb";

    // Last millisecond of standard servicing: 2025-10-14 23:59:59.999 PDT = 2025-10-15T06:59:59.999Z.
    let before_eol = utc_ms(2025, 10, 15, 6, 59, 59, 999);
    let at_eol = utc_ms(2025, 10, 15, 7, 0, 0, 0);
    assert_eq!(active_windows_10_esu_year(before_eol), None);
    assert_eq!(active_windows_10_esu_year(at_eol).expect("y1").year, 1);

    // Standard servicing without ESU: Serviced at before_eol, OutOfServicing at at_eol.
    let base = ServicingInput {
        os_family: OsFamily::Windows,
        os_name: "Microsoft Windows 10 Pro",
        build: "19045",
        display_version: Some("22H2"),
        edition: "Professional",
        esu: None,
    };
    assert_eq!(evaluate_servicing(&base, before_eol).status, ServicingStatus::Serviced);
    assert!(matches!(
        evaluate_servicing(&base, at_eol).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered { current_esu_year: Some(1), .. })
    ));

    // Year 1 activated covers Y1 through 2026-10-13 23:59:59.999 PDT, then expires at Y2 start.
    let y1_esu = esu(true, EsuStatus::Activated, Some(1), Some(y1_id));
    let with_y1 = ServicingInput { esu: Some(&y1_esu), ..base };
    assert_eq!(evaluate_servicing(&with_y1, at_eol).status, ServicingStatus::EsuCovered { year: 1 });
    assert_eq!(
        evaluate_servicing(&with_y1, utc_ms(2026, 10, 14, 6, 59, 59, 999)).status,
        ServicingStatus::EsuCovered { year: 1 }
    );
    assert!(matches!(
        evaluate_servicing(&with_y1, utc_ms(2026, 10, 14, 7, 0, 0, 0)).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered {
            current_esu_year: Some(2),
            observed_year: Some(1),
            ..
        })
    ));

    // Year 2 activated covers 2026-12-29; missing activation_id or mismatched activation_id fails closed.
    let dec_2026 = utc_ms(2026, 12, 29, 0, 0, 0, 0);
    let y2_esu = esu(true, EsuStatus::Activated, Some(2), Some(y2_id));
    assert_eq!(
        evaluate_servicing(&ServicingInput { esu: Some(&y2_esu), ..base }, dec_2026).status,
        ServicingStatus::EsuCovered { year: 2 }
    );
    let y2_no_id = esu(true, EsuStatus::Activated, Some(2), None);
    assert!(matches!(
        evaluate_servicing(&ServicingInput { esu: Some(&y2_no_id), ..base }, dec_2026).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered { .. })
    ));
    let y2_wrong_id = esu(true, EsuStatus::Activated, Some(2), Some(y1_id));
    assert!(matches!(
        evaluate_servicing(&ServicingInput { esu: Some(&y2_wrong_id), ..base }, dec_2026).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered { .. })
    ));

    // Pre-activated Year 3 during Year 2 fails closed per WU-102.
    let y3_esu = esu(true, EsuStatus::Activated, Some(3), Some(y3_id));
    assert!(matches!(
        evaluate_servicing(&ServicingInput { esu: Some(&y3_esu), ..base }, dec_2026).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered {
            current_esu_year: Some(2),
            observed_year: Some(3),
            ..
        })
    ));
    // Year 3 covers Year 3 window through 2028-10-10 PDT, then OutOfServicing after Year 3 ends.
    assert_eq!(
        evaluate_servicing(&ServicingInput { esu: Some(&y3_esu), ..base }, utc_ms(2028, 10, 11, 6, 59, 59, 999)).status,
        ServicingStatus::EsuCovered { year: 3 }
    );
    assert!(matches!(
        evaluate_servicing(&ServicingInput { esu: Some(&y3_esu), ..base }, utc_ms(2028, 10, 11, 7, 0, 0, 0)).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered { current_esu_year: None, .. })
    ));

    // Windows 10 Home is NEVER covered by commercial ESU even if a forged payload claims activated (`S-76` ***).
    let home = ServicingInput { edition: "Core", os_name: "Microsoft Windows 10 Home", esu: Some(&y2_esu), ..base };
    assert_eq!(
        evaluate_servicing(&home, dec_2026).status,
        ServicingStatus::OutOfServicing(OutOfServicingReason::LifecycleEnded)
    );

    // Expired / absent / unknown ESU status are never coverage.
    for status in [EsuStatus::Expired, EsuStatus::Absent, EsuStatus::Unknown, EsuStatus::NotApplicable] {
        let bad = esu(true, status, Some(2), Some(y2_id));
        assert!(matches!(
            evaluate_servicing(&ServicingInput { esu: Some(&bad), ..base }, dec_2026).status,
            ServicingStatus::OutOfServicing(OutOfServicingReason::EsuNotCovered { .. })
        ));
    }
}
