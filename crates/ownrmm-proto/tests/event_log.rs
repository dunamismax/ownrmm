//! Wire contract and compatibility tests for `event-log.v1` (`docs/spec/protocol.md`, `PR-178` to `PR-181`;
//! `docs/spec/alerting.md`, `AL-2`, `AL-12`).

#![expect(clippy::expect_used, reason = "tests assert on fixture encoding and decoding")]

use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::event_log::{
    DEFAULT_EVENT_LOG_WATCH_SPECS, EVENT_LOG_FEATURE, EventLogMinLevel, EventLogReport, EventLogReportAck,
    EventLogReportAckStatus, EventLogReportRejectReason, EventLogRuleObservation, MAX_EVENT_LOG_CHANNEL_BYTES,
    MAX_EVENT_LOG_MATCHED_IDS, MAX_EVENT_LOG_OBSERVATIONS, MAX_EVENT_LOG_PROVIDER_BYTES,
    MAX_EVENT_LOG_SAMPLE_PROVIDERS, MAX_EVENT_LOG_WINDOW_MS, event_log_negotiated, is_valid_event_log_rule_key,
    sanitize_provider_name,
};
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;

fn sample_id(n: u32) -> Id {
    Id::parse(&format!("00000001-0000-4000-8000-{n:012}")).expect("sample id")
}

fn sample_obs_failing() -> EventLogRuleObservation {
    EventLogRuleObservation {
        rule_key: "system_disk_errors".to_owned(),
        channel: "System".to_owned(),
        status: ObservationStatus::Ok,
        window_ms: 900_000,
        match_count: 2,
        truncated: false,
        matched_event_ids: vec![7, 55],
        latest_event_ms: Some(1_760_000_000_000),
        latest_record_id: Some(4_201),
        sample_providers: vec!["Ntfs".to_owned(), "disk".to_owned()],
    }
}

fn sample_obs_healthy() -> EventLogRuleObservation {
    EventLogRuleObservation {
        rule_key: "system_bugcheck".to_owned(),
        channel: "System".to_owned(),
        status: ObservationStatus::Ok,
        window_ms: 900_000,
        match_count: 0,
        truncated: false,
        matched_event_ids: Vec::new(),
        latest_event_ms: None,
        latest_record_id: None,
        sample_providers: Vec::new(),
    }
}

fn sample_report() -> EventLogReport {
    EventLogReport {
        report_id: sample_id(1),
        sequence: 1,
        collected_at_ms: 1_760_000_005_000,
        time_source: InventoryTimeSource::ServerEstimate,
        observations: vec![sample_obs_failing(), sample_obs_healthy()],
    }
}

#[test]
fn pr_178_pr_179_pr_181_round_trip_feature_and_seeds() {
    let limits = EffectiveLimits::BUILT_IN;

    let report_frame = Framed { seq: 5, re: None, frame: AgentFrame::EventLogReport(Box::new(sample_report())) };
    assert_eq!(report_frame.frame.type_name(), "event_log.report");
    assert_eq!(report_frame.frame.feature(), Some(EVENT_LOG_FEATURE));

    let bytes = report_frame.encode(&limits).expect("encode event_log.report");
    let decoded = decode_agent_frame(&bytes, &limits).expect("decode event_log.report");
    assert_eq!(decoded, report_frame);

    // Zero raw event message key anywhere on the wire (`AL-2`).
    let text = std::str::from_utf8(&bytes).expect("utf8");
    assert!(!text.contains("message"), "event_log.report must never carry raw message fields");

    // Round-trip all ack statuses.
    for (status, reason) in [
        (EventLogReportAckStatus::Accepted, None),
        (EventLogReportAckStatus::Duplicate, None),
        (EventLogReportAckStatus::Rejected, Some(EventLogReportRejectReason::ArchivedTenant)),
        (EventLogReportAckStatus::Rejected, Some(EventLogReportRejectReason::InvalidReport)),
    ] {
        let ack = EventLogReportAck { report_id: sample_id(2), sequence: 9, status, reason };
        let framed = Framed { seq: 10, re: Some(5), frame: ServerFrame::EventLogReportAck(ack) };
        assert_eq!(framed.frame.type_name(), "event_log.report_ack");
        assert_eq!(framed.frame.feature(), Some(EVENT_LOG_FEATURE));
        let encoded = framed.encode(&limits).expect("encode ack");
        let parsed = decode_server_frame(&encoded, &limits).expect("decode ack");
        assert_eq!(parsed, framed);
    }

    // Reply without `re` must fail (`PR-179`).
    let no_re = br#"{"t":"event_log.report_ack","seq":2,"report_id":"00000001-0000-4000-8000-000000000002","sequence":1,"status":"accepted"}"#;
    assert_eq!(decode_server_frame(no_re, &limits), Err(FrameError::Invalid { seq: 2 }));

    // Feature negotiation matrix (`PR-122`, `PR-149`, `PR-181`).
    let with = vec![EVENT_LOG_FEATURE.to_owned()];
    let without = vec!["inventory.v1".to_owned()];
    assert!(event_log_negotiated(&with, &with));
    assert!(!event_log_negotiated(&without, &with));
    assert!(!event_log_negotiated(&with, &without));
    assert!(!event_log_negotiated(&without, &without));

    // Fuzz seeds decode and round-trip cleanly.
    let report_seed = include_bytes!("../fuzz/seeds/event-log-report-frame.json");
    let ack_seed = include_bytes!("../fuzz/seeds/event-log-report-ack-frame.json");
    let dec_r = decode_agent_frame(report_seed, &limits).expect("seed report");
    let re_r = dec_r.encode(&limits).expect("reencode seed report");
    assert_eq!(decode_agent_frame(&re_r, &limits), Ok(dec_r));
    let dec_a = decode_server_frame(ack_seed, &limits).expect("seed ack");
    let re_a = dec_a.encode(&limits).expect("reencode seed ack");
    assert_eq!(decode_server_frame(&re_a, &limits), Ok(dec_a));
}

#[test]
fn pr_12_pr_178_pr_179_unknown_members_ignored_and_null_or_empty_arrays_rejected() {
    let limits = EffectiveLimits::BUILT_IN;

    // Unknown members at top-level and inside observation are ignored (`PR-12`, `PR-121`).
    let with_extra = br#"{"t":"event_log.report","seq":1,"future_top":42,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1760000000000,"time_source":"server_estimate","observations":[{"rule_key":"system_disk_errors","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"future_obs":"ignored"}]}"#;
    let decoded = decode_agent_frame(with_extra, &limits).expect("unknown members ignored");
    assert!(matches!(decoded.frame, AgentFrame::EventLogReport(_)));

    let ack_extra = br#"{"t":"event_log.report_ack","seq":2,"re":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"status":"accepted","future_flag":true}"#;
    let decoded_ack = decode_server_frame(ack_extra, &limits).expect("ack unknown members ignored");
    assert!(matches!(decoded_ack.frame, ServerFrame::EventLogReportAck(_)));

    // Explicit `null` or empty array on omitted-when-empty fields is refused (`PR-178`, `PR-179`).
    let bad_reports: &[&[u8]] = &[
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"matched_event_ids":[]}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"matched_event_ids":null}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"sample_providers":[]}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"latest_event_ms":null}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"latest_record_id":null}]}"#,
        // match_count == 0 forbids latest_event_ms / latest_record_id / truncated: true
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":true}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"latest_event_ms":1000}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false,"latest_record_id":1}]}"#,
        // non-counting status forbids match_count > 0
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"unavailable","window_ms":900000,"match_count":1,"truncated":false}]}"#,
        // untrimmed channel or provider
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":" System","status":"ok","window_ms":900000,"match_count":0,"truncated":false}]}"#,
        // unsorted matched_event_ids / sample_providers
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":2,"truncated":false,"matched_event_ids":[55,7]}]}"#,
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":2,"truncated":false,"sample_providers":["disk","Ntfs"]}]}"#,
        // duplicate rule_key
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false},{"rule_key":"r1","channel":"System","status":"ok","window_ms":900000,"match_count":0,"truncated":false}]}"#,
        // empty observations
        br#"{"t":"event_log.report","seq":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","observations":[]}"#,
    ];
    for raw in bad_reports {
        assert_eq!(
            decode_agent_frame(raw, &limits),
            Err(FrameError::Invalid { seq: 1 }),
            "must reject {}",
            String::from_utf8_lossy(raw)
        );
    }

    let bad_acks: &[&[u8]] = &[
        br#"{"t":"event_log.report_ack","seq":2,"re":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"status":"accepted","reason":null}"#,
        br#"{"t":"event_log.report_ack","seq":2,"re":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"status":"accepted","reason":"archived_tenant"}"#,
        br#"{"t":"event_log.report_ack","seq":2,"re":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":1,"status":"rejected"}"#,
        br#"{"t":"event_log.report_ack","seq":2,"re":1,"report_id":"00000001-0000-4000-8000-000000000001","sequence":0,"status":"accepted"}"#,
    ];
    for raw in bad_acks {
        assert_eq!(
            decode_server_frame(raw, &limits),
            Err(FrameError::Invalid { seq: 2 }),
            "must reject ack {}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn pr_178_bounds_levels_defaults_and_provider_sanitization() {
    // Exact Windows Event Log level semantics including Level=0 (`LogAlways`).
    assert!(!EventLogMinLevel::Critical.matches_windows_level(0));
    assert!(EventLogMinLevel::Critical.matches_windows_level(1));
    assert!(!EventLogMinLevel::Critical.matches_windows_level(2));

    assert!(!EventLogMinLevel::Error.matches_windows_level(0));
    assert!(EventLogMinLevel::Error.matches_windows_level(1));
    assert!(EventLogMinLevel::Error.matches_windows_level(2));
    assert!(!EventLogMinLevel::Error.matches_windows_level(3));

    assert!(!EventLogMinLevel::Warning.matches_windows_level(0));
    assert!(EventLogMinLevel::Warning.matches_windows_level(3));
    assert!(!EventLogMinLevel::Warning.matches_windows_level(4));

    assert!(EventLogMinLevel::Information.matches_windows_level(0));
    assert!(EventLogMinLevel::Information.matches_windows_level(4));
    assert!(!EventLogMinLevel::Information.matches_windows_level(5));

    assert!(EventLogMinLevel::Verbose.matches_windows_level(0));
    assert!(EventLogMinLevel::Verbose.matches_windows_level(5));
    assert!(!EventLogMinLevel::Verbose.matches_windows_level(6));

    // XPath predicates never use `<=` for Critical/Error/Warning so Level=0 cannot false-match.
    assert!(!EventLogMinLevel::Critical.xpath_predicate().contains("<="));
    assert!(!EventLogMinLevel::Error.xpath_predicate().contains("<="));
    assert!(!EventLogMinLevel::Warning.xpath_predicate().contains("<="));

    // Built-in default rules all validate cleanly and carry storage/system provider allowlists.
    assert_eq!(DEFAULT_EVENT_LOG_WATCH_SPECS.len(), 3);
    for spec in DEFAULT_EVENT_LOG_WATCH_SPECS {
        assert!(is_valid_event_log_rule_key(spec.rule_key));
        assert!(!spec.providers.is_empty(), "built-in rule {} should restrict providers", spec.rule_key);
        assert!(spec.match_window_ms <= MAX_EVENT_LOG_WINDOW_MS);
    }

    // Provider sanitization strips control chars, trims, and truncates safely on UTF-8 char boundaries.
    assert_eq!(sanitize_provider_name("  \0Ntfs\r\n "), Some("Ntfs".to_owned()));
    assert_eq!(sanitize_provider_name(" \t\0\x1b "), None);
    let long_utf8 = "é".repeat(100); // 200 bytes
    let sanitized = sanitize_provider_name(&long_utf8).expect("truncated utf8");
    assert!(sanitized.len() <= MAX_EVENT_LOG_PROVIDER_BYTES);
    assert_eq!(sanitized.len(), 128);

    // Exact count limits.
    let mut r = sample_report();
    r.observations = (0..MAX_EVENT_LOG_OBSERVATIONS)
        .map(|i| EventLogRuleObservation {
            rule_key: format!("rule_{i}"),
            channel: "A".repeat(MAX_EVENT_LOG_CHANNEL_BYTES),
            status: ObservationStatus::Ok,
            window_ms: MAX_EVENT_LOG_WINDOW_MS,
            match_count: 1,
            truncated: false,
            matched_event_ids: (1..=u32::try_from(MAX_EVENT_LOG_MATCHED_IDS).expect("u32")).collect(),
            latest_event_ms: Some(u64::try_from(MAX_INT).expect("max_int")),
            latest_record_id: Some(u64::try_from(MAX_INT).expect("max_int")),
            sample_providers: (0..MAX_EVENT_LOG_SAMPLE_PROVIDERS).map(|p| format!("prov_{p:02}")).collect(),
        })
        .collect();
    assert!(r.validate().is_ok());

    let mut over_obs = r.clone();
    over_obs.observations.push(sample_obs_healthy());
    assert!(over_obs.validate().is_err());

    let mut over_ids = sample_obs_failing();
    over_ids.matched_event_ids = (1..=u32::try_from(MAX_EVENT_LOG_MATCHED_IDS + 1).expect("u32")).collect();
    assert!(over_ids.validate().is_err());

    let mut over_providers = sample_obs_failing();
    over_providers.sample_providers = (0..=MAX_EVENT_LOG_SAMPLE_PROVIDERS).map(|p| format!("prov_{p:02}")).collect();
    assert!(over_providers.validate().is_err());
}
