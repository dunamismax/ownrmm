//! Cross-platform deterministic tests for `event-log.v1` aggregation, window boundaries, scan-cap fail-closed
//! semantics, retry/queue correlation, and `PR-149` old-server / new-agent compatibility (`PR-178` to `PR-181`,
//! `AL-2`, `AL-12`).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ownrmm_proto::alert::AlertSeverity;
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, ServerFrame, Welcome, close, decode_agent_frame};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};
use ownrmm_proto::event_log::{
    EVENT_LOG_FEATURE, EventLogMinLevel, EventLogReportAck, EventLogReportAckStatus, EventLogReportRejectReason,
    EventLogWatchSpec, default_event_log_watch_specs,
};
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::limits::{EffectiveLimits, Limits};

use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::event_log::{RawEventLogRecord, aggregate_event_log_matches};
use crate::os::AgentDriver;
use crate::sim::{ScriptedRecv, SimulatedDriver, SimulatedTransport};
use crate::transport::EnrollResult;

const NOW_MS: u64 = 1_760_000_900_000;
const WINDOW_MS: u64 = 900_000;

fn sample_spec() -> EventLogWatchSpec {
    EventLogWatchSpec {
        rule_key: "system_disk_errors".to_owned(),
        channel: "System".to_owned(),
        event_ids: vec![7, 55],
        providers: vec!["disk".to_owned(), "Ntfs".to_owned()],
        min_level: EventLogMinLevel::Error,
        match_window_ms: WINDOW_MS,
        quiet_recovery_ms: WINDOW_MS,
        min_matches: 1,
        severity: AlertSeverity::High,
    }
}

fn enrolled_agent(seed: u64, config: AgentLoopConfig) -> (AgentLoop, SimulatedDriver, SimulatedTransport) {
    let mut driver = SimulatedDriver::new(seed);
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    let token = EnrollmentToken::from_random(&[0x42; 32]);
    driver.enrollment_token = Some(token);
    let device_id = Id::parse("00000001-0000-4000-8000-000000000111").expect("device id");
    transport.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse { device_id, server_time_ms: NOW_MS })));
    let mut agent = AgentLoop::open(config, &driver).expect("open agent");
    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::Enrolled(_)));
    (agent, driver, transport)
}

fn make_welcome(server_time_ms: u64, features: Vec<String>) -> Welcome {
    Welcome {
        session_id: Id::parse("00000001-0000-4000-8000-000000000222").expect("session id"),
        server_time_ms,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features,
    }
}

fn encode_server(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode server frame")
}

#[test]
fn al_12_pr_178_aggregate_exact_window_boundaries_level_zero_providers_and_scan_cap() {
    let spec = sample_spec();

    let records = vec![
        // Exact lower boundary - 1 ms -> EXCLUDED.
        RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(NOW_MS - WINDOW_MS - 1),
            record_id: Some(1),
            provider: Some("disk".to_owned()),
        },
        // Exact lower boundary -> INCLUDED.
        RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(NOW_MS - WINDOW_MS),
            record_id: Some(2),
            provider: Some("  \0disk\r\n ".to_owned()),
        },
        // Exact upper boundary -> INCLUDED.
        RawEventLogRecord {
            event_id: 55,
            level: 1,
            time_created_ms: Some(NOW_MS),
            record_id: Some(3),
            provider: Some("NTFS".to_owned()),
        },
        // Exact upper boundary + 1 ms -> EXCLUDED.
        RawEventLogRecord {
            event_id: 7,
            level: 1,
            time_created_ms: Some(NOW_MS + 1),
            record_id: Some(4),
            provider: Some("disk".to_owned()),
        },
        // Level 0 (LogAlways) must NOT match Error rule (`PR-178`).
        RawEventLogRecord {
            event_id: 7,
            level: 0,
            time_created_ms: Some(NOW_MS - 1_000),
            record_id: Some(5),
            provider: Some("disk".to_owned()),
        },
        // Level 3 (Warning) must NOT match Error rule.
        RawEventLogRecord {
            event_id: 7,
            level: 3,
            time_created_ms: Some(NOW_MS - 1_000),
            record_id: Some(6),
            provider: Some("disk".to_owned()),
        },
        // Kerberos Event ID 7 (wrong provider) must NOT match storage rule (`PR-178`).
        RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(NOW_MS - 1_000),
            record_id: Some(7),
            provider: Some("Microsoft-Windows-Kerberos-Key-Distribution-Center".to_owned()),
        },
        // Wrong event ID from matching provider -> EXCLUDED.
        RawEventLogRecord {
            event_id: 99,
            level: 2,
            time_created_ms: Some(NOW_MS - 1_000),
            record_id: Some(8),
            provider: Some("disk".to_owned()),
        },
    ];

    let obs = aggregate_event_log_matches(&spec, &records, NOW_MS, 1_000, false);
    assert_eq!(obs.status, ObservationStatus::Ok);
    assert_eq!(obs.match_count, 2);
    assert!(!obs.truncated);
    assert_eq!(obs.matched_event_ids, vec![7, 55]);
    assert_eq!(obs.latest_event_ms, Some(NOW_MS));
    assert_eq!(obs.latest_record_id, Some(3));
    assert_eq!(obs.sample_providers, vec!["NTFS".to_owned(), "disk".to_owned()]);
    assert!(obs.validate().is_ok());

    // Reaching scan_cap with match_count == 0 degrades fail-closed to `ObservationStatus::Partial` (`PR-178`).
    let future_only: Vec<RawEventLogRecord> = (0..5)
        .map(|i| RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(NOW_MS + 10_000 + i),
            record_id: Some(100 + i),
            provider: Some("disk".to_owned()),
        })
        .collect();
    let partial_obs = aggregate_event_log_matches(&spec, &future_only, NOW_MS, 3, false);
    assert_eq!(partial_obs.status, ObservationStatus::Partial);
    assert_eq!(partial_obs.match_count, 0);
    assert!(!partial_obs.truncated);
    assert!(partial_obs.validate().is_ok());

    // Reaching scan_cap with match_count > 0 reports `status = Ok, truncated = true` (fail-closed alerting).
    let storm: Vec<RawEventLogRecord> = (0..5)
        .map(|i| RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(NOW_MS - i),
            record_id: Some(200 + i),
            provider: Some("disk".to_owned()),
        })
        .collect();
    let storm_obs = aggregate_event_log_matches(&spec, &storm, NOW_MS, 3, false);
    assert_eq!(storm_obs.status, ObservationStatus::Ok);
    assert_eq!(storm_obs.match_count, 3);
    assert!(storm_obs.truncated);
    assert!(storm_obs.validate().is_ok());
}

#[test]
fn pr_149_pr_178_pr_181_new_agent_against_old_server_sends_no_event_log_report_and_refuses_unsolicited_ack() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.event_log_rules = default_event_log_watch_specs();
    cfg.event_log_poll_interval_ms = 5_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(1, cfg);
    driver.set_event_log_records(
        "System",
        vec![RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(driver.wall_clock().unix_ms()),
            record_id: Some(10),
            provider: Some("disk".to_owned()),
        }],
    );

    // Old server omits `event-log.v1` from `welcome.features`, AND injects an unsolicited `event_log.report_ack`.
    let unsolicited_ack = encode_server(
        1,
        Some(1),
        ServerFrame::EventLogReportAck(EventLogReportAck {
            report_id: Id::parse("00000001-0000-4000-8000-000000000999").expect("id"),
            sequence: 1,
            status: EventLogReportAckStatus::Accepted,
            reason: None,
        }),
    );
    let transcript = transport.push_session(
        make_welcome(NOW_MS, vec!["job.start-grant".to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 1_000 },
            ScriptedRecv::Text(unsolicited_ack),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let sent: Vec<Framed<AgentFrame>> = transcript
        .sent_frames()
        .into_iter()
        .map(|b| decode_agent_frame(&b, &EffectiveLimits::BUILT_IN).expect("valid sent frame"))
        .collect();
    assert!(
        sent.iter()
            .any(|f| matches!(&f.frame, AgentFrame::Hello(h) if h.features.iter().any(|x| x == EVENT_LOG_FEATURE))),
        "new agent announces event-log.v1 in hello"
    );
    assert!(
        !sent.iter().any(|f| matches!(f.frame, AgentFrame::EventLogReport(_))),
        "new agent must NOT send event_log.report to an old server"
    );
    assert_eq!(driver.event_log_poll_count(), 0, "must not poll OS event log when feature is unnegotiated");
    assert!(
        sent.iter()
            .any(|f| matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::NOT_ALLOWED && f.re == Some(1))),
        "unsolicited event_log.report_ack must be answered error(not_allowed)"
    );
}

#[test]
fn pr_178_pr_179_agent_polls_retries_with_stable_report_id_pauses_on_archived_and_resets_on_identity_reset() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.event_log_rules = vec![sample_spec()];
    cfg.event_log_poll_interval_ms = 300_000;
    cfg.event_log_ack_timeout_ms = 10_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(2, cfg);

    let wall_now = driver.wall_clock().unix_ms();
    driver.set_event_log_records(
        "System",
        vec![RawEventLogRecord {
            event_id: 7,
            level: 2,
            time_created_ms: Some(wall_now),
            record_id: Some(77),
            provider: Some("disk".to_owned()),
        }],
    );

    // Session 1: agent polls immediately, sends report #1, ack times out after 10 s -> retransmits SAME report_id
    // and sequence with a new WebSocket `seq`, then disconnects before ack arrives.
    let t1 = transport.push_session(
        make_welcome(NOW_MS, vec![EVENT_LOG_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 10_500 },
            ScriptedRecv::Tick { advance_ms: 500 },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "drop".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let s1_reports: Vec<Framed<AgentFrame>> = t1
        .sent_frames()
        .into_iter()
        .filter_map(|b| decode_agent_frame(&b, &EffectiveLimits::BUILT_IN).ok())
        .filter(|f| matches!(f.frame, AgentFrame::EventLogReport(_)))
        .collect();
    assert_eq!(s1_reports.len(), 2, "initial send + 10 s ack-timeout retransmit");
    let (r1_id, r1_seq, r1_frame_seq_2) = match (&s1_reports[0].frame, &s1_reports[1].frame) {
        (AgentFrame::EventLogReport(a), AgentFrame::EventLogReport(b)) => {
            assert_eq!(a.report_id, b.report_id, "retry keeps stable report_id");
            assert_eq!(a.sequence, b.sequence, "retry keeps stable sequence");
            assert_eq!(a.time_source, InventoryTimeSource::ServerEstimate);
            assert_eq!(a.observations[0].match_count, 1);
            assert_ne!(s1_reports[0].seq, s1_reports[1].seq, "retransmit uses fresh WebSocket seq");
            (a.report_id.clone(), a.sequence, s1_reports[1].seq)
        }
        _ => panic!("expected EventLogReport"),
    };
    let _ = r1_frame_seq_2;
    assert_eq!(agent.event_log_engine().pending_len(), 1);

    // Session 2: server rejects with `archived_tenant` -> agent retains checkpoint and pauses for remainder of session.
    let archived_ack = encode_server(
        1,
        Some(2),
        ServerFrame::EventLogReportAck(EventLogReportAck {
            report_id: r1_id.clone(),
            sequence: r1_seq,
            status: EventLogReportAckStatus::Rejected,
            reason: Some(EventLogReportRejectReason::ArchivedTenant),
        }),
    );
    let t2 = transport.push_session(
        make_welcome(NOW_MS + 15_000, vec![EVENT_LOG_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(archived_ack),
            ScriptedRecv::Tick { advance_ms: 15_000 },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    let s2_reports: Vec<Framed<AgentFrame>> = t2
        .sent_frames()
        .into_iter()
        .filter_map(|b| decode_agent_frame(&b, &EffectiveLimits::BUILT_IN).ok())
        .filter(|f| matches!(f.frame, AgentFrame::EventLogReport(_)))
        .collect();
    assert_eq!(s2_reports.len(), 1, "must pause for remainder of session after archived_tenant");
    assert_eq!(agent.event_log_engine().pending_len(), 1, "archived_tenant retains checkpoint");

    // Session 3: reconnect resets pause, server replies `duplicate` -> queue drains cleanly.
    let dup_ack = encode_server(
        1,
        Some(2),
        ServerFrame::EventLogReportAck(EventLogReportAck {
            report_id: r1_id,
            sequence: r1_seq,
            status: EventLogReportAckStatus::Duplicate,
            reason: None,
        }),
    );
    let _t3 = transport.push_session(
        make_welcome(NOW_MS + 35_000, vec![EVENT_LOG_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(dup_ack),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(agent.event_log_engine().pending_len(), 0, "duplicate ack drains pending report");

    // Local identity reset clears any pending checkpoints and resets state (`PR-133`, `PR-179`).
    agent.local_reset_identity(&mut driver).expect("reset identity");
    assert_eq!(agent.event_log_engine().pending_len(), 0);
}

/// `RT-51`: the log's service can take its time, and the connection goes on meanwhile.
#[test]
fn rt_51_the_event_log_is_read_apart_from_the_loop() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.event_log_rules = vec![sample_spec()];
    cfg.event_log_poll_interval_ms = 300_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(3, cfg);
    let (says, hears) = std::sync::mpsc::channel::<()>();
    let (hears, reads) = (Arc::new(Mutex::new(hears)), Arc::new(AtomicU32::new(0)));
    let (here, began) = (Arc::clone(&hears), Arc::clone(&reads));
    driver.event_log_reader = Some(Arc::new(move || {
        let (hears, began) = (Arc::clone(&here), Arc::clone(&began));
        Box::new(move |rules, now, cap| {
            began.fetch_add(1, Ordering::SeqCst);
            hears.lock().expect("the test").recv().expect("the test says go on");
            rules.iter().map(|rule| aggregate_event_log_matches(rule, &[], now, cap, false)).collect()
        })
    }));
    let mut connect = |agent: &mut AgentLoop, driver: &mut SimulatedDriver, ticks: usize| {
        let mut script: Vec<ScriptedRecv> = (0..ticks).map(|_| ScriptedRecv::Tick { advance_ms: 60_000 }).collect();
        script.push(ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() });
        let session = transport.push_session(make_welcome(NOW_MS, vec![EVENT_LOG_FEATURE.to_owned()]), script);
        let _ = agent.step(driver, &mut transport);
        let decoded = session.sent_frames().into_iter();
        decoded.filter_map(|bytes| decode_agent_frame(&bytes, &EffectiveLimits::BUILT_IN).ok()).collect::<Vec<_>>()
    };
    let begin = Instant::now();
    // A server that says nothing is left after two silent intervals, so this takes six connections.
    let sent: Vec<_> = (0..6).flat_map(|_| connect(&mut agent, &mut driver, 2)).collect();
    assert!(begin.elapsed() < Duration::from_secs(10), "{:?}", begin.elapsed());
    let heartbeats = sent.iter().filter(|frame| matches!(frame.frame, AgentFrame::Heartbeat(_))).count();
    assert!(heartbeats >= 6, "{heartbeats}");
    assert!(!sent.iter().any(|frame| matches!(frame.frame, AgentFrame::EventLogReport(_))));
    // Twelve minutes are two more times to read, and one thread still waits. Another one is never started beside it.
    let end = Instant::now() + Duration::from_secs(20);
    while reads.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < end, "the thread never began");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    let wake = agent.event_log_engine().next_wake_mono_ms(1_000, true, true, 300_000, 30_000);
    assert_eq!(wake, Some(1_250), "the loop looks for the answer, and does not spin");
    says.send(()).expect("the thread listens");
    drop(says);
    // The thread gives its answer, and the next connection carries it.
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let sent = connect(&mut agent, &mut driver, 1);
        let mut reports = sent.iter().filter_map(|frame| match &frame.frame {
            AgentFrame::EventLogReport(report) => Some(report),
            _ => None,
        });
        if let Some(report) = reports.next() {
            assert_eq!((report.sequence, report.observations.len()), (1, 1));
            break;
        }
        assert!(Instant::now() < end, "the answer never came in");
    }
    assert_eq!(driver.event_log_poll_count(), 0, "never on the loop");
}

/// `RT-51`, `PR-133`: what a thread read for the old identity is not reported for the new one.
#[test]
fn rt_51_a_new_identity_does_not_get_what_was_read_for_the_old_one() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.event_log_rules = vec![sample_spec()];
    let (mut agent, mut driver, mut transport) = enrolled_agent(4, cfg);
    driver.event_log_reader = Some(Arc::new(|| {
        Box::new(|rules, now, cap| {
            rules.iter().map(|rule| aggregate_event_log_matches(rule, &[], now, cap, false)).collect()
        })
    }));
    let closed = ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() };
    transport.push_session(make_welcome(NOW_MS, vec![EVENT_LOG_FEATURE.to_owned()]), vec![closed]);
    let _ = agent.step(&mut driver, &mut transport);
    let is_reading = |agent: &AgentLoop| {
        agent.event_log_engine().next_wake_mono_ms(1_000, true, true, u64::MAX / 2, 30_000) == Some(1_250)
    };
    assert!(is_reading(&agent), "the connection was over before the answer was looked for");
    agent.local_reset_identity(&mut driver).expect("reset");
    assert!(!is_reading(&agent));
}
