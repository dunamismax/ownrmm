//! Cross-platform deterministic tests for `remote-access.v1` feature negotiation, `PR-149` old-server
//! compatibility, `PR-122` unnegotiated ack refusal, process normalization/bounding, change-aware vs
//! periodic freshness reporting, retry/dedup, and zero endpoint text in logs (`PR-187` to `PR-190`,
//! `AL-43`, `AL-44`).

use std::sync::{Arc, Mutex};

use ownrmm_proto::channel::{
    AgentFrame, ErrorFrame, Framed, HeartbeatAck, ServerFrame, Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource, ObservationStatus};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::remote_access::{
    MAX_RUNNING_PROCESS_EXECUTABLES, ObservedProcesses, ObservedRustDeskState, REMOTE_ACCESS_FEATURE,
    RemoteAccessReportAck, RemoteAccessReportAckStatus, RemoteAccessReportRejectReason, RustDeskConfigSource,
    RustDeskObservationStatus,
};

use crate::agent::{AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, LoopStep};
use crate::clock::{MonotonicClock, RandomSource};
use crate::remote_access::normalize_running_processes;
use crate::sim::{ScriptedRecv, SimulatedClock, SimulatedDriver, SimulatedTransport};
use crate::transport::{EnrollResult, TransportError};

const NOW_MS: u64 = 1_760_000_900_000;

fn enrolled_agent(seed: u64, config: AgentLoopConfig) -> (AgentLoop, SimulatedDriver, SimulatedTransport) {
    let mut driver = SimulatedDriver::new(seed);
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    let token = EnrollmentToken::from_random(&[0x53; 32]);
    driver.enrollment_token = Some(token);
    let device_id = Id::parse("00000001-0000-4000-8000-000000000311").expect("device id");
    transport.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse { device_id, server_time_ms: NOW_MS })));
    let mut agent = AgentLoop::open(config, &driver).expect("open agent");
    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::Enrolled(_)));
    (agent, driver, transport)
}

fn make_welcome(server_time_ms: u64, features: Vec<String>) -> Welcome {
    Welcome {
        session_id: Id::parse("00000001-0000-4000-8000-000000000322").expect("session id"),
        server_time_ms,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features,
    }
}

fn encode_server(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode server frame")
}

fn sample_configured_rustdesk() -> ObservedRustDeskState {
    ObservedRustDeskState {
        status: RustDeskObservationStatus::Configured,
        server_host: Some("relay.example.invalid".to_owned()),
        server_port: Some(21116),
        relay_host: Some("relay.example.invalid".to_owned()),
        public_key: Some("TestPublicKeyBase64Value0123456789+/=".to_owned()),
        config_source: Some(RustDeskConfigSource::LocalService),
        client_id: None,
        service_version: None,
        service_state: None,
        client_id_problem: None,
    }
}

#[test]
fn pr_188_normalize_running_processes_sanitizes_dedups_and_prioritizes_catalog_over_512_cap() {
    // Non-readable statuses always produce an empty executable list (`PR-188`).
    for status in [ObservationStatus::NotApplicable, ObservationStatus::AccessDenied, ObservationStatus::Unavailable] {
        let obs = normalize_running_processes(status, ["anydesk.exe", "explorer.exe"]);
        assert_eq!(obs.status, status);
        assert!(obs.executables.is_empty());
        assert!(obs.validate().is_ok());
    }

    // Paths, quotes, duplicates, mixed case, and invalid names are normalized/filtered cleanly.
    let cleaned = normalize_running_processes(
        ObservationStatus::Ok,
        [
            "\"C:\\Program Files\\AnyDesk\\AnyDesk.exe\"",
            "anydesk.exe",
            "  SVCHOST.EXE  ",
            "",
            ".",
            "..",
            "bad\x07name.exe",
            "C:\\dir\\",
            "has:colon.exe",
            "Explorer.EXE",
        ],
    );
    assert_eq!(cleaned.status, ObservationStatus::Ok);
    assert_eq!(cleaned.executables, vec!["anydesk.exe", "explorer.exe", "svchost.exe"]);
    assert!(cleaned.validate().is_ok());

    // Process-flood resilience: 600 decoy executables sorting before `zohoassist.exe` must degrade to
    // `Partial`, cap at 512, remain strictly ascending, and preserve catalog-monitored executables.
    let mut raw: Vec<String> = (0..600).map(|i| format!("0000_decoy_{i:04}.exe")).collect();
    raw.push("ZohoAssist.exe".to_owned());
    raw.push("TeamViewer.exe".to_owned());
    raw.push("RustDesk.exe".to_owned());
    let bounded = normalize_running_processes(ObservationStatus::Ok, raw);
    assert_eq!(bounded.status, ObservationStatus::Partial);
    assert_eq!(bounded.executables.len(), MAX_RUNNING_PROCESS_EXECUTABLES);
    assert!(bounded.validate().is_ok());
    assert!(bounded.executables.iter().any(|e| e == "zohoassist.exe"));
    assert!(bounded.executables.iter().any(|e| e == "teamviewer.exe"));
    assert!(bounded.executables.iter().any(|e| e == "rustdesk.exe"));
}

#[test]
fn pr_149_pr_122_pr_187_new_agent_against_old_server_sends_no_remote_access_report_and_refuses_unsolicited_ack() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    assert!(
        cfg.features.iter().any(|f| f == REMOTE_ACCESS_FEATURE),
        "default AgentLoopConfig features must advertise remote-access.v1"
    );
    cfg.remote_access_poll_interval_ms = 5_000;
    cfg.remote_access_change_check_interval_ms = 1_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(1, cfg);
    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["anydesk.exe".to_owned()],
    });
    driver.set_rustdesk_state(sample_configured_rustdesk());

    // Old server omits `remote-access.v1` from `welcome.features`, AND injects an unsolicited
    // `remote_access.report_ack`.
    let unsolicited_ack = encode_server(
        1,
        Some(1),
        ServerFrame::RemoteAccessReportAck(RemoteAccessReportAck {
            report_id: Id::parse("00000001-0000-4000-8000-000000000999").expect("id"),
            status: RemoteAccessReportAckStatus::Accepted,
            reason: None,
        }),
    );
    let transcript = transport.push_session(
        make_welcome(NOW_MS, vec!["job.start-grant".to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 6_000 },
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
            .any(|f| matches!(&f.frame, AgentFrame::Hello(h) if h.features.iter().any(|x| x == REMOTE_ACCESS_FEATURE))),
        "new agent announces remote-access.v1 in hello"
    );
    assert!(
        !sent.iter().any(|f| matches!(f.frame, AgentFrame::RemoteAccessReport(_))),
        "new agent must NOT send remote_access.report to an old server"
    );
    assert_eq!(driver.running_process_poll_count(), 0, "must not poll running processes when feature is unnegotiated");
    assert_eq!(driver.rustdesk_poll_count(), 0, "must not poll RustDesk config when feature is unnegotiated");
    assert!(
        sent.iter()
            .any(|f| matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::NOT_ALLOWED && f.re == Some(1))),
        "unsolicited remote_access.report_ack must be answered error(not_allowed)"
    );
}

#[test]
fn pr_188_pr_189_startup_retry_stable_report_id_archived_pause_duplicate_drain_and_identity_reset() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.remote_access_poll_interval_ms = 300_000;
    cfg.remote_access_change_check_interval_ms = 60_000;
    cfg.remote_access_ack_timeout_ms = 10_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(2, cfg);

    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["explorer.exe".to_owned(), "rustdesk.exe".to_owned()],
    });
    driver.set_rustdesk_state(sample_configured_rustdesk());

    // Session 1: agent collects immediately on startup, sends report #1, ack times out after 10 s ->
    // retransmits exact SAME `report_id` and `sequence` with a fresh WebSocket `seq`, then drops.
    let t1 = transport.push_session(
        make_welcome(NOW_MS, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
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
        .filter(|f| matches!(f.frame, AgentFrame::RemoteAccessReport(_)))
        .collect();
    assert_eq!(s1_reports.len(), 2, "initial startup report + 10 s ack-timeout retransmit");
    let r1_id = match (&s1_reports[0].frame, &s1_reports[1].frame) {
        (AgentFrame::RemoteAccessReport(a), AgentFrame::RemoteAccessReport(b)) => {
            assert_eq!(a.report_id, b.report_id, "retry preserves stable report_id");
            assert_eq!(a.sequence, 1);
            assert_eq!(a.sequence, b.sequence, "retry preserves stable sequence");
            assert_eq!(a.time_source, InventoryTimeSource::ServerEstimate);
            assert_eq!(a.processes.executables, vec!["explorer.exe", "rustdesk.exe"]);
            assert_eq!(a.rustdesk.status, RustDeskObservationStatus::Configured);
            assert_eq!(a.rustdesk.server_host.as_deref(), Some("relay.example.invalid"));
            assert_ne!(s1_reports[0].seq, s1_reports[1].seq, "retransmit uses fresh WebSocket seq");
            a.report_id.clone()
        }
        _ => panic!("expected RemoteAccessReport"),
    };
    assert_eq!(agent.remote_access_engine().pending_len(), 1);

    // Session 2: reconnect flushes the same pending report_id; server rejects with `archived_tenant` ->
    // agent retains report and pauses for remainder of session.
    let archived_ack = encode_server(
        1,
        Some(2),
        ServerFrame::RemoteAccessReportAck(RemoteAccessReportAck {
            report_id: r1_id.clone(),
            status: RemoteAccessReportAckStatus::Rejected,
            reason: Some(RemoteAccessReportRejectReason::ArchivedTenant),
        }),
    );
    let t2 = transport.push_session(
        make_welcome(NOW_MS + 15_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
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
        .filter(|f| matches!(f.frame, AgentFrame::RemoteAccessReport(_)))
        .collect();
    assert_eq!(s2_reports.len(), 1, "must pause for remainder of session after archived_tenant");
    assert_eq!(agent.remote_access_engine().pending_len(), 1, "archived_tenant retains pending report");

    // Session 3: reconnect resets pause, retransmits same report_id, server replies `duplicate` -> drains cleanly.
    let dup_ack = encode_server(
        1,
        Some(2),
        ServerFrame::RemoteAccessReportAck(RemoteAccessReportAck {
            report_id: r1_id,
            status: RemoteAccessReportAckStatus::Duplicate,
            reason: None,
        }),
    );
    let _t3 = transport.push_session(
        make_welcome(NOW_MS + 35_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(dup_ack),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(agent.remote_access_engine().pending_len(), 0, "duplicate ack drains pending report");

    // Session 4: `error(invalid)` correlated to an in-flight report drops it without stalling future reports.
    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["anydesk.exe".to_owned()],
    });
    let err_invalid = encode_server(
        1,
        Some(2),
        ServerFrame::Error(ErrorFrame { code: ErrorFrame::INVALID.to_owned(), message: "bad".to_owned() }),
    );
    let _t4 = transport.push_session(
        make_welcome(NOW_MS + 50_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(err_invalid),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(agent.remote_access_engine().pending_len(), 0, "error(invalid) drops in-flight report");

    // Local identity reset clears pending state and restarts sequence (`PR-133`).
    agent.local_reset_identity(&mut driver).expect("reset identity");
    assert_eq!(agent.remote_access_engine().pending_len(), 0);
}

/// Interactive in-memory session that automatically replies `remote_access.report_ack(accepted)` to every
/// incoming `remote_access.report` frame and drives scripted time/mutation steps.
struct AutoAckRemoteAccessSession {
    clock: Arc<SimulatedClock>,
    start_mono_ms: u64,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    steps: Vec<Box<dyn FnOnce() + Send>>,
    step_idx: usize,
    next_server_seq: u64,
    pending_acks: Vec<Vec<u8>>,
}

impl std::fmt::Debug for AutoAckRemoteAccessSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoAckRemoteAccessSession").field("step_idx", &self.step_idx).finish()
    }
}

impl ChannelSession for AutoAckRemoteAccessSession {
    fn send_text(&mut self, payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        if let Ok(mut guard) = self.sent.lock() {
            guard.push(payload.to_vec());
        }
        if let Ok(framed) = decode_agent_frame(payload, &EffectiveLimits::BUILT_IN) {
            match framed.frame {
                AgentFrame::RemoteAccessReport(report) => {
                    let ack = encode_server(
                        self.next_server_seq,
                        Some(framed.seq),
                        ServerFrame::RemoteAccessReportAck(RemoteAccessReportAck {
                            report_id: report.report_id,
                            status: RemoteAccessReportAckStatus::Accepted,
                            reason: None,
                        }),
                    );
                    self.next_server_seq = self.next_server_seq.saturating_add(1);
                    self.pending_acks.push(ack);
                }
                AgentFrame::Heartbeat(_) => {
                    let elapsed = self.clock.now_ms().saturating_sub(self.start_mono_ms);
                    let ack = encode_server(
                        self.next_server_seq,
                        Some(framed.seq),
                        ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: NOW_MS.saturating_add(elapsed) }),
                    );
                    self.next_server_seq = self.next_server_seq.saturating_add(1);
                    self.pending_acks.push(ack);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }

    fn recv_timeout(
        &mut self,
        _timeout: std::time::Duration,
        _rng: &dyn RandomSource,
    ) -> Result<ChannelEvent, TransportError> {
        if !self.pending_acks.is_empty() {
            return Ok(ChannelEvent::Text(self.pending_acks.remove(0)));
        }
        if self.step_idx < self.steps.len() {
            let step = std::mem::replace(&mut self.steps[self.step_idx], Box::new(|| {}));
            self.step_idx += 1;
            step();
            return Ok(ChannelEvent::Timeout);
        }
        Ok(ChannelEvent::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() })
    }
}

#[test]
fn pr_188_change_aware_reporting_quiet_suppression_periodic_freshness_and_zero_endpoint_text_in_logs() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.remote_access_poll_interval_ms = 300_000;
    cfg.remote_access_change_check_interval_ms = 60_000;
    cfg.remote_access_ack_timeout_ms = 10_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(3, cfg);

    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["explorer.exe".to_owned()],
    });
    driver.set_rustdesk_state(ObservedRustDeskState::not_installed());

    let clock = Arc::clone(&driver.clock);
    let procs = Arc::clone(&driver.running_processes);
    let rustdesk = Arc::clone(&driver.rustdesk_state);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let c1 = Arc::clone(&clock);
    let c2 = Arc::clone(&clock);
    let p2 = Arc::clone(&procs);
    let r2 = Arc::clone(&rustdesk);
    let c3 = Arc::clone(&clock);

    let start_mono_ms = clock.now_ms();
    let session = AutoAckRemoteAccessSession {
        clock: Arc::clone(&clock),
        start_mono_ms,
        sent: Arc::clone(&sent),
        steps: vec![
            // Step 1 (+65 s): unchanged snapshot -> change check runs, ZERO extra report emitted.
            Box::new(move || {
                c1.advance_both_ms(65_000);
            }),
            // Step 2 (+65 s, total 130 s < 300 s): new unapproved process + RustDesk config appears ->
            // report #2 emitted immediately without waiting for the 300 s periodic interval.
            Box::new(move || {
                if let Ok(mut g) = p2.lock() {
                    *g = ObservedProcesses {
                        status: ObservationStatus::Ok,
                        executables: vec!["AnyDesk.exe".to_owned(), "explorer.exe".to_owned()],
                    };
                }
                if let Ok(mut g) = r2.lock() {
                    *g = sample_configured_rustdesk();
                }
                c2.advance_both_ms(65_000);
            }),
            // Step 3 (+305 s): unchanged snapshot past 300 s freshness cadence -> report #3 emitted.
            Box::new(move || {
                c3.advance_both_ms(305_000);
            }),
        ],
        step_idx: 0,
        next_server_seq: 1,
        pending_acks: Vec::new(),
    };
    let mut welcome = make_welcome(NOW_MS, vec![REMOTE_ACCESS_FEATURE.to_owned()]);
    welcome.heartbeat_interval_s = 300;
    transport.push_custom_session(welcome, Box::new(session));
    let _ = agent.step(&mut driver, &mut transport);

    let reports: Vec<ownrmm_proto::remote_access::RemoteAccessReport> = sent
        .lock()
        .expect("sent lock")
        .iter()
        .filter_map(|b| decode_agent_frame(b, &EffectiveLimits::BUILT_IN).ok())
        .filter_map(|f| match f.frame {
            AgentFrame::RemoteAccessReport(r) => Some(*r),
            _ => None,
        })
        .collect();

    assert_eq!(reports.len(), 3, "expected startup (#1), immediate change (#2), and 5-min freshness (#3) reports");
    assert_eq!(reports[0].sequence, 1);
    assert_eq!(reports[0].processes.executables, vec!["explorer.exe"]);
    assert_eq!(reports[0].rustdesk.status, RustDeskObservationStatus::NotInstalled);

    assert_eq!(reports[1].sequence, 2);
    assert_eq!(reports[1].processes.executables, vec!["anydesk.exe", "explorer.exe"]);
    assert_eq!(reports[1].rustdesk.status, RustDeskObservationStatus::Configured);
    assert_eq!(reports[1].rustdesk.server_host.as_deref(), Some("relay.example.invalid"));

    assert_eq!(reports[2].sequence, 3);
    assert_eq!(reports[2].processes.executables, vec!["anydesk.exe", "explorer.exe"]);
    assert_ne!(reports[1].report_id, reports[2].report_id);

    // Zero endpoint text in agent logs (`TM-26`, `TM-34`, `TM-37`).
    let log_dump = format!("{:?}", driver.log.events());
    assert!(!log_dump.contains("anydesk"), "log must not contain process names");
    assert!(!log_dump.contains("relay.example.invalid"), "log must not contain RustDesk relay host");
    assert!(!log_dump.contains("TestPublicKeyBase64"), "log must not contain RustDesk public key");
}

#[test]
fn pr_188_invalid_driver_rustdesk_state_fails_closed_to_unavailable_and_queue_stays_bounded() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.remote_access_poll_interval_ms = 1_000;
    cfg.remote_access_change_check_interval_ms = 1_000;
    cfg.remote_access_ack_timeout_ms = 60_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(4, cfg);
    agent.remote_access_engine_mut().set_max_pending_for_test(2);

    // Deliberately invalid `ObservedRustDeskState` (`Configured` missing `public_key` and `server_port`).
    driver.set_rustdesk_state(ObservedRustDeskState {
        status: RustDeskObservationStatus::Configured,
        server_host: Some("UPPER.INVALID".to_owned()),
        server_port: None,
        relay_host: None,
        public_key: None,
        config_source: Some(RustDeskConfigSource::LocalService),
        client_id: None,
        service_version: None,
        service_state: None,
        client_id_problem: None,
    });

    let t = transport.push_session(
        make_welcome(NOW_MS, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 1_500 },
            ScriptedRecv::Tick { advance_ms: 1_500 },
            ScriptedRecv::Tick { advance_ms: 1_500 },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let reports: Vec<ownrmm_proto::remote_access::RemoteAccessReport> = t
        .sent_frames()
        .into_iter()
        .filter_map(|b| decode_agent_frame(&b, &EffectiveLimits::BUILT_IN).ok())
        .filter_map(|f| match f.frame {
            AgentFrame::RemoteAccessReport(r) => Some(*r),
            _ => None,
        })
        .collect();
    assert!(!reports.is_empty(), "agent should still emit a wire-valid fail-closed report");
    assert_eq!(reports[0].rustdesk.status, RustDeskObservationStatus::Unavailable);
    assert!(reports[0].validate().is_ok());
    assert!(agent.remote_access_engine().pending_len() <= 2, "pending report queue must stay bounded at max_pending");
}

#[test]
fn al_46_what_is_seen_of_rustdesk_goes_out_before_the_inventory() {
    let (mut agent, mut driver, mut transport) =
        enrolled_agent(5, AgentLoopConfig::new("agent.example", Version::new(0, 1, 0)));
    driver.set_rustdesk_state(sample_configured_rustdesk());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let clock = Arc::clone(&driver.clock);
    let session = AutoAckRemoteAccessSession {
        clock: Arc::clone(&clock),
        start_mono_ms: clock.now_ms(),
        sent: Arc::clone(&sent),
        steps: Vec::new(),
        step_idx: 0,
        next_server_seq: 1,
        pending_acks: Vec::new(),
    };
    let features = vec![INVENTORY_FEATURE.to_owned(), REMOTE_ACCESS_FEATURE.to_owned()];
    transport.push_custom_session(make_welcome(NOW_MS, features), Box::new(session));
    let _ = agent.step(&mut driver, &mut transport);
    let sent = sent.lock().expect("sent lock");
    let names: Vec<_> = sent
        .iter()
        .filter_map(|bytes| decode_agent_frame(bytes, &EffectiveLimits::BUILT_IN).ok())
        .map(|framed| framed.frame.type_name())
        .collect();
    let first =
        |start: &str| names.iter().position(|name| name.starts_with(start)).unwrap_or_else(|| panic!("{names:?}"));
    assert!(first("remote_access.report") < first("inventory."), "{names:?}");
}

#[test]
fn f021_al_46_1_pr_189_aged_fifo_head_dropped_beyond_poll_interval() {
    let mut cfg = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg.remote_access_poll_interval_ms = 300_000;
    cfg.remote_access_change_check_interval_ms = 60_000;
    cfg.remote_access_ack_timeout_ms = 30_000;
    let (mut agent, mut driver, mut transport) = enrolled_agent(21, cfg);

    let decode_reports = |frames: &[Vec<u8>]| -> Vec<ownrmm_proto::remote_access::RemoteAccessReport> {
        frames
            .iter()
            .filter_map(|b| decode_agent_frame(b, &EffectiveLimits::BUILT_IN).ok())
            .filter_map(|f| match f.frame {
                AgentFrame::RemoteAccessReport(r) => Some(*r),
                _ => None,
            })
            .collect()
    };

    // Session 1 (t = 0 s): queue report #1 (alpha.exe), disconnect before ack.
    let t1_start = driver.clock.now_ms();
    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["alpha.exe".to_owned()],
    });
    let t1 = transport.push_session(
        make_welcome(NOW_MS, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![ScriptedRecv::Closed { code: Some(1006), reason: "drop".to_owned() }],
    );
    let _ = agent.step(&mut driver, &mut transport);
    let r1 = decode_reports(&t1.sent_frames());
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].processes.executables, vec!["alpha.exe"]);

    // Session 2 (t = t1 + 100 s, gap < 300 s): change to beta.exe, disconnect before ack -> queues report #2.
    let advance_to = |clock: &SimulatedClock, target: u64| {
        let now = clock.now_ms();
        if target > now {
            clock.advance_both_ms(target - now);
        }
    };
    advance_to(&driver.clock, t1_start + 100_000);
    let t2_start = driver.clock.now_ms();
    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["beta.exe".to_owned()],
    });
    let _t2 = transport.push_session(
        make_welcome(NOW_MS + 100_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![ScriptedRecv::Closed { code: Some(1006), reason: "drop".to_owned() }],
    );
    let _ = agent.step(&mut driver, &mut transport);

    // Session 3 (t = t1 + 200 s, gap < 300 s): change to gamma.exe, disconnect before ack -> queues report #3.
    advance_to(&driver.clock, t1_start + 200_000);
    let t3_start = driver.clock.now_ms();
    driver.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["gamma.exe".to_owned()],
    });
    let _t3 = transport.push_session(
        make_welcome(NOW_MS + 200_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![ScriptedRecv::Closed { code: Some(1006), reason: "drop".to_owned() }],
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(agent.remote_access_engine().pending_len(), 3, "all three reports (< 300 s) queued before Session 4");

    // Session 4 (t = t1 + 310 s): report #1 age = 310 s (>= 300 s -> DROPPED),
    // report #2 age = 210 s (< 300 s -> KEPT), report #3 age = 110 s (< 300 s -> KEPT).
    advance_to(&driver.clock, t1_start + 310_000);
    assert!(driver.clock.now_ms() - t1_start >= 300_000);
    assert!(driver.clock.now_ms() - t2_start < 300_000);
    assert!(driver.clock.now_ms() - t3_start < 300_000);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let clock = Arc::clone(&driver.clock);
    let session = AutoAckRemoteAccessSession {
        clock: Arc::clone(&clock),
        start_mono_ms: clock.now_ms(),
        sent: Arc::clone(&sent),
        steps: Vec::new(),
        step_idx: 0,
        next_server_seq: 1,
        pending_acks: Vec::new(),
    };
    transport
        .push_custom_session(make_welcome(NOW_MS + 310_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]), Box::new(session));
    let _ = agent.step(&mut driver, &mut transport);

    let delivered = decode_reports(&sent.lock().expect("sent lock"));
    assert_eq!(delivered.len(), 2, "F021: aged report #1 (>= 300 s) must be dropped, leaving #2 and #3");
    assert_eq!(
        delivered[0].processes.executables,
        vec!["beta.exe"],
        "F021: FIFO head must not deliver aged alpha.exe beyond 5-minute break limit"
    );
    assert_eq!(delivered[1].processes.executables, vec!["gamma.exe"]);

    // Short-retry preservation (< 300 s): on a fresh connection sequence, report_id stays identical across a < 300 s disconnect.
    let mut cfg_short = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    cfg_short.remote_access_poll_interval_ms = 300_000;
    cfg_short.remote_access_change_check_interval_ms = 60_000;
    let (mut agent_s, mut driver_s, mut transport_s) = enrolled_agent(22, cfg_short);
    let ts_start = driver_s.clock.now_ms();
    driver_s.set_running_processes(ObservedProcesses {
        status: ObservationStatus::Ok,
        executables: vec!["delta.exe".to_owned()],
    });
    let t_short1 = transport_s.push_session(
        make_welcome(NOW_MS, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![ScriptedRecv::Closed { code: Some(1006), reason: "drop".to_owned() }],
    );
    let _ = agent_s.step(&mut driver_s, &mut transport_s);
    let short1 = decode_reports(&t_short1.sent_frames());
    assert_eq!(short1.len(), 1);
    let expected_id = short1[0].report_id.clone();

    advance_to(&driver_s.clock, ts_start + 60_000);
    assert!(driver_s.clock.now_ms() - ts_start < 300_000);
    let t_short2 = transport_s.push_session(
        make_welcome(NOW_MS + 60_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![ScriptedRecv::Closed { code: Some(1000), reason: "done".to_owned() }],
    );
    let _ = agent_s.step(&mut driver_s, &mut transport_s);
    let short2 = decode_reports(&t_short2.sent_frames());
    assert_eq!(short2.len(), 1);
    assert_eq!(short2[0].report_id, expected_id, "short retry (< 300 s) must preserve report_id");

    // When all queued reports age past 300 s before reconnect, due_initial emits a fresh report with a new report_id.
    advance_to(&driver_s.clock, ts_start + 305_000);
    let t_fresh = transport_s.push_session(
        make_welcome(NOW_MS + 305_000, vec![REMOTE_ACCESS_FEATURE.to_owned()]),
        vec![ScriptedRecv::Closed { code: Some(1000), reason: "done".to_owned() }],
    );
    let _ = agent_s.step(&mut driver_s, &mut transport_s);
    let fresh = decode_reports(&t_fresh.sent_frames());
    assert_eq!(fresh.len(), 1);
    assert_ne!(fresh[0].report_id, expected_id, "aged-out queue must emit a fresh report on due_initial");
    assert_eq!(fresh[0].processes.executables, vec!["delta.exe"]);
}
