//! Cross-platform deterministic tests for `uninstall.v1` negotiation, remote operator uninstall,
//! local pre-removal reporting, bounded receipt waits, lost-ack idempotent retries, and `PR-149`
//! old-server / new-agent compatibility (`PR-182` to `PR-186`, `AL-42`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_proto::channel::{
    AgentFrame, ErrorFrame, Framed, HeartbeatAck, ServerFrame, Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::uninstall::{
    AgentUninstall, AgentUninstallAck, AgentUninstallReport, UNINSTALL_FEATURE, UninstallAckStatus, UninstallActorKind,
    UninstallActorReport, UninstallMechanism, UninstallRejectReason, UninstallSource,
};

use crate::agent::{AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, LoopStep};
use crate::clock::{MonotonicClock, RandomSource};
use crate::os::{AgentDriver, LogEvent};
use crate::sim::{ScriptedRecv, SimulatedClock, SimulatedDriver, SimulatedTransport};
use crate::transport::{EnrollResult, TransportError};
use crate::uninstall::{
    LocalUninstallAction, LocalUninstallRequest, UninstallMissingReceiptReason, UninstallReportOutcome,
    generate_report_id,
};

const NOW_MS: u64 = 1_760_000_900_000;

fn enrolled_agent(seed: u64, config: AgentLoopConfig) -> (AgentLoop, SimulatedDriver, SimulatedTransport) {
    let mut driver = SimulatedDriver::new(seed);
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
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

type SentFrames = Arc<Mutex<Vec<Framed<AgentFrame>>>>;
type SentCloses = Arc<Mutex<Vec<(u16, String)>>>;

/// Interactive mock server session that captures `agent.uninstall_report` frames and responds
/// according to a scripted closure so tests verify exact `re` sequence numbers and `report_id` values.
#[derive(Debug)]
struct InteractiveUninstallSession {
    clock: Arc<SimulatedClock>,
    incoming: VecDeque<ScriptedRecv>,
    sent_frames: SentFrames,
    sent_closes: SentCloses,
    next_server_seq: u64,
    on_report: UninstallReportReplyPlan,
    open: bool,
}

#[derive(Debug, Clone)]
enum UninstallReportReplyPlan {
    /// Reply with `agent.uninstall_ack` matching the report's exact `seq` and `report_id`.
    Ack { status: UninstallAckStatus, confirmed_at_ms: Option<u64>, reason: Option<UninstallRejectReason> },
    /// Send an unrelated `HeartbeatAck` and a mismatched `AgentUninstallAck` before the real ack.
    NoiseThenAck { status: UninstallAckStatus, confirmed_at_ms: u64 },
    /// Drop the connection with `code` right after receiving `agent.uninstall_report` (missing receipt).
    DropBeforeAck { code: Option<u16> },
    /// Never answer `agent.uninstall_report`; advance clock by `tick_ms` per recv until agent times out.
    SilentTimeout { tick_ms: u64 },
    /// Reply with a protocol `error` frame referencing the report's `seq`.
    ErrorFrame { code: String },
}

impl InteractiveUninstallSession {
    fn new(
        clock: Arc<SimulatedClock>,
        initial_events: Vec<ScriptedRecv>,
        next_server_seq: u64,
        on_report: UninstallReportReplyPlan,
    ) -> (Self, SentFrames, SentCloses) {
        let sent_frames = Arc::new(Mutex::new(Vec::new()));
        let sent_closes = Arc::new(Mutex::new(Vec::new()));
        let sess = Self {
            clock,
            incoming: VecDeque::from(initial_events),
            sent_frames: Arc::clone(&sent_frames),
            sent_closes: Arc::clone(&sent_closes),
            next_server_seq,
            on_report,
            open: true,
        };
        (sess, sent_frames, sent_closes)
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_server_seq;
        self.next_server_seq += 1;
        s
    }
}

impl ChannelSession for InteractiveUninstallSession {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        let decoded = decode_agent_frame(text, &EffectiveLimits::BUILT_IN).expect("valid agent frame");
        let report_seq = decoded.seq;
        if let AgentFrame::AgentUninstallReport(ref report) = decoded.frame {
            let report_id = report.report_id.clone();
            match self.on_report.clone() {
                UninstallReportReplyPlan::Ack { status, confirmed_at_ms, reason } => {
                    let seq = self.alloc_seq();
                    let ack = AgentUninstallAck { report_id, status, confirmed_at_ms, reason };
                    self.incoming.push_front(ScriptedRecv::Text(encode_server(
                        seq,
                        Some(report_seq),
                        ServerFrame::AgentUninstallAck(ack),
                    )));
                }
                UninstallReportReplyPlan::NoiseThenAck { status, confirmed_at_ms } => {
                    let seq1 = self.alloc_seq();
                    self.incoming.push_back(ScriptedRecv::Text(encode_server(
                        seq1,
                        Some(1),
                        ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: NOW_MS + 100 }),
                    )));
                    let seq2 = self.alloc_seq();
                    let wrong_ack = AgentUninstallAck {
                        report_id: Id::parse("99999999-9999-4999-8999-999999999999").expect("wrong id"),
                        status: UninstallAckStatus::Accepted,
                        confirmed_at_ms: Some(NOW_MS + 150),
                        reason: None,
                    };
                    self.incoming.push_back(ScriptedRecv::Text(encode_server(
                        seq2,
                        Some(report_seq),
                        ServerFrame::AgentUninstallAck(wrong_ack),
                    )));
                    let seq3 = self.alloc_seq();
                    let right_ack =
                        AgentUninstallAck { report_id, status, confirmed_at_ms: Some(confirmed_at_ms), reason: None };
                    self.incoming.push_back(ScriptedRecv::Text(encode_server(
                        seq3,
                        Some(report_seq),
                        ServerFrame::AgentUninstallAck(right_ack),
                    )));
                }
                UninstallReportReplyPlan::DropBeforeAck { code } => {
                    self.incoming.push_back(ScriptedRecv::Closed { code, reason: "transient".to_owned() });
                }
                UninstallReportReplyPlan::SilentTimeout { tick_ms } => {
                    for _ in 0..40 {
                        self.incoming.push_back(ScriptedRecv::Tick { advance_ms: tick_ms });
                    }
                }
                UninstallReportReplyPlan::ErrorFrame { code } => {
                    let seq = self.alloc_seq();
                    self.incoming.push_back(ScriptedRecv::Text(encode_server(
                        seq,
                        Some(report_seq),
                        ServerFrame::Error(ErrorFrame { code, message: "refused".to_owned() }),
                    )));
                }
            }
        }
        if let Ok(mut list) = self.sent_frames.lock() {
            list.push(decoded);
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if !self.open {
            return Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
        }
        match self.incoming.pop_front() {
            Some(ScriptedRecv::Text(bytes)) => Ok(ChannelEvent::Text(bytes)),
            Some(ScriptedRecv::Closed { code, reason }) => {
                self.open = false;
                Ok(ChannelEvent::Closed { code, reason })
            }
            Some(ScriptedRecv::Tick { advance_ms }) => {
                self.clock.advance_mono_ms(advance_ms);
                Ok(ChannelEvent::Timeout)
            }
            Some(ScriptedRecv::Error(err)) => {
                self.open = false;
                Err(err)
            }
            Some(ScriptedRecv::Resume { advance_ms, flag }) => {
                self.clock.advance_mono_ms(advance_ms);
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(ChannelEvent::Timeout)
            }
            None => {
                let step = u64::try_from(timeout.as_millis()).unwrap_or(1).max(1);
                self.clock.advance_mono_ms(step);
                self.open = false;
                Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() })
            }
        }
    }

    fn send_close(&mut self, code: u16, reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.open = false;
        if let Ok(mut closes) = self.sent_closes.lock() {
            closes.push((code, reason.to_owned()));
        }
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.open
    }
}

fn sent_uninstall_reports(frames: &SentFrames) -> Vec<AgentUninstallReport> {
    frames
        .lock()
        .expect("lock frames")
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::AgentUninstallReport(r) => Some((**r).clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn pr_182_hello_advertises_uninstall_v1_and_rejects_unnegotiated_agent_uninstall() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    assert!(config.features.iter().any(|f| f == UNINSTALL_FEATURE), "default hello features must include uninstall.v1");

    let (mut agent, mut driver, mut transport) = enrolled_agent(10, config);
    let req_id = Id::parse("00000001-0000-4000-8000-000000000901").expect("req id");
    // Server omits `uninstall.v1` from `welcome.features`, yet improperly sends `agent.uninstall`.
    let transcript = transport.push_session(
        make_welcome(NOW_MS, Vec::new()),
        vec![
            ScriptedRecv::Text(encode_server(
                1,
                None,
                ServerFrame::AgentUninstall(AgentUninstall {
                    request_id: req_id,
                    requested_at_ms: NOW_MS,
                    statement: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );

    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { .. }));

    let decoded: Vec<Framed<AgentFrame>> = transcript
        .sent_frames()
        .iter()
        .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("valid frame"))
        .collect();
    assert!(
        decoded
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::Hello(h) if h.features.iter().any(|x| x == UNINSTALL_FEATURE))),
        "hello must advertise uninstall.v1"
    );
    assert!(
        decoded
            .iter()
            .any(|f| f.re == Some(1) && matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::NOT_ALLOWED)),
        "PR-182.2 / PR-122: unnegotiated agent.uninstall must be answered with error not_allowed"
    );
    assert!(
        !decoded.iter().any(|f| matches!(&f.frame, AgentFrame::AgentUninstallReport(_))),
        "must never send agent.uninstall_report when uninstall.v1 is not negotiated"
    );
    assert!(driver.remote_uninstall_requests().is_empty(), "must never initiate OS uninstall when not negotiated");
}

#[test]
fn pr_182_pr_149_new_agent_old_server_local_uninstall_skips_report_cleanly() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(11, config);

    // Case A: standalone `report_local_uninstall` against an old server lacking `uninstall.v1`.
    let transcript_a = transport.push_session(make_welcome(NOW_MS, Vec::new()), vec![]);
    let report_id = generate_report_id(driver.rng()).expect("report id");
    let actor = UninstallActorReport {
        kind: UninstallActorKind::WindowsAccount,
        name: Some(r"WORKSTATION\admin".to_owned()),
        sid: Some("S-1-5-21-100-200-300-1001".to_owned()),
    };
    let req = LocalUninstallRequest::new(report_id, UninstallMechanism::Script, actor.clone());
    let outcome = agent.report_local_uninstall(&mut driver, &mut transport, req);
    assert_eq!(outcome, UninstallReportOutcome::UnsupportedByServer);

    let frames_a: Vec<Framed<AgentFrame>> = transcript_a
        .sent_frames()
        .iter()
        .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("valid frame"))
        .collect();
    assert_eq!(frames_a.len(), 1, "must send hello only and zero uninstall_report frames to old server");
    assert!(matches!(frames_a[0].frame, AgentFrame::Hello(_)));
    assert!(driver.log.events().contains(&LogEvent::UninstallSkippedUnsupported));

    // Case B: live session receiving shutdown with staged local uninstall request against an old server.
    driver.stage_local_uninstall_request(LocalUninstallRequest::new(
        generate_report_id(driver.rng()).expect("report id 2"),
        UninstallMechanism::Cli,
        actor,
    ));
    let shutdown_flag = Arc::clone(&driver.shutdown_requested);
    let transcript_b = transport.push_session(
        make_welcome(NOW_MS + 1_000, Vec::new()),
        vec![ScriptedRecv::Resume { advance_ms: 10, flag: shutdown_flag }],
    );
    let step = agent.step(&mut driver, &mut transport);
    assert_eq!(step, LoopStep::Shutdown);
    let frames_b: Vec<Framed<AgentFrame>> = transcript_b
        .sent_frames()
        .iter()
        .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("valid frame"))
        .collect();
    assert!(
        !frames_b.iter().any(|f| matches!(&f.frame, AgentFrame::AgentUninstallReport(_))),
        "live session against old server must never send agent.uninstall_report"
    );
}

#[test]
fn pr_183_pr_184_pr_185_remote_uninstall_report_ack_kills_jobs_closes_1000_and_triggers_removal() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(12, config);

    let req_id = Id::parse("00000001-0000-4000-8000-000000000902").expect("req id");
    let (session, sent_frames, sent_closes) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![ScriptedRecv::Text(encode_server(
            1,
            None,
            ServerFrame::AgentUninstall(AgentUninstall {
                request_id: req_id.clone(),
                requested_at_ms: NOW_MS,
                statement: None,
            }),
        ))],
        2,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: Some(NOW_MS + 500),
            reason: None,
        },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(session));

    // `AgentLoop::run` must exit cleanly after `LoopStep::Uninstalled` without trying to reconnect.
    agent.run(&mut driver, &mut transport);

    assert_eq!(transport.channel_attempts.len(), 1, "agent must NOT reconnect after confirmed remote uninstall");
    let reports = sent_uninstall_reports(&sent_frames);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].source, UninstallSource::RemoteOperator);
    assert_eq!(reports[0].request_id.as_ref(), Some(&req_id));
    assert_eq!(reports[0].mechanism, UninstallMechanism::ServiceCommand);
    assert_eq!(reports[0].time_source, InventoryTimeSource::ServerEstimate);
    assert_eq!(reports[0].actor.kind, UninstallActorKind::System);

    let closes = sent_closes.lock().expect("lock closes");
    assert!(closes.iter().any(|(code, _)| *code == close::NORMAL), "must close WebSocket cleanly with 1000");

    assert_eq!(driver.remote_uninstall_requests(), vec![req_id.clone()]);
    assert!(driver.processes.kill_all_count >= 1, "must terminate running jobs before removal");

    let events = driver.log.events();
    assert!(events.iter().any(|e| matches!(
        e,
        LogEvent::UninstallReceiptReceived {
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms,
            ..
        } if *confirmed_at_ms == NOW_MS + 500
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LogEvent::RemoteUninstallInitiated { request_id, .. } if request_id == &req_id))
    );
}

#[test]
fn pr_185_remote_uninstall_rejected_does_not_uninstall_and_keeps_channel_open() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(13, config);

    let req_id = Id::parse("00000001-0000-4000-8000-000000000903").expect("req id");
    let (session, sent_frames, sent_closes) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![
            ScriptedRecv::Text(encode_server(
                1,
                None,
                ServerFrame::AgentUninstall(AgentUninstall {
                    request_id: req_id,
                    requested_at_ms: NOW_MS,
                    statement: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "server stop".to_owned() },
        ],
        2,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Rejected,
            confirmed_at_ms: None,
            reason: Some(UninstallRejectReason::UnknownRequest),
        },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(session));

    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { .. }), "rejected remote uninstall must NOT return Uninstalled");
    assert_eq!(sent_uninstall_reports(&sent_frames).len(), 1);
    assert!(driver.remote_uninstall_requests().is_empty(), "must never uninstall on Rejected ack");
    assert!(sent_closes.lock().expect("lock").is_empty(), "agent keeps channel open after Rejected ack");
    assert!(
        driver.log.events().iter().any(|e| matches!(
            e,
            LogEvent::UninstallReportRejected { reason: UninstallRejectReason::UnknownRequest, .. }
        ))
    );
}

#[test]
fn pr_184_pr_185_pr_186_remote_uninstall_lost_ack_retries_with_same_report_id_and_handles_duplicate() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(14, config);

    let req_id = Id::parse("00000001-0000-4000-8000-000000000904").expect("req id");
    // Session 1: server sends `agent.uninstall`, receives `agent.uninstall_report`, then drops `1001` before ack.
    let (session1, sent_frames1, _) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![ScriptedRecv::Text(encode_server(
            1,
            None,
            ServerFrame::AgentUninstall(AgentUninstall {
                request_id: req_id.clone(),
                requested_at_ms: NOW_MS,
                statement: None,
            }),
        ))],
        2,
        UninstallReportReplyPlan::DropBeforeAck { code: Some(close::GOING_AWAY) },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(session1));

    let step1 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step1, LoopStep::SessionEnded { .. }), "missing ack must NOT uninstall yet");
    assert!(driver.remote_uninstall_requests().is_empty());
    let reports1 = sent_uninstall_reports(&sent_frames1);
    assert_eq!(reports1.len(), 1);
    let first_report_id = reports1[0].report_id.clone();

    // Session 2: agent reconnects (`PR-186.3` post-removal lost-ack retry) without needing a second
    // `agent.uninstall` from the server; it MUST re-send `agent.uninstall_report` immediately after `hello`
    // with the EXACT SAME `report_id` and `request_id`, and complete removal on `duplicate` ack.
    let (session2, sent_frames2, sent_closes2) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Duplicate,
            confirmed_at_ms: Some(NOW_MS + 2_000),
            reason: None,
        },
    );
    transport
        .push_custom_session(make_welcome(NOW_MS + 10_000, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(session2));

    let step2 = agent.step(&mut driver, &mut transport);
    assert_eq!(step2, LoopStep::Uninstalled { request_id: req_id.clone(), report_id: first_report_id.clone() });

    let frames2 = sent_frames2.lock().expect("lock frames2");
    assert!(matches!(frames2[0].frame, AgentFrame::Hello(_)), "first frame must still be hello (PR-58)");
    assert!(
        matches!(&frames2[1].frame, AgentFrame::AgentUninstallReport(r)
            if r.report_id == first_report_id
                && r.request_id.as_ref() == Some(&req_id)
                && r.source == UninstallSource::RemoteOperator),
        "second frame on reconnect must retry the exact same report_id before any heartbeat/jobs (PR-186.3)"
    );
    assert!(sent_closes2.lock().expect("lock").iter().any(|(code, _)| *code == close::NORMAL));
    assert_eq!(driver.remote_uninstall_requests(), vec![req_id]);
}

#[test]
fn pr_184_pr_185_local_uninstall_live_session_shutdown_sends_report_and_waits_ack() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(15, config);

    let report_id = generate_report_id(driver.rng()).expect("report id");
    let actor = UninstallActorReport {
        kind: UninstallActorKind::WindowsAccount,
        name: Some(r"CONTOSO\alice".to_owned()),
        sid: Some("S-1-5-21-111-222-333-1005".to_owned()),
    };
    driver.stage_local_uninstall_request(LocalUninstallRequest::new(
        report_id.clone(),
        UninstallMechanism::Script,
        actor.clone(),
    ));

    let shutdown_flag = Arc::clone(&driver.shutdown_requested);
    let (session, sent_frames, sent_closes) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![ScriptedRecv::Resume { advance_ms: 10, flag: shutdown_flag }],
        1,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: Some(NOW_MS + 50),
            reason: None,
        },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(session));

    let step = agent.step(&mut driver, &mut transport);
    assert_eq!(step, LoopStep::Shutdown);

    let reports = sent_uninstall_reports(&sent_frames);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].report_id, report_id);
    assert_eq!(reports[0].source, UninstallSource::Local);
    assert_eq!(reports[0].request_id, None);
    assert_eq!(reports[0].mechanism, UninstallMechanism::Script);
    assert_eq!(reports[0].actor, actor);
    assert!(sent_closes.lock().expect("lock").iter().any(|(code, _)| *code == close::NORMAL));
    assert!(driver.remote_uninstall_requests().is_empty(), "local uninstall must not call begin_remote_uninstall");
}

#[test]
fn pr_184_pr_185_standalone_report_local_uninstall_outcomes_and_unknown_actor_fallback() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));

    // Unenrolled agent returns NotEnrolled without dialing.
    let mut unenrolled_driver = SimulatedDriver::new(16);
    let mut unenrolled_transport = SimulatedTransport::new(Arc::clone(&unenrolled_driver.clock));
    let mut unenrolled_agent = AgentLoop::open(config.clone(), &unenrolled_driver).expect("open");
    let unenrolled_report_id = generate_report_id(unenrolled_driver.rng()).expect("id");
    let unenrolled_outcome = unenrolled_agent.report_local_uninstall(
        &mut unenrolled_driver,
        &mut unenrolled_transport,
        LocalUninstallRequest::new(unenrolled_report_id, UninstallMechanism::Cli, UninstallActorReport::unknown()),
    );
    assert_eq!(unenrolled_outcome, UninstallReportOutcome::NotEnrolled);
    assert!(unenrolled_transport.channel_attempts.is_empty());

    // Enrolled agent: test Accepted (with `unknown` actor fallback), Duplicate, AlreadyRemoved, and Rejected.
    let (mut agent, mut driver, mut transport) = enrolled_agent(17, config);

    // 1. Accepted with `actor: { kind: "unknown" }`.
    let report_id = generate_report_id(driver.rng()).expect("report id");
    let (s1, f1, c1) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: Some(NOW_MS + 100),
            reason: None,
        },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s1));
    let out1 = agent.report_local_uninstall(
        &mut driver,
        &mut transport,
        LocalUninstallRequest::new(report_id.clone(), UninstallMechanism::Cli, UninstallActorReport::unknown()),
    );
    assert_eq!(
        out1,
        UninstallReportOutcome::Confirmed {
            report_id: report_id.clone(),
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: NOW_MS + 100,
        }
    );
    let r1 = sent_uninstall_reports(&f1);
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].actor, UninstallActorReport::unknown());
    assert!(c1.lock().expect("lock").iter().any(|(code, _)| *code == close::NORMAL));

    // 2. Duplicate + AlreadyRemoved.
    for status in [UninstallAckStatus::Duplicate, UninstallAckStatus::AlreadyRemoved] {
        let (s, _, c) = InteractiveUninstallSession::new(
            Arc::clone(&driver.clock),
            vec![],
            1,
            UninstallReportReplyPlan::Ack { status, confirmed_at_ms: Some(NOW_MS + 100), reason: None },
        );
        transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s));
        let out = agent.report_local_uninstall(
            &mut driver,
            &mut transport,
            LocalUninstallRequest::new(report_id.clone(), UninstallMechanism::Cli, UninstallActorReport::unknown()),
        );
        assert_eq!(
            out,
            UninstallReportOutcome::Confirmed { report_id: report_id.clone(), status, confirmed_at_ms: NOW_MS + 100 }
        );
        assert!(c.lock().expect("lock").iter().any(|(code, _)| *code == close::NORMAL));
    }

    // 3. Rejected (`archived_tenant`).
    let (s_rej, _, _) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Rejected,
            confirmed_at_ms: None,
            reason: Some(UninstallRejectReason::ArchivedTenant),
        },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s_rej));
    let out_rej = agent.report_local_uninstall(
        &mut driver,
        &mut transport,
        LocalUninstallRequest::new(report_id.clone(), UninstallMechanism::Script, UninstallActorReport::unknown()),
    );
    assert_eq!(out_rej, UninstallReportOutcome::Rejected { report_id, reason: UninstallRejectReason::ArchivedTenant });
}

#[test]
fn pr_185_local_uninstall_missing_receipt_timeout_disconnect_and_offline_never_hang() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(18, config);

    // 1. Bounded monotonic timeout when server never replies to `agent.uninstall_report`.
    let report_id1 = generate_report_id(driver.rng()).expect("id 1");
    let (s_timeout, _, c_timeout) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::SilentTimeout { tick_ms: 500 },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s_timeout));
    let start_mono = driver.clock.now_ms();
    let mut req1 =
        LocalUninstallRequest::new(report_id1.clone(), UninstallMechanism::Script, UninstallActorReport::unknown());
    req1.receipt_timeout_ms = 3_000;
    let out1 = agent.report_local_uninstall(&mut driver, &mut transport, req1);
    assert_eq!(
        out1,
        UninstallReportOutcome::MissingReceipt {
            report_id: report_id1,
            reason: UninstallMissingReceiptReason::TimedOut,
        }
    );
    assert_eq!(driver.clock.now_ms() - start_mono, 3_000, "must bound receipt wait strictly on monotonic clock");
    assert!(c_timeout.lock().expect("lock").iter().any(|(code, _)| *code == close::GOING_AWAY));

    // 2. Connection drops before receipt (`1001` transient DB error).
    let report_id2 = generate_report_id(driver.rng()).expect("id 2");
    let (s_drop, _, _) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::DropBeforeAck { code: Some(close::GOING_AWAY) },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s_drop));
    let out2 = agent.report_local_uninstall(
        &mut driver,
        &mut transport,
        LocalUninstallRequest::new(report_id2.clone(), UninstallMechanism::Script, UninstallActorReport::unknown()),
    );
    assert_eq!(
        out2,
        UninstallReportOutcome::MissingReceipt {
            report_id: report_id2,
            reason: UninstallMissingReceiptReason::ClosedBeforeAck(Some(close::GOING_AWAY)),
        }
    );

    // 3. Offline / DNS failure returns immediately without retrying.
    let report_id3 = generate_report_id(driver.rng()).expect("id 3");
    transport.push_channel_error(TransportError::DnsFailed);
    let out3 = agent.report_local_uninstall(
        &mut driver,
        &mut transport,
        LocalUninstallRequest::new(report_id3.clone(), UninstallMechanism::Cli, UninstallActorReport::unknown()),
    );
    assert!(matches!(
        out3,
        UninstallReportOutcome::MissingReceipt {
            report_id,
            reason: UninstallMissingReceiptReason::ConnectFailed(_),
        } if report_id == report_id3
    ));

    // 4. Server protocol `error` frame referencing the report sequence returns ServerError cleanly.
    let report_id4 = generate_report_id(driver.rng()).expect("id 4");
    let (s_err, _, _) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::ErrorFrame { code: ErrorFrame::INVALID.to_owned() },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s_err));
    let out4 = agent.report_local_uninstall(
        &mut driver,
        &mut transport,
        LocalUninstallRequest::new(report_id4.clone(), UninstallMechanism::Cli, UninstallActorReport::unknown()),
    );
    assert_eq!(
        out4,
        UninstallReportOutcome::MissingReceipt {
            report_id: report_id4,
            reason: UninstallMissingReceiptReason::ServerError,
        }
    );
}

#[test]
fn pr_185_ignores_mismatched_ack_and_unrelated_frames_while_awaiting_receipt() {
    let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let (mut agent, mut driver, mut transport) = enrolled_agent(19, config);

    let report_id = generate_report_id(driver.rng()).expect("report id");
    let (session, _, closes) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![],
        1,
        UninstallReportReplyPlan::NoiseThenAck { status: UninstallAckStatus::Accepted, confirmed_at_ms: NOW_MS + 999 },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(session));

    let out = agent.report_local_uninstall(
        &mut driver,
        &mut transport,
        LocalUninstallRequest::new(report_id.clone(), UninstallMechanism::Msi, UninstallActorReport::unknown()),
    );
    assert_eq!(
        out,
        UninstallReportOutcome::Confirmed {
            report_id,
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: NOW_MS + 999,
        }
    );
    assert!(closes.lock().expect("lock").iter().any(|(code, _)| *code == close::NORMAL));

    // Also verify `LocalUninstallAction::Failed` logs `RemoteUninstallFailed` yet still exits cleanly.
    driver.remote_uninstall_action = LocalUninstallAction::Failed("simulated failure".to_owned());
    let req_id = Id::parse("00000001-0000-4000-8000-000000000909").expect("req id");
    let (s2, _, _) = InteractiveUninstallSession::new(
        Arc::clone(&driver.clock),
        vec![ScriptedRecv::Text(encode_server(
            1,
            None,
            ServerFrame::AgentUninstall(AgentUninstall {
                request_id: req_id.clone(),
                requested_at_ms: NOW_MS,
                statement: None,
            }),
        ))],
        2,
        UninstallReportReplyPlan::Ack {
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: Some(NOW_MS + 1_200),
            reason: None,
        },
    );
    transport.push_custom_session(make_welcome(NOW_MS, vec![UNINSTALL_FEATURE.to_owned()]), Box::new(s2));
    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::Uninstalled { request_id, .. } if request_id == req_id));
    assert!(
        driver
            .log
            .events()
            .iter()
            .any(|e| matches!(e, LogEvent::RemoteUninstallFailed { request_id, .. } if request_id == &req_id))
    );
}
