//! Exhaustive `TM-15` and protocol tests for `P1.5d`: durable job journal, parameter/script custody,
//! `PR-153`/`PR-154` start-grant state machine, kill/rewind/fault injection, offline invariants,
//! cancellation, lost acknowledgments, and real TLS 1.3 socket end-to-end execution.

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ownrmm_proto::channel::{
    AgentFrame, Challenge, ErrorFrame, Framed, HeartbeatAck, ServerFrame, UpdateOffer, Welcome, close,
    decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::intent::TrustAnchor;
use ownrmm_proto::job::{
    AckReason, AgentJobState, FullOffer, Interpreter, JobAck, JobOffer, JobOutput, JobOutputAck, JobRef, JobResult,
    Reminder, START_GRANT_FEATURE, Script, StartFacts, StartGrant, StartNonce, StartRefusal, StartRefusalReason,
    StartRequest, StartVerdict, Stream, judge_start,
};
use ownrmm_proto::limits::{EffectiveLimits, JOURNAL_ENTRIES, Limits};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use rustls::{ServerConnection, StreamOwned};

use crate::agent::{
    AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, JobOfferHandler, LiveTransport, LoopStep,
};
use crate::clock::{MonotonicClock, RandomSource};
use crate::journal::{JOURNAL_PATH, JobJournal, job_dir_path, job_params_path, job_script_path};
use crate::os::{KeyCustody, KeySlot, ProcessError, ProcessExit, ProcessRunner, Storage, StorageError};
use crate::retry::ConnectionEnding;
use crate::sim::{
    FaultRule, ScriptedRecv, SimulatedClock, SimulatedDriver, SimulatedProcessPlan, SimulatedTransport,
    StorageSnapshot, WriteFault,
};
use crate::store::{AgentStore, IdentityState, SpoolLimits, SpooledOutputChunk, seal_record};
use crate::tests::pki::TestCa;
use crate::tls::TlsTrust;
use crate::transport::{AgentOrigin, Resolver, TransportConfig, TransportError};
use crate::trust::{LocalTrustAction, LocalTrustOutcome, LocalTrustRequest};
use crate::ws::{WsError, compute_accept_key};

// ---------------------------------------------------------------------------------------------------------
// Helpers & Stateful Mock Server (`ownrmm_proto::job::judge_start`)
// ---------------------------------------------------------------------------------------------------------

fn test_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn test_id_u16(n: u16) -> Id {
    let mut b = [0u8; 16];
    b[0] = 0x77;
    b[14..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b)
}

fn make_welcome(server_time_ms: u64, interval_s: u32, with_start_grant: bool) -> Welcome {
    Welcome {
        session_id: test_id(0xaa),
        server_time_ms,
        heartbeat_interval_s: interval_s,
        limits: Limits::defaults(),
        features: if with_start_grant { vec![START_GRANT_FEATURE.to_owned()] } else { Vec::new() },
    }
}

pub(super) fn make_offer(job_id: Id, created_ms: u64, expires_ms: u64) -> FullOffer {
    FullOffer {
        job_id,
        created_ms,
        expires_ms,
        timeout_s: 60,
        output_cap_bytes: 16_384,
        script: Script::new(Interpreter::Powershell, "Write-Output 'hello-ownrmm'".to_owned()),
    }
}

pub(super) fn enroll_driver(driver: &SimulatedDriver, device_id: &Id, seed_byte: u8) {
    let seed = [seed_byte; 32];
    driver.keys.store_seed(KeySlot::Active, &seed).expect("store active seed");
    let pk = SigningKey::from_seed(KeyFamily::Device, &seed).public_key().to_bytes();
    let (mut store, _) = AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
        .expect("open store");
    store
        .save_identity(
            &driver.storage,
            IdentityState::Enrolled {
                device_id: device_id.clone(),
                public_key: pk,
                revoked: false,
                pending_reenroll: None,
            },
            &*driver.rng,
        )
        .expect("save identity");
}

fn encode_server_frame(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode server frame")
}

/// Server-side job record judged by `ownrmm_proto::job::judge_start`.
#[derive(Debug, Clone)]
pub(super) struct ServerJobState {
    expires_ms: u64,
    granted_under: Option<Sha256Hex>,
    start_seen: bool,
    cancel_recorded: bool,
    expired_recorded: bool,
    ended: bool,
    pub(super) output_bytes: Vec<u8>,
    pub(super) results: Vec<JobResult>,
    pub(super) acks: Vec<JobAck>,
    pub(super) start_requests: Vec<(u64, StartNonce)>,
}

impl ServerJobState {
    pub(super) fn new(expires_ms: u64) -> Self {
        Self {
            expires_ms,
            granted_under: None,
            start_seen: false,
            cancel_recorded: false,
            expired_recorded: false,
            ended: false,
            output_bytes: Vec::new(),
            results: Vec::new(),
            acks: Vec::new(),
            start_requests: Vec::new(),
        }
    }

    fn facts(&self) -> StartFacts {
        StartFacts {
            granted_under: self.granted_under,
            start_seen: self.start_seen,
            cancel_recorded: self.cancel_recorded,
            expired_recorded: self.expired_recorded,
            expires_ms: self.expires_ms,
            ended: self.ended,
        }
    }
}

/// Interactive server state shared across reconnects and agent restarts so tests can faithfully exercise
/// `ownrmm_proto::job::judge_start`, grant persistence, output acks, and result acks.
#[derive(Debug, Default)]
pub(super) struct MockServerCore {
    pub(super) jobs: BTreeMap<Id, ServerJobState>,
    hellos: Vec<Id>, // journal_ids seen
    pub(super) all_agent_frames: Vec<Framed<AgentFrame>>,
    /// If `true`, `job.start_request` is answered with `job.start_grant` / `job.start_refusal` automatically.
    pub(super) auto_answer_start_requests: bool,
    /// If `true`, `job.result` is automatically answered with `job.result_ack`.
    pub(super) auto_ack_results: bool,
    /// How many results it answers at most, if that is limited: an agent that sends without end would never stop.
    pub(super) result_acks_left: Option<u32>,
    /// If `true`, `job.output` is automatically answered with `job.output_ack`.
    auto_ack_output: bool,
    /// Optional queue of server-side clock delays (ms) applied before answering successive `job.start_request`s.
    delay_start_answers_ms: VecDeque<u64>,
    /// If set, also immediately sends a duplicate copy of `job.start_grant` right after granting this job.
    duplicate_grant_job: Option<Id>,
    /// If set, drops this many `job.start_request` answers completely (never replies).
    drop_next_start_answers: u32,
    /// If set, answers the next `job.start_request` with `error` of this code instead of granting.
    pub(super) error_next_start_request: Option<String>,
    /// If set, sends `job.cancel` BEFORE granting on the next `job.start_request`.
    pub(super) cancel_before_grant_job: Option<Id>,
    /// If set, sends `job.cancel` IMMEDIATELY AFTER granting on the next `job.start_request`.
    cancel_after_grant_job: Option<Id>,
    /// If set, closes the connection immediately after recording a grant WITHOUT sending `job.start_grant`.
    pub(super) drop_conn_after_recording_grant: bool,
    /// Optional recorded `(re, nonce)` of the first grant so tests can replay a delayed original grant later.
    recorded_first_grants: BTreeMap<Id, (u64, StartNonce)>,
    /// Recorded WebSocket ping payloads sent by the agent (`PR-64`).
    pub(super) sent_pings: Vec<Vec<u8>>,
}

impl MockServerCore {
    pub(super) fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            auto_answer_start_requests: true,
            auto_ack_results: true,
            auto_ack_output: true,
            ..Self::default()
        }))
    }
}

pub(super) type StartRequestHook = Box<dyn FnMut(u64, &StartRequest) + Send>;

/// Interactive [`ChannelSession`] backed by [`MockServerCore`] and [`SimulatedClock`].
pub(super) struct MockJobSession {
    core: Arc<Mutex<MockServerCore>>,
    clock: Arc<SimulatedClock>,
    server_base_ms: u64,
    start_mono_ms: u64,
    next_server_seq: u64,
    outbound_to_agent: VecDeque<ChannelEvent>,
    /// Extra scripted actions delivered when `outbound_to_agent` is empty.
    pub(super) scripted_idle: VecDeque<IdleAction>,
    open: Arc<AtomicBool>,
    /// Stop session automatically once all listed jobs have received a `job.result` (and `result_ack` if auto).
    close_when_results_for: Vec<Id>,
    pub(super) max_idle_ticks: u32,
    idle_ticks: u32,
    /// Optional hook triggered when the agent sends `job.start_request`.
    pub(super) on_start_request_sent: Option<StartRequestHook>,
}

#[derive(Debug)]
pub(super) enum IdleAction {
    Recv(ScriptedRecv),
    SendFrame(Option<u64>, ServerFrame),
}

impl std::fmt::Debug for MockJobSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockJobSession").field("next_server_seq", &self.next_server_seq).finish()
    }
}

impl MockJobSession {
    pub(super) fn new(
        core: Arc<Mutex<MockServerCore>>,
        clock: Arc<SimulatedClock>,
        server_base_ms: u64,
        open: Arc<AtomicBool>,
    ) -> Self {
        let start_mono_ms = clock.now_ms();
        Self {
            core,
            clock,
            server_base_ms,
            start_mono_ms,
            next_server_seq: 1,
            outbound_to_agent: VecDeque::new(),
            scripted_idle: VecDeque::new(),
            open,
            close_when_results_for: Vec::new(),
            max_idle_ticks: 40,
            idle_ticks: 0,
            on_start_request_sent: None,
        }
    }

    fn current_server_ms(&self) -> u64 {
        let elapsed = self.clock.now_ms().saturating_sub(self.start_mono_ms);
        self.server_base_ms.saturating_add(elapsed)
    }

    pub(super) fn enqueue_frame(&mut self, re: Option<u64>, frame: ServerFrame) {
        let seq = self.next_server_seq;
        self.next_server_seq += 1;
        let bytes = encode_server_frame(seq, re, frame);
        self.outbound_to_agent.push_back(ChannelEvent::Text(bytes));
    }

    fn enqueue_offer(&mut self, offer: FullOffer) {
        {
            let mut core = self.core.lock().expect("lock core");
            core.jobs.entry(offer.job_id.clone()).or_insert_with(|| ServerJobState::new(offer.expires_ms));
        }
        self.enqueue_frame(None, ServerFrame::JobOffer(JobOffer::Full(Box::new(offer))));
    }
}

impl ChannelSession for MockJobSession {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        if !self.open.load(Ordering::SeqCst) {
            return Err(TransportError::WebSocket(WsError::UnexpectedEof));
        }
        let framed = decode_agent_frame(text, &EffectiveLimits::BUILT_IN).expect("agent must emit valid frame");
        let seq = framed.seq;
        let mut to_enqueue: Vec<(Option<u64>, ServerFrame)> = Vec::new();
        let mut close_now = false;
        let mut advance_ms = 0u64;

        if let AgentFrame::JobStartRequest(req) = &framed.frame
            && let Some(cb) = self.on_start_request_sent.as_mut()
        {
            cb(seq, req);
        }

        {
            let mut core = self.core.lock().expect("lock core");
            core.all_agent_frames.push(framed.clone());
            let now_ms = self.current_server_ms();

            match &framed.frame {
                AgentFrame::Hello(h) => {
                    core.hellos.push(h.journal_id.clone());
                }
                AgentFrame::Heartbeat(_) => {
                    to_enqueue.push((Some(seq), ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: now_ms })));
                }
                AgentFrame::JobAck(ack) => {
                    if let Some(job) = core.jobs.get_mut(ack.job_id()) {
                        job.acks.push(ack.clone());
                    }
                }
                AgentFrame::JobStartRequest(req) => {
                    let job_id = req.job_id.clone();
                    if let Some(job) = core.jobs.get_mut(&job_id) {
                        job.start_requests.push((seq, req.nonce));
                    }
                    if let Some(err_code) = core.error_next_start_request.take() {
                        to_enqueue.push((
                            Some(seq),
                            ServerFrame::Error(ErrorFrame { code: err_code, message: "injected".to_owned() }),
                        ));
                    } else if core.drop_next_start_answers > 0 {
                        core.drop_next_start_answers -= 1;
                    } else if core.auto_answer_start_requests {
                        let cancel_before = core.cancel_before_grant_job.as_ref() == Some(&job_id);
                        if cancel_before {
                            core.cancel_before_grant_job = None;
                            to_enqueue.push((None, ServerFrame::JobCancel(JobRef { job_id: job_id.clone() })));
                        }
                        if let Some(job) = core.jobs.get_mut(&job_id) {
                            let verdict = judge_start(&job.facts(), &req.nonce, now_ms);
                            match verdict {
                                StartVerdict::Grant => {
                                    job.granted_under = Some(req.nonce.sha256());
                                    core.recorded_first_grants.entry(job_id.clone()).or_insert((seq, req.nonce));
                                    if core.drop_conn_after_recording_grant {
                                        core.drop_conn_after_recording_grant = false;
                                        close_now = true;
                                    } else {
                                        advance_ms = core.delay_start_answers_ms.pop_front().unwrap_or(0);
                                        to_enqueue.push((
                                            Some(seq),
                                            ServerFrame::JobStartGrant(StartGrant {
                                                job_id: job_id.clone(),
                                                nonce: req.nonce,
                                            }),
                                        ));
                                        if core.duplicate_grant_job.as_ref() == Some(&job_id) {
                                            core.duplicate_grant_job = None;
                                            to_enqueue.push((
                                                Some(seq),
                                                ServerFrame::JobStartGrant(StartGrant {
                                                    job_id: job_id.clone(),
                                                    nonce: req.nonce,
                                                }),
                                            ));
                                        }
                                    }
                                }
                                StartVerdict::GrantAgain => {
                                    advance_ms = core.delay_start_answers_ms.pop_front().unwrap_or(0);
                                    to_enqueue.push((
                                        Some(seq),
                                        ServerFrame::JobStartGrant(StartGrant {
                                            job_id: job_id.clone(),
                                            nonce: req.nonce,
                                        }),
                                    ));
                                    if core.duplicate_grant_job.as_ref() == Some(&job_id) {
                                        core.duplicate_grant_job = None;
                                        to_enqueue.push((
                                            Some(seq),
                                            ServerFrame::JobStartGrant(StartGrant {
                                                job_id: job_id.clone(),
                                                nonce: req.nonce,
                                            }),
                                        ));
                                    }
                                }
                                StartVerdict::Refuse(reason) => {
                                    to_enqueue.push((
                                        Some(seq),
                                        ServerFrame::JobStartRefusal(StartRefusal { job_id: job_id.clone(), reason }),
                                    ));
                                }
                            }
                        } else {
                            to_enqueue.push((
                                Some(seq),
                                ServerFrame::Error(ErrorFrame {
                                    code: ErrorFrame::NOT_ALLOWED.to_owned(),
                                    message: "unknown job".to_owned(),
                                }),
                            ));
                        }
                        if core.cancel_after_grant_job.as_ref() == Some(&job_id) {
                            core.cancel_after_grant_job = None;
                            to_enqueue.push((None, ServerFrame::JobCancel(JobRef { job_id })));
                        }
                    }
                }
                AgentFrame::JobStatus(status) => {
                    if let Some(job) = core.jobs.get_mut(&status.job_id) {
                        job.start_seen = true;
                    }
                }
                AgentFrame::JobOutput(JobOutput { job_id, offset, data, .. }) => {
                    if let Some(job) = core.jobs.get_mut(job_id) {
                        job.start_seen = true;
                        if *offset == job.output_bytes.len() as u64 {
                            job.output_bytes.extend_from_slice(&data.0);
                        }
                        let received = job.output_bytes.len() as u64;
                        if core.auto_ack_output {
                            to_enqueue.push((
                                None,
                                ServerFrame::JobOutputAck(JobOutputAck { job_id: job_id.clone(), received }),
                            ));
                        }
                    }
                }
                AgentFrame::JobResult(result) => {
                    let job_id = result.job_id.clone();
                    if let Some(job) = core.jobs.get_mut(&job_id) {
                        if result.started_ms.is_some() {
                            job.start_seen = true;
                        }
                        job.ended = true;
                        job.results.push(result.clone());
                    }
                    let left = core.result_acks_left.is_none_or(|left| left > 0);
                    core.result_acks_left = core.result_acks_left.map(|left| left.saturating_sub(1));
                    if core.auto_ack_results && left {
                        to_enqueue.push((None, ServerFrame::JobResultAck(JobRef { job_id })));
                    }
                }
                _ => {}
            }
        }

        if advance_ms > 0 {
            self.clock.advance_mono_ms(advance_ms);
        }
        for (re, frame) in to_enqueue {
            self.enqueue_frame(re, frame);
        }
        if close_now {
            self.open.store(false, Ordering::SeqCst);
            self.outbound_to_agent.push_back(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if !self.open.load(Ordering::SeqCst) {
            return Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
        }
        if let Some(ev) = self.outbound_to_agent.pop_front() {
            if matches!(ev, ChannelEvent::Closed { .. }) {
                self.open.store(false, Ordering::SeqCst);
            }
            return Ok(ev);
        }
        if !self.close_when_results_for.is_empty() {
            let done = {
                let core = self.core.lock().expect("lock core");
                self.close_when_results_for.iter().all(|id| core.jobs.get(id).is_some_and(|j| !j.results.is_empty()))
            };
            if done {
                self.open.store(false, Ordering::SeqCst);
                return Ok(ChannelEvent::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() });
            }
        }
        if let Some(next) = self.scripted_idle.pop_front() {
            return match next {
                IdleAction::SendFrame(re, frame) => {
                    let seq = self.next_server_seq;
                    self.next_server_seq += 1;
                    Ok(ChannelEvent::Text(encode_server_frame(seq, re, frame)))
                }
                IdleAction::Recv(ScriptedRecv::Text(bytes)) => Ok(ChannelEvent::Text(bytes)),
                IdleAction::Recv(ScriptedRecv::Closed { code, reason }) => {
                    self.open.store(false, Ordering::SeqCst);
                    Ok(ChannelEvent::Closed { code, reason })
                }
                IdleAction::Recv(ScriptedRecv::Tick { advance_ms }) => {
                    self.clock.advance_mono_ms(advance_ms);
                    Ok(ChannelEvent::Timeout)
                }
                IdleAction::Recv(ScriptedRecv::Resume { advance_ms, flag }) => {
                    if advance_ms > 0 {
                        self.clock.advance_mono_ms(advance_ms);
                    }
                    flag.store(true, Ordering::SeqCst);
                    Ok(ChannelEvent::Timeout)
                }
                IdleAction::Recv(ScriptedRecv::Error(err)) => {
                    self.open.store(false, Ordering::SeqCst);
                    Err(err)
                }
            };
        }

        self.idle_ticks += 1;
        if self.idle_ticks > self.max_idle_ticks {
            self.open.store(false, Ordering::SeqCst);
            return Ok(ChannelEvent::Closed { code: Some(close::GOING_AWAY), reason: "idle".to_owned() });
        }
        let step = u64::try_from(timeout.as_millis()).unwrap_or(1).max(1);
        self.clock.advance_mono_ms(step);
        Ok(ChannelEvent::Timeout)
    }

    fn send_ping(&mut self, payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.core.lock().expect("lock core").sent_pings.push(payload.to_vec());
        Ok(())
    }

    fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.open.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------------------------------------
// 1. Happy path: full lifecycle, BOM, secret custody, output cap & streaming (`PR-73`..`PR-89`, `PR-129`, `PR-144`, `PR-153`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_73_to_pr_89_pr_129_pr_144_pr_153_happy_path_full_lifecycle_and_secret_custody() {
    let mut driver = SimulatedDriver::new(1501);
    let dev = test_id(0x01);
    enroll_driver(&driver, &dev, 0x01);

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    let base = 1_760_100_000_000;
    let job_id = test_id(0x11);
    let secret_value = "SUPER-SECRET-TOKEN-VALUE-99999";
    let secret_sha = Sha256Hex::of(secret_value.as_bytes()).to_string();

    let mut offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
    offer.output_cap_bytes = 20; // cap smaller than total output (25 bytes) to prove PR-85 cap + drop count
    offer.script.env.insert("PUBLIC_VAR".to_owned(), "hello-world".to_owned());
    offer.script.env.insert("API_SECRET".to_owned(), secret_value.to_owned());
    offer.script.secret_env = vec!["API_SECRET".to_owned()];
    offer.script.stdin = Some(Bytes(b"stdin-payload".to_vec()));

    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![
            SpooledOutputChunk { stream: Stream::Stdout, data: b"0123456789".to_vec() },
            SpooledOutputChunk { stream: Stream::Stderr, data: b"abcdefghijEXTRA".to_vec() },
        ],
        exit_after_ms: Some(100),
        exit: ProcessExit::Exited(42),
    });

    // Verify params.bin exists and script carries the UTF-8 BOM (`PR-135`) right before spawn,
    // and params.bin is deleted immediately upon spawn (`PR-144` item 4).
    let storage_for_hook = driver.storage.clone();
    let jid_for_hook = job_id.clone();
    let params_existed_at_spawn = Arc::new(AtomicBool::new(false));
    let script_had_utf8_bom = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&params_existed_at_spawn);
    let bom_clone = Arc::clone(&script_had_utf8_bom);
    driver.processes.on_spawn_once(move |_spec| {
        flag_clone.store(storage_for_hook.raw_file(&job_params_path(&jid_for_hook)).is_some(), Ordering::SeqCst);
        let script_bytes = storage_for_hook.raw_file(&job_script_path(&jid_for_hook)).unwrap_or_default();
        bom_clone.store(script_bytes.starts_with(&[0xEF, 0xBB, 0xBF]), Ordering::SeqCst);
    });

    let core = MockServerCore::new();
    let open = Arc::new(AtomicBool::new(true));
    let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, open);
    sess.enqueue_offer(offer.clone());
    sess.close_when_results_for.push(job_id.clone());
    transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));

    let _ = agent.step(&mut driver, &mut transport);

    // 1. Exactly one launch, with exact env/stdin delivered as data and BOM on Windows PowerShell (`PR-135`).
    assert_eq!(driver.processes.launch_count_for(&job_id), 1);
    assert!(params_existed_at_spawn.load(Ordering::SeqCst));
    assert!(script_had_utf8_bom.load(Ordering::SeqCst), "PR-135: Windows PowerShell script must carry UTF-8 BOM");
    let spec = &driver.processes.spawned_specs[0];
    assert_eq!(spec.env.get("PUBLIC_VAR").map(String::as_str), Some("hello-world"));
    assert_eq!(spec.env.get("API_SECRET").map(String::as_str), Some(secret_value));
    assert_eq!(spec.stdin.as_deref(), Some(b"stdin-payload".as_slice()));
    assert_eq!(spec.script_rel_path, job_script_path(&job_id));
    let spec_debug = format!("{spec:?}");
    assert!(
        !spec_debug.contains(secret_value)
            && !spec_debug.contains("hello-world")
            && !spec_debug.contains("stdin-payload")
    );

    // 2. Wire order (`PR-129`): job.ack(Accepted) -> job.start_request -> job.status(running) -> job.output -> job.result.
    let core_guard = core.lock().expect("lock core");
    let frames = &core_guard.all_agent_frames;
    let pos_ack = frames
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobAck(JobAck::Accepted { job_id: id }) if id == &job_id))
        .expect("job.ack accepted");
    let pos_req = frames
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobStartRequest(r) if r.job_id == job_id))
        .expect("job.start_request");
    let pos_status = frames
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobStatus(s) if s.job_id == job_id))
        .expect("job.status");
    let pos_out = frames
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobOutput(o) if o.job_id == job_id))
        .expect("job.output");
    let pos_res = frames
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == job_id))
        .expect("job.result");
    assert!(pos_ack < pos_req && pos_req < pos_status && pos_status < pos_out && pos_out < pos_res);

    // 3. Result captures capped 20 bytes and full 25 output bytes (`PR-85`).
    let job = core_guard.jobs.get(&job_id).expect("server job");
    assert_eq!(job.output_bytes, b"0123456789abcdefghij");
    let res = &job.results[0];
    assert_eq!(res.state, AgentJobState::Finished);
    assert_eq!(res.exit_code, Some(42));
    assert!(res.started_ms.is_some());
    assert_eq!(res.output_bytes, 25);
    assert_eq!(res.output_kept_bytes, 20);
    assert_eq!(res.output_sha256, Sha256Hex::of(b"0123456789abcdefghij"));
    drop(core_guard);

    // 4. PR-144 item 4: params.bin, script, and job dir are gone after `job.result_ack`; NO parameter values
    //    (secret OR public OR stdin) ever enter `journal.cache` or logs!
    assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none());
    assert!(driver.storage.raw_file(&job_script_path(&job_id)).is_none());
    assert!(!driver.storage.all_paths().iter().any(|p| p.starts_with(&job_dir_path(&job_id))));
    let journal_raw =
        String::from_utf8_lossy(&driver.storage.raw_file(JOURNAL_PATH).expect("journal on disk")).into_owned();
    for forbidden in [secret_value, secret_sha.as_str(), "hello-world", "stdin-payload"] {
        assert!(!journal_raw.contains(forbidden), "parameter value `{forbidden}` must never enter journal.cache");
        assert!(!driver.log.contains_text(forbidden), "parameter value `{forbidden}` must never enter logs");
    }

    // 5. PR-81: entry stays in journal with `result_acked = true` until `expires_ms` is reached!
    let entry = agent.store().journal().get(&job_id).expect("retained until expires_ms");
    assert!(entry.result_acked);
    assert_eq!(entry.state, AgentJobState::Finished);
}

// ---------------------------------------------------------------------------------------------------------
// 2. Empty and corrupt journals regenerate `journal_id` and start nothing (`TM-15`, `PR-137`, `PR-153`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_137_empty_and_corrupt_journal_regenerate_id_and_never_start_without_grant() {
    let mut driver = SimulatedDriver::new(1502);
    let dev = test_id(0x02);
    enroll_driver(&driver, &dev, 0x02);

    // A. Empty journal: fresh journal_id, reminder returns Unknown, unsolicited StartGrant ignored.
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open empty");
    let first_jid = agent.store().journal_id().clone();
    let unknown_job = test_id(0x21);
    let base = 1_760_200_000_000;

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(base, 60, true),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                None,
                ServerFrame::JobOffer(JobOffer::Reminder(Reminder {
                    job_id: unknown_job.clone(),
                    expires_ms: base + 60_000,
                    received: 0,
                })),
            )),
            // Unsolicited start grant with no attempt -> ignored without error (`PR-153` item 7).
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(99),
                ServerFrame::JobStartGrant(StartGrant {
                    job_id: unknown_job.clone(),
                    nonce: StartNonce(FixedBytes([0x33; 32])),
                }),
            )),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let sent: Vec<_> = transcript
        .sent_frames()
        .iter()
        .map(|b| decode_agent_frame(b, &EffectiveLimits::BUILT_IN).expect("decode"))
        .collect();
    assert!(sent.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::JobAck(JobAck::Refused { job_id, reason: AckReason::Unknown }) if job_id == &unknown_job
    )));
    assert!(!sent.iter().any(|f| matches!(f.frame, AgentFrame::Error(_))));
    assert_eq!(driver.processes.spawn_count, 0);

    // Accept one real job so `journal.cache` holds an entry + `params.bin` + `script`.
    let known_job = test_id(0x22);
    let offer = make_offer(known_job.clone(), base - 1_000, base + 600_000);
    agent
        .store_mut()
        .journal_mut()
        .accept_offer(&driver.storage, &offer, None, driver.os_info.family, offer.output_cap_bytes, &*driver.rng)
        .expect("accept job");
    assert!(driver.storage.raw_file(&job_params_path(&known_job)).is_some());
    let valid_journal_bytes = driver.storage.raw_file(JOURNAL_PATH).expect("valid journal");

    // B. Corrupt journal in five distinct ways: each MUST regenerate a NEW journal_id, empty entries, and sweep orphans!
    let mut flipped = valid_journal_bytes.clone();
    let tag_pos = flipped.windows(7).position(|w| w == b"\"tag\":\"").expect("tag") + 9;
    flipped[tag_pos] = if flipped[tag_pos] == b'a' { b'b' } else { b'a' };

    let wrong_kind = seal_record("policy", b"{}", 4096).expect("wrong kind record");
    let invalid_invariants = seal_record(
        "journal",
        br#"{"entries":[{"accepted_seq":1,"body_sha256":"0000000000000000000000000000000000000000000000000000000000000000","bom_prepended":false,"created_ms":10,"expires_ms":20,"interpreter":"powershell","job_id":"01010101-0101-0101-0101-010101010101","output_cap_bytes":100,"result_acked":true,"state":"accepted","timeout_s":10}],"journal_id":"02020202-0202-0202-0202-020202020202","next_accepted_seq":2}"#,
        4096,
    )
    .expect("invariant-violating record");

    let corruptions: Vec<Vec<u8>> = vec![
        b"{not-valid-json".to_vec(),
        valid_journal_bytes[..valid_journal_bytes.len() / 2].to_vec(),
        flipped,
        wrong_kind,
        invalid_invariants,
    ];

    let mut prev_jid = first_jid;
    for bad_bytes in corruptions {
        // Restore orphan files to prove startup sweeps them after journal reset.
        driver.storage.overwrite_raw(job_params_path(&known_job), b"orphan-params".to_vec());
        driver.storage.overwrite_raw(job_script_path(&known_job), b"orphan-script".to_vec());
        driver.storage.overwrite_raw(JOURNAL_PATH, bad_bytes);

        let reopened = AgentLoop::open(cfg.clone(), &driver).expect("reopen corrupt");
        assert_ne!(
            reopened.store().journal_id(),
            &prev_jid,
            "PR-137: corrupt journal MUST mint a brand-new journal_id"
        );
        assert!(reopened.store().journal().is_empty());
        assert!(driver.storage.raw_file(&job_params_path(&known_job)).is_none(), "orphan params.bin swept");
        assert!(driver.storage.raw_file(&job_script_path(&known_job)).is_none(), "orphan script swept");
        prev_jid = reopened.store().journal_id().clone();
    }
    assert_eq!(driver.processes.spawn_count, 0);
}

// ---------------------------------------------------------------------------------------------------------
// 3. Rewound journal with same `journal_id` and `job_id` (`TM-15`, `PR-147`, `PR-153`, `PR-154`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_147_pr_153_pr_154_rewound_journal_same_id_ends_interrupted_and_launches_at_most_once() {
    let mut driver = SimulatedDriver::new(1503);
    let dev = test_id(0x03);
    enroll_driver(&driver, &dev, 0x03);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent1 = AgentLoop::open(cfg.clone(), &driver).expect("open agent1");
    let original_jid = agent1.store().journal_id().clone();

    let base = 1_760_300_000_000;
    let job_id = test_id(0x31);
    let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

    // Take Snapshot A BEFORE acceptance (same journal_id, empty journal).
    let snap_before_accept = driver.storage.snapshot();

    // Capture Snapshot B IMMEDIATELY after `journal.cache` commits `Accepted` (same journal_id, J = Accepted).
    let storage_for_snap = driver.storage.clone();
    let snap_after_accept: Arc<Mutex<Option<StorageSnapshot>>> = Arc::new(Mutex::new(None));
    let snap_slot = Arc::clone(&snap_after_accept);
    driver.storage.on_commit_once(JOURNAL_PATH, move || {
        *snap_slot.lock().expect("snap lock") = Some(storage_for_snap.snapshot());
    });

    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"run-once-only".to_vec() }],
        exit_after_ms: Some(50),
        exit: ProcessExit::Exited(0),
    });

    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    {
        let open = Arc::new(AtomicBool::new(true));
        let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, open);
        sess.enqueue_offer(offer.clone());
        sess.close_when_results_for.push(job_id.clone());
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent1.step(&mut driver, &mut transport);
    }

    assert_eq!(driver.processes.launch_count_for(&job_id), 1, "original run launches once");
    let snap_accepted = snap_after_accept.lock().expect("lock").clone().expect("captured Accepted snapshot");

    // --- Subcase A: Rewind disk to Snapshot B (same journal_id, J = Accepted, params.bin still present) ---
    driver.storage.restore(&snap_accepted);
    let mut agent2 = AgentLoop::open(cfg.clone(), &driver).expect("open rewound agent2");
    assert_eq!(agent2.store().journal_id(), &original_jid, "rewound copy keeps same journal_id");
    assert_eq!(agent2.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Accepted));

    // Offline step MUST start nothing (zero offline starts, `PR-78`, `PR-108`).
    transport.push_channel_error(TransportError::DnsFailed);
    let _ = agent2.step(&mut driver, &mut transport);
    assert_eq!(driver.processes.launch_count_for(&job_id), 1, "zero offline starts on rewound Accepted journal");

    // Connect rewound agent2 -> sends job.start_request with fresh nonce_2 != nonce_1 -> server refuses
    // `AlreadyGranted` -> agent2 records `Interrupted` with `started_ms: None` and NEVER spawns!
    let results_before = core.lock().expect("lock").jobs.get(&job_id).expect("job").results.len();
    {
        let open = Arc::new(AtomicBool::new(true));
        let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base + 120_000, open);
        sess.max_idle_ticks = 10;
        transport.push_custom_session(make_welcome(base + 120_000, 60, true), Box::new(sess));
        let _ = agent2.step(&mut driver, &mut transport);
    }

    assert_eq!(driver.processes.launch_count_for(&job_id), 1, "TM-15: rewound journal MUST NOT launch a second time");
    assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none(), "params.bin deleted on refusal");
    let rewound_entry = agent2.store().journal().get(&job_id).expect("entry");
    assert_eq!(rewound_entry.state, AgentJobState::Interrupted);
    let rewound_res = rewound_entry.result.as_ref().expect("result");
    assert_eq!(rewound_res.started_ms, None, "PR-154: AlreadyGranted outcome has started_ms = null");
    assert_eq!(rewound_res.exit_code, None);
    {
        let cg = core.lock().expect("lock");
        let job = cg.jobs.get(&job_id).expect("job");
        assert_eq!(job.results.len(), results_before + 1);
        assert_eq!(job.results.last().expect("last").state, AgentJobState::Interrupted);
        assert_ne!(job.start_requests[0].1, job.start_requests[1].1, "new process minted distinct nonce");
    }

    // --- Subcase B: Rewind disk to Snapshot A (before acceptance, same journal_id) + server re-offers full offer ---
    driver.storage.restore(&snap_before_accept);
    let mut agent3 = AgentLoop::open(cfg, &driver).expect("open rewound agent3");
    assert_eq!(agent3.store().journal_id(), &original_jid);
    assert!(agent3.store().journal().is_empty());
    {
        let open = Arc::new(AtomicBool::new(true));
        let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base + 240_000, open);
        sess.enqueue_offer(offer);
        sess.max_idle_ticks = 10;
        transport.push_custom_session(make_welcome(base + 240_000, 60, true), Box::new(sess));
        let _ = agent3.step(&mut driver, &mut transport);
    }
    assert_eq!(
        driver.processes.launch_count_for(&job_id),
        1,
        "TM-15: pre-acceptance rewind still launches at most once"
    );
    assert_eq!(agent3.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Interrupted));
}

// ---------------------------------------------------------------------------------------------------------
// 4. Kill agent between every pair of journal writes and process events (`TM-15`, `PR-141`, `PR-144`, `PR-147`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_141_pr_144_pr_147_kill_between_every_journal_write_and_process_event() {
    let base = 1_760_400_000_000;
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));

    // Kill 1 & 2: fail between `script` -> `params.bin` -> `journal(Accepted)`, restart sweeps orphans, runs once.
    for (seed, job_byte, fail_path_fn) in
        [(1504u64, 0x41u8, job_params_path as fn(&Id) -> String), (1505u64, 0x42u8, |_| JOURNAL_PATH.to_owned())]
    {
        let mut driver = SimulatedDriver::new(seed);
        let dev = test_id(job_byte);
        enroll_driver(&driver, &dev, job_byte);
        let job_id = test_id(job_byte + 0x10);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        driver.storage.inject_fault(FaultRule::once(
            fail_path_fn(&job_id),
            WriteFault::ReplaceFile { error: StorageError::InterruptedReplace, leave_temp_orphan: true },
        ));
        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer.clone());
            sess.max_idle_ticks = 5;
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);
        assert!(agent.store().journal().get(&job_id).is_none());

        // Reboot agent -> sweeps orphan temp/script/params; server re-offers -> runs exactly once!
        let mut agent_restarted = AgentLoop::open(cfg.clone(), &driver).expect("restart");
        assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none());
        assert!(driver.storage.raw_file(&job_script_path(&job_id)).is_none());
        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(10),
            exit: ProcessExit::Exited(0),
        });
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = agent_restarted.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);
    }

    // Kill 3: kill right after `journal(Accepted)` commits and BEFORE `job.ack(Accepted)` reaches server (lost ack).
    {
        let mut driver = SimulatedDriver::new(1506);
        let dev = test_id(0x43);
        enroll_driver(&driver, &dev, 0x43);
        let job_id = test_id(0x53);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");

        let open1 = Arc::new(AtomicBool::new(true));
        let open1_kill = Arc::clone(&open1);
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            // Instant kill before `job.ack` can even be sent!
            open1_kill.store(false, Ordering::SeqCst);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, open1);
            sess.enqueue_offer(offer.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);
        assert!(core.lock().expect("lock").jobs.get(&job_id).expect("job").acks.is_empty(), "job.ack was lost");

        // Fresh process restarts, server re-offers full offer -> answers Duplicate { Accepted }, runs ONCE!
        let mut restarted = AgentLoop::open(cfg.clone(), &driver).expect("restart");
        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(10),
            exit: ProcessExit::Exited(0),
        });
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = restarted.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);
        let cg = core.lock().expect("lock");
        let job = cg.jobs.get(&job_id).expect("job");
        assert!(matches!(job.acks.first(), Some(JobAck::Duplicate { state: AgentJobState::Accepted, .. })));
        assert_eq!(job.results[0].state, AgentJobState::Finished);
    }

    // Kill 4: kill after server records grant for nonce_1 and BEFORE agent receives `job.start_grant`.
    {
        let mut driver = SimulatedDriver::new(1507);
        let dev = test_id(0x44);
        enroll_driver(&driver, &dev, 0x44);
        let job_id = test_id(0x54);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");

        let core = MockServerCore::new();
        core.lock().expect("lock").drop_conn_after_recording_grant = true;
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);

        // Agent process dies and restarts -> fresh nonce_2 is refused `AlreadyGranted` -> `Interrupted`, 0 launches!
        let mut restarted = AgentLoop::open(cfg.clone(), &driver).expect("restart");
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = restarted.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);
        let cg = core.lock().expect("lock");
        let res = &cg.jobs.get(&job_id).expect("job").results[0];
        assert_eq!(res.state, AgentJobState::Interrupted);
        assert_eq!(res.started_ms, None);
    }

    // Kill 5: kill right after durable `journal(Running)` and BEFORE `spawn` (`PR-141`).
    {
        let mut driver = SimulatedDriver::new(1508);
        let dev = test_id(0x45);
        enroll_driver(&driver, &dev, 0x45);
        let job_id = test_id(0x55);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");

        let storage_snap = driver.storage.clone();
        let snap_at_running: Arc<Mutex<Option<StorageSnapshot>>> = Arc::new(Mutex::new(None));
        let snap_slot = Arc::clone(&snap_at_running);
        let open1 = Arc::new(AtomicBool::new(true));
        let open1_kill = Arc::clone(&open1);
        // Hook 1 fires on `Accepted` (no-op), Hook 2 fires on `Running` -> snaps disk & kills connection!
        driver.storage.on_commit_once(JOURNAL_PATH, || {});
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            *snap_slot.lock().expect("lock") = Some(storage_snap.snapshot());
            open1_kill.store(false, Ordering::SeqCst);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, open1);
            sess.enqueue_offer(offer);
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0, "second check blocked spawn after disconnect");

        // Restore the exact disk snapshot taken right after `journal(Running)` and restart fresh process!
        driver.storage.restore(snap_at_running.lock().expect("lock").as_ref().expect("snap"));
        let mut restarted = AgentLoop::open(cfg.clone(), &driver).expect("restart");
        assert_eq!(restarted.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Interrupted));
        assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none(), "startup cleaned params.bin");
        assert!(driver.storage.raw_file(&job_script_path(&job_id)).is_none(), "startup cleaned script");

        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = restarted.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);
        assert_eq!(
            core.lock().expect("lock").jobs.get(&job_id).expect("job").results[0].state,
            AgentJobState::Interrupted
        );
    }

    // Kill 6 & 7: kill mid-run AFTER `spawn` and AFTER `output.spool` was written (before exit).
    // Startup recovery MUST recover the spooled pre-crash output (`PR-85`), mark `Interrupted`, and NEVER re-run!
    {
        let mut driver = SimulatedDriver::new(1509);
        let dev = test_id(0x46);
        enroll_driver(&driver, &dev, 0x46);
        let job_id = test_id(0x56);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");

        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"pre-crash-output".to_vec() }],
            exit_after_ms: None, // stays running until agent is killed
            exit: ProcessExit::Exited(0),
        });

        let core = MockServerCore::new();
        core.lock().expect("lock").auto_ack_output = false; // don't ack yet; simulate crash mid-run
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.max_idle_ticks = 4; // poll drains output to `output.spool`, then agent crashes
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);

        // Simulate abrupt agent death (OS kills child tree per PR-141) and fresh restart.
        driver.processes.kill_all();
        let mut restarted = AgentLoop::open(cfg.clone(), &driver).expect("restart");
        let recovered = restarted.store().journal().get(&job_id).expect("recovered entry");
        assert_eq!(recovered.state, AgentJobState::Interrupted);
        let res = recovered.result.as_ref().expect("recovered result");
        assert_eq!(res.started_ms, None);
        assert_eq!(res.output_kept_bytes, b"pre-crash-output".len() as u64);
        assert_eq!(res.output_sha256, Sha256Hex::of(b"pre-crash-output"));

        core.lock().expect("lock").auto_ack_output = true;
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = restarted.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1, "NEVER re-executed after crash");
        let cg = core.lock().expect("lock");
        let job = cg.jobs.get(&job_id).expect("job");
        assert_eq!(job.output_bytes, b"pre-crash-output");
        assert_eq!(job.results[0].state, AgentJobState::Interrupted);
    }

    // Kill 8: kill after `journal(Finished)` commits and BEFORE `job.result` is acknowledged -> resends result, 1 launch.
    {
        let mut driver = SimulatedDriver::new(1510);
        let dev = test_id(0x47);
        enroll_driver(&driver, &dev, 0x47);
        let job_id = test_id(0x57);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");

        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"finished-before-crash".to_vec() }],
            exit_after_ms: Some(10),
            exit: ProcessExit::Exited(0),
        });

        let core = MockServerCore::new();
        core.lock().expect("lock").auto_ack_results = false; // result ack lost!
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);
        assert!(!agent.store().journal().get(&job_id).expect("entry").result_acked);

        // Restart fresh agent -> flushes unacked result from spool/journal and receives `job.result_ack`!
        let mut restarted = AgentLoop::open(cfg, &driver).expect("restart");
        core.lock().expect("lock").auto_ack_results = true;
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.max_idle_ticks = 6;
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = restarted.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);
        assert!(restarted.store().journal().get(&job_id).expect("entry").result_acked);
        assert_eq!(restarted.store().spool_len(), 0);
    }
}

// ---------------------------------------------------------------------------------------------------------
// 5. Missing/corrupt parameter & script files and spawn failure (`TM-15`, `PR-144` item 4, `TM-40`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_144_missing_and_corrupt_parameter_and_script_files_end_failed_to_start() {
    let base = 1_760_500_000_000;
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));

    // Subcase A & B & D: missing params.bin, corrupt params.bin, tampered script before start_request.
    for (idx, tamper) in [(0x61u8, "delete_params"), (0x62u8, "corrupt_params"), (0x63u8, "tamper_script")] {
        let mut driver = SimulatedDriver::new(1520 + u64::from(idx));
        let dev = test_id(idx);
        enroll_driver(&driver, &dev, idx);
        let job_id = test_id(idx + 0x10);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

        // Pre-accept job in journal so we can tamper files before connecting.
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        agent
            .store_mut()
            .journal_mut()
            .accept_offer(&driver.storage, &offer, None, driver.os_info.family, offer.output_cap_bytes, &*driver.rng)
            .expect("accept");

        match tamper {
            "delete_params" => {
                driver.storage.remove_file(&job_params_path(&job_id)).expect("remove params");
            }
            "corrupt_params" => {
                driver.storage.overwrite_raw(job_params_path(&job_id), b"corrupt-params".to_vec());
            }
            "tamper_script" => {
                driver.storage.overwrite_raw(job_script_path(&job_id), b"evil-replacement-script".to_vec());
            }
            _ => unreachable!(),
        }

        let core = MockServerCore::new();
        core.lock().expect("lock").jobs.insert(job_id.clone(), ServerJobState::new(offer.expires_ms));
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }

        assert_eq!(driver.processes.spawn_count, 0, "{tamper}: must never spawn");
        let cg = core.lock().expect("lock");
        let job = cg.jobs.get(&job_id).expect("job");
        assert!(job.start_requests.is_empty(), "{tamper}: must detect missing/corrupt input before asking for a grant");
        assert_eq!(job.results[0].state, AgentJobState::FailedToStart);
        assert_eq!(job.results[0].started_ms, None);
        assert_eq!(job.results[0].exit_code, None);
    }

    // Subcase C: params.bin disappears AFTER `job.start_request` and BEFORE `job.start_grant` is handled!
    {
        let mut driver = SimulatedDriver::new(1524);
        let dev = test_id(0x64);
        enroll_driver(&driver, &dev, 0x64);
        let job_id = test_id(0x74);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        let storage_for_cb = driver.storage.clone();
        let jid_for_cb = job_id.clone();
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.on_start_request_sent = Some(Box::new(move |_seq, _req| {
                let _ = storage_for_cb.remove_file(&job_params_path(&jid_for_cb));
            }));
            sess.enqueue_offer(offer);
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.spawn_count, 0);
        let cg = core.lock().expect("lock");
        let res = &cg.jobs.get(&job_id).expect("job").results[0];
        assert_eq!(res.state, AgentJobState::FailedToStart);
        assert_eq!(res.started_ms, None);
    }

    // Subcase E: `ProcessRunner::spawn` returns `Err(ProcessError::SpawnFailed)` -> `FailedToStart`, params cleaned.
    {
        let mut driver = SimulatedDriver::new(1525);
        let dev = test_id(0x65);
        enroll_driver(&driver, &dev, 0x65);
        let job_id = test_id(0x75);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        driver.processes.push_plan(SimulatedProcessPlan::Fail(ProcessError::SpawnFailed));

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.spawn_count, 0);
        assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none());
        let cg = core.lock().expect("lock");
        let res = &cg.jobs.get(&job_id).expect("job").results[0];
        assert_eq!(res.state, AgentJobState::FailedToStart);
        assert_eq!(res.started_ms, None);
    }
}

// ---------------------------------------------------------------------------------------------------------
// 6. Disconnect after start grant & before spawn -> resume same nonce, ignore delayed grant (`TM-15`, `PR-147`, `PR-153`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_147_pr_153_disconnect_after_grant_before_spawn_resumes_same_nonce_and_ignores_delayed_grant() {
    let mut driver = SimulatedDriver::new(1530);
    let dev = test_id(0x81);
    enroll_driver(&driver, &dev, 0x81);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let base = 1_760_600_000_000;
    let job_id = test_id(0x82);
    let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Session 1: grant arrives -> 1st check passes -> `journal(Running)` commits -> connection drops BEFORE 2nd check!
    let open1 = Arc::new(AtomicBool::new(true));
    let open1_drop = Arc::clone(&open1);
    driver.storage.on_commit_once(JOURNAL_PATH, || {}); // 1st journal write is `Accepted`
    driver.storage.on_commit_once(JOURNAL_PATH, move || {
        // 2nd journal write is `Running`: abruptly drop connection before the 2nd check!
        open1_drop.store(false, Ordering::SeqCst);
    });

    {
        let mut sess1 = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, open1);
        sess1.enqueue_offer(offer);
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess1));
        let _ = agent.step(&mut driver, &mut transport);
    }

    // Assertions after disconnect between grant and spawn:
    assert_eq!(driver.processes.launch_count_for(&job_id), 0, "PR-153: 2nd check saw closed conn -> 0 spawns!");
    assert_eq!(agent.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Running));
    assert!(agent.job_handler().has_unspent_attempt(&job_id), "still-waiting process retains unspent nonce");
    assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_some(), "params.bin kept until spawn");

    // Offline period: MUST start nothing (zero offline starts!).
    transport.push_channel_error(TransportError::DnsFailed);
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(driver.processes.launch_count_for(&job_id), 0, "zero offline starts while disconnected");

    // Extract original `(req_seq_1, nonce_1)` so Session 2 can also inject a delayed copy of the original grant!
    let (req_seq_1, nonce_1) = *core.lock().expect("lock").recorded_first_grants.get(&job_id).expect("grant 1");

    // Session 2: agent reconnects, answers reminder with `Duplicate { Running }` and NO `job.status`,
    // re-requests with the SAME `nonce_1`, ignores a delayed grant with old `re`, accepts the resumed grant
    // for `re = req_seq_2`, spawns ONCE, and ignores a duplicate grant sent right after!
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"resumed-once".to_vec() }],
        exit_after_ms: Some(100),
        exit: ProcessExit::Exited(0),
    });
    core.lock().expect("lock").duplicate_grant_job = Some(job_id.clone());

    {
        let open2 = Arc::new(AtomicBool::new(true));
        let mut sess2 = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base + 60_000, open2);
        // Enqueue a reminder first (`PR-153` item 4: answers Duplicate { Running }, sends no job.status).
        sess2.enqueue_frame(
            None,
            ServerFrame::JobOffer(JobOffer::Reminder(Reminder {
                job_id: job_id.clone(),
                expires_ms: base + 600_000,
                received: 0,
            })),
        );
        // Inject a delayed original grant carrying old `re` (wrong `re` on conn 2!) — must be ignored.
        let delayed_grant_seq_re = req_seq_1 + 500;
        sess2.enqueue_frame(
            Some(delayed_grant_seq_re),
            ServerFrame::JobStartGrant(StartGrant { job_id: job_id.clone(), nonce: nonce_1 }),
        );
        sess2.close_when_results_for.push(job_id.clone());
        transport.push_custom_session(make_welcome(base + 60_000, 60, true), Box::new(sess2));
        let _ = agent.step(&mut driver, &mut transport);
    }

    assert_eq!(
        driver.processes.launch_count_for(&job_id),
        1,
        "TM-15: job launches EXACTLY ONCE across resumed grant, delayed original grant, and duplicate grant"
    );
    let cg = core.lock().expect("lock");
    let job = cg.jobs.get(&job_id).expect("job");
    assert_eq!(job.start_requests.len(), 2);
    assert_eq!(job.start_requests[0].1, job.start_requests[1].1, "resumed under the EXACT SAME nonce");
    assert!(job.acks.iter().any(|a| matches!(a, JobAck::Duplicate { state: AgentJobState::Running, .. })));
    // PR-153 item 4: exactly ONE `job.status`, emitted AFTER the 2nd (resumed) start request — NEVER before!
    let status_positions: Vec<usize> = cg
        .all_agent_frames
        .iter()
        .enumerate()
        .filter_map(|(i, f)| matches!(&f.frame, AgentFrame::JobStatus(s) if s.job_id == job_id).then_some(i))
        .collect();
    let req_positions: Vec<usize> = cg
        .all_agent_frames
        .iter()
        .enumerate()
        .filter_map(|(i, f)| matches!(&f.frame, AgentFrame::JobStartRequest(r) if r.job_id == job_id).then_some(i))
        .collect();
    assert_eq!(status_positions.len(), 1);
    assert_eq!(req_positions.len(), 2);
    assert!(status_positions[0] > req_positions[1], "no job.status before process was spawned on resumed grant");
    assert_eq!(job.results.len(), 1);
    assert_eq!(job.results[0].state, AgentJobState::Finished);
    assert!(job.results[0].started_ms.is_some());
}

// ---------------------------------------------------------------------------------------------------------
// 7. Stale start grants (30s boundary), wrong nonce, and 1-in-30s per-connection rate limit (`PR-153`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_153_stale_start_grants_30s_boundary_and_per_connection_retry_rate_limit() {
    let mut driver = SimulatedDriver::new(1540);
    let dev = test_id(0x91);
    enroll_driver(&driver, &dev, 0x91);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let base = 1_760_700_000_000;
    let job_id = test_id(0x92);
    let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

    let core = MockServerCore::new();
    // 1st start request gets answered at EXACTLY +30,000 ms -> stale (`!start_answer_in_time`)!
    // Agent must ignore it, re-request at >= 30,000 ms with SAME nonce, and succeed when 2nd answer arrives at +29,999 ms!
    core.lock().expect("lock").delay_start_answers_ms = VecDeque::from([30_000, 29_999]);

    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(10),
        exit: ProcessExit::Exited(0),
    });

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    {
        let mut sess =
            MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
        sess.enqueue_offer(offer);
        // Also send a grant with a WRONG nonce right away -> must be ignored without unbinding.
        sess.enqueue_frame(
            Some(3),
            ServerFrame::JobStartGrant(StartGrant {
                job_id: job_id.clone(),
                nonce: StartNonce(FixedBytes([0xee; 32])),
            }),
        );
        sess.close_when_results_for.push(job_id.clone());
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }

    assert_eq!(driver.processes.launch_count_for(&job_id), 1);
    let cg = core.lock().expect("lock");
    let job = cg.jobs.get(&job_id).expect("job");
    assert_eq!(job.start_requests.len(), 2, "stale 30,000 ms grant ignored -> retried once");
    assert_eq!(job.start_requests[0].1, job.start_requests[1].1, "retried with SAME nonce");
    assert_eq!(job.results[0].state, AgentJobState::Finished);
    drop(cg);

    // Subcase B: clock advances past 30 s DURING `journal(Running)` write -> 2nd check rejects it!
    let job2 = test_id(0x93);
    let offer2 = make_offer(job2.clone(), base, base + 600_000);
    let clock_hook = Arc::clone(&driver.clock);
    driver.storage.on_commit_once(JOURNAL_PATH, || {}); // Accepted
    driver.storage.on_commit_once(JOURNAL_PATH, move || {
        // Running write took 30,000 ms -> 2nd check MUST fail and NOT spawn on that grant!
        clock_hook.advance_mono_ms(30_000);
    });
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(10),
        exit: ProcessExit::Exited(0),
    });
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 100_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(offer2);
        sess.close_when_results_for.push(job2.clone());
        transport.push_custom_session(make_welcome(base + 100_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job2), 1);
    assert_eq!(
        core.lock().expect("lock").jobs.get(&job2).expect("job2").start_requests.len(),
        2,
        "2nd check rejected stale grant after slow journal write, then cleanly resumed on 2nd request"
    );

    // Subcase C: `error` `internal` answering `job.start_request` unbinds attempt, suppresses retry for < 30 s,
    // and retries cleanly once 30,000 ms have passed (`PR-153` item 5, `PR-154`).
    let job3 = test_id(0x94);
    let offer3 = make_offer(job3.clone(), base + 150_000, base + 600_000);
    core.lock().expect("lock").error_next_start_request = Some(ErrorFrame::INTERNAL.to_owned());
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 200_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(offer3);
        // Advance only 10 seconds (< 30 s rate limit) -> must NOT send a 2nd request yet!
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 10_000 }));
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Closed {
            code: Some(close::GOING_AWAY),
            reason: "done".to_owned(),
        }));
        transport.push_custom_session(make_welcome(base + 200_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job3), 0);
    assert_eq!(
        core.lock().expect("lock").jobs.get(&job3).expect("job3").start_requests.len(),
        1,
        "PR-153 item 5: at most 1 request in 30 s on one connection"
    );

    // Same connection cooldown proof: start fresh job4, inject `error` `internal` on job4's 1st request,
    // tick +10 s (still 1 request), then tick +20 s (total 30,000 ms) -> 2nd request fires on the SAME
    // connection and completes!
    let job4 = test_id(0x95);
    let offer4 = make_offer(job4.clone(), base + 250_000, base + 900_000);
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(10),
        exit: ProcessExit::Exited(0),
    });
    // Also clean up job3 by letting it complete on this reconnect.
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(10),
        exit: ProcessExit::Exited(0),
    });
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 260_000,
            Arc::new(AtomicBool::new(true)),
        );
        let core_cb = Arc::clone(&core);
        let job4_cb = job4.clone();
        let mut injected_job4_err = false;
        sess.on_start_request_sent = Some(Box::new(move |_seq, req| {
            if req.job_id == job4_cb && !injected_job4_err {
                injected_job4_err = true;
                core_cb.lock().expect("lock").error_next_start_request = Some(ErrorFrame::INTERNAL.to_owned());
            }
        }));
        sess.enqueue_offer(offer4);
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 10_000 }));
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 20_000 }));
        sess.close_when_results_for.extend([job3.clone(), job4.clone()]);
        transport.push_custom_session(make_welcome(base + 260_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job4), 1);
    assert_eq!(core.lock().expect("lock").jobs.get(&job4).expect("job4").start_requests.len(), 2);
}

// ---------------------------------------------------------------------------------------------------------
// 8. All `PR-154` refusal reasons, `error` `not_allowed`, and post-spawn refusal ignored
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_154_all_start_refusal_reasons_not_allowed_and_post_spawn_refusal_ignored() {
    let mut driver = SimulatedDriver::new(1550);
    let dev = test_id(0xa1);
    enroll_driver(&driver, &dev, 0xa1);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let base = 1_760_800_000_000;
    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Four refusal reasons + `error` `not_allowed` matching bound seq -> exact PR-154 outcomes, 0 launches!
    let cases = [
        (test_id(0xa2), StartRefusalReason::AlreadyGranted, AgentJobState::Interrupted),
        (test_id(0xa3), StartRefusalReason::Cancelled, AgentJobState::Cancelled),
        (test_id(0xa4), StartRefusalReason::Expired, AgentJobState::Expired),
        (test_id(0xa5), StartRefusalReason::Ended, AgentJobState::Cancelled),
    ];

    for (job_id, reason, expected_state) in &cases {
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        {
            let mut cg = core.lock().expect("lock");
            let mut st = ServerJobState::new(offer.expires_ms);
            match reason {
                StartRefusalReason::AlreadyGranted => st.granted_under = Some(Sha256Hex::of(b"other-nonce")),
                StartRefusalReason::Cancelled => st.cancel_recorded = true,
                StartRefusalReason::Expired => st.expired_recorded = true,
                StartRefusalReason::Ended => st.ended = true,
            }
            cg.jobs.insert(job_id.clone(), st);
        }

        let mut sess =
            MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
        sess.enqueue_offer(offer);
        sess.close_when_results_for.push(job_id.clone());
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);

        assert_eq!(driver.processes.launch_count_for(job_id), 0);
        assert!(driver.storage.raw_file(&job_params_path(job_id)).is_none());
        let cg = core.lock().expect("lock");
        let res = &cg.jobs.get(job_id).expect("job").results[0];
        assert_eq!(res.state, *expected_state);
        assert_eq!(res.started_ms, None);
        assert_eq!(res.exit_code, None);
    }

    // `error` `not_allowed` matching bound `request_seq` -> `Cancelled` (`started_ms: None`), 0 launches (`PR-154`).
    let job_na = test_id(0xa6);
    let offer_na = make_offer(job_na.clone(), base - 1_000, base + 600_000);
    core.lock().expect("lock").error_next_start_request = Some(ErrorFrame::NOT_ALLOWED.to_owned());
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 10_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(offer_na);
        sess.close_when_results_for.push(job_na.clone());
        transport.push_custom_session(make_welcome(base + 10_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job_na), 0);
    let cg = core.lock().expect("lock");
    let na_res = &cg.jobs.get(&job_na).expect("job").results[0];
    assert_eq!(na_res.state, AgentJobState::Cancelled);
    assert_eq!(na_res.started_ms, None);
    drop(cg);

    // Late `job.start_refusal` arriving AFTER nonce is spent and process is running MUST be ignored (`PR-154`).
    let job_live = test_id(0xa7);
    let offer_live = make_offer(job_live.clone(), base, base + 600_000);
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"still-running".to_vec() }],
        exit_after_ms: Some(200),
        exit: ProcessExit::Exited(0),
    });
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 20_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(offer_live);
        // After grant + spawn, deliver a late `AlreadyGranted` refusal -> must NOT terminate or overwrite!
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 }));
        sess.scripted_idle.push_back(IdleAction::SendFrame(
            Some(2),
            ServerFrame::JobStartRefusal(StartRefusal {
                job_id: job_live.clone(),
                reason: StartRefusalReason::AlreadyGranted,
            }),
        ));
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 200 }));
        sess.close_when_results_for.push(job_live.clone());
        transport.push_custom_session(make_welcome(base + 20_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job_live), 1);
    let cg = core.lock().expect("lock");
    let live_res = &cg.jobs.get(&job_live).expect("job").results[0];
    assert_eq!(live_res.state, AgentJobState::Finished, "late refusal after spawn must be ignored");
    assert_eq!(live_res.exit_code, Some(0));
}

/// PR-195, PR-104, PR-105, PR-112 (`P1.11`): while a script runs, the agent never waits longer than 60 seconds of its own
/// accord, however far the ceiling has doubled. A script that ends during a wait leaves that wait alone, and the
/// next one is drawn from the ceiling as it was.
#[test]
fn p1_11_pr_195_pr_112_a_running_script_holds_the_agents_waits_to_a_minute() {
    let mut driver = SimulatedDriver::new(1112);
    enroll_driver(&driver, &test_id(0x71), 0x71);
    let mut agent =
        AgentLoop::open(AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0)), &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let base = 1_760_600_000_000;
    let job_id = test_id(0x72);
    let mut offline_wait = |agent: &mut AgentLoop, driver: &mut SimulatedDriver| {
        transport.push_channel_error(TransportError::DnsFailed);
        match agent.step(driver, &mut transport) {
            LoopStep::SessionEnded { wait_ms, .. } => wait_ms,
            other => panic!("expected a failed attempt, got {other:?}"),
        }
    };

    // No script runs: the ceiling doubles to 15 minutes.
    let waits: Vec<u64> = (0..6).map(|_| offline_wait(&mut agent, &mut driver)).collect();
    assert!((450_000..=900_000).contains(&waits[5]), "ceiling at 15 minutes: {waits:?}");

    // A short connection starts a script of ten minutes and drops. PR-105 does not reset the ceiling.
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(600_000),
        exit: ProcessExit::Exited(0),
    });
    let started = driver.clock.now_ms();
    let mut online = SimulatedTransport::new(Arc::clone(&driver.clock));
    let mut sess =
        MockJobSession::new(MockServerCore::new(), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
    sess.enqueue_offer(FullOffer { timeout_s: 3_600, ..make_offer(job_id.clone(), base - 1_000, base + 600_000) });
    sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Closed { code: Some(1006), reason: String::new() }));
    online.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
    let LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1006), wait_ms } =
        agent.step(&mut driver, &mut online)
    else {
        panic!("the connection drops");
    };
    assert_eq!(driver.processes.launch_count_for(&job_id), 1);
    assert!((30_000..=60_000).contains(&wait_ms), "the wait after the drop: {wait_ms}");

    // Every wait drawn while it runs is one of 30 to 60 seconds, and the last of them outlives the script.
    let mut while_running = 0;
    while driver.processes.active_count() > 0 {
        let wait_ms = offline_wait(&mut agent, &mut driver);
        assert!((30_000..=60_000).contains(&wait_ms), "a wait while the script runs: {wait_ms}");
        while_running += 1;
    }
    assert!(while_running >= 9, "ten minutes hold at least nine such waits, had {while_running}");
    let ended = driver.clock.now_ms() - started;
    assert!((600_000..=661_000).contains(&ended), "the last wait was neither cut short nor extended: {ended}");

    // The result is still unsent. That is no running script: the normal waits are back.
    assert_eq!(agent.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Finished));
    let after = offline_wait(&mut agent, &mut driver);
    assert!((450_000..=900_000).contains(&after), "the normal wait after the script: {after}");
}

#[test]
fn si_60_a_script_that_runs_when_the_pc_joins_goes_on_to_its_end() {
    let mut driver = SimulatedDriver::new(1113);
    enroll_driver(&driver, &test_id(0x71), 0x71);
    let mut agent =
        AgentLoop::open(AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0)), &driver).expect("open");
    let base = 1_760_600_000_000;
    let job_id = test_id(0x72);
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(300_000),
        exit: ProcessExit::Exited(0),
    });
    let mut online = SimulatedTransport::new(Arc::clone(&driver.clock));
    let mut sess =
        MockJobSession::new(MockServerCore::new(), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
    sess.enqueue_offer(FullOffer { timeout_s: 3_600, ..make_offer(job_id.clone(), base - 1_000, base + 600_000) });
    sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Closed { code: Some(1006), reason: String::new() }));
    online.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
    agent.step(&mut driver, &mut online);
    assert_eq!((driver.processes.launch_count_for(&job_id), driver.processes.active_count()), (1, 1));

    let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]).public_key();
    driver.trust_requests.push_back(LocalTrustRequest {
        request_id: test_id(0x73),
        action: LocalTrustAction::Join(TrustAnchor::new(test_id(0x74), root, 1).expect("an anchor")),
        clock_confirmed: true,
    });
    while driver.processes.active_count() > 0 {
        online.push_channel_error(TransportError::DnsFailed);
        agent.step(&mut driver, &mut online);
    }
    assert_eq!(driver.trust_answers, [LocalTrustOutcome::Done]);
    assert!(!agent.trust().allows_unsigned());
    assert_eq!((driver.processes.kill_tree_count, driver.processes.kill_all_count), (0, 0), "nobody ended it");
    assert_eq!(agent.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Finished));
}

// ---------------------------------------------------------------------------------------------------------
// 9. Cancellation at every stage, grant/cancel crossing, and `4403` revocation (`TM-15`, `PR-82`, `PR-112`, `PR-156`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_82_pr_112_pr_156_cancellation_grant_cancel_crossing_and_revocation() {
    let mut driver = SimulatedDriver::new(1560);
    let dev = test_id(0xb1);
    enroll_driver(&driver, &dev, 0xb1);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let base = 1_760_900_000_000;
    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Order A (`PR-156` item 6): `job.cancel` arrives BEFORE `job.start_grant` -> attempt discarded, grant ignored, 0 spawns!
    let job_a = test_id(0xb2);
    let offer_a = make_offer(job_a.clone(), base - 1_000, base + 600_000);
    core.lock().expect("lock").cancel_before_grant_job = Some(job_a.clone());
    {
        let mut sess =
            MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
        sess.enqueue_offer(offer_a);
        sess.close_when_results_for.push(job_a.clone());
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job_a), 0, "cancel before grant -> 0 launches");
    let cg = core.lock().expect("lock");
    let res_a = &cg.jobs.get(&job_a).expect("job_a").results[0];
    assert_eq!(res_a.state, AgentJobState::Cancelled);
    assert_eq!(res_a.started_ms, None);
    drop(cg);
    assert!(driver.storage.raw_file(&job_params_path(&job_a)).is_none());

    // Order B (`PR-156` item 6): `job.start_grant` arrives BEFORE `job.cancel` -> process spawns (1), then cancel kills tree!
    let job_b = test_id(0xb3);
    let offer_b = make_offer(job_b.clone(), base, base + 600_000);
    core.lock().expect("lock").cancel_after_grant_job = Some(job_b.clone());
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"partial-before-cancel".to_vec() }],
        exit_after_ms: None,
        exit: ProcessExit::Exited(0),
    });
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 10_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(offer_b);
        sess.close_when_results_for.push(job_b.clone());
        transport.push_custom_session(make_welcome(base + 10_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&job_b), 1);
    assert_eq!(driver.processes.kill_tree_count, 1);
    let cg = core.lock().expect("lock");
    let jb = cg.jobs.get(&job_b).expect("job_b");
    assert_eq!(jb.output_bytes, b"partial-before-cancel");
    assert_eq!(jb.results[0].state, AgentJobState::Cancelled);
    assert!(jb.results[0].started_ms.is_some());
    drop(cg);

    // `4403` Revocation (`PR-112`): one running job + one accepted queued job -> kills running, marks BOTH `Cancelled`!
    let job_r1 = test_id(0xb4);
    let job_r2 = test_id(0xb5);
    let job_q3 = test_id(0xb6);
    let o_r1 = make_offer(job_r1.clone(), base + 20_000, base + 600_000);
    let o_r2 = make_offer(job_r2.clone(), base + 20_000, base + 600_000);
    let o_q3 = make_offer(job_q3.clone(), base + 20_000, base + 600_000);
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: None,
        exit: ProcessExit::Exited(0),
    });
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: None,
        exit: ProcessExit::Exited(0),
    });
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 20_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(o_r1);
        sess.enqueue_offer(o_r2);
        sess.enqueue_offer(o_q3); // 3rd job stays Accepted because 2 running places are occupied (`PR-76`)
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 }));
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Closed {
            code: Some(close::REVOKED),
            reason: "revoked".to_owned(),
        }));
        transport.push_custom_session(make_welcome(base + 20_000, 60, true), Box::new(sess));
        let step = agent.step(&mut driver, &mut transport);
        assert!(
            matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(c), .. } if c == close::REVOKED)
        );
    }
    assert_eq!(driver.processes.active_count(), 0);
    assert_eq!(driver.processes.launch_count_for(&job_r1), 1);
    assert_eq!(driver.processes.launch_count_for(&job_r2), 1);
    assert_eq!(driver.processes.launch_count_for(&job_q3), 0);
    assert_eq!(agent.store().journal().get(&job_r1).map(|e| e.state), Some(AgentJobState::Cancelled));
    assert_eq!(agent.store().journal().get(&job_r2).map(|e| e.state), Some(AgentJobState::Cancelled));
    assert_eq!(agent.store().journal().get(&job_q3).map(|e| e.state), Some(AgentJobState::Cancelled));
    assert!(agent.store().journal().get(&job_r1).expect("r1").result.as_ref().expect("res").started_ms.is_some());
    assert_eq!(agent.store().journal().get(&job_q3).expect("q3").result.as_ref().expect("res").started_ms, None);
    assert!(driver.storage.raw_file(&job_params_path(&job_q3)).is_none());
}

// ---------------------------------------------------------------------------------------------------------
// 10. Limits (`PR-76`, `PR-81`), offline timeout (`PR-108`), accepted expiry (`PR-153` item 6),
//     update gating (`PR-130`), and post-ack reminder (`PR-148`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_76_pr_77_pr_81_pr_108_pr_130_pr_146_pr_148_limits_expiry_offline_timeout_and_pruning() {
    let mut driver = SimulatedDriver::new(1570);
    let dev = test_id(0xc1);
    enroll_driver(&driver, &dev, 0xc1);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let base = 1_761_000_000_000;
    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // A. `PR-76` held limit (4) & running limit (2), `PR-153` item 6 expiry while accepted, `PR-108` offline timeout!
    let j1 = test_id(0xc2);
    let j2 = test_id(0xc3);
    let j3_exp = test_id(0xc4); // expires while waiting in queue!
    let j4 = test_id(0xc5);
    let j5_busy = test_id(0xc6);

    let mut o1 = make_offer(j1.clone(), base - 1_000, base + 600_000);
    o1.timeout_s = 5; // will hit monotonic timeout while OFFLINE!
    let o2 = make_offer(j2.clone(), base - 1_000, base + 600_000);
    let o3_exp = make_offer(j3_exp.clone(), base - 1_000, base + 2_000); // expires at base + 2,000 ms
    let o4 = make_offer(j4.clone(), base - 1_000, base + 600_000);
    let o5_busy = make_offer(j5_busy.clone(), base - 1_000, base + 600_000);

    // j1 and j2 stay running; j3 expires at +2s while waiting behind them; j5 refused Busy.
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: None,
        exit: ProcessExit::Exited(0),
    });
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(6_000),
        exit: ProcessExit::Exited(0),
    });

    {
        let mut sess =
            MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
        sess.enqueue_offer(o1);
        sess.enqueue_offer(o2);
        sess.enqueue_offer(o3_exp);
        sess.enqueue_offer(o4);
        sess.enqueue_offer(o5_busy);
        // Advance 2,100 ms: j3_exp hits `expires_ms` while queued -> ends `Expired` immediately (`PR-153` item 6)!
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 2_100 }));
        // Disconnect while j1 & j2 are still running and j4 is still `Accepted`!
        sess.scripted_idle
            .push_back(IdleAction::Recv(ScriptedRecv::Closed { code: Some(1006), reason: String::new() }));
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }

    // Verify: j5 refused Busy; j3_exp ended Expired with 0 launches; j1 timed out while OFFLINE; j2 finished OFFLINE;
    // j4 NEVER started while OFFLINE!
    {
        let cg = core.lock().expect("lock");
        assert!(matches!(
            cg.jobs.get(&j5_busy).expect("j5").acks.first(),
            Some(JobAck::Refused { reason: AckReason::Busy, .. })
        ));
        assert_eq!(cg.jobs.get(&j3_exp).expect("j3").results[0].state, AgentJobState::Expired);
        assert_eq!(cg.jobs.get(&j3_exp).expect("j3").results[0].started_ms, None);
    }
    assert_eq!(driver.processes.launch_count_for(&j3_exp), 0);
    assert_eq!(driver.processes.launch_count_for(&j4), 0, "TM-15 / PR-108: j4 MUST NOT start offline!");
    // During the offline PR-104 reconnect backoff (1..30 s), j1 (timeout 5 s) and j2 (exit 6 s) may already have
    // finished offline; advance one more offline failure if backoff happened to be < 6 s.
    if driver.processes.active_count() > 0 {
        transport.push_channel_error(TransportError::DnsFailed);
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.active_count(), 0);
    assert_eq!(agent.store().journal().get(&j1).map(|e| e.state), Some(AgentJobState::TimedOut));
    assert_eq!(agent.store().journal().get(&j2).map(|e| e.state), Some(AgentJobState::Finished));
    assert_eq!(driver.processes.launch_count_for(&j4), 0, "j4 still NEVER started offline");

    // Reconnect: j1 (TimedOut) and j2 (Finished) upload results, and j4 now asks for a start grant and runs!
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"j4-output".to_vec() }],
        exit_after_ms: Some(10),
        exit: ProcessExit::Exited(0),
    });
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 60_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.close_when_results_for.extend([j1.clone(), j2.clone(), j4.clone()]);
        transport.push_custom_session(make_welcome(base + 60_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(driver.processes.launch_count_for(&j4), 1);
    assert_eq!(core.lock().expect("lock").jobs.get(&j1).expect("j1").results[0].state, AgentJobState::TimedOut);
    assert_eq!(core.lock().expect("lock").jobs.get(&j2).expect("j2").results[0].state, AgentJobState::Finished);
    assert_eq!(core.lock().expect("lock").jobs.get(&j4).expect("j4").results[0].state, AgentJobState::Finished);

    // B. `PR-148`: Reminder for `j4` AFTER `job.result_ack` (output.spool is gone, before `expires_ms`) ->
    // answers `Duplicate { Finished }` and resends `job.result` directly!
    assert!(agent.store().spooled_result(&j4).is_none(), "j4 already acked and removed from results.spool");
    assert!(agent.store().journal().get(&j4).is_some(), "j4 retained in journal until expires_ms (PR-81)");
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 120_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_frame(
            None,
            ServerFrame::JobOffer(JobOffer::Reminder(Reminder {
                job_id: j4.clone(),
                expires_ms: base + 600_000,
                received: 0,
            })),
        );
        sess.max_idle_ticks = 4;
        transport.push_custom_session(make_welcome(base + 120_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(core.lock().expect("lock").jobs.get(&j4).expect("j4").results.len(), 2, "PR-148: resent result");

    // C. `PR-81`: Once server time reaches `expires_ms`, already-acked entries are pruned!
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 600_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.max_idle_ticks = 2;
        transport.push_custom_session(make_welcome(base + 600_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert!(agent.store().journal().get(&j4).is_none(), "PR-81: pruned once acked AND server time >= expires_ms");
    assert!(agent.store().journal().is_empty());

    // D. `PR-130` & `PR-153` item 1: an active unspent start attempt (before spawn) counts as running so
    // `is_busy_for_update()` returns `true` (and an `UpdateOffer` that was not negotiated is still refused cleanly).
    assert!(!agent.job_handler().is_busy_for_update());
    let j_upd = test_id(0xc7);
    let o_upd = make_offer(j_upd.clone(), base + 650_000, base + 900_000);
    core.lock().expect("lock").drop_next_start_answers = 1; // keep attempt in flight!
    let untrusted_key = SigningKey::from_seed(KeyFamily::Release, &[0x42; 32]);
    let manifest = ReleaseManifest {
        format: 1,
        version: Version::new(0, 2, 0),
        target_triple: "x86_64-pc-windows-msvc".to_owned(),
        sha256: Sha256Hex::of(b"release-bin"),
        size_bytes: 11,
        min_version: Version::new(0, 1, 0),
        created_ms: base,
        retired_keys: Vec::new(),
    };
    let env = sign_manifest(&untrusted_key, &manifest).expect("sign");
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 700_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.enqueue_offer(o_upd);
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 }));
        sess.scripted_idle
            .push_back(IdleAction::SendFrame(None, ServerFrame::UpdateOffer(UpdateOffer { manifest: env })));
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Closed {
            code: Some(close::GOING_AWAY),
            reason: "done".to_owned(),
        }));
        transport.push_custom_session(make_welcome(base + 700_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert!(agent.job_handler().is_busy_for_update(), "PR-130: unspent attempt counts as running for updates");
    // PR-209: this agent cannot replace itself, so it takes no offer at all.
    assert!(core.lock().expect("lock").all_agent_frames.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::Error(error) if error.code == "not_allowed"
    )));
}

// ---------------------------------------------------------------------------------------------------------
// 10b. Review-hardened edge cases: `journal(Running)` write failure, Check-2 expiry & uncertain resume,
//      intermediate `journal == Running` cancel/refusal, `not_allowed` wrong `re`, lowered `jobs_running`,
//      `PR-62` late-frame silence timeout, and `PR-87`/`PR-88`/`PR-89` multi-piece output & overlap rewind
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_15_pr_153_pr_154_journal_running_fault_check2_expiry_intermediate_cancel_and_wrong_re_not_allowed() {
    let base = 1_761_300_000_000;
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));

    // A. `journal(Running)` write failure (`WriteFault::ReplaceFile`) -> 0 spawns, same nonce retained & resumed!
    {
        let mut driver = SimulatedDriver::new(1590);
        let dev = test_id(0xd1);
        enroll_driver(&driver, &dev, 0xd1);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        let job_id = test_id(0xd2);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

        // Let 1st `JOURNAL_PATH` write (`Accepted`) succeed, fail 2nd (`Running`) with `NoSpace`!
        let storage_arm = driver.storage.clone();
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            storage_arm.inject_fault(FaultRule::once(
                JOURNAL_PATH,
                WriteFault::ReplaceFile { error: StorageError::NoSpace, leave_temp_orphan: false },
            ));
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.max_idle_ticks = 6;
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0, "failed journal(Running) MUST NOT spawn");
        assert_eq!(agent.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Accepted));
        assert!(agent.job_handler().has_unspent_attempt(&job_id));

        // Disk recovers -> reconnect resumes under SAME nonce and launches ONCE!
        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(10),
            exit: ProcessExit::Exited(0),
        });
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);
        let cg = core.lock().expect("lock");
        let job = cg.jobs.get(&job_id).expect("job");
        assert_eq!(job.start_requests.len(), 2);
        assert_eq!(job.start_requests[0].1, job.start_requests[1].1);
    }

    // B. Expiry at EXACT `expires_ms` DURING `journal(Running)` write (Check 2) -> 0 spawns, `Expired`, `started_ms: None`!
    {
        let mut driver = SimulatedDriver::new(1591);
        let dev = test_id(0xd3);
        enroll_driver(&driver, &dev, 0xd3);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        let job_id = test_id(0xd4);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 5_000);

        let clock_hook = Arc::clone(&driver.clock);
        driver.storage.on_commit_once(JOURNAL_PATH, || {}); // Accepted
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            // Advance clock to exact `expires_ms` (5,000 ms) right before Check 2!
            clock_hook.advance_mono_ms(5_000);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);
        assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none());
        let cg = core.lock().expect("lock");
        let res = &cg.jobs.get(&job_id).expect("job").results[0];
        assert_eq!(res.state, AgentJobState::Expired);
        assert_eq!(res.started_ms, None);
    }

    // C. Cancel while in intermediate `journal == Running` (no process created) state -> `Cancelled`, `started_ms: None`!
    {
        let mut driver = SimulatedDriver::new(1592);
        let dev = test_id(0xd5);
        enroll_driver(&driver, &dev, 0xd5);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        let job_id = test_id(0xd6);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

        let open1 = Arc::new(AtomicBool::new(true));
        let open1_drop = Arc::clone(&open1);
        driver.storage.on_commit_once(JOURNAL_PATH, || {}); // Accepted
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            open1_drop.store(false, Ordering::SeqCst);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, open1);
            sess.enqueue_offer(offer);
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(agent.store().journal().get(&job_id).map(|e| e.state), Some(AgentJobState::Running));
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);

        // On reconnect, server sends `job.cancel` before granting -> `Cancelled` with `started_ms: None`, 0 launches!
        core.lock().expect("lock").cancel_before_grant_job = Some(job_id.clone());
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0);
        assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none());
        let cg = core.lock().expect("lock");
        let res = &cg.jobs.get(&job_id).expect("job").results[0];
        assert_eq!(res.state, AgentJobState::Cancelled);
        assert_eq!(res.started_ms, None);
    }

    // D. `error` `not_allowed` with wrong `re` MUST be ignored (`PR-154`) and job still completes when granted!
    {
        let mut driver = SimulatedDriver::new(1593);
        let dev = test_id(0xd7);
        enroll_driver(&driver, &dev, 0xd7);
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        let job_id = test_id(0xd8);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(10),
            exit: ProcessExit::Exited(0),
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            // Send `error` `not_allowed` with an unrelated `re: Some(999)` -> must NOT cancel or end job!
            sess.enqueue_frame(
                Some(999),
                ServerFrame::Error(ErrorFrame {
                    code: ErrorFrame::NOT_ALLOWED.to_owned(),
                    message: "unrelated".to_owned(),
                }),
            );
            sess.close_when_results_for.push(job_id.clone());
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1);
        assert_eq!(
            core.lock().expect("lock").jobs.get(&job_id).expect("job").results[0].state,
            AgentJobState::Finished
        );
    }
}

#[test]
fn tm_52_pr_53_pr_62_pr_140_pr_153_uncertain_resume_silence_deadline_and_lowered_jobs_running() {
    let base = 1_761_400_000_000;
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));

    // A. Uncertain resume (`counts_sleep = false`) occurring DURING `journal(Running)` write -> Check 2 blocks spawn!
    {
        let mut driver = SimulatedDriver::new(1594);
        driver.clock.set_counts_sleep(false);
        let dev = test_id(0xe3);
        enroll_driver(&driver, &dev, 0xe3);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        let job_id = test_id(0xe4);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

        let resume_flag = Arc::clone(&driver.resume_pending);
        driver.storage.on_commit_once(JOURNAL_PATH, || {}); // Accepted
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            // Machine slept & resumed right during durable `journal(Running)` write!
            resume_flag.store(true, Ordering::SeqCst);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.max_idle_ticks = 4;
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(
            driver.processes.launch_count_for(&job_id),
            0,
            "TM-52: uncertain resume before Check 2 MUST block spawn"
        );
        assert!(!agent.time_estimator().can_accept_new_work(driver.clock.now_ms()));
    }

    // B. `PR-62`: if a `job.start_grant` frame arrives AT or AFTER `2 * heartbeat_interval_s` of silence,
    // agent closes `4408` instead of reviving the connection or spawning!
    {
        let mut driver = SimulatedDriver::new(1595);
        let dev = test_id(0xe5);
        enroll_driver(&driver, &dev, 0xe5);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        let job_id = test_id(0xe6);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        agent
            .store_mut()
            .journal_mut()
            .accept_offer(&driver.storage, &offer, None, driver.os_info.family, offer.output_cap_bytes, &*driver.rng)
            .expect("accept");

        let core = MockServerCore::new();
        core.lock().expect("lock").jobs.insert(job_id.clone(), ServerJobState::new(offer.expires_ms));
        // Heartbeat interval = 10 s -> PR-62 silence limit = 20,000 ms; delay answer by 20,000 ms (< 30 s grant limit!)
        core.lock().expect("lock").delay_start_answers_ms = VecDeque::from([20_000]);

        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            transport.push_custom_session(make_welcome(base, 10, true), Box::new(sess));
            let step = agent.step(&mut driver, &mut transport);
            assert!(matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::Timeout, .. }));
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0, "PR-62 silence deadline blocked late grant");
    }

    // C. Lowered `welcome.limits.jobs_running = 1` on Session 2 prevents re-asking an unbound attempt while 1 job runs!
    {
        let mut driver = SimulatedDriver::new(1596);
        let dev = test_id(0xe7);
        enroll_driver(&driver, &dev, 0xe7);
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        let j1 = test_id(0xe8);
        let j2 = test_id(0xe9);
        let o1 = make_offer(j1.clone(), base - 1_000, base + 600_000);
        let o2 = make_offer(j2.clone(), base - 1_000, base + 600_000);

        // Session 1: j1 spawns and stays running; j2's start request gets dropped (leaves unbound attempt on disconnect).
        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: None,
            exit: ProcessExit::Exited(0),
        });
        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(o1);
            sess.enqueue_offer(o2);
            // Let j1 get granted, then drop j2's answer!
            let core_cb = Arc::clone(&core);
            let j1_cb = j1.clone();
            sess.on_start_request_sent = Some(Box::new(move |_seq, req| {
                if req.job_id != j1_cb {
                    core_cb.lock().expect("lock").drop_next_start_answers = 1;
                }
            }));
            sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 }));
            sess.scripted_idle
                .push_back(IdleAction::Recv(ScriptedRecv::Closed { code: Some(1006), reason: String::new() }));
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&j1), 1);
        assert_eq!(driver.processes.launch_count_for(&j2), 0);
        assert!(agent.job_handler().has_unspent_attempt(&j2));

        // Session 2 lowers `limits.jobs_running = 1`: while j1 is still running, j2 MUST NOT re-request or spawn!
        let mut welcome2 = make_welcome(base + 30_000, 60, true);
        welcome2.limits.jobs_running = Some(1);
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base + 30_000,
                Arc::new(AtomicBool::new(true)),
            );
            sess.max_idle_ticks = 4;
            transport.push_custom_session(welcome2, Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&j2), 0, "PR-140/PR-153 item 5: respected lowered jobs_running=1");
        assert_eq!(core.lock().expect("lock").jobs.get(&j2).expect("j2").start_requests.len(), 1);
    }
}

#[test]
fn pr_87_pr_88_pr_89_live_multi_piece_output_window_and_overlap_rewind() {
    let mut driver = SimulatedDriver::new(1597);
    let dev = test_id(0xfa);
    enroll_driver(&driver, &dev, 0xfa);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let base = 1_761_500_000_000;
    let job_id = test_id(0xfb);
    let mut offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
    offer.output_cap_bytes = 90_000;

    // 80,000 bytes (> 65,536 PR-88 window) produced while running!
    let full_output: Vec<u8> = (0..80_000u32).map(|i| (i % 251) as u8).collect();
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: full_output.clone() }],
        exit_after_ms: Some(500),
        exit: ProcessExit::Exited(0),
    });

    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Session 1: disable output acks -> streams exactly 65,536 bytes (4 x 16,384) and pauses before disconnecting!
    core.lock().expect("lock").auto_ack_output = false;
    {
        let mut sess =
            MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
        sess.enqueue_offer(offer);
        sess.scripted_idle.push_back(IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 100 }));
        sess.scripted_idle
            .push_back(IdleAction::Recv(ScriptedRecv::Closed { code: Some(1006), reason: String::new() }));
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    assert_eq!(core.lock().expect("lock").jobs.get(&job_id).expect("job").output_bytes.len(), 65_536);

    // Simulate server only persisted 10,000 bytes (partial loss before disconnect -> PR-87 lower-offset overlap!).
    core.lock().expect("lock").jobs.get_mut(&job_id).expect("job").output_bytes.truncate(10_000);
    core.lock().expect("lock").auto_ack_output = true;

    // Session 2: agent sends from offset 0 -> server responds `JobOutputAck(10_000)` -> agent rewinds `sent_offset`
    // to 10,000 (`PR-87`), streams 10,000..80,000 cleanly, and delivers `JobResult` with exact SHA-256!
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 30_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.close_when_results_for.push(job_id.clone());
        transport.push_custom_session(make_welcome(base + 30_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }

    let cg = core.lock().expect("lock");
    let job = cg.jobs.get(&job_id).expect("job");
    assert_eq!(job.output_bytes, full_output, "PR-87/PR-88/PR-89: complete 80 KiB output reconstructed cleanly");
    assert_eq!(job.results.len(), 1);
    assert_eq!(job.results[0].state, AgentJobState::Finished);
    assert_eq!(job.results[0].output_sha256, Sha256Hex::of(&full_output));
}

#[test]
fn pr_81_journal_full_at_4096_entries_refuses_without_evicting() {
    let driver = SimulatedDriver::new(1575);
    let (journal, _) = JobJournal::open(&driver.storage, &*driver.rng).expect("open journal");
    let base = 1_761_100_000_000;

    // Directly populate 4,096 unprunable entries (`result_acked = true`, `expires_ms` in future) to test the
    // exact 4,096 ceiling without doing 4,096 disk rewrites in the unit test.
    let mut entries_json = Vec::with_capacity(JOURNAL_ENTRIES);
    let zero_sha = Sha256Hex::of(b"").to_string();
    for i in 1..=JOURNAL_ENTRIES {
        let id = test_id_u16(i as u16);
        entries_json.push(format!(
            r#"{{"accepted_seq":{i},"body_sha256":"{zero_sha}","bom_prepended":false,"created_ms":{base},"expires_ms":{exp},"interpreter":"powershell","job_id":"{id}","output_cap_bytes":0,"result":{{"exit_code":0,"finished_ms":{fin},"job_id":"{id}","output_bytes":0,"output_kept_bytes":0,"output_sha256":"{zero_sha}","started_ms":{base},"state":"finished"}},"result_acked":true,"state":"finished","timeout_s":10}}"#,
            exp = base + 600_000,
            fin = base + 100
        ));
    }
    let jid = journal.journal_id().clone();
    let payload = format!(
        r#"{{"entries":[{}],"journal_id":"{jid}","next_accepted_seq":{}}}"#,
        entries_json.join(","),
        JOURNAL_ENTRIES + 1
    );
    let sealed = seal_record("journal", payload.as_bytes(), 8 * 1024 * 1024).expect("seal 4096-entry journal");
    driver.storage.overwrite_raw(JOURNAL_PATH, sealed);

    let (mut full_journal, report) = JobJournal::open(&driver.storage, &*driver.rng).expect("open 4096-entry journal");
    assert!(!report.corrupt);
    assert_eq!(full_journal.len(), JOURNAL_ENTRIES);

    // 4,097th entry MUST be refused with SpoolFull(MaxEntries) and evict NOTHING!
    let extra_offer = make_offer(test_id(0xf9), base, base + 600_000);
    let err = full_journal
        .accept_offer(&driver.storage, &extra_offer, None, driver.os_info.family, 0, &*driver.rng)
        .expect_err("4097th entry must fail");
    assert!(matches!(err, crate::store::StoreError::SpoolFull(_)));
    assert_eq!(full_journal.len(), JOURNAL_ENTRIES);

    // Pruning BEFORE `expires_ms` removes 0 entries; at `expires_ms` removes all 4,096 (`PR-81`).
    assert_eq!(full_journal.prune_expired(&driver.storage, base + 599_999, &*driver.rng).expect("prune"), 0);
    assert_eq!(full_journal.len(), JOURNAL_ENTRIES);
    assert_eq!(
        full_journal.prune_expired(&driver.storage, base + 600_000, &*driver.rng).expect("prune"),
        JOURNAL_ENTRIES
    );
    assert!(full_journal.is_empty());

    // Now the 4,097th offer succeeds!
    full_journal
        .accept_offer(&driver.storage, &extra_offer, None, driver.os_info.family, 0, &*driver.rng)
        .expect("accept now");
    assert_eq!(full_journal.len(), 1);
    let _ = journal;
}

// ---------------------------------------------------------------------------------------------------------
// 11. Real TLS 1.3 WebSocket end-to-end job execution (`LiveTransport` + `JobEngine` + `SimulatedDriver`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct StaticResolver(SocketAddr);

impl Resolver for StaticResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

fn read_http_head<R: Read>(stream: &mut R) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).expect("read http");
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8(buf).expect("utf8");
        }
    }
}

fn ws_write<W: Write>(stream: &mut W, opcode: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | opcode);
    if payload.len() <= 125 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).expect("ws write");
    stream.flush().expect("ws flush");
}

fn ws_read_masked_text<R: Read>(stream: &mut R) -> Vec<u8> {
    let mut h = [0u8; 2];
    stream.read_exact(&mut h).expect("ws hdr");
    assert_eq!(h[0] & 0x0f, 0x1);
    assert_ne!(h[1] & 0x80, 0);
    let len = match h[1] & 0x7f {
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).expect("ext16");
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).expect("ext64");
            usize::try_from(u64::from_be_bytes(ext)).expect("len")
        }
        n => usize::from(n),
    };
    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask).expect("mask");
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("payload");
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    payload
}

#[test]
fn p1_5d_real_tls13_socket_full_job_offer_start_grant_output_and_result_ack() {
    let ca = TestCa::generate([0x51; 32], "OwnRMM P1.5d Test CA");
    let server_cert = ca.issue_server_cert([0x52; 32], &["agent.p15d.test"], "240101000000Z", "350101000000Z");
    let server_tls = server_cert.server_config();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let device_id = test_id(0xe1);
    let job_id = test_id(0xe2);
    let base = 1_761_200_000_000;
    let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);

    let srv_offer = offer.clone();
    let srv_job_id = job_id.clone();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = ServerConnection::new(Arc::clone(&server_tls)).expect("tls");
        let mut tls = StreamOwned::new(conn, tcp);
        let head = read_http_head(&mut tls);
        let ws_key = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_owned())
            })
            .expect("ws key");
        let accept = compute_accept_key(&ws_key);
        let upgrade = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: ownrmm.agent.v1\r\n\r\n"
        );
        tls.write_all(upgrade.as_bytes()).expect("101");
        tls.flush().expect("flush");

        let challenge = Challenge { nonce: FixedBytes([0x99; 32]), server_time_ms: base }.encode().expect("challenge");
        ws_write(&mut tls, 0x1, &challenge);
        let _auth = ws_read_masked_text(&mut tls);
        let welcome = make_welcome(base + 100, 60, true).encode().expect("welcome");
        ws_write(&mut tls, 0x1, &welcome);

        // 1. Agent sends `hello`.
        let f1 = decode_agent_frame(&ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("hello");
        assert!(matches!(f1.frame, AgentFrame::Hello(_)));

        // 2. Server sends `job.offer`.
        ws_write(
            &mut tls,
            0x1,
            &encode_server_frame(1, None, ServerFrame::JobOffer(JobOffer::Full(Box::new(srv_offer)))),
        );

        // 3. Agent sends `job.ack(Accepted)` and `job.start_request`.
        let f2 = decode_agent_frame(&ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("ack");
        assert!(matches!(&f2.frame, AgentFrame::JobAck(JobAck::Accepted { job_id }) if job_id == &srv_job_id));
        let f3 = decode_agent_frame(&ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("start_req");
        let AgentFrame::JobStartRequest(req) = f3.frame else {
            panic!("expected JobStartRequest, got {:?}", f3.frame);
        };
        assert_eq!(req.job_id, srv_job_id);

        // 4. Server grants start using `judge_start`.
        let facts = StartFacts {
            granted_under: None,
            start_seen: false,
            cancel_recorded: false,
            expired_recorded: false,
            expires_ms: base + 600_000,
            ended: false,
        };
        assert_eq!(judge_start(&facts, &req.nonce, base + 200), StartVerdict::Grant);
        ws_write(
            &mut tls,
            0x1,
            &encode_server_frame(
                2,
                Some(f3.seq),
                ServerFrame::JobStartGrant(StartGrant { job_id: srv_job_id.clone(), nonce: req.nonce }),
            ),
        );

        // 5. Agent sends `job.status(running)`, then `job.output`.
        let f4 = decode_agent_frame(&ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("status");
        assert!(
            matches!(&f4.frame, AgentFrame::JobStatus(s) if s.job_id == srv_job_id && s.state == AgentJobState::Running)
        );
        let f5 = decode_agent_frame(&ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("output");
        let AgentFrame::JobOutput(out) = f5.frame else {
            panic!("expected JobOutput, got {:?}", f5.frame);
        };
        assert_eq!(out.data.0, b"tls13-job-output");

        // 6. Server acknowledges output -> agent sends `job.result`.
        ws_write(
            &mut tls,
            0x1,
            &encode_server_frame(
                3,
                None,
                ServerFrame::JobOutputAck(JobOutputAck {
                    job_id: srv_job_id.clone(),
                    received: out.data.0.len() as u64,
                }),
            ),
        );
        let f6 = decode_agent_frame(&ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("result");
        let AgentFrame::JobResult(res) = f6.frame else {
            panic!("expected JobResult, got {:?}", f6.frame);
        };
        assert_eq!(res.state, AgentJobState::Finished);
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.output_sha256, Sha256Hex::of(b"tls13-job-output"));

        // 7. Server sends `job.result_ack` and closes cleanly.
        ws_write(
            &mut tls,
            0x1,
            &encode_server_frame(4, None, ServerFrame::JobResultAck(JobRef { job_id: srv_job_id })),
        );
        let mut close_payload = Vec::new();
        close_payload.extend_from_slice(&close::GOING_AWAY.to_be_bytes());
        ws_write(&mut tls, 0x8, &close_payload);
    });

    let mut driver = SimulatedDriver::new(1580);
    enroll_driver(&driver, &device_id, 0xe1);
    driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"tls13-job-output".to_vec() }],
        exit_after_ms: Some(0),
        exit: ProcessExit::Exited(0),
    });

    let mut cfg = AgentLoopConfig::new("agent.p15d.test", Version::new(0, 1, 0));
    cfg.poll_slice_ms = 15;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let mut transport_cfg =
        TransportConfig::new(AgentOrigin::with_port("agent.p15d.test", addr.port()).expect("origin"));
    transport_cfg.trust = TlsTrust::DevRoots(vec![ca.cert_der.clone()]);
    transport_cfg.resolver = Arc::new(StaticResolver(addr));
    transport_cfg.wall_clock = Arc::clone(&driver.clock) as Arc<dyn crate::clock::WallClock>;
    let mut live = LiveTransport::new(transport_cfg);

    let step = agent.step(&mut driver, &mut live);
    assert!(
        matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(c), .. } if c == close::GOING_AWAY)
    );
    server_thread.join().expect("server thread finished");

    assert_eq!(driver.processes.launch_count_for(&job_id), 1);
    assert_eq!(agent.store().spool_len(), 0);
    assert!(agent.store().journal().get(&job_id).expect("entry").result_acked);
    assert!(driver.storage.raw_file(&job_params_path(&job_id)).is_none());
}

#[test]
fn p1_6g_pr_150_agent_refuses_proto_reserved_env_prefixes_and_sweeps_staged_windows_scripts() {
    let base = 1_760_700_000_000;
    let mut driver = SimulatedDriver::new(1610);
    let dev = test_id(0xf1);
    enroll_driver(&driver, &dev, 0xf1);

    // Seed orphaned staged `run.ps1`, `run.cmd`, and `tmp/x` files inside an unknown job directory;
    // startup recovery must clean all of them (`PR-138`, `PR-144`).
    let orphan_id = test_id(0xf2);
    let orphan_dir = job_dir_path(&orphan_id);
    driver.storage.overwrite_raw(format!("{orphan_dir}/run.ps1"), b"Write-Output orphan".to_vec());
    driver.storage.overwrite_raw(format!("{orphan_dir}/run.cmd"), b"echo orphan".to_vec());
    driver.storage.overwrite_raw(format!("{orphan_dir}/tmp/scratch.txt"), b"scratch".to_vec());

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    assert!(driver.storage.raw_file(&format!("{orphan_dir}/run.ps1")).is_none(), "orphan run.ps1 swept");
    assert!(driver.storage.raw_file(&format!("{orphan_dir}/run.cmd")).is_none(), "orphan run.cmd swept");
    assert!(driver.storage.raw_file(&format!("{orphan_dir}/tmp/scratch.txt")).is_none(), "orphan tmp swept");

    // Offers carrying `PR-150` reserved prefixes (case-insensitive) must be refused as `AckReason::Invalid`
    // even when `driver.reserved_env_names()` only lists exact names.
    let core = MockServerCore::new();
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let bad_names = [
        "COR_ENABLE_PROFILING",
        "complus_profapi",
        "DOTNET_STARTUP_HOOKS",
        "POWERSHELL_TELEMETRY_OPTOUT",
        "ownrmm_secret",
    ];
    let mut ids = Vec::new();
    {
        let mut sess =
            MockJobSession::new(Arc::clone(&core), Arc::clone(&driver.clock), base, Arc::new(AtomicBool::new(true)));
        for (i, &name) in bad_names.iter().enumerate() {
            let jid = test_id(0xf3 + u8::try_from(i).expect("idx"));
            let mut offer = make_offer(jid.clone(), base - 1_000, base + 600_000);
            offer.script.env.insert(name.to_owned(), "1".to_owned());
            sess.enqueue_offer(offer);
            ids.push(jid);
        }
        sess.max_idle_ticks = 3;
        transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }

    let cg = core.lock().expect("lock");
    for (jid, &name) in ids.iter().zip(&bad_names) {
        let acks = &cg.jobs.get(jid).expect("job").acks;
        assert!(
            matches!(acks.as_slice(), [JobAck::Refused { reason: AckReason::Invalid, .. }]),
            "expected PR-150 Invalid refusal for {name}, got {acks:?}"
        );
    }
    assert_eq!(driver.processes.spawn_count, 0);
}

#[test]
fn f666_pr_78_pr_80_pr_231_startup_recovery_registers_failed_mark_final_in_ending() {
    let mut driver = SimulatedDriver::new(666);
    let dev = test_id(0x66);
    enroll_driver(&driver, &dev, 0x66);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));

    let base = 1_762_000_000_000u64;
    let job_id = test_id(0x67);
    let offer = make_offer(job_id.clone(), base - 1_000, base + 10_000);
    let pre_crash_output = b"output-before-crash".to_vec();

    // Persist a Running job + live output.spool to simulate a crash mid-execution.
    {
        let mut agent0 = AgentLoop::open(cfg.clone(), &driver).expect("open0");
        agent0
            .store_mut()
            .journal_mut()
            .accept_offer(&driver.storage, &offer, None, driver.os_info.family, offer.output_cap_bytes, &*driver.rng)
            .expect("accept");
        agent0.store_mut().journal_mut().mark_running(&driver.storage, &job_id, &*driver.rng).expect("running");
        crate::store::write_live_output_spool(
            &driver.storage,
            &job_id,
            &[SpooledOutputChunk { stream: Stream::Stdout, data: pre_crash_output.clone() }],
            pre_crash_output.len() as u64,
            &*driver.rng,
        )
        .expect("live spool");
    }

    // Fail journal.cache writes persistently during startup recovery (and fail results.spool too to test unspooled path).
    driver.storage.inject_fault(FaultRule::persistent(JOURNAL_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    driver.storage.inject_fault(FaultRule::persistent(
        crate::store::RESULTS_SPOOL_PATH,
        WriteFault::SyncFile(StorageError::NoSpace),
    ));

    let mut agent = AgentLoop::open(cfg, &driver).expect("open after crash");

    // 1. Even though journal.cache still says Running on disk, job_handler MUST know it is Interrupted via self.ending!
    assert_eq!(
        agent.job_handler().lookup_known_job(agent.store(), &job_id),
        Some(AgentJobState::Interrupted),
        "F666: failed mark_final in recover_on_startup MUST register Interrupted in self.ending"
    );

    // 2. Advance past expires_ms and connect online while journal.cache still fails -> MUST NOT overwrite with Expired!
    let core = MockServerCore::new();
    core.lock().expect("lock").jobs.insert(job_id.clone(), ServerJobState::new(offer.expires_ms));
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    {
        let mut sess = MockJobSession::new(
            Arc::clone(&core),
            Arc::clone(&driver.clock),
            base + 20_000,
            Arc::new(AtomicBool::new(true)),
        );
        sess.max_idle_ticks = 3;
        transport.push_custom_session(make_welcome(base + 20_000, 60, true), Box::new(sess));
        let _ = agent.step(&mut driver, &mut transport);
    }
    let server_res = core.lock().expect("lock").jobs.get(&job_id).expect("job").results.last().cloned();
    assert_eq!(
        server_res.as_ref().map(|r| r.state),
        Some(AgentJobState::Interrupted),
        "F666: expire_unstarted_jobs must NOT overwrite startup-recovered Interrupted job with Expired"
    );

    // 3. Restore storage writes and advance 30 s offline -> write_ends MUST persist Interrupted into journal.cache!
    driver.storage.clear_faults();
    driver.clock.advance_both_ms(30_000);
    transport.push_channel_error(TransportError::TcpFailed(std::io::ErrorKind::ConnectionRefused));
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(
        agent.store().journal().get(&job_id).map(|e| e.state),
        Some(AgentJobState::Interrupted),
        "F666: offline retry after 30 s must persist Interrupted into journal.cache"
    );
}

#[test]
fn f621_df_50_pr_53_pr_153_poll_resume_notifies_policy_engine_and_preserves_resume_ping() {
    use crate::sim::SimulatedDefenderBackend;
    use crate::store::validate_policy_set;
    use ownrmm_policy::{DefenderCompileInput, DefenderLayer, compile_defender};
    use ownrmm_proto::policy::{DefenderPolicyDocument, ScalarOverride};

    let base = 1_761_500_000_000;
    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;

    let seed_policy = |driver: &SimulatedDriver, agent: &mut AgentLoop, dev: &Id| {
        let mut input = DefenderCompileInput::new(dev.clone());
        input.layers.push(DefenderLayer::tenant(
            &test_id(0x11),
            test_id(0x22),
            1,
            DefenderPolicyDocument { drift_interval_minutes: Some(ScalarOverride::unlocked(60)), ..Default::default() },
        ));
        let compiled = compile_defender(&input).expect("compile");
        let pset = compiled.to_policy_set(1);
        let verified = validate_policy_set(&pset, Some(dev), &driver.policy_schemas, 262_144).expect("valid policy");
        agent.store_mut().save_policy(&driver.storage, verified, &*driver.rng).expect("save policy");
    };

    // Case A: sleep-pausing clock (`counts_sleep = false`) resumes during durable `journal(Running)` write in
    // `on_job_start_grant`: Check 2 blocks spawn AND `policy_engine` MUST receive `on_immediate_event`!
    {
        let mut driver = SimulatedDriver::new(6210).with_defender_backend(SimulatedDefenderBackend::default_win11());
        driver.clock.set_counts_sleep(false);
        let dev = test_id(0xc1);
        enroll_driver(&driver, &dev, 0xc1);
        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
        seed_policy(&driver, &mut agent, &dev);
        // Run initial cycle so the next scheduled cycle is ~60 min away.
        agent.tick_policy_offline(&mut driver);
        let enforced_before = agent.enforced_count();
        let next_before = agent.policy_engine().next_cycle_mono_ms().expect("scheduled");
        assert!(next_before > driver.clock.now_ms() + 30 * 60 * 1_000);

        let job_id = test_id(0xc2);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        let resume_flag = Arc::clone(&driver.resume_pending);
        driver.storage.on_commit_once(JOURNAL_PATH, || {}); // Accepted
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            resume_flag.store(true, Ordering::SeqCst);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.max_idle_ticks = 4;
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 0, "PR-153 check 2 still blocks spawn");
        assert!(
            agent.enforced_count() > enforced_before,
            "F621 (sleep-pausing): resume consumed by JobSessionCtx::poll_resume MUST trigger immediate policy cycle (before={enforced_before}, after={})",
            agent.enforced_count()
        );
    }

    // Case B: sleep-counting clock (`counts_sleep = true`) resumes during `journal(Running)` write:
    // Check 2 allows spawn, `policy_engine` runs immediate cycle, AND `PR-64` resume Ping (`b"resume"`) is sent!
    {
        let mut driver = SimulatedDriver::new(6211).with_defender_backend(SimulatedDefenderBackend::default_win11());
        driver.clock.set_counts_sleep(true);
        let dev = test_id(0xc3);
        enroll_driver(&driver, &dev, 0xc3);
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        seed_policy(&driver, &mut agent, &dev);
        agent.tick_policy_offline(&mut driver);
        let enforced_before = agent.enforced_count();
        let next_before = agent.policy_engine().next_cycle_mono_ms().expect("scheduled");
        assert!(next_before > driver.clock.now_ms() + 30 * 60 * 1_000);

        let job_id = test_id(0xc4);
        let offer = make_offer(job_id.clone(), base - 1_000, base + 600_000);
        driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(10),
            exit: ProcessExit::Exited(0),
        });
        let resume_flag = Arc::clone(&driver.resume_pending);
        driver.storage.on_commit_once(JOURNAL_PATH, || {}); // Accepted
        driver.storage.on_commit_once(JOURNAL_PATH, move || {
            resume_flag.store(true, Ordering::SeqCst);
        });

        let core = MockServerCore::new();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        {
            let mut sess = MockJobSession::new(
                Arc::clone(&core),
                Arc::clone(&driver.clock),
                base,
                Arc::new(AtomicBool::new(true)),
            );
            sess.enqueue_offer(offer);
            sess.max_idle_ticks = 4;
            transport.push_custom_session(make_welcome(base, 60, true), Box::new(sess));
            let _ = agent.step(&mut driver, &mut transport);
        }
        assert_eq!(driver.processes.launch_count_for(&job_id), 1, "sleep-counting resume keeps grant valid");
        assert!(
            agent.enforced_count() > enforced_before,
            "F621 (sleep-counting): resume consumed by JobSessionCtx::poll_resume MUST trigger immediate policy cycle (before={enforced_before}, after={})",
            agent.enforced_count()
        );
        let pings = core.lock().expect("lock").sent_pings.clone();
        assert!(
            pings.iter().any(|p| p.as_slice() == b"resume"),
            "F621: PR-64 resume Ping must be preserved on ResumeOutcome::Kept (got {pings:?})"
        );
    }
}
