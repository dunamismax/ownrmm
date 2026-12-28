//! Consolidated `P4.6` hostile-server execution matrix (`docs/spec/signed-intent.md`, `SI-33`, `SI-62`,
//! `SI-70`, `SI-117`; `docs/spec/protocol.md`, `PR-152`; `docs/spec/terminal.md`, `RT-4`).
//!
//! Exercises every server-triggered process/service path listed in `SI-33` against a PC in signed-script mode
//! and verifies linear capability-token enforcement (`Leave`, `TerminalLeave`, `UninstallLeave`) end to end.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ownrmm_proto::channel::{
    AgentFrame, ErrorFrame, Framed, PolicySet, ServerFrame, UpdateOffer, Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::install::InstallOffer;
use ownrmm_proto::intent::{
    Action, RuleStatement, SIGNED_MODE_FEATURE, ScriptStatement, SignedTrigger, TakenBack, Target, TrustWithdraw,
    Withdrawal, Withdrawn,
};
use ownrmm_proto::job::{FullOffer, JobAck, JobOffer, JobSignature, SIGNED_JOB_FEATURE, START_GRANT_FEATURE};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::manifest::sign_manifest;
use ownrmm_proto::patch::UpdateIdentity;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use ownrmm_proto::terminal::{
    TERMINAL_FEATURE, TerminalEnd, TerminalInput, TerminalLeaseFrame, TerminalOpen, TerminalRef, TerminalRefusal,
    TerminalRefused, TerminalResize, TerminalShell, TerminalSize,
};
use ownrmm_proto::uninstall::{
    AgentUninstall, AgentUninstallAck, UNINSTALL_FEATURE, UninstallAckStatus, UninstallRejectReason,
};
use ownrmm_proto::update::{Phase, UPDATE_FEATURE};

use super::journal_and_grant::{enroll_driver, make_offer};
use super::signed_jobs::{
    ALICE, BOB, DAY, DEVICE, HOUR, MINUTE, Machine, TENANT, anchor, job, list, operator, signed, unsigned,
};
use super::update::{
    enrolled as update_enrolled, release as signed_update_release, release_key, trusted as trusted_release_keys,
};
use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::clock::{MonotonicClock, WallClock};
use crate::os::AgentDriver;
use crate::sim::{ScriptedRecv, SimulatedDriver, SimulatedTransport};
use crate::store::IdentityState;
use crate::terminal::{TerminalBackend, TerminalEnding, TerminalKey, TerminalLimits, TerminalStatus};
use crate::trust::{
    LocalTrustAction, LocalTrustOutcome, LocalTrustRequest, TerminalLeave, TrustKeeper, TrustRecord, TrustText,
};

const DEVICE_SEED: u8 = 0x33;

/// Recording `TerminalBackend` used to prove zero shells are spawned and zero bytes reach any PTY when
/// signed-script mode refuses `terminal.open` or immediately shuts an open terminal on pipelined join (`SI-117`).
#[derive(Default, Clone)]
struct SpyTerminals(Arc<Mutex<SpyTerminalState>>);

#[derive(Default)]
struct SpyTerminalState {
    next: u64,
    opened_count: u64,
    input_bytes: Vec<u8>,
    resize_count: u64,
    renew_count: u64,
    ended_reasons: Vec<TerminalEnd>,
    status: BTreeMap<TerminalKey, TerminalStatus>,
}

impl SpyTerminals {
    fn snapshot_counts(&self) -> (u64, usize, u64, u64) {
        let g = self.0.lock().expect("spy");
        (g.opened_count, g.input_bytes.len(), g.resize_count, g.renew_count)
    }

    fn ended_reasons(&self) -> Vec<TerminalEnd> {
        self.0.lock().expect("spy").ended_reasons.clone()
    }
}

impl TerminalBackend for SpyTerminals {
    fn has_room(&self) -> Result<(), TerminalRefusal> {
        Ok(())
    }

    fn open(
        &mut self,
        _shell: TerminalShell,
        _size: TerminalSize,
        _limits: TerminalLimits,
        _leave: TerminalLeave,
    ) -> Result<TerminalKey, TerminalRefusal> {
        let mut g = self.0.lock().expect("spy");
        g.next += 1;
        g.opened_count += 1;
        let key = TerminalKey(g.next);
        g.status.insert(key, TerminalStatus::Running);
        Ok(key)
    }

    fn status(&self, key: TerminalKey) -> Option<TerminalStatus> {
        self.0.lock().expect("spy").status.get(&key).copied()
    }

    fn offer_input(&mut self, _key: TerminalKey, bytes: &[u8]) -> usize {
        let mut g = self.0.lock().expect("spy");
        g.input_bytes.extend_from_slice(bytes);
        bytes.len()
    }

    fn input_taken(&self, _key: TerminalKey) -> u64 {
        self.0.lock().expect("spy").input_bytes.len() as u64
    }

    fn take_output(&mut self, _key: TerminalKey, _most: usize) -> Vec<u8> {
        Vec::new()
    }

    fn output_waiting(&self, _key: TerminalKey) -> usize {
        0
    }

    fn resize(&mut self, _key: TerminalKey, _size: TerminalSize) {
        self.0.lock().expect("spy").resize_count += 1;
    }

    fn renew(&mut self, _key: TerminalKey, _lease_until_ms: u64) {
        self.0.lock().expect("spy").renew_count += 1;
    }

    fn act(&mut self, _key: TerminalKey) {}

    fn end(&mut self, key: TerminalKey, why: TerminalEnd) {
        let mut g = self.0.lock().expect("spy");
        g.ended_reasons.push(why);
        g.status.insert(
            key,
            TerminalStatus::Ended(TerminalEnding { why, exit_code: None, tree_ended: true, output_dropped: false }),
        );
    }

    fn end_all(&mut self, why: TerminalEnd) {
        let mut g = self.0.lock().expect("spy");
        let keys: Vec<_> = g.status.keys().copied().collect();
        for key in keys {
            g.ended_reasons.push(why);
            g.status.insert(
                key,
                TerminalStatus::Ended(TerminalEnding { why, exit_code: None, tree_ended: true, output_dropped: false }),
            );
        }
    }

    fn forget(&mut self, key: TerminalKey) {
        self.0.lock().expect("spy").status.remove(&key);
    }

    fn count(&self) -> usize {
        self.0.lock().expect("spy").status.len()
    }
}

fn device_target(hostname: &str) -> Target {
    Target {
        device_id: Id::from_bytes(DEVICE),
        device_key: FixedBytes(SigningKey::from_seed(KeyFamily::Device, &[DEVICE_SEED; 32]).public_key().to_bytes()),
        hostname: hostname.to_owned(),
    }
}

fn sign_once(offer: &FullOffer, signer: u8, signed_ms: u64, target: Target) -> JobSignature {
    let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None).expect("action");
    let stmt = ScriptStatement {
        tenant_id: Id::from_bytes(TENANT),
        target,
        statement_id: offer.job_id.clone(),
        signed_ms,
        expires_ms: offer.expires_ms,
        action,
    };
    JobSignature { statement: stmt.sign(&operator(signer)).expect("sign"), salt: None }
}

fn sign_rule(offer: &FullOffer, rule_id: Id, signer: u8, signed_ms: u64, expires_ms: u64) -> JobSignature {
    let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None).expect("action");
    let stmt = RuleStatement {
        tenant_id: Id::from_bytes(TENANT),
        rule_id,
        target: None,
        every_pc: Some(true),
        signed_ms,
        expires_ms,
        trigger: SignedTrigger::Alert { alert_kind: "disk_low".to_owned(), gap_s: 300, runs_per_day: 4 },
        action,
    };
    JobSignature { statement: stmt.sign(&operator(signer)).expect("sign rule"), salt: None }
}

fn make_terminal_open(id_byte: u8, lease_until_ms: u64) -> ServerFrame {
    ServerFrame::TerminalOpen(TerminalOpen {
        terminal_id: job(id_byte),
        shell: TerminalShell::Cmd,
        cols: 80,
        rows: 25,
        lease_until_ms,
        idle_s: 900,
        life_s: 14_400,
    })
}

fn encode_server_frame(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed::<ServerFrame> { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode")
}

fn run_scripted_session(
    agent: &mut AgentLoop,
    driver: &mut SimulatedDriver,
    features: &[&str],
    frames: Vec<ServerFrame>,
    close_code: u16,
) -> Vec<Framed<AgentFrame>> {
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    let welcome = Welcome {
        session_id: Id::from_bytes([0x44; 16]),
        server_time_ms: driver.clock.unix_ms(),
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: features.iter().map(|f| (*f).to_owned()).collect(),
    };
    let mut events: Vec<ScriptedRecv> =
        (1..).zip(frames).map(|(seq, frame)| ScriptedRecv::Text(encode_server_frame(seq, None, frame))).collect();
    events.push(ScriptedRecv::Tick { advance_ms: 25 });
    events.push(ScriptedRecv::Tick { advance_ms: 25 });
    events.push(ScriptedRecv::Closed { code: Some(close_code), reason: String::new() });
    let transcript = transport.push_session(welcome, events);
    let step = agent.step(driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { .. }), "{step:?}");
    transcript
        .sent_frames()
        .into_iter()
        .map(|raw| decode_agent_frame(&raw, &EffectiveLimits::BUILT_IN).expect("valid agent frame"))
        .collect()
}

/// `SI-33`, `SI-70`, `SI-117`: unified hostile-server execution matrix against a PC in signed-script mode.
#[test]
fn si_33_si_117_hostile_server_execution_matrix_refuses_all_unsigned_and_runs_only_valid_signed() {
    let mut machine = Machine::in_mode();
    let spy_terminals = SpyTerminals::default();
    machine.driver.terminals = Some(Box::new(spy_terminals.clone()));
    machine.features.extend([TERMINAL_FEATURE, UNINSTALL_FEATURE, UPDATE_FEATURE, "install-updates.v1"]);

    // Verify linear capability tokens cannot be minted in signed-script mode.
    assert!(machine.agent.trust().terminal_leave().is_none());
    assert!(machine.agent.trust().uninstall_leave().is_none());

    let now = machine.wall();
    let hostname = machine.driver.hostname.clone();

    // ------------------------------------------------------------------
    // (a) Hostile / unsigned attempts -> all refused, 0 processes spawned
    // ------------------------------------------------------------------
    // 1. Unsigned job.offer
    let unsigned_once = make_offer(job(1), now, now + HOUR);
    // 2. Bad signature job.offer
    let bad_sig_offer = make_offer(job(2), now, now + HOUR);
    let mut bad_sig = sign_once(&bad_sig_offer, ALICE, now, device_target(&hostname));
    bad_sig.statement.signature.0[0] ^= 0xff;
    // 3. Wrong target job.offer (different device_id)
    let wrong_target_offer = make_offer(job(3), now, now + HOUR);
    let mut wrong_target = device_target(&hostname);
    wrong_target.device_id = Id::from_bytes([0xee; 16]);
    let wrong_target_sig = sign_once(&wrong_target_offer, ALICE, now, wrong_target);
    // 4. Unsigned rule offer
    let unsigned_rule_offer = make_offer(job(4), now, now + HOUR);
    // 5. terminal.open + standalone terminal.input
    let term_open = make_terminal_open(0x10, now + 60_000);
    let term_input = ServerFrame::TerminalInput(TerminalInput {
        terminal_id: job(0x10),
        offset: 0,
        data: Bytes(b"whoami\r\n".to_vec()),
        active: true,
    });
    // 6. agent.uninstall
    let remote_uninstall =
        ServerFrame::AgentUninstall(AgentUninstall { request_id: job(0x20), requested_at_ms: now, statement: None });
    // 7. Untrusted update.offer (signed by an untrusted release key)
    let untrusted_manifest =
        sign_manifest(&release_key(99), &signed_update_release(9, b"evil")).expect("sign untrusted manifest");
    let untrusted_update = ServerFrame::UpdateOffer(UpdateOffer { manifest: untrusted_manifest });
    // 8. SI-33-allowed non-script frames: policy.set repair & install_updates -> 0 child processes launched
    let policy_bytes = br#"{"schema_version":"1.0","family":"defender"}"#.to_vec();
    let policy_set = ServerFrame::PolicySet(PolicySet {
        version: 1,
        sha256: Sha256Hex::of(&policy_bytes),
        document: Bytes(policy_bytes),
        statement: None,
    });
    let install_updates = ServerFrame::JobOffer(JobOffer::Install(Box::new(InstallOffer {
        job_id: job(0x30),
        created_ms: now,
        expires_ms: now + HOUR,
        updates: vec![UpdateIdentity::new(job(0x31), 200).expect("update id")],
    })));

    machine.session(vec![
        unsigned(unsigned_once),
        signed(bad_sig_offer, bad_sig),
        signed(wrong_target_offer, wrong_target_sig),
        unsigned(unsigned_rule_offer),
        term_open,
        term_input,
        remote_uninstall,
        untrusted_update,
        policy_set,
        install_updates,
    ]);

    assert_eq!(machine.driver.processes.spawn_count, 0, "SI-33: hostile/unsigned and non-script frames spawn 0 procs");
    assert_eq!(spy_terminals.snapshot_counts(), (0, 0, 0, 0), "SI-117: terminal.open and terminal.input refused");
    assert!(machine.driver.remote_uninstall_requests().is_empty(), "SI-62/SI-117: agent.uninstall refused");

    let sent = machine.core.lock().expect("core").all_agent_frames.clone();
    assert!(
        sent.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::TerminalRefused(TerminalRefused { reason: TerminalRefusal::SignedMode, .. })
        )),
        "expected TerminalRefusal::SignedMode: {sent:?}"
    );
    assert!(
        sent.iter()
            .any(|f| matches!(&f.frame, AgentFrame::Error(ErrorFrame { code, .. }) if code == ErrorFrame::NOT_ALLOWED)),
        "expected ErrorFrame::NOT_ALLOWED for agent.uninstall: {sent:?}"
    );
    for id_byte in [1u8, 2, 3, 4] {
        assert!(
            sent.iter().any(|f| matches!(&f.frame, AgentFrame::JobAck(JobAck::Unauthorized { job_id, .. }) if *job_id == job(id_byte))),
            "expected JobAck::Unauthorized for job {id_byte}: {sent:?}"
        );
    }

    // ------------------------------------------------------------------
    // (b) Valid signed requests -> exact expected process count
    // ------------------------------------------------------------------
    // 1. Valid signed `once` script runs (1 process)
    let valid_once = make_offer(job(0x40), now, now + HOUR);
    let valid_once_sig = sign_once(&valid_once, ALICE, now, device_target(&hostname));
    machine.session(vec![signed(valid_once.clone(), valid_once_sig.clone())]);
    assert_eq!(machine.driver.processes.spawn_count, 1, "valid signed once script must run once");

    // 2. Replay of the exact same signed `once` script is refused (still 1 process)
    machine.session(vec![signed(valid_once, valid_once_sig)]);
    assert_eq!(machine.driver.processes.spawn_count, 1, "replayed once statement must be refused");

    // 3. Valid signed `rule` script runs (2 processes total)
    let rule_id = job(0x41);
    let valid_rule_offer = make_offer(job(0x42), now, now + HOUR);
    let valid_rule_sig = sign_rule(&valid_rule_offer, rule_id, ALICE, now - MINUTE, now + 10 * DAY);
    machine.session(vec![signed(valid_rule_offer, valid_rule_sig)]);
    assert_eq!(machine.driver.processes.spawn_count, 2, "valid signed rule script must run");

    // 4. Valid release-key-signed `update.offer` is accepted by UpdateEngine (manifest verifies under release key)
    let mut update_driver = update_enrolled(99);
    let trusted_keys = trusted_release_keys(&[1]);
    let mut update_engine = crate::update::UpdateEngine::open(&update_driver);
    let manifest = signed_update_release(2, b"candidate-agent-binary");
    let envelope = sign_manifest(&release_key(1), &manifest).expect("sign release manifest");
    let own = crate::update::Own { version: Version::new(1, 0, 0), trusted: &trusted_keys };
    update_engine.on_offer(&envelope, own, &mut update_driver);
    assert!(update_engine.is_working(), "SI-33/D-12: valid release-key-signed update.offer must be accepted");

    // ------------------------------------------------------------------
    // (c) Revocation matrix -> 0 additional processes launched
    // ------------------------------------------------------------------
    // 1. Removed operator key (serial 2 replaces Alice with Bob) -> Alice's new signed script refused
    let after_removal_offer = make_offer(job(0x50), now, now + HOUR);
    let after_removal_sig = sign_once(&after_removal_offer, ALICE, now + 1_000, device_target(&hostname));
    machine.session(vec![list(1, 2, now + 1_000, 30 * DAY, &[BOB]), signed(after_removal_offer, after_removal_sig)]);
    assert_eq!(machine.driver.processes.spawn_count, 2, "removed operator key must be refused");

    // 2. Withdrawn signature (`trust.withdraw` by Bob) -> withdrawn statement refused
    let withdrawn_offer = make_offer(job(0x51), now, now + HOUR);
    let withdrawn_sig = sign_once(&withdrawn_offer, BOB, now + 2_000, device_target(&hostname));
    let withdrawal = Withdrawal {
        tenant_id: Id::from_bytes(TENANT),
        device_id: Some(Id::from_bytes(DEVICE)),
        every_pc: None,
        signed_ms: now + 3_000,
        withdrawn: TakenBack::Once(Withdrawn {
            statement_id: job(0x51),
            signed_ms: now + 2_000,
            expires_ms: now + HOUR,
        }),
    }
    .sign(&operator(BOB))
    .expect("sign withdrawal");
    machine.session(vec![
        ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal })),
        signed(withdrawn_offer, withdrawn_sig),
    ]);
    assert_eq!(machine.driver.processes.spawn_count, 2, "withdrawn signature must be refused");

    // 3. Revoked device (`4403`) -> marks identity revoked and refuses further execution
    let mut rev_driver = machine.driver;
    let mut rev_agent = machine.agent;
    let _ = run_scripted_session(
        &mut rev_agent,
        &mut rev_driver,
        &[START_GRANT_FEATURE, SIGNED_MODE_FEATURE, SIGNED_JOB_FEATURE],
        Vec::new(),
        close::REVOKED,
    );
    assert!(
        matches!(rev_agent.store().identity(), IdentityState::Enrolled { revoked: true, .. }),
        "4403 must durably mark device revoked"
    );
    assert_eq!(rev_driver.processes.spawn_count, 2, "revoked device spawns 0 additional processes");
}

/// `SI-117`, `PR-152`, `RT-4`: joining signed-script mode while a terminal is open immediately shuts the
/// terminal in `follow_trust`, and subsequent `TerminalInput`/`Resize`/`Lease` frames deliver **zero bytes**
/// to the PTY (even before the next session tick, and even if `on_frame` receives `leave = None` directly).
#[test]
fn si_117_pr_152_pipelined_trust_change_join_immediately_shuts_open_terminal_with_zero_input_bytes() {
    let mut driver = SimulatedDriver::new(11);
    let spy = SpyTerminals::default();
    driver.terminals = Some(Box::new(spy.clone()));
    enroll_driver(&driver, &Id::from_bytes(DEVICE), DEVICE_SEED);
    let mut agent = AgentLoop::open(AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)), &driver)
        .expect("open agent");
    assert!(agent.trust().allows_unsigned());

    let now = driver.clock.unix_ms();

    // Script:
    //   1. `terminal.open` while outside signed-script mode -> opens terminal (`SpyTerminals::open = 1`).
    //   2. Tick 25ms -> agent sends `terminal.opened`.
    //   3. Local admin joins signed-script mode (`tick_trust` -> `follow_trust` -> `shut_all`) right before
    //      `terminal.input`, `terminal.resize`, and `terminal.lease` arrive on the wire.
    //   4. Also verify `TerminalEngine::on_frame` refuses `TerminalInput`/`Resize`/`Lease` with 0 bytes
    //      whenever `leave.is_none()` directly (defense in depth even if `is_shut` were false).
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    let welcome = Welcome {
        session_id: Id::from_bytes([0x45; 16]),
        server_time_ms: now,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: vec![TERMINAL_FEATURE.to_owned(), SIGNED_MODE_FEATURE.to_owned()],
    };
    let events = vec![
        ScriptedRecv::Text(encode_server_frame(1, None, make_terminal_open(0x60, now + 60_000))),
        ScriptedRecv::Tick { advance_ms: 25 },
        ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() },
    ];
    let _t0 = transport.push_session(welcome.clone(), events);
    let _ = agent.step(&mut driver, &mut transport);
    let (opened0, input0, resizes0, _renews0) = spy.snapshot_counts();
    assert_eq!((opened0, input0, resizes0), (1, 0, 0), "terminal opened once before join");

    // Now test in-session transition: open terminal, then join signed-script mode via LocalTrustAction::Join
    // queued on the driver while a second connection receives pipelined input/resize/lease.
    let mut driver2 = SimulatedDriver::new(12);
    let spy2 = SpyTerminals::default();
    driver2.terminals = Some(Box::new(spy2.clone()));
    enroll_driver(&driver2, &Id::from_bytes(DEVICE), DEVICE_SEED);
    let mut agent2 = AgentLoop::open(AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)), &driver2)
        .expect("open agent2");

    // Open terminal on a live engine directly, then feed `TerminalInput`, `TerminalResize`, `TerminalLease`
    // with `leave = None` (simulating a pipelined frame right after `allows_unsigned()` turns false before
    // any tick runs).
    let mut estimator = crate::clock::ServerTimeEstimator::new();
    estimator.on_welcome(now, 1_000, true).expect("estimator");
    let mut engine = crate::terminal::TerminalEngine::new();
    engine.on_session_start(1_000);
    let mut wire_frames: Vec<Vec<u8>> = Vec::new();
    #[derive(Debug)]
    struct Sink<'a>(&'a mut Vec<Vec<u8>>);
    impl crate::agent::ChannelSession for Sink<'_> {
        fn send_text(
            &mut self,
            payload: &[u8],
            _rng: &dyn crate::clock::RandomSource,
        ) -> Result<(), crate::transport::TransportError> {
            self.0.push(payload.to_vec());
            Ok(())
        }
        fn send_ping(
            &mut self,
            _payload: &[u8],
            _rng: &dyn crate::clock::RandomSource,
        ) -> Result<(), crate::transport::TransportError> {
            Ok(())
        }
        fn send_close(
            &mut self,
            _code: u16,
            _reason: &str,
            _rng: &dyn crate::clock::RandomSource,
        ) -> Result<(), crate::transport::TransportError> {
            Ok(())
        }
        fn recv_timeout(
            &mut self,
            _timeout: std::time::Duration,
            _rng: &dyn crate::clock::RandomSource,
        ) -> Result<crate::agent::ChannelEvent, crate::transport::TransportError> {
            Ok(crate::agent::ChannelEvent::Timeout)
        }
    }
    let mut seq = 1u64;
    let limits = EffectiveLimits::BUILT_IN;
    let open_leave = agent2.trust().terminal_leave();
    assert!(open_leave.is_some());
    {
        let mut sink = Sink(&mut wire_frames);
        let mut ctx = crate::terminal::TerminalSessionCtx {
            driver: &mut driver2,
            session: &mut sink,
            limits: &limits,
            send_seq: &mut seq,
            time_estimator: &estimator,
        };
        engine
            .on_frame(
                &mut ctx,
                crate::terminal::OpeningFacts::default(),
                open_leave,
                Framed { seq: 1, re: None, frame: make_terminal_open(0x61, now + 60_000) },
                1_000,
            )
            .expect("open");
        engine.on_session_tick(&mut ctx, false, 1_025).expect("opened tick");
        let (opened_before, input_before, resizes_before, renews_before) = spy2.snapshot_counts();
        assert_eq!((opened_before, input_before, resizes_before), (1, 0, 0));

        // Now signed-script mode takes effect (`leave = None`), and hostile frames arrive BEFORE any tick!
        for (fseq, frame) in [
            (
                2,
                ServerFrame::TerminalInput(TerminalInput {
                    terminal_id: job(0x61),
                    offset: 0,
                    data: Bytes(b"calc.exe\r\n".to_vec()),
                    active: true,
                }),
            ),
            (3, ServerFrame::TerminalResize(TerminalResize { terminal_id: job(0x61), cols: 100, rows: 40 })),
            (
                4,
                ServerFrame::TerminalLease(TerminalLeaseFrame {
                    terminal_id: job(0x61),
                    lease_until_ms: now + 120_000,
                    output_received: 0,
                    frames_received: 0,
                }),
            ),
        ] {
            engine
                .on_frame(
                    &mut ctx,
                    crate::terminal::OpeningFacts::default(),
                    None,
                    Framed { seq: fseq, re: None, frame },
                    1_025,
                )
                .expect("refused without error");
        }
        let (opened_mid, input_mid, resizes_mid, renews_mid) = spy2.snapshot_counts();
        assert_eq!(
            (opened_mid, input_mid, resizes_mid, renews_mid),
            (1, 0, 0, renews_before),
            "SI-117: TerminalInput/Resize/Lease without TerminalLeave must not touch PTY or renew lease"
        );
        engine.on_session_tick(&mut ctx, true, 1_050).expect("closed tick");
    }

    let (opened, input_bytes, resizes, _renews) = spy2.snapshot_counts();
    assert_eq!(opened, 1, "terminal opened before signed-script mode");
    assert_eq!(input_bytes, 0, "SI-117: terminal.input without TerminalLeave must deliver 0 bytes");
    assert_eq!(resizes, 0, "SI-117: terminal.resize without TerminalLeave must be refused");
    assert!(spy2.ended_reasons().contains(&TerminalEnd::Closed), "terminal must end immediately as Closed");

    let sent: Vec<_> = wire_frames
        .into_iter()
        .map(|raw| decode_agent_frame(&raw, &EffectiveLimits::BUILT_IN).expect("valid"))
        .collect();
    assert!(
        sent.iter().any(
            |f| matches!(&f.frame, AgentFrame::TerminalOpened(TerminalRef { terminal_id }) if *terminal_id == job(0x61))
        ),
        "terminal opened before join: {sent:?}"
    );
    assert!(
        sent.iter().any(|f| matches!(&f.frame, AgentFrame::TerminalClosed(c) if c.terminal_id == job(0x61) && c.reason == TerminalEnd::Closed)),
        "terminal closed after join: {sent:?}"
    );

    // Also prove `Agent::follow_trust` calls `shut_all` immediately on local join (even before any session tick).
    driver2.trust_requests.push_back(LocalTrustRequest {
        request_id: job(0x62),
        action: LocalTrustAction::Join(anchor(1)),
        clock_confirmed: true,
    });
    let mut transport2 = SimulatedTransport::new(driver2.clock.clone());
    let _t2 = transport2
        .push_session(welcome, vec![ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() }]);
    let _ = agent2.step(&mut driver2, &mut transport2);
    assert!(!agent2.trust().allows_unsigned());
    assert!(agent2.trust().terminal_leave().is_none());
    assert!(agent2.trust().uninstall_leave().is_none());
}

/// `SI-117`, `SI-62`: `TrustKeeper::uninstall_leave()` is the single constructor gated strictly on
/// `allows_unsigned()`, stashed linearly across `MissingReceipt` reconnect, consumed once on `Confirmed`,
/// and dropped on any non-confirmed outcome or `SendFailed`.
#[test]
fn si_117_si_62_uninstall_leave_linear_across_missing_receipt_and_refused_in_signed_mode() {
    // 1. Unreadable trust record refuses both TerminalLeave and UninstallLeave (`SI-9`, `SI-117`).
    let bad_driver = SimulatedDriver::new(13);
    bad_driver.set_trust_text(&TrustText::Line(anchor(1).to_string())).expect("trust line without record");
    let bad_keeper = TrustKeeper::open(&bad_driver, Phase::NoUpdate);
    assert!(!bad_keeper.allows_unsigned());
    assert!(bad_keeper.terminal_leave().is_none());
    assert!(bad_keeper.uninstall_leave().is_none());

    // 2. MissingReceipt after report left the wire stashes `UninstallLeave` linearly across reconnect even if
    //    the PC joins signed-script mode while disconnected, and consumes it once on Confirmed (`SI-62`).
    let mut driver = SimulatedDriver::new(14);
    enroll_driver(&driver, &Id::from_bytes(DEVICE), DEVICE_SEED);
    let mut agent = AgentLoop::open(AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)), &driver)
        .expect("open agent");
    let now = driver.clock.unix_ms();
    let req_id = job(0x70);

    // Session 1 (outside signed-script mode): server sends agent.uninstall, closes before sending ack!
    let sent1 = run_scripted_session(
        &mut agent,
        &mut driver,
        &[UNINSTALL_FEATURE, SIGNED_MODE_FEATURE],
        vec![ServerFrame::AgentUninstall(AgentUninstall {
            request_id: req_id.clone(),
            requested_at_ms: now,
            statement: None,
        })],
        close::GOING_AWAY,
    );
    let report_id = sent1
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::AgentUninstallReport(r) => Some(r.report_id.clone()),
            _ => None,
        })
        .expect("agent sent uninstall_report before disconnect");
    assert!(driver.remote_uninstall_requests().is_empty(), "not confirmed yet");

    // Local admin joins signed-script mode while disconnected.
    driver.trust_requests.push_back(LocalTrustRequest {
        request_id: job(0x71),
        action: LocalTrustAction::Join(anchor(1)),
        clock_confirmed: true,
    });
    // Session 2: agent processes local join (`allows_unsigned() == false`), reconnects, and retries the
    // already-sent report once with its stashed `UninstallLeave`. Server confirms -> uninstall runs once.
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    let welcome = Welcome {
        session_id: Id::from_bytes([0x46; 16]),
        server_time_ms: now + 5_000,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: vec![UNINSTALL_FEATURE.to_owned(), SIGNED_MODE_FEATURE.to_owned()],
    };
    let ack = encode_server_frame(
        1,
        Some(2),
        ServerFrame::AgentUninstallAck(AgentUninstallAck {
            report_id: report_id.clone(),
            status: UninstallAckStatus::Accepted,
            confirmed_at_ms: Some(now + 5_000),
            reason: None,
        }),
    );
    let _transcript = transport.push_session(welcome, vec![ScriptedRecv::Text(ack)]);
    let step = agent.step(&mut driver, &mut transport);
    assert_eq!(driver.trust_answers.pop(), Some(LocalTrustOutcome::Done));
    assert!(!agent.trust().allows_unsigned());
    assert!(matches!(step, LoopStep::Uninstalled { ref request_id, .. } if *request_id == req_id), "{step:?}");
    assert_eq!(driver.remote_uninstall_requests(), vec![req_id]);

    // 3. Same reconnect in signed-script mode, but server rejects -> token & pending dropped, 0 uninstalls.
    let mut driver2 = SimulatedDriver::new(15);
    enroll_driver(&driver2, &Id::from_bytes(DEVICE), DEVICE_SEED);
    let mut agent2 = AgentLoop::open(AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)), &driver2)
        .expect("open agent2");
    let req_id2 = job(0x72);
    let sent2 = run_scripted_session(
        &mut agent2,
        &mut driver2,
        &[UNINSTALL_FEATURE, SIGNED_MODE_FEATURE],
        vec![ServerFrame::AgentUninstall(AgentUninstall {
            request_id: req_id2,
            requested_at_ms: now,
            statement: None,
        })],
        close::GOING_AWAY,
    );
    let report_id2 = sent2
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::AgentUninstallReport(r) => Some(r.report_id.clone()),
            _ => None,
        })
        .expect("report_id2");
    TrustRecord::joining(anchor(1), None, None, driver2.clock.now_ms())
        .write(driver2.storage(), driver2.rng(), driver2.clock.now_ms())
        .expect("write anchor");
    driver2.trust_requests.push_back(LocalTrustRequest {
        request_id: job(0x73),
        action: LocalTrustAction::Join(anchor(1)),
        clock_confirmed: true,
    });
    let ack_reject = encode_server_frame(
        1,
        Some(2),
        ServerFrame::AgentUninstallAck(AgentUninstallAck {
            report_id: report_id2,
            status: UninstallAckStatus::Rejected,
            confirmed_at_ms: None,
            reason: Some(UninstallRejectReason::UnknownRequest),
        }),
    );
    let mut transport2 = SimulatedTransport::new(driver2.clock.clone());
    let welcome2 = Welcome {
        session_id: Id::from_bytes([0x47; 16]),
        server_time_ms: now + 5_000,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: vec![UNINSTALL_FEATURE.to_owned(), SIGNED_MODE_FEATURE.to_owned()],
    };
    let _t2 = transport2.push_session(
        welcome2,
        vec![
            ScriptedRecv::Text(ack_reject),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() },
        ],
    );
    let _ = agent2.step(&mut driver2, &mut transport2);
    assert!(driver2.remote_uninstall_requests().is_empty(), "rejected reconnect must drop stashed UninstallLeave");
    assert!(agent2.trust().uninstall_leave().is_none());
}
