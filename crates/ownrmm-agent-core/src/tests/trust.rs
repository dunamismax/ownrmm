//! What a PC trusts, against a server that lies and a disk that fails (`docs/spec/signed-intent.md`, `SI-4` to `SI-14`,
//! `SI-42`, `SI-56` to `SI-64`; `docs/spec/protocol.md`, `PR-200` to `PR-202`).

use std::sync::{Arc, Mutex};

use ownrmm_proto::channel::{
    AgentFrame, ErrorFrame, Framed, PolicySet, ServerFrame, UpdateOffer, Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::intent::{
    KeyEntry, KeyListDraft, NewRoot, SIGNED_MODE_FEATURE, StoredTrust, TakenBack, Target, TrustAck, TrustAnchor,
    TrustChange, TrustChangeFrame, TrustKeys, TrustReportFrame, TrustState, TrustWithdraw, Withdrawal, Withdrawn,
};
use ownrmm_proto::job::{AgentJobState, JobAck, JobOffer, JobRef, StartGrant, StartNonce};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SigningKey};
use ownrmm_proto::uninstall::AgentUninstall;
use ownrmm_proto::update::Phase;

use super::journal_and_grant::make_offer;
use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::clock::{MonotonicClock, WallClock};
use crate::os::{AgentDriver, KeyCustody, KeySlot, LogEvent, StorageError};
use crate::sim::{FaultRule, ScriptedRecv, SessionTranscript, SimulatedDriver, SimulatedTransport, WriteFault};
use crate::store::{AgentStore, IdentityState, SpoolLimits, seal_record};
use crate::trust::{
    LocalTrustAction, LocalTrustOutcome, LocalTrustRequest, TRUST_RECORD_PATH, Trust, TrustRecord, TrustText,
};

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const DEVICE: [u8; 16] = [0x11; 16];
const TENANT: [u8; 16] = [0x22; 16];

fn root(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[seed; 32])
}

fn operator(seed: u8) -> SigningKey {
    // A root key is never an operator's as well (`SI-12`), so the seeds differ.
    SigningKey::from_seed(KeyFamily::Operator, &[seed + 100; 32])
}

fn device_key() -> SigningKey {
    SigningKey::from_seed(KeyFamily::Device, &[0x33; 32])
}

fn anchor(root_seed: u8, lowest: u64) -> TrustAnchor {
    TrustAnchor::new(Id::from_bytes(TENANT), root(root_seed).public_key(), lowest).expect("an anchor")
}

fn list(root_seed: u8, serial: u64, signed_ms: u64, signers: &[u8]) -> Envelope {
    let keys = signers.iter().map(|seed| KeyEntry::for_scripts(&operator(*seed).public_key(), "Alice")).collect();
    KeyListDraft { tenant_id: Id::from_bytes(TENANT), serial, signed_ms, expires_ms: signed_ms + 30 * DAY, keys }
        .sign(&root(root_seed))
        .expect("a list")
}

fn change(root_seed: u8, serial: u64, signed_ms: u64, to: Option<u8>, hostname: &str) -> Envelope {
    TrustChange {
        tenant_id: Id::from_bytes(TENANT),
        target: Target {
            device_id: Id::from_bytes(DEVICE),
            device_key: FixedBytes(device_key().public_key().to_bytes()),
            hostname: hostname.to_owned(),
        },
        serial,
        signed_ms,
        expires_ms: signed_ms + DAY,
        new_root: to.map(|seed| NewRoot { root: root(seed).public_key(), min_list_serial: 1 }),
    }
    .sign(&root(root_seed))
    .expect("a trust change")
}

fn withdrawal(signer: u8, job_id: &Id, signed_ms: u64) -> Envelope {
    Withdrawal {
        tenant_id: Id::from_bytes(TENANT),
        device_id: Some(Id::from_bytes(DEVICE)),
        every_pc: None,
        signed_ms,
        withdrawn: TakenBack::Once(Withdrawn {
            statement_id: job_id.clone(),
            signed_ms: signed_ms - MINUTE,
            expires_ms: signed_ms + DAY,
        }),
    }
    .sign(&operator(signer))
    .expect("a withdrawal")
}

fn keys(key_list: Envelope) -> ServerFrame {
    ServerFrame::TrustKeys(Box::new(TrustKeys { key_list }))
}

fn changed(change: Envelope) -> ServerFrame {
    ServerFrame::TrustChange(Box::new(TrustChangeFrame { change }))
}

/// One PC with its disk, its server and its agent.
struct Machine {
    driver: SimulatedDriver,
    transport: SimulatedTransport,
    agent: AgentLoop,
    sent: Vec<Framed<AgentFrame>>,
}

impl Machine {
    /// An enrolled PC outside the mode.
    fn enrolled() -> Self {
        let driver = SimulatedDriver::new(7);
        let schemas = driver.policy_schemas();
        let (mut store, _) =
            AgentStore::open(driver.storage(), &schemas, SpoolLimits::DEFAULT, driver.rng()).expect("a store");
        driver.keys.store_seed(KeySlot::Active, &[0x33; 32]).expect("a key");
        let identity = IdentityState::Enrolled {
            device_id: Id::from_bytes(DEVICE),
            public_key: device_key().public_key().to_bytes(),
            revoked: false,
            pending_reenroll: None,
        };
        store.save_identity(driver.storage(), identity, driver.rng()).expect("an identity");
        Self::start(driver)
    }

    /// One that has had `anchor` since it enrolled, as an installation leaves it.
    fn in_mode(anchor: &TrustAnchor) -> Self {
        let machine = Self::enrolled();
        let driver = machine.driver;
        driver.set_trust_text(&TrustText::Line(anchor.to_string())).expect("a configuration");
        TrustRecord::joining(anchor.clone(), None, None, driver.clock.now_ms())
            .write(driver.storage(), driver.rng(), driver.clock.now_ms())
            .expect("a record");
        Self::start(driver)
    }

    fn start(driver: SimulatedDriver) -> Self {
        let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
        let agent = AgentLoop::open(config, &driver).expect("an agent");
        let transport = SimulatedTransport::new(driver.clock.clone());
        Self { driver, transport, agent, sent: Vec::new() }
    }

    /// The agent's process ends and starts again with what is on the disk.
    fn restarted(self) -> Self {
        Self::start(self.driver)
    }

    fn wall(&self) -> u64 {
        self.driver.clock.unix_ms()
    }

    fn welcome(&self, features: &[&str]) -> Welcome {
        Welcome {
            session_id: Id::from_bytes([0x44; 16]),
            server_time_ms: self.wall(),
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: features.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    fn all_features(&self) -> Vec<String> {
        AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)).features
    }

    /// Runs one connection to a server that speaks everything and sends these frames. Answers the frames' answers.
    fn session(&mut self, frames: Vec<ServerFrame>) -> Vec<Framed<AgentFrame>> {
        let features = self.all_features();
        let names: Vec<&str> = features.iter().map(String::as_str).collect();
        self.session_with(&names, frames)
    }

    fn session_with(&mut self, features: &[&str], frames: Vec<ServerFrame>) -> Vec<Framed<AgentFrame>> {
        let mut events: Vec<ScriptedRecv> = (1..)
            .zip(frames)
            .map(|(seq, frame)| {
                // The one reply among them names a frame the agent has sent on every connection.
                let re = matches!(frame, ServerFrame::JobStartGrant(_)).then_some(1);
                let bytes = Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("a frame");
                ScriptedRecv::Text(bytes)
            })
            .collect();
        events.push(ScriptedRecv::Tick { advance_ms: 1 });
        events.push(ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() });
        let transcript = self.transport.push_session(self.welcome(features), events);
        let step = self.agent.step(&mut self.driver, &mut self.transport);
        assert!(matches!(step, LoopStep::SessionEnded { .. }), "{step:?}");
        self.sent = read(&transcript);
        self.sent.clone()
    }

    /// The answers to the three trust frames of the last connection.
    fn acks(&self) -> Vec<TrustAck> {
        self.sent
            .iter()
            .filter_map(|sent| match &sent.frame {
                AgentFrame::TrustAck(ack) => {
                    assert!(sent.re.is_some(), "PR-201: an answer names its frame");
                    Some(ack.clone())
                }
                _ => None,
            })
            .collect()
    }

    fn reports(&self) -> Vec<TrustReportFrame> {
        self.sent
            .iter()
            .filter_map(|sent| match &sent.frame {
                AgentFrame::TrustReport(report) => Some(report.as_ref().clone()),
                _ => None,
            })
            .collect()
    }

    /// Asks as the local command does, without a connection, and answers what became of it.
    fn ask(&mut self, action: LocalTrustAction, clock_confirmed: bool) -> LocalTrustOutcome {
        let request_id = Id::from_bytes([0x55; 16]);
        self.driver.trust_requests.push_back(LocalTrustRequest { request_id, action, clock_confirmed });
        self.session(Vec::new());
        self.driver.trust_answers.pop().expect("SI-57: every request is answered")
    }

    fn on_disk(&self) -> Option<TrustRecord> {
        TrustRecord::read(self.driver.storage(), self.driver.clock.now_ms()).expect("a record that can be read")
    }

    fn spawned(&self) -> u64 {
        self.driver.processes.spawn_count
    }
}

fn read(transcript: &SessionTranscript) -> Vec<Framed<AgentFrame>> {
    let frames = transcript.sent_frames();
    frames.iter().map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("a valid frame")).collect()
}

fn refused(reason: &str) -> TrustAck {
    TrustAck { accepted: false, reason: Some(reason.to_owned()), detail: None }
}

fn accepted() -> TrustAck {
    TrustAck { accepted: true, reason: None, detail: None }
}

fn job(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

/// Every frame a server has, with everything that is not signed by a key this PC trusts.
fn everything_unsigned(machine: &Machine) -> Vec<ServerFrame> {
    let now = machine.wall();
    let offer = make_offer(job(1), now, now + HOUR);
    let policy = b"{}".to_vec();
    let thief = SigningKey::from_seed(KeyFamily::Operator, &[0x99; 32]);
    let as_root =
        Envelope::seal(&thief, Purpose::Script, &thief.public_key().key_id(), b"{}".to_vec()).expect("sealed");
    vec![
        ServerFrame::JobOffer(JobOffer::Full(Box::new(offer))),
        ServerFrame::JobStartGrant(StartGrant { job_id: job(1), nonce: StartNonce(FixedBytes([1; 32])) }),
        ServerFrame::AgentUninstall(AgentUninstall { request_id: job(2), requested_at_ms: now, statement: None }),
        ServerFrame::PolicySet(PolicySet {
            version: 1,
            sha256: Sha256Hex::of(&policy),
            document: Bytes(policy),
            statement: None,
        }),
        // Another root's list, change and withdrawal, and one that calls itself something else.
        keys(list(9, 900, now, &[9])),
        keys(as_root.clone()),
        changed(change(9, 900, now, None, "sim-host")),
        changed(change(9, 901, now, Some(9), "sim-host")),
        changed(as_root),
        ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal: withdrawal(9, &job(1), now) })),
        ServerFrame::JobCancel(JobRef { job_id: job(1) }),
        ServerFrame::UpdateOffer(UpdateOffer { manifest: list(9, 1, now, &[]) }),
        ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(job(3), now, now + HOUR)))),
    ]
}

#[test]
fn si_7_si_42_si_62_a_hostile_server_leaves_the_pc_in_the_mode_and_starts_nothing() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    machine.session(vec![keys(list(1, 5, now, &[1]))]);
    assert_eq!(machine.acks(), [accepted()]);
    let before = machine.driver.storage.raw_file(TRUST_RECORD_PATH);
    let hostname = machine.driver.hostname.clone();

    // What its own root key signed for others, for another time, or long ago is no better.
    let mut frames = everything_unsigned(&machine);
    frames.extend([
        keys(list(1, 4, now, &[7])),
        keys(list(1, 5, now, &[7])),
        keys(list(1, 6, now + HOUR, &[7])),
        changed(change(1, 1, now - 2 * DAY, None, &hostname)),
        changed(change(1, 1, now, None, "ANOTHER-PC")),
        changed(change(1, 1, now + HOUR, None, &hostname)),
        changed(change(1, 0x1f_ffff_ffff_ffff, now, None, "ANOTHER-PC")),
    ]);
    let sent = machine.session(frames);

    let reasons: Vec<_> = machine.acks().into_iter().map(|ack| ack.reason.unwrap_or_default()).collect();
    assert_eq!(
        reasons,
        [
            "unknown_signer",
            "malformed",
            "unknown_signer",
            "unknown_signer",
            "malformed",
            "unknown_signer",
            "stale_serial",
            "stale_serial",
            "signed_in_future",
            "expired",
            "wrong_hostname",
            "signed_in_future",
            "wrong_hostname",
        ],
        "each refusal has its own reason"
    );
    let offers: Vec<_> = sent.iter().filter(|sent| matches!(sent.frame, AgentFrame::JobAck(_))).collect();
    assert_eq!(offers.len(), 2);
    for ack in offers {
        let AgentFrame::JobAck(JobAck::Unauthorized { passes: false, check, .. }) = &ack.frame else {
            panic!("{ack:?}")
        };
        assert_eq!(check.reason, "unsigned");
    }
    let uninstall = sent.iter().find(|sent| sent.re == Some(3)).expect("SI-62: an answer to agent.uninstall");
    assert!(matches!(&uninstall.frame, AgentFrame::Error(error) if error.code == ErrorFrame::NOT_ALLOWED));
    assert!(machine.driver.remote_uninstall_requests().is_empty());
    assert_eq!(machine.spawned(), 0, "nothing was started");
    assert_eq!(machine.driver.storage.raw_file(TRUST_RECORD_PATH), before, "nothing of it was kept");

    // Nor does it help to be the first after a restart, or to say nothing about the feature.
    let mut machine = machine.restarted();
    let frames = everything_unsigned(&machine);
    machine.session_with(&["job.start-grant", "uninstall.v1"], frames);
    assert!(machine.sent.iter().any(|sent| matches!(sent.frame, AgentFrame::JobAck(JobAck::Refused { .. }))));
    assert_eq!(machine.spawned(), 0);
    assert_eq!(machine.driver.storage.raw_file(TRUST_RECORD_PATH), before);
}

#[test]
fn si_9_a_record_that_cannot_be_read_runs_nothing_and_says_so() {
    let line = TrustText::Line(anchor(1, 1).to_string());
    let later = seal_record("trust", br#"{"format":2,"floor":{}}"#, 4096).expect("sealed");
    for (raw, text) in [
        (Some(b"damaged".to_vec()), line.clone()),
        (Some(b"damaged".to_vec()), TrustText::Absent),
        (Some(later), TrustText::Absent),
        (None, line.clone()),
        (None, TrustText::Line("not a trust line".to_owned())),
    ] {
        let machine = Machine::enrolled();
        machine.driver.set_trust_text(&text).expect("a configuration");
        if let Some(raw) = &raw {
            machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, raw.clone());
        }
        let mut machine = machine.restarted();
        assert!(matches!(machine.agent.trust().trust(), Trust::Unreadable(_)), "{raw:?} {text:?}");
        assert!(machine.driver.log.events().contains(&LogEvent::TrustUnreadable));
        let now = machine.wall();
        let mut frames = everything_unsigned(&machine);
        // Not even what the right root key signed can be judged without knowing which one that is.
        frames.extend([keys(list(1, 5, now, &[1])), changed(change(1, 1, now, None, "x"))]);
        machine.session(frames);
        assert_eq!(machine.reports()[0].state, TrustState::Unreadable);
        assert!(machine.acks().iter().all(|ack| *ack == refused("no_record")));
        assert_eq!(machine.spawned(), 0);
        assert!(machine.driver.remote_uninstall_requests().is_empty());
        assert_eq!(machine.driver.storage.raw_file(TRUST_RECORD_PATH), raw, "SI-56: it stays as it is");
    }
}

#[test]
fn si_5_si_60_joining_ends_what_waits() {
    let mut machine = Machine::enrolled();
    let now = machine.wall();
    // Two jobs run and two wait: the agent asks for a start only while a place is free.
    let offers =
        (1..=2).map(|byte| ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(job(byte), now, now + HOUR)))));
    machine.session(offers.collect());
    assert_eq!(machine.agent.store().journal().active_count(), 2, "both wait for a start");

    let join = LocalTrustAction::Join(anchor(1, 1));
    assert_eq!(machine.ask(join, false), LocalTrustOutcome::Done);
    let ended: Vec<_> = machine.agent.store().journal().entries().values().map(|entry| entry.state).collect();
    assert_eq!(ended, [AgentJobState::FailedToStart; 2], "SI-60: nobody signed them");
    assert_eq!(machine.spawned(), 0);
    let states: Vec<_> = machine.reports().iter().map(|report| report.state).collect();
    assert_eq!(states, [TrustState::Anchor], "SI-57: the request is carried out before the report leaves");

    // The mark is 20 minutes ahead of the wall clock, and what the root holder signed before then is too old.
    let record = machine.on_disk().expect("a record");
    assert_eq!(record.mark_ms(), machine.wall() + 20 * MINUTE);
    let name = machine.driver.hostname.clone();
    machine.session(vec![changed(change(1, 1, now, None, &name))]);
    assert_eq!(machine.acks(), [refused("too_old")]);
    assert!(!machine.agent.trust().allows_unsigned());

    // The same line again changes nothing, whatever its lowest serial. Another root key is another matter.
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 8)), false), LocalTrustOutcome::Unchanged);
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(2, 1)), false), LocalTrustOutcome::OtherAnchor);
    assert_eq!(machine.on_disk().map(|record| record.mark_ms()), Some(record.mark_ms()));
}

#[test]
fn si_60_jobs_that_an_installation_found_waiting_end_at_the_next_start() {
    let mut machine = Machine::enrolled();
    let now = machine.wall();
    machine.session(vec![ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(job(1), now, now + HOUR))))]);
    assert_eq!(machine.agent.store().journal().active_count(), 1);
    let driver = machine.driver;
    driver.set_trust_text(&TrustText::Line(anchor(1, 1).to_string())).expect("a configuration");
    TrustRecord::joining(anchor(1, 1), None, Some(now), 0).write(driver.storage(), driver.rng(), 0).expect("a record");
    let mut machine = Machine::start(driver);
    assert_eq!(machine.agent.store().journal().active_count(), 0);
    machine.session(Vec::new());
    let results = machine.sent.iter().filter(|sent| matches!(sent.frame, AgentFrame::JobResult(_))).count();
    assert_eq!(results, 1, "the server hears that it did not run");
    assert_eq!(machine.spawned(), 0);
}

#[test]
fn si_5_a_clock_that_is_wrong_or_cannot_be_compared_stops_a_join() {
    for (skew, server_known) in [(11 * MINUTE, true), (0, false)] {
        let mut machine = Machine::enrolled();
        let wall = machine.wall();
        let join = |clock_confirmed| LocalTrustRequest {
            request_id: job(5),
            action: LocalTrustAction::Join(anchor(1, 1)),
            clock_confirmed,
        };
        if server_known {
            // The server says what time it is, and then the PC's own clock turns out to be ahead of it.
            let mut welcome = machine.welcome(&[SIGNED_MODE_FEATURE]);
            welcome.server_time_ms = wall - skew;
            machine.driver.trust_requests.extend([join(false), join(true)]);
            let closed = ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() };
            machine.transport.push_session(welcome, vec![ScriptedRecv::Tick { advance_ms: 1 }, closed]);
            // The first request would be taken before the connection, where no server time is known.
            let waiting = std::mem::take(&mut machine.driver.trust_requests);
            machine.agent.step(&mut machine.driver, &mut machine.transport);
            machine.driver.trust_requests = waiting;
        } else {
            machine.driver.trust_requests.extend([join(false), join(true)]);
        }
        for _ in 0..2 {
            machine.agent.step(&mut machine.driver, &mut machine.transport);
        }
        let answers = &machine.driver.trust_answers;
        assert!(
            matches!(answers[0], LocalTrustOutcome::Clock { server_ms, .. } if server_ms.is_some() == server_known),
            "{answers:?}"
        );
        assert_eq!(answers[1], LocalTrustOutcome::Done, "an administrator can confirm it");
    }
}

#[test]
fn si_10_nobody_joins_while_an_update_is_on_probation() {
    let machine = Machine::enrolled();
    *machine.driver.update_phase.lock().expect("phase") = ownrmm_proto::update::Phase::Probation;
    let mut machine = machine.restarted();
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), true), LocalTrustOutcome::OnProbation);
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(1, 1)), true), LocalTrustOutcome::OnProbation);
    assert_eq!(machine.on_disk(), None);
}

#[test]
fn si_7_si_8_a_signed_leave_works_once_and_never_after_a_new_joining() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    let name = machine.driver.hostname.clone();
    let (used, held_back) = (change(1, 3, now, None, &name), change(1, 4, now, None, &name));
    machine.session(vec![keys(list(1, 5, now, &[1])), changed(used.clone())]);
    assert_eq!(machine.acks(), [accepted(), accepted()]);
    assert_eq!(machine.driver.trust_text(), TrustText::Absent, "SI-9: a leave clears the configuration");
    let last = machine.reports().pop().expect("a report");
    assert_eq!(
        (last.state, last.change_serial),
        (TrustState::None, Some(3)),
        "PR-202: the server sees that it was used"
    );

    // Outside the mode, scripts run again.
    let offer = ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(job(1), now, now + HOUR))));
    machine.session(vec![offer]);
    assert!(machine.sent.iter().any(|sent| matches!(sent.frame, AgentFrame::JobAck(JobAck::Accepted { .. }))));

    // It joins again, also after a restart. Neither the used change nor the one that was held back takes it out.
    let mut machine = machine.restarted();
    machine.session(Vec::new());
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), false), LocalTrustOutcome::Done);
    machine.session(vec![changed(used), changed(held_back)]);
    assert_eq!(machine.acks(), [refused("too_old"), refused("too_old")]);
    machine.driver.clock.advance_both_ms(21 * MINUTE);
    let now = machine.wall();
    machine.session(vec![changed(change(1, 3, now, None, &name)), changed(change(1, 4, now, None, &name))]);
    assert_eq!(machine.acks(), [refused("stale_serial"), accepted()], "the highest serial outlived the leave");
}

#[test]
fn si_8_a_replaced_root_drops_the_list_and_only_the_new_one_counts() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    let name = machine.driver.hostname.clone();
    machine.session(vec![
        keys(list(1, 5, now, &[1])),
        changed(change(1, 1, now, Some(2), &name)),
        keys(list(1, 6, now, &[1])),
        keys(list(2, 1, now, &[1])),
    ]);
    assert_eq!(machine.acks(), [accepted(), accepted(), refused("unknown_signer"), accepted()]);
    let report = machine.restarted().agent.trust().report();
    let anchor = report.anchor.expect("it is in the mode");
    assert_eq!(anchor.root.0, root(2).public_key().to_bytes());
    assert_eq!((anchor.list_serial, report.change_serial), (Some(1), Some(1)));
    assert_eq!(anchor.enforces, ["protection", "script"], "SI-73");
}

#[test]
fn si_99_a_change_that_was_altered_misdirected_or_repeated_changes_nothing() {
    for to in [None, Some(2)] {
        let mut machine = Machine::in_mode(&anchor(1, 1));
        let now = machine.wall();
        let name = machine.driver.hostname.clone();
        machine.session(vec![keys(list(1, 5, now, &[1]))]);
        let before = machine.agent.trust().report();
        let good = change(1, 7, now, to, &name);

        // One changed bit anywhere, in what was signed or in the signature.
        let length = good.payload.0.len();
        let altered = (0..length + 64).map(|at| {
            let mut bad = good.clone();
            if at < length {
                bad.payload.0[at] ^= 1
            } else {
                bad.signature.0[at - length] ^= 1
            }
            changed(bad)
        });
        for frames in altered.collect::<Vec<_>>().chunks(40) {
            machine.session(frames.to_vec());
            assert!(machine.acks().iter().all(|ack| *ack == refused("bad_signature")), "{:?}", machine.acks());
        }
        // The same bytes under another purpose, and what was signed for another PC that has this name or this identifier.
        let as_a_list = Envelope { purpose: "ownrmm.v1.operator-keys".to_owned(), ..good.clone() };
        let for_another = |device: [u8; 16], key: [u8; 32]| {
            let target =
                Target { device_id: Id::from_bytes(device), device_key: FixedBytes(key), hostname: name.clone() };
            let change = TrustChange {
                tenant_id: Id::from_bytes(TENANT),
                target,
                serial: 7,
                signed_ms: now,
                expires_ms: now + DAY,
                new_root: None,
            };
            changed(change.sign(&root(1)).expect("signed"))
        };
        machine.session(vec![
            changed(as_a_list),
            for_another([0x77; 16], device_key().public_key().to_bytes()),
            for_another(DEVICE, [0x44; 32]),
        ]);
        assert_eq!(machine.acks(), [refused("malformed"), refused("wrong_device"), refused("wrong_device")]);
        assert_eq!(machine.agent.trust().report(), before, "nothing of it was kept");
        assert_eq!(machine.on_disk().map(|record| record.change_serial()), Some(0));

        // The change itself, once. Then it comes again, on this connection, on the next, and after a restart.
        machine.session(vec![changed(good.clone()), changed(good.clone())]);
        let again = if to.is_some() { "unknown_signer" } else { "not_in_mode" };
        assert_eq!(machine.acks(), [accepted(), refused(again)]);
        let after = machine.agent.trust().report();
        let mut machine = machine.restarted();
        machine.session(vec![changed(good)]);
        assert_eq!(machine.acks(), [refused(again)]);
        assert_eq!(machine.agent.trust().report(), after);
        assert_eq!(after.change_serial, Some(7));
    }
}

#[test]
fn si_64_a_pc_that_cannot_read_its_name_takes_no_trust_change() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    machine.driver.name_unreadable = true;
    let (now, name) = (machine.wall(), machine.driver.hostname.clone());
    machine.session(vec![changed(change(1, 1, now, None, &name))]);
    assert_eq!(machine.acks(), [refused("wrong_hostname")]);
}

#[test]
fn si_21_si_63_a_withdrawal_is_kept_and_a_repeated_one_writes_nothing() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    let taken =
        |signer| ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal: withdrawal(signer, &job(8), now) }));
    machine.session(vec![taken(1), keys(list(1, 5, now, &[1])), taken(1), taken(2)]);
    assert_eq!(machine.acks(), [refused("no_key_list"), accepted(), accepted(), refused("unknown_signer")]);
    let raw = machine.driver.storage.raw_file(TRUST_RECORD_PATH).expect("a record");
    let inner = crate::store::open_record("trust", &raw, 4 << 20, 2 << 20).expect("a sealed record");
    let stored = StoredTrust::from_bytes(&inner).expect("a record");
    assert_eq!(stored.ledger.len(), 1, "it is on the disk before it is answered");
    // A server can send it again as often as it likes. A write would fail here.
    let fault = WriteFault::CreateTemp(StorageError::NoSpace);
    machine.driver.storage.inject_fault(FaultRule::persistent(TRUST_RECORD_PATH, fault));
    machine.session(vec![taken(1), taken(1)]);
    assert_eq!(machine.acks(), [accepted(), accepted()]);
}

#[test]
fn up_19_on_probation_nothing_about_trust_is_stored_and_all_of_it_is_taken_when_that_is_over() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    machine.session(vec![keys(list(1, 5, now, &[1]))]);
    let before = machine.driver.storage.raw_file(TRUST_RECORD_PATH);
    let set = |machine: &Machine, phase| *machine.driver.update_phase.lock().expect("a phase") = phase;
    let back = || {
        let withdrawal = withdrawal(1, &job(8), now);
        ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal }))
    };
    let hostname = machine.driver.hostname.clone();
    let frames = || vec![back(), keys(list(1, 6, now, &[1])), changed(change(1, 3, now, Some(2), &hostname))];
    for phase in [Phase::Probation, Phase::Restoring] {
        set(&machine, phase);
        machine = machine.restarted();
        machine.session(frames());
        assert_eq!(machine.acks(), [refused("on_probation")], "{phase:?}: the other two are not answered at all");
        assert_eq!(machine.driver.storage.raw_file(TRUST_RECORD_PATH), before, "{phase:?}");
    }
    // The update ends in the middle of a connection. What waits is taken then, and so is what comes afterwards.
    set(&machine, Phase::Probation);
    let mut machine = machine.restarted();
    set(&machine, Phase::NoUpdate);
    let encode = |seq, frame: ServerFrame| {
        ScriptedRecv::Text(Framed { seq, re: None, frame }.encode(&EffectiveLimits::BUILT_IN).expect("a frame"))
    };
    let mut events: Vec<_> = (1..).zip(frames()).map(|(seq, frame)| encode(seq, frame)).collect();
    events.extend([ScriptedRecv::Tick { advance_ms: 11_000 }, ScriptedRecv::Tick { advance_ms: 1 }]);
    let new_list = list(2, 1, now, &[1]);
    events.extend([encode(4, keys(new_list)), encode(5, back()), ScriptedRecv::Tick { advance_ms: 1 }]);
    events.push(ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() });
    let features = machine.all_features();
    let names: Vec<&str> = features.iter().map(String::as_str).collect();
    let transcript = machine.transport.push_session(machine.welcome(&names), events);
    machine.agent.step(&mut machine.driver, &mut machine.transport);
    machine.sent = read(&transcript);
    // On probation, then the list, then the change of the root key, then the new root's list and the withdrawal.
    assert_eq!(machine.acks(), [refused("on_probation"), accepted(), accepted(), accepted(), accepted()]);
    let record = machine.on_disk().expect("a record");
    assert_eq!(record.anchor().map(TrustAnchor::root), Some(&root(2).public_key()));
    assert_eq!(record.taken_back().0, 1);
}

#[test]
fn si_57_a_record_that_could_not_be_read_for_a_moment_is_looked_at_again_and_never_thrown_away() {
    let held = || {
        let mut machine = Machine::in_mode(&anchor(1, 1));
        let now = machine.wall();
        let name = machine.driver.hostname.clone();
        machine.session(vec![keys(list(1, 5, now, &[1])), changed(change(1, 7, now, Some(1), &name))]);
        machine.session(vec![keys(list(1, 6, now, &[1]))]);
        let good = machine.driver.storage.raw_file(TRUST_RECORD_PATH).expect("a record");
        machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, b"held by another program".to_vec());
        let machine = machine.restarted();
        assert_eq!(machine.agent.trust().report().state, TrustState::Unreadable);
        machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, good);
        machine
    };
    // By itself, within a minute.
    let mut machine = held();
    machine.driver.clock.advance_both_ms(MINUTE);
    machine.session(Vec::new());
    let report = machine.agent.trust().report();
    assert_eq!((report.state, report.change_serial), (TrustState::Anchor, Some(7)));
    assert_eq!(machine.reports().last(), Some(&report), "the server hears of it");
    // And before an administrator's command replaces it.
    let mut machine = held();
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), true), LocalTrustOutcome::Unchanged);
    let mut machine = held();
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(1, 1)), true), LocalTrustOutcome::Done);
    let report = machine.agent.trust().report();
    assert_eq!((report.change_serial, report.anchor.and_then(|anchor| anchor.list_serial)), (Some(7), Some(6)));
}

#[test]
fn si_62_a_removal_from_before_the_join_is_told_once_more_and_then_it_is_over() {
    let removal = |machine: &Machine| {
        ServerFrame::AgentUninstall(AgentUninstall {
            request_id: job(2),
            requested_at_ms: machine.wall(),
            statement: None,
        })
    };
    let told = |machine: &Machine| {
        machine.sent.iter().filter(|sent| matches!(sent.frame, AgentFrame::AgentUninstallReport(_))).count()
    };
    let mut machine = Machine::enrolled();
    let frame = removal(&machine);
    machine.session(vec![frame]);
    assert_eq!(told(&machine), 1, "the report left, and no receipt came");
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), true), LocalTrustOutcome::Done);
    let mut all = told(&machine);
    for _ in 0..3 {
        machine.session(Vec::new());
        all += told(&machine);
    }
    assert_eq!(all, 1, "once more");
    assert!(machine.driver.remote_uninstall_requests().is_empty());
}

#[test]
fn si_9_si_57_a_failed_write_changes_nothing() {
    let faults = [
        WriteFault::CreateTemp(StorageError::NoSpace),
        WriteFault::WriteTemp { allow_bytes: 10, error: None },
        WriteFault::SyncFile(StorageError::SyncFailed),
        WriteFault::ReplaceFile { error: StorageError::InterruptedReplace, leave_temp_orphan: true },
        WriteFault::SyncDir { error: StorageError::SyncFailed, rollback_replace: true },
    ];
    for fault in faults {
        // A list, a leave and a withdrawal in the mode.
        let mut machine = Machine::in_mode(&anchor(1, 1));
        let now = machine.wall();
        let name = machine.driver.hostname.clone();
        machine.session(vec![keys(list(1, 5, now, &[1]))]);
        let before = machine.driver.storage.raw_file(TRUST_RECORD_PATH);
        for frame in [
            keys(list(1, 6, now, &[2])),
            changed(change(1, 1, now, None, &name)),
            ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal: withdrawal(1, &job(8), now) })),
        ] {
            machine.driver.storage.inject_fault(FaultRule::once(TRUST_RECORD_PATH, fault));
            machine.session(vec![frame]);
            assert_eq!(machine.acks(), [refused("not_stored")], "{fault:?}");
            assert!(!machine.agent.trust().allows_unsigned());
        }
        assert_eq!(machine.driver.storage.raw_file(TRUST_RECORD_PATH), before, "{fault:?}");
        assert!(!machine.restarted().agent.trust().allows_unsigned());

        // A join: outside the mode it stays outside, before and after a restart.
        let mut machine = Machine::enrolled();
        machine.session(Vec::new());
        machine.driver.storage.inject_fault(FaultRule::once(TRUST_RECORD_PATH, fault));
        assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), false), LocalTrustOutcome::NotStored);
        assert!(machine.agent.trust().allows_unsigned(), "{fault:?}");
        assert!(machine.restarted().agent.trust().allows_unsigned(), "{fault:?}");
    }
}

#[test]
fn si_9_a_cut_between_the_two_writes_leaves_a_pc_that_runs_nothing_or_is_where_it_was() {
    // First joining, cut after the configuration.
    let machine = Machine::enrolled();
    machine.driver.set_trust_text(&TrustText::Line(anchor(1, 1).to_string())).expect("a configuration");
    let mut machine = machine.restarted();
    assert!(!machine.agent.trust().allows_unsigned());
    // Another root key does not finish it, and the same one does, with a mark.
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(2, 1)), false), LocalTrustOutcome::Unreadable);
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 9)), false), LocalTrustOutcome::Done);
    assert!(machine.on_disk().is_some_and(|record| record.mark_ms() > machine.wall()));

    // A leave, cut before the configuration was cleared: it has left, and the next start finishes it.
    let machine = Machine::in_mode(&anchor(1, 1));
    let record = machine.on_disk().expect("a record").left();
    record.write(machine.driver.storage(), machine.driver.rng(), 0).expect("a record");
    let machine = machine.restarted();
    assert!(machine.agent.trust().allows_unsigned());
    assert_eq!(machine.driver.trust_text(), TrustText::Absent);

    // Joining again, cut after the configuration: it is where it was.
    machine.driver.set_trust_text(&TrustText::Line(anchor(1, 1).to_string())).expect("a configuration");
    assert!(machine.restarted().agent.trust().allows_unsigned());
}

#[test]
fn si_9_a_new_record_remembers_what_the_old_one_still_says() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    let name = machine.driver.hostname.clone();
    machine.session(vec![
        keys(list(1, 5, now, &[1])),
        ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal: withdrawal(1, &job(8), now) })),
        changed(change(1, 7, now, Some(1), &name)),
        keys(list(1, 6, now, &[1])),
    ]);
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(1, 6)), false), LocalTrustOutcome::Done);
    let report = machine.agent.trust().report();
    assert_eq!(report.change_serial, Some(7));
    assert_eq!(report.anchor.and_then(|anchor| anchor.list_serial), Some(6), "the new anchor accepts its list");
    assert_eq!(machine.on_disk().map(|record| record.mark_ms()), Some(machine.wall() + 20 * MINUTE));

    // One whose lowest serial is above the list drops it, and a damaged record is replaced as well.
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(1, 7)), false), LocalTrustOutcome::Done);
    assert_eq!(machine.agent.trust().report().anchor.and_then(|anchor| anchor.list_serial), None);
    machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, b"damaged".to_vec());
    let mut machine = machine.restarted();
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), false), LocalTrustOutcome::Unreadable);
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(2, 1)), false), LocalTrustOutcome::Done);
    assert_eq!(machine.agent.trust().anchor(), Some(&anchor(2, 1)));

    // Whoever stole the old root key may have used up its serials. The new key starts with all of them.
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    machine.session(vec![changed(change(1, (1 << 53) - 1, now, Some(1), &name))]);
    assert_eq!(machine.agent.trust().report().change_serial, Some((1 << 53) - 1));
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(2, 1)), false), LocalTrustOutcome::Done);
    assert_eq!(machine.agent.trust().report().change_serial, Some(0));
}

#[test]
fn si_58_an_administrator_can_leave_also_beside_a_damaged_record() {
    let mut machine = Machine::enrolled();
    assert_eq!(machine.ask(LocalTrustAction::Leave, false), LocalTrustOutcome::Unchanged);
    for damaged in [false, true] {
        let machine = Machine::in_mode(&anchor(1, 1));
        if damaged {
            machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, b"damaged".to_vec());
        }
        let mut machine = machine.restarted();
        assert_eq!(machine.ask(LocalTrustAction::Leave, false), LocalTrustOutcome::Done);
        assert_eq!(machine.driver.trust_text(), TrustText::Absent);
        let machine = machine.restarted();
        assert!(machine.agent.trust().allows_unsigned());
        assert_eq!(machine.on_disk().is_some_and(|record| record.mark_ms() > 0), damaged);
    }
}

#[test]
fn si_24_the_signed_floor_is_saved_every_hour_and_survives_a_restart() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    let name = machine.driver.hostname.clone();
    machine.session(vec![keys(list(1, 5, now, &[1]))]);
    let short_lived = {
        let mut change = change(1, 1, now, None, &name);
        // It ends two hours after it was signed.
        let payload = String::from_utf8(change.payload.0.clone()).expect("text");
        let ends = payload.replace(&(now + DAY).to_string(), &(now + 2 * HOUR).to_string());
        change = Envelope::seal(&root(1), Purpose::TrustChange, &root(1).public_key().key_id(), ends.into_bytes())
            .expect("sealed");
        change
    };
    // Three hours pass on the clock nobody can set. Then the agent restarts, and both other clocks are put back.
    for _ in 0..18 {
        machine.driver.clock.advance_mono_ms(10 * MINUTE);
        machine.session(Vec::new());
    }
    let mut machine = machine.restarted();
    machine.driver.clock.set_wall_ms(now);
    machine.session(vec![changed(short_lived)]);
    let ack = &machine.acks()[0];
    assert_eq!((ack.reason.as_deref(), ack.detail.as_deref()), (Some("expired"), Some("signed_floor")));
}

#[test]
fn pr_200_old_and_new_peers_in_both_directions() {
    // A new agent and an old server: no trust frame is sent, and the PC refuses scripts all the same.
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let now = machine.wall();
    let offer = ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(job(1), now, now + HOUR))));
    // The old server cannot have sent the list. One that does all the same is answered and not believed.
    let sent = machine.session_with(&["job.start-grant"], vec![offer, keys(list(1, 5, now, &[1]))]);
    assert!(sent.iter().all(|sent| sent.frame.feature() != Some(SIGNED_MODE_FEATURE)));
    assert!(sent.iter().any(|sent| {
        sent.re == Some(2) && matches!(&sent.frame, AgentFrame::Error(error) if error.code == ErrorFrame::NOT_ALLOWED)
    }));
    assert_eq!(machine.agent.trust().report().anchor.and_then(|anchor| anchor.list_serial), None);
    assert_eq!(machine.spawned(), 0);

    // A PC outside the mode says so to a server that asks, and takes nothing.
    let mut machine = Machine::enrolled();
    let frames = vec![keys(list(1, 5, now, &[1])), changed(change(1, 1, now, Some(1), "x"))];
    machine.session(frames);
    assert_eq!(machine.reports(), [TrustReportFrame { state: TrustState::None, anchor: None, change_serial: Some(0) }]);
    assert_eq!(machine.acks(), [refused("not_in_mode"), refused("not_in_mode")]);
    assert_eq!(machine.on_disk(), None, "SI-5: no frame gives an anchor");
}

#[test]
fn si_74_the_pc_says_what_it_enforces_and_takes_it_back_before_it_lets_go() {
    let said = |machine: &Machine| machine.driver.said.lock().expect("said").clone();
    // Outside the mode it says nothing, and in it the line in force. A new list changes nothing about that.
    let mut machine = Machine::enrolled();
    assert_eq!(said(&machine), None);
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1, 1)), true), LocalTrustOutcome::Done);
    assert_eq!(said(&machine), Some(anchor(1, 1).to_string()));
    let now = machine.wall();
    machine.session(vec![keys(list(1, 2, now, &[3]))]);
    assert_eq!(said(&machine), Some(anchor(1, 1).to_string()));
    *machine.driver.said.lock().expect("said") = None;
    let mut machine = machine.restarted();
    assert_eq!(said(&machine), Some(anchor(1, 1).to_string()), "each process says it for itself");

    // The word is gone at the moment the record changes, for another root key and for a leave.
    for (action, after) in
        [(LocalTrustAction::NewRecord(anchor(2, 1)), Some(anchor(2, 1).to_string())), (LocalTrustAction::Leave, None)]
    {
        let (word, seen) = (Arc::clone(&machine.driver.said), Arc::new(Mutex::new(None)));
        let sees = Arc::clone(&seen);
        machine.driver.storage.on_commit_once(TRUST_RECORD_PATH, move || {
            *sees.lock().expect("seen") = Some(word.lock().expect("said").clone());
        });
        assert_eq!(machine.ask(action, true), LocalTrustOutcome::Done);
        assert_eq!(*seen.lock().expect("seen"), Some(None), "SI-74: before the anchor");
        assert_eq!(said(&machine), after);
    }
}

#[test]
fn si_74_a_pc_that_cannot_take_its_word_back_stays_in_the_mode() {
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let held = Some(anchor(1, 1).to_string());
    assert_eq!(*machine.driver.said.lock().expect("said"), held);
    machine.driver.cannot_say = true;
    assert_eq!(machine.ask(LocalTrustAction::Leave, true), LocalTrustOutcome::NotStored);
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(2, 1)), true), LocalTrustOutcome::NotStored);
    let now = machine.wall();
    let leave = change(1, 1, now, None, &machine.driver.hostname.clone());
    machine.session(vec![changed(leave)]);
    assert_eq!(machine.acks().last(), Some(&refused("not_stored")));
    assert_eq!(machine.agent.trust().anchor(), Some(&anchor(1, 1)));
    let frames = everything_unsigned(&machine);
    machine.session(frames);
    assert_eq!(machine.spawned(), 0);

    // The word can be taken back, and the record cannot be written: the PC is in the mode, and says so again.
    machine.driver.cannot_say = false;
    let fault = WriteFault::SyncFile(StorageError::NoSpace);
    machine.driver.storage.inject_fault(FaultRule::persistent(TRUST_RECORD_PATH, fault));
    assert_eq!(machine.ask(LocalTrustAction::Leave, true), LocalTrustOutcome::NotStored);
    assert_eq!(*machine.driver.said.lock().expect("said"), held);
}

#[test]
fn si_74_a_pc_that_cannot_read_its_record_says_nothing() {
    let machine = Machine::in_mode(&anchor(1, 1));
    let whole = machine.driver.storage.raw_file(TRUST_RECORD_PATH).expect("a record");
    assert!(machine.driver.storage.truncate_file(TRUST_RECORD_PATH, 9));
    let mut machine = machine.restarted();
    assert_eq!(*machine.driver.said.lock().expect("said"), None);
    // Once it can be read again, it says it again.
    machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, whole);
    machine.driver.clock.advance_both_ms(HOUR);
    machine.session(Vec::new());
    assert_eq!(*machine.driver.said.lock().expect("said"), Some(anchor(1, 1).to_string()));
}

#[test]
fn si_74_what_is_said_follows_the_disk_when_a_write_fails_halfway() {
    // The new record is there, and only the last step of writing it failed: what is on the disk decides, and is said.
    let mut machine = Machine::in_mode(&anchor(1, 1));
    let fault = WriteFault::SyncDir { error: StorageError::NoSpace, rollback_replace: false };
    machine.driver.storage.inject_fault(FaultRule::once(TRUST_RECORD_PATH, fault));
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(2, 1)), true), LocalTrustOutcome::NotStored);
    let in_force = machine.agent.trust().anchor().map(ToString::to_string);
    assert_eq!(*machine.driver.said.lock().expect("said"), in_force);

    // A PC that never could give its word has none to take back, and its administrator can still leave.
    let machine = Machine::in_mode(&anchor(1, 1));
    let mut driver = machine.driver;
    *driver.said.lock().expect("said") = None;
    driver.cannot_say = true;
    let mut machine = Machine::start(driver);
    assert_eq!(machine.ask(LocalTrustAction::Leave, true), LocalTrustOutcome::Done);
    assert!(machine.agent.trust().anchor().is_none());
}
