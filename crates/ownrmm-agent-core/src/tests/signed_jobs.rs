//! The check before a script starts, against a server that lies (`docs/spec/signed-intent.md`, `SI-15` to `SI-41` and
//! section 19; `docs/spec/protocol.md`, `PR-203` to `PR-205`). What counts is how many processes were created.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ownrmm_proto::channel::{AgentFrame, ServerFrame, Welcome};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Version};
use ownrmm_proto::intent::{
    Action, KeyEntry, KeyListDraft, ScriptStatement, SecretSalt, TakenBack, Target, TrustAnchor, TrustKeys,
    TrustWithdraw, Withdrawal, Withdrawn,
};
use ownrmm_proto::job::{
    AckReason, AgentJobState, CheckRefusal, FullOffer, Interpreter, JobAck, JobOffer, JobRef, JobSignature,
    SIGNED_JOB_FEATURE, START_GRANT_FEATURE, SignedOffer,
};
use ownrmm_proto::limits::Limits;
use ownrmm_proto::sign::{Envelope, KeyFamily, SigningKey};
use ownrmm_proto::update::Phase;

use super::journal_and_grant::{
    IdleAction, MockJobSession, MockServerCore, ServerJobState, StartRequestHook, enroll_driver, make_offer,
};
use crate::agent::{AgentLoop, AgentLoopConfig, JobOfferHandler, LoopStep};
use crate::clock::{OsRandom, WallClock};
use crate::journal::{JobJournal, job_params_path};
use crate::os::{AgentDriver, LogEvent, ProcessExit, StorageError};
use crate::sim::{FaultRule, ScriptedRecv, SimulatedDriver, SimulatedProcessPlan, SimulatedTransport, WriteFault};
use crate::trust::{
    LocalTrustAction, LocalTrustOutcome, LocalTrustRequest, TRUST_RECORD_PATH, Trust, TrustRecord, TrustText,
};

pub(super) const MINUTE: u64 = 60_000;
pub(super) const HOUR: u64 = 60 * MINUTE;
pub(super) const DAY: u64 = 24 * HOUR;
pub(super) const DEVICE: [u8; 16] = [0x11; 16];
pub(super) const TENANT: [u8; 16] = [0x22; 16];
const DEVICE_SEED: u8 = 0x33;
pub(super) const ALICE: u8 = 0x65;
pub(super) const BOB: u8 = 0x66;
const SECRET: &str = "marker-secret-value";

fn root(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[seed; 32])
}

pub(super) fn operator(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Operator, &[seed; 32])
}

pub(super) fn anchor(seed: u8) -> TrustAnchor {
    TrustAnchor::new(Id::from_bytes(TENANT), root(seed).public_key(), 1).expect("an anchor")
}

pub(super) fn job(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

pub(super) fn list(root_seed: u8, serial: u64, signed_ms: u64, life_ms: u64, signers: &[u8]) -> ServerFrame {
    let keys = signers.iter().map(|seed| KeyEntry::for_scripts(&operator(*seed).public_key(), "Alice")).collect();
    let draft =
        KeyListDraft { tenant_id: Id::from_bytes(TENANT), serial, signed_ms, expires_ms: signed_ms + life_ms, keys };
    ServerFrame::TrustKeys(Box::new(TrustKeys { key_list: draft.sign(&root(root_seed)).expect("a list") }))
}

/// A job with something in every member that a signature binds.
fn rich_offer(byte: u8, now: u64) -> FullOffer {
    let mut offer = make_offer(job(byte), now, now + HOUR);
    offer.script.env.insert("GREETING".to_owned(), "yes".to_owned());
    offer.script.env.insert("TOKEN".to_owned(), SECRET.to_owned());
    offer.script.secret_env = vec!["TOKEN".to_owned()];
    offer.script.stdin = Some(Bytes(b"input".to_vec()));
    offer
}

/// What is signed for a job, before somebody changes it.
#[derive(Clone)]
struct Draft {
    offer: FullOffer,
    signer: u8,
    signed_ms: u64,
    target: Target,
    tenant: Id,
}

impl Draft {
    fn sign(&self) -> JobSignature {
        let salt = (!self.offer.script.secret_env.is_empty()).then_some(SecretSalt(FixedBytes([9; 32])));
        let action = Action::of(&self.offer.script, self.offer.timeout_s, self.offer.output_cap_bytes, salt.as_ref())
            .expect("one");
        let statement = ScriptStatement {
            tenant_id: self.tenant.clone(),
            target: self.target.clone(),
            statement_id: self.offer.job_id.clone(),
            signed_ms: self.signed_ms,
            expires_ms: self.offer.expires_ms,
            action,
        };
        JobSignature { statement: statement.sign(&operator(self.signer)).expect("a statement"), salt }
    }
}

pub(super) fn signed(offer: FullOffer, signature: JobSignature) -> ServerFrame {
    ServerFrame::JobOffer(JobOffer::Signed(Box::new(SignedOffer { offer, signature })))
}

pub(super) fn unsigned(offer: FullOffer) -> ServerFrame {
    ServerFrame::JobOffer(JobOffer::Full(Box::new(offer)))
}

/// One PC, and everything its server keeps from one connection to the next.
pub(super) struct Machine {
    pub(super) driver: SimulatedDriver,
    pub(super) agent: AgentLoop,
    pub(super) core: Arc<Mutex<MockServerCore>>,
    /// How far the server's clock is from the wall clock, in the server's own words.
    pub(super) lie_ms: i64,
    pub(super) features: Vec<&'static str>,
    output_cap: Option<u64>,
    on_request: Option<StartRequestHook>,
}

impl Machine {
    pub(super) fn outside() -> Self {
        let mut driver = SimulatedDriver::new(7);
        for _ in 0..8 {
            driver.processes.push_plan(SimulatedProcessPlan::Run {
                output: Vec::new(),
                exit_after_ms: Some(1),
                exit: ProcessExit::Exited(0),
            });
        }
        enroll_driver(&driver, &Id::from_bytes(DEVICE), DEVICE_SEED);
        Self::start(driver, MockServerCore::new())
    }

    pub(super) fn start(driver: SimulatedDriver, core: Arc<Mutex<MockServerCore>>) -> Self {
        let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
        let agent = AgentLoop::open(config, &driver).expect("an agent");
        let features = vec![START_GRANT_FEATURE, "signed-mode.v1", SIGNED_JOB_FEATURE];
        Self { driver, agent, core, lie_ms: 0, features, output_cap: None, on_request: None }
    }

    /// In the mode since it enrolled, with Alice on its list.
    pub(super) fn in_mode() -> Self {
        let machine = Self::outside();
        let driver = machine.driver;
        driver.set_trust_text(&TrustText::Line(anchor(1).to_string())).expect("a configuration");
        TrustRecord::joining(anchor(1), None, None, 0).write(driver.storage(), driver.rng(), 0).expect("a record");
        let mut machine = Self::start(driver, machine.core);
        let now = machine.wall();
        machine.session(vec![list(1, 1, now, 30 * DAY, &[ALICE])]);
        machine
    }

    pub(super) fn restarted(self) -> Self {
        let Self { driver, core, lie_ms, features, .. } = self;
        Self { lie_ms, features, ..Self::start(driver, core) }
    }

    pub(super) fn wall(&self) -> u64 {
        self.driver.clock.unix_ms()
    }

    fn draft(&self, offer: FullOffer) -> Draft {
        Draft {
            offer,
            signer: ALICE,
            signed_ms: self.wall(),
            target: Target {
                device_id: Id::from_bytes(DEVICE),
                device_key: FixedBytes(
                    SigningKey::from_seed(KeyFamily::Device, &[DEVICE_SEED; 32]).public_key().to_bytes(),
                ),
                hostname: self.driver.hostname.clone(),
            },
            tenant: Id::from_bytes(TENANT),
        }
    }

    fn offered(&self, offer: FullOffer) -> ServerFrame {
        let signature = self.draft(offer.clone()).sign();
        signed(offer, signature)
    }

    /// One connection with these frames, which grants every start that is asked for.
    pub(super) fn session(&mut self, frames: Vec<ServerFrame>) {
        self.session_then(frames, Vec::new());
    }

    pub(super) fn session_then(&mut self, frames: Vec<ServerFrame>, idle: Vec<IdleAction>) {
        let server_ms = self.wall().checked_add_signed(self.lie_ms).expect("a time");
        let clock = Arc::clone(&self.driver.clock);
        let open = Arc::new(AtomicBool::new(true));
        let mut session = MockJobSession::new(Arc::clone(&self.core), Arc::clone(&clock), server_ms, open);
        session.max_idle_ticks = 6;
        session.on_start_request_sent = self.on_request.take();
        session.scripted_idle.extend(idle);
        for frame in frames {
            if let ServerFrame::JobOffer(offer) = &frame {
                let expires_ms = match offer {
                    JobOffer::Full(offer) => offer.expires_ms,
                    JobOffer::Signed(signed) => signed.offer.expires_ms,
                    JobOffer::Install(offer) => offer.expires_ms,
                    JobOffer::Restart(offer) => offer.expires_ms,
                    JobOffer::Reminder(reminder) => reminder.expires_ms,
                };
                let id = offer.job_id().clone();
                // A server that lies has forgotten that it granted this start before.
                self.core.lock().expect("the server").jobs.insert(id, ServerJobState::new(expires_ms));
            }
            session.enqueue_frame(None, frame);
        }
        let mut limits = Limits::defaults();
        if let Some(cap) = self.output_cap {
            limits.output_cap_bytes = Some(cap);
        }
        let welcome = Welcome {
            session_id: job(0xaa),
            server_time_ms: server_ms,
            heartbeat_interval_s: 60,
            limits,
            features: self.features.iter().map(|name| (*name).to_owned()).collect(),
        };
        let mut transport = SimulatedTransport::new(clock);
        transport.push_custom_session(welcome, Box::new(session));
        let step = self.agent.step(&mut self.driver, &mut transport);
        assert!(matches!(step, LoopStep::SessionEnded { .. }), "{step:?}");
    }

    pub(super) fn spawned(&self) -> u64 {
        self.driver.processes.launch_counts.values().sum()
    }

    pub(super) fn acks(&self, byte: u8) -> Vec<JobAck> {
        self.core.lock().expect("the server").jobs.get(&job(byte)).map(|job| job.acks.clone()).unwrap_or_default()
    }

    /// How the job ended by the PC's account, and why.
    pub(super) fn ended(&self, byte: u8) -> Option<(AgentJobState, Option<String>)> {
        let core = self.core.lock().expect("the server");
        let result = core.jobs.get(&job(byte))?.results.first()?;
        Some((result.state, result.check.as_ref().map(|check| check.reason.clone())))
    }

    pub(super) fn asked_to_start(&self, byte: u8) -> usize {
        self.core.lock().expect("the server").jobs.get(&job(byte)).map_or(0, |job| job.start_requests.len())
    }

    pub(super) fn ask(&mut self, action: LocalTrustAction) -> LocalTrustOutcome {
        let request = LocalTrustRequest { request_id: job(0x73), action, clock_confirmed: true };
        self.driver.trust_requests.push_back(request);
        self.session(Vec::new());
        self.driver.trust_answers.pop().expect("an answer")
    }

    pub(super) fn state(&self, byte: u8) -> Option<AgentJobState> {
        self.agent.store().journal().get(&job(byte)).map(|entry| entry.state)
    }
}

pub(super) fn refused(byte: u8, reason: &str, detail: Option<&str>) -> JobAck {
    let check = CheckRefusal { reason: reason.to_owned(), detail: detail.map(str::to_owned) };
    let passes = matches!(
        reason,
        "no_key_list"
            | "no_time"
            | "key_list_expired"
            | "no_record"
            | "clocks_differ"
            | "not_yet"
            | "too_often"
            | "on_probation"
    );
    JobAck::Unauthorized { job_id: job(byte), passes, check }
}

#[test]
fn si_28_si_69_a_signed_script_runs_once_and_is_in_the_ledger_before_it_does() {
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    let offer = rich_offer(1, now);
    let frame = machine.offered(offer.clone());

    // At the moment of the process, the disk says that the statement is used and the journal says `running`.
    let storage = machine.driver.storage.clone();
    let text = offer.script.body.clone();
    let seen = Arc::new(Mutex::new(None));
    let sees = Arc::clone(&seen);
    machine.driver.processes.on_spawn_once(move |spec| {
        let record = Trust::read(&storage, &TrustText::Absent, 0);
        let used = used_in(&record);
        let (journal, _) = JobJournal::open(&storage, &OsRandom).expect("a journal");
        assert_eq!(journal.running_entries().len(), 1, "PR-141");
        assert_eq!((spec.interpreter, spec.body.as_str()), (Interpreter::Powershell, text.as_str()), "SI-65");
        *sees.lock().expect("seen") = Some((spec.env.clone(), spec.stdin.clone(), spec.timeout_s, used));
    });
    machine.session(vec![frame.clone()]);
    assert_eq!(machine.acks(1), [JobAck::Accepted { job_id: job(1) }]);
    assert_eq!(machine.ended(1), Some((AgentJobState::Finished, None)));
    let (env, stdin, timeout_s, used) = seen.lock().expect("seen").take().expect("a process");
    assert_eq!((env, stdin, timeout_s), (offer.script.env, Some(b"input".to_vec()), offer.timeout_s));
    assert_eq!(used, 1, "SI-28: the entry was on the disk");
    assert_eq!(machine.spawned(), 1);

    // The same again on another connection, after a restart, and after the server has claimed a time by which the
    // journal forgets the job (PR-81).
    machine.session(vec![frame.clone()]);
    let mut machine = machine.restarted();
    machine.session(vec![frame.clone()]);
    machine.lie_ms = i64::try_from(2 * HOUR).expect("small");
    machine.session(Vec::new());
    assert_eq!(machine.state(1), None, "the journal has forgotten it");
    machine.lie_ms = 0;
    machine.session(vec![frame.clone()]);
    assert_eq!(machine.acks(1), [refused(1, "already_used", None)]);
    let mut machine = machine.restarted();
    machine.session(vec![frame]);
    assert_eq!(machine.acks(1), [refused(1, "already_used", None)]);
    assert_eq!(machine.spawned(), 1, "TM-15, SI-26: one run in all");
}

/// How many statements a record's ledger holds.
fn used_in(trust: &Trust) -> usize {
    trust.record().map_or(0, TrustRecord::used)
}

#[test]
fn si_16_si_30_each_bound_field_changed_on_its_own_starts_nothing() {
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    // Every wait between two connections moves the floor of signed times on, so the job has a long life.
    let rich_offer = |byte, now| FullOffer { expires_ms: now + 20 * DAY, ..rich_offer(byte, now) };
    let signature = machine.draft(rich_offer(1, now)).sign();
    type Change = (&'static str, fn(&mut FullOffer));
    let changes: [Change; 12] = [
        ("expires_ms", |offer| offer.expires_ms += 1),
        ("interpreter", |offer| offer.script.interpreter = Interpreter::Cmd),
        ("body", |offer| {
            let changed = ownrmm_proto::job::Script::new(offer.script.interpreter, "calc.exe".to_owned());
            (offer.script.body, offer.script.body_sha256) = (changed.body, changed.body_sha256);
        }),
        ("env", |offer| *offer.script.env.get_mut("GREETING").expect("there") = "no".to_owned()),
        ("env", |offer| drop(offer.script.env.remove("GREETING"))),
        ("env", |offer| drop(offer.script.env.insert("MORE".to_owned(), String::new()))),
        ("env", |offer| offer.script.secret_env.clear()),
        ("secret_env", |offer| *offer.script.env.get_mut("TOKEN").expect("there") = "other".to_owned()),
        ("stdin", |offer| offer.script.stdin = None),
        ("stdin", |offer| offer.script.stdin = Some(Bytes(b"other".to_vec()))),
        ("timeout_s", |offer| offer.timeout_s += 1),
        ("output_cap_bytes", |offer| offer.output_cap_bytes += 1),
    ];
    for (field, change) in changes {
        let mut offer = rich_offer(1, now);
        change(&mut offer);
        machine.session(vec![signed(offer, signature.clone())]);
        assert_eq!(machine.acks(1), [refused(1, "mismatch", Some(field))]);
    }
    // Under another identifier, with another salt, and with none.
    let mut other = rich_offer(1, now);
    other.job_id = job(2);
    machine.session(vec![signed(other, signature.clone())]);
    assert_eq!(machine.acks(2), [refused(2, "mismatch", Some("job_id"))]);
    for salt in [None, Some(SecretSalt(FixedBytes([8; 32])))] {
        machine.session(vec![signed(rich_offer(1, now), JobSignature { salt, ..signature.clone() })]);
        assert_eq!(machine.acks(1), [refused(1, "mismatch", Some("secret_env"))]);
    }
    assert_eq!(machine.spawned(), 0);
    assert!(machine.agent.store().journal().is_empty(), "PR-74: a refused job is not written down");
    // What was not changed still runs: nothing above used it up.
    machine.session(vec![signed(rich_offer(1, now), signature)]);
    assert_eq!(machine.spawned(), 1);
}

#[test]
fn si_30_what_nobody_signed_for_this_pc_now_starts_nothing() {
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    let rich_offer = |byte, now| FullOffer { expires_ms: now + 20 * DAY, ..rich_offer(byte, now) };
    let draft = |machine: &Machine| machine.draft(rich_offer(1, now));
    let mut cases: Vec<(&str, Option<&str>, ServerFrame)> = vec![("unsigned", None, unsigned(rich_offer(1, now)))];
    let mut add = |reason, detail, draft: Draft| {
        cases.push((reason, detail, signed(draft.offer.clone(), draft.sign())));
    };
    add("unknown_signer", None, Draft { signer: BOB, ..draft(&machine) });
    add("wrong_tenant", None, Draft { tenant: job(9), ..draft(&machine) });
    let mut elsewhere = draft(&machine);
    elsewhere.target.device_id = job(9);
    add("wrong_device", None, elsewhere);
    let mut reinstalled = draft(&machine);
    reinstalled.target.device_key =
        FixedBytes(SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]).public_key().to_bytes());
    add("wrong_device", None, reinstalled);
    let mut renamed = draft(&machine);
    renamed.target.hostname = "ANOTHER-PC".to_owned();
    add("wrong_hostname", None, renamed);
    add("signed_in_future", None, Draft { signed_ms: now + 11 * MINUTE, ..draft(&machine) });
    // The list's envelope is signed by a key this PC trusts, for another purpose.
    let ServerFrame::TrustKeys(keys) = list(1, 9, now, DAY, &[ALICE]) else { panic!("a list") };
    let as_script = |statement: Envelope| JobSignature { statement, salt: None };
    cases.push(("malformed", None, signed(rich_offer(1, now), as_script(keys.key_list))));
    let mut forged = draft(&machine).sign();
    forged.statement.signature.0[5] ^= 1;
    cases.push(("bad_signature", None, signed(rich_offer(1, now), forged)));
    // A kind that a later version may bring.
    let later = br#"{"format":1,"kind":"schedule"}"#.to_vec();
    let purpose = ownrmm_proto::sign::Purpose::Script;
    let later =
        Envelope::seal(&operator(ALICE), purpose, &operator(ALICE).public_key().key_id(), later).expect("sealed");
    cases.push(("unsupported", None, signed(rich_offer(1, now), as_script(later))));

    for (reason, detail, frame) in cases {
        machine.session(vec![frame]);
        assert_eq!(machine.acks(1), [refused(1, reason, detail)]);
    }
    // `SI-64`: a PC that cannot read its name has none, whatever it says in `hello`.
    let frame = signed(rich_offer(1, now), draft(&machine).sign());
    machine.driver.name_unreadable = true;
    machine.session(vec![frame]);
    assert_eq!(machine.acks(1), [refused(1, "wrong_hostname", None)]);
    assert_eq!(machine.spawned(), 0);
}

#[test]
fn si_23_a_false_server_time_neither_revives_a_script_nor_starts_an_unsigned_one() {
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    let mut offer = rich_offer(1, now);
    offer.expires_ms = now + 10 * MINUTE;
    let frame = machine.offered(offer);
    machine.driver.clock.advance_both_ms(HOUR);
    // The server says that no time has passed. The PC's own clocks know better.
    machine.lie_ms = -i64::try_from(HOUR).expect("small");
    machine.session(vec![frame.clone()]);
    let JobAck::Unauthorized { passes: false, check, .. } = machine.acks(1).remove(0) else { panic!("refused") };
    assert_eq!(check.reason, "expired");
    // Not even with a wall clock that was put back: the floor of signed times has moved on.
    machine.driver.clock.set_wall_ms(now);
    machine.lie_ms = 0;
    machine.session(vec![frame]);
    assert_eq!(machine.acks(1), [refused(1, "expired", Some("signed_floor"))]);
    assert_eq!(machine.spawned(), 0);
}

#[test]
fn si_41_with_no_list_no_time_or_no_record_a_job_stays_with_the_server() {
    // A list that has ended by the server's word alone. It is not final: the job is offered again later.
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    machine.session(vec![list(1, 2, now, HOUR, &[ALICE])]);
    let mut offer = rich_offer(1, now);
    offer.expires_ms = now + DAY;
    let frame = machine.offered(offer);
    machine.driver.clock.advance_both_ms(2 * HOUR);
    machine.session(vec![frame.clone()]);
    let JobAck::Unauthorized { passes: true, check, .. } = machine.acks(1).remove(0) else { panic!("refused") };
    assert_eq!(check.reason, "key_list_expired");
    let later = machine.wall();
    machine.session(vec![list(1, 3, later, DAY, &[ALICE]), frame]);
    assert_eq!(machine.spawned(), 1, "with a new list the same job runs");

    // A PC that has never had a list, and one that cannot read its record.
    let machine = Machine::outside();
    let driver = machine.driver;
    driver.set_trust_text(&TrustText::Line(anchor(1).to_string())).expect("a configuration");
    let mut machine = Machine::start(driver, machine.core);
    let now = machine.wall();
    for frame in [machine.offered(rich_offer(1, now)), unsigned(rich_offer(1, now))] {
        machine.session(vec![frame]);
        assert_eq!(machine.acks(1), [refused(1, "no_record", None)]);
    }
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1))), LocalTrustOutcome::Done);
    let frame = machine.offered(rich_offer(1, now));
    machine.session(vec![frame]);
    assert_eq!(machine.acks(1), [refused(1, "no_key_list", None)]);
    assert_eq!(machine.spawned(), 0);
}

/// A PC that holds a signed job, and whose server has not granted its start yet.
fn waiting() -> (Machine, FullOffer) {
    let mut machine = Machine::in_mode();
    let offer = rich_offer(1, machine.wall());
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let frame = machine.offered(offer.clone());
    machine.session(vec![frame]);
    assert_eq!((machine.state(1), machine.asked_to_start(1)), (Some(AgentJobState::Accepted), 1));
    let mut core = machine.core.lock().expect("the server");
    core.auto_answer_start_requests = true;
    core.jobs.get_mut(&job(1)).expect("a job").start_requests.clear();
    drop(core);
    (machine, offer)
}

#[test]
fn si_14_si_29_a_job_that_waited_is_judged_by_what_holds_now() {
    // Left alone it runs, also in the next process of the agent.
    let (machine, _) = waiting();
    let mut machine = machine.restarted();
    machine.session(Vec::new());
    assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))));

    // Its signer was removed. The new list arrives on the connection on which the start is asked for.
    type Meanwhile = fn(&mut Machine) -> Vec<ServerFrame>;
    let finals: [(&str, AgentJobState, Meanwhile); 4] = [
        ("unknown_signer", AgentJobState::FailedToStart, |machine| {
            let now = machine.wall();
            machine.core.lock().expect("the server").auto_answer_start_requests = false;
            machine.session(vec![list(1, 2, now, DAY, &[BOB])]);
            machine.core.lock().expect("the server").auto_answer_start_requests = true;
            Vec::new()
        }),
        ("wrong_hostname", AgentJobState::FailedToStart, |machine| {
            machine.driver.hostname = "RENAMED".to_owned();
            Vec::new()
        }),
        ("expired", AgentJobState::Expired, |machine| {
            // The server's clock says that there is time. The PC's own does not.
            let wall = machine.wall();
            machine.driver.clock.set_wall_ms(wall + 2 * HOUR);
            machine.lie_ms = -i64::try_from(2 * HOUR).expect("small");
            Vec::new()
        }),
        ("withdrawn", AgentJobState::Cancelled, |machine| {
            let now = machine.wall();
            let withdrawal = Withdrawal {
                tenant_id: Id::from_bytes(TENANT),
                device_id: Some(Id::from_bytes(DEVICE)),
                every_pc: None,
                signed_ms: now,
                withdrawn: TakenBack::Once(Withdrawn { statement_id: job(1), signed_ms: now, expires_ms: now + HOUR }),
            };
            let withdrawal = withdrawal.sign(&operator(ALICE)).expect("a withdrawal");
            vec![ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal }))]
        }),
    ];
    for restart in [false, true] {
        for (reason, state, meanwhile) in finals {
            let (mut machine, _) = waiting();
            if restart {
                machine = machine.restarted();
            }
            machine.core.lock().expect("the server").auto_answer_start_requests = reason != "withdrawn";
            let frames = meanwhile(&mut machine);
            machine.session(frames);
            assert_eq!(machine.spawned(), 0, "{reason}");
            let (ended, why) = machine.ended(1).expect("SI-41: the job has an outcome");
            assert_eq!(ended, state, "{reason}");
            if reason != "withdrawn" {
                assert_eq!(why.as_deref(), Some(reason));
            }
            assert!(machine.driver.storage.raw_file(&job_params_path(&job(1))).is_none(), "SI-18: the salt is gone");
        }
    }
}

fn set_phase(machine: &Machine, phase: Phase) {
    *machine.driver.update_phase.lock().expect("a phase") = phase;
}

fn taken_back_job_1(machine: &Machine) -> ServerFrame {
    let now = machine.wall();
    let withdrawal = Withdrawal {
        tenant_id: Id::from_bytes(TENANT),
        device_id: Some(Id::from_bytes(DEVICE)),
        every_pc: None,
        signed_ms: now,
        withdrawn: TakenBack::Once(Withdrawn { statement_id: job(1), signed_ms: now, expires_ms: now + HOUR }),
    };
    let withdrawal = withdrawal.sign(&operator(ALICE)).expect("a withdrawal");
    ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal }))
}

#[test]
fn up_19_once_a_candidate_stays_what_takes_a_script_back_counts_as_soon_as_scripts_run_again() {
    // The script was taken back, and the server that was taken over offers it all the same.
    let machine = Machine::in_mode();
    set_phase(&machine, Phase::Committed);
    let mut machine = machine.restarted();
    let offer = machine.offered(rich_offer(1, machine.wall()));
    let back = taken_back_job_1(&machine);
    machine.session(vec![back, offer]);
    assert_eq!(machine.spawned(), 0);
    assert_eq!(machine.acks(1), [refused(1, "withdrawn", None)]);
    // Its signer's key was taken off the list.
    let machine = Machine::in_mode();
    set_phase(&machine, Phase::Committed);
    let mut machine = machine.restarted();
    let offer = machine.offered(rich_offer(1, machine.wall()));
    let without_alice = list(1, 2, machine.wall(), DAY, &[BOB]);
    machine.session(vec![without_alice, offer]);
    assert_eq!(machine.spawned(), 0);
    assert_eq!(machine.acks(1), [refused(1, "unknown_signer", None)]);
}

#[test]
fn up_19_a_script_that_waits_when_a_probation_begins_starts_only_after_it() {
    let (mut machine, _) = waiting();
    for phase in [Phase::Probation, Phase::Restoring] {
        set_phase(&machine, phase);
        machine = machine.restarted();
        machine.session(Vec::new());
        assert_eq!((machine.spawned(), machine.asked_to_start(1)), (0, 0), "{phase:?}");
    }
    set_phase(&machine, Phase::NoUpdate);
    let mut machine = machine.restarted();
    machine.session(Vec::new());
    assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))));
}

#[test]
fn si_41_si_68_a_job_that_cannot_be_judged_now_waits_and_asks_for_nothing() {
    let (mut machine, _) = waiting();
    let now = machine.wall();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    // A list that ends soon, and does.
    machine.session(vec![list(1, 2, now, 10 * MINUTE, &[ALICE])]);
    machine.driver.clock.advance_both_ms(11 * MINUTE);
    let mut core = machine.core.lock().expect("the server");
    core.auto_answer_start_requests = true;
    core.jobs.get_mut(&job(1)).expect("a job").start_requests.clear();
    drop(core);
    machine.session(Vec::new());
    assert_eq!((machine.asked_to_start(1), machine.state(1)), (0, Some(AgentJobState::Accepted)), "it waits");
    let later = machine.wall();
    machine.session(vec![list(1, 3, later, DAY, &[ALICE])]);
    assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))));

    // Its own end bounds the wait.
    let (mut machine, _) = waiting();
    let now = machine.wall();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    machine.session(vec![list(1, 2, now, 10 * MINUTE, &[ALICE])]);
    machine.core.lock().expect("the server").auto_answer_start_requests = true;
    machine.driver.clock.advance_both_ms(2 * HOUR);
    machine.session(Vec::new());
    assert_eq!((machine.spawned(), machine.ended(1)), (0, Some((AgentJobState::Expired, None))));
}

#[test]
fn si_28_a_cut_at_any_point_of_a_start_never_gives_a_second_run() {
    // The connection drops right after the server has granted: the same attempt goes on with the entry it made, or makes
    // it then.
    let (mut machine, _) = waiting();
    machine.core.lock().expect("the server").drop_conn_after_recording_grant = true;
    machine.session(Vec::new());
    assert_eq!(machine.spawned(), 0);
    machine.session(Vec::new());
    assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))));

    // The ledger or the journal cannot be written: nothing starts, and the same process of the agent tries again.
    for (path, used) in [(TRUST_RECORD_PATH, 0), ("journal.cache", 1)] {
        let (mut machine, offer) = waiting();
        let storage = machine.driver.storage.clone();
        machine.on_request = Some(Box::new(move |_, _| {
            storage.inject_fault(FaultRule::persistent(path, WriteFault::SyncFile(StorageError::NoSpace)));
        }));
        machine.session(Vec::new());
        assert_eq!(machine.spawned(), 0, "{path}");
        machine.driver.storage.clear_faults();
        let record = Trust::read(&machine.driver.storage, &TrustText::Absent, 0);
        assert_eq!(used_in(&record), used, "{path}");
        machine.driver.clock.advance_both_ms(MINUTE);
        machine.session(Vec::new());
        assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))), "{path}");
        let again = machine.offered(offer);
        machine.session(vec![again]);
        assert_eq!(machine.spawned(), 1, "{path}");
    }

    // The process of the agent ends between the ledger and the journal: the script never ran and never will.
    let (mut machine, _) = waiting();
    let storage = machine.driver.storage.clone();
    machine.on_request = Some(Box::new(move |_, _| {
        storage.inject_fault(FaultRule::persistent("journal.cache", WriteFault::SyncFile(StorageError::NoSpace)));
    }));
    machine.session(Vec::new());
    machine.driver.storage.clear_faults();
    let mut machine = machine.restarted();
    machine.session(Vec::new());
    let interrupted = (AgentJobState::Interrupted, Some("already_used".to_owned()));
    assert_eq!((machine.spawned(), machine.ended(1)), (0, Some(interrupted)));
}

#[test]
fn si_22_si_71_a_job_that_is_over_never_runs_whatever_the_server_says_later() {
    for failing in [false, true] {
        let (mut machine, offer) = waiting();
        let frame = machine.offered(offer);
        machine.core.lock().expect("the server").auto_answer_start_requests = false;
        if failing {
            let fault = WriteFault::SyncFile(StorageError::NoSpace);
            machine.driver.storage.inject_fault(FaultRule::persistent(TRUST_RECORD_PATH, fault));
            machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
            assert_eq!(machine.ended(1), None, "SI-71: it is not called over before the ledger has it");
            let mut core = machine.core.lock().expect("the server");
            core.auto_answer_start_requests = true;
            core.jobs.get_mut(&job(1)).expect("a job").start_requests.clear();
            drop(core);
            machine.session(Vec::new());
            assert_eq!((machine.spawned(), machine.asked_to_start(1)), (0, 0), "and it asks for nothing");
            machine.driver.storage.clear_faults();
            machine.session(Vec::new());
        } else {
            machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
        }
        assert_eq!(machine.ended(1), Some((AgentJobState::Cancelled, None)));
        machine.core.lock().expect("the server").auto_answer_start_requests = true;
        // A time by which the journal forgets it, a restart, and then the same offer again.
        machine.lie_ms = i64::try_from(2 * HOUR).expect("small");
        machine.session(Vec::new());
        assert_eq!(machine.state(1), None);
        let mut machine = machine.restarted();
        machine.lie_ms = 0;
        machine.session(vec![frame]);
        assert_eq!(machine.acks(1), [refused(1, "withdrawn", None)], "failing: {failing}");
        assert_eq!(machine.spawned(), 0);
    }

    // The same after an end that nobody asked for: the server says that the job's time is up, and then that it is not.
    let (mut machine, offer) = waiting();
    let frame = machine.offered(offer);
    machine.lie_ms = i64::try_from(2 * HOUR).expect("small");
    machine.session(Vec::new());
    assert_eq!(machine.ended(1), Some((AgentJobState::Expired, None)));
    machine.session(Vec::new());
    assert_eq!(machine.state(1), None);
    machine.lie_ms = 0;
    machine.session(vec![frame]);
    assert_eq!((machine.acks(1), machine.spawned()), (vec![refused(1, "withdrawn", None)], 0));
}

#[test]
fn si_68_an_attempt_that_cannot_be_judged_holds_no_place_and_no_update() {
    let (mut machine, _) = waiting();
    let now = machine.wall();
    assert_eq!(machine.agent.job_handler().active_attempt_count(), 1);
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    machine.session(vec![list(1, 2, now, 10 * MINUTE, &[ALICE])]);
    machine.driver.clock.advance_both_ms(11 * MINUTE);
    machine.session(Vec::new());
    let engine = machine.agent.job_handler();
    assert!(engine.has_unspent_attempt(&job(1)), "PR-153: its nonce is the one the server knows");
    assert_eq!(engine.active_attempt_count(), 0);
    assert!(!engine.is_busy_for_update() && !engine.holds_machine(), "PR-130, WU-39");
}

#[test]
fn si_72_joining_and_leaving_while_jobs_wait() {
    // Outside the mode a signed job is kept with its statement and not judged.
    let mut machine = Machine::outside();
    let now = machine.wall();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let frame = machine.offered(rich_offer(1, now));
    machine.session(vec![frame, unsigned(make_offer(job(2), now, now + HOUR))]);
    assert_eq!(machine.agent.store().journal().active_count(), 2);
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1))), LocalTrustOutcome::Done);
    assert_eq!(machine.ended(2), Some((AgentJobState::FailedToStart, Some("unsigned".to_owned()))));
    assert_eq!(machine.state(1), Some(AgentJobState::Accepted), "it waits for a list");
    machine.core.lock().expect("the server").auto_answer_start_requests = true;
    machine.session(vec![list(1, 1, now, DAY, &[ALICE])]);
    let too_old = (AgentJobState::FailedToStart, Some("too_old".to_owned()));
    assert_eq!((machine.spawned(), machine.ended(1)), (0, Some(too_old)), "SI-5: it was signed before the mark");

    // A PC that leaves runs what waits, as any PC outside the mode does.
    let (mut machine, _) = waiting();
    assert_eq!(machine.ask(LocalTrustAction::Leave), LocalTrustOutcome::Done);
    assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))));
}

#[test]
fn si_9_a_new_record_between_the_ledger_and_the_process_still_remembers() {
    let (mut machine, offer) = waiting();
    let storage = machine.driver.storage.clone();
    machine.on_request = Some(Box::new(move |_, _| {
        storage.inject_fault(FaultRule::persistent("journal.cache", WriteFault::SyncFile(StorageError::NoSpace)));
    }));
    machine.session(Vec::new());
    machine.driver.storage.clear_faults();
    // The administrator gives the PC another root key. The attempt has its entry, and no list to be judged by.
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(2))), LocalTrustOutcome::Done);
    assert_eq!((machine.spawned(), machine.state(1)), (0, Some(AgentJobState::Accepted)));
    let now = machine.wall();
    machine.session(vec![list(2, 1, now, DAY, &[BOB])]);
    let gone = (AgentJobState::FailedToStart, Some("unknown_signer".to_owned()));
    assert_eq!((machine.spawned(), machine.ended(1)), (0, Some(gone)));
    // Not even under the old key again.
    assert_eq!(machine.ask(LocalTrustAction::NewRecord(anchor(1))), LocalTrustOutcome::Done);
    let frame = machine.offered(offer);
    machine.session(vec![list(1, 1, now, DAY, &[ALICE]), frame]);
    assert_eq!(machine.spawned(), 0);
}

#[test]
fn si_65_a_lower_limit_of_the_connection_is_not_what_was_signed() {
    let mut machine = Machine::in_mode();
    machine.output_cap = Some(100);
    let frame = machine.offered(rich_offer(1, machine.wall()));
    let caps = Arc::new(Mutex::new(0));
    let sees = Arc::clone(&caps);
    machine.driver.processes.on_spawn_once(move |spec| *sees.lock().expect("a cap") = spec.output_cap_bytes);
    machine.session(vec![frame]);
    assert_eq!((machine.spawned(), *caps.lock().expect("a cap")), (1, 100));
}

#[test]
fn pr_203_pr_204_old_and_new_peers() {
    // A server that does not know the feature hears words that it knows.
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    machine.session(vec![list(1, 2, now, HOUR, &[ALICE])]);
    let all = std::mem::replace(&mut machine.features, vec![START_GRANT_FEATURE]);
    let refusal = |reason| JobAck::Refused { job_id: job(1), reason };
    machine.session(vec![unsigned(rich_offer(1, now))]);
    assert_eq!(machine.acks(1), [refusal(AckReason::Unsupported)]);
    machine.driver.clock.advance_both_ms(2 * HOUR);
    let later = machine.wall();
    let frame = machine.offered(rich_offer(1, later));
    machine.session(vec![frame]);
    assert_eq!(machine.acks(1), [refusal(AckReason::Busy)]);
    assert_eq!(machine.spawned(), 0);

    // PR-203, item 3: the feature adds nothing to what is enforced, and takes nothing away.
    machine.features = all;
    machine.session(vec![list(1, 3, later, DAY, &[ALICE])]);
    machine.features = vec![START_GRANT_FEATURE];
    let frame = machine.offered(rich_offer(1, later));
    machine.session(vec![frame]);
    assert_eq!(machine.spawned(), 1);

    // Outside the mode a signed job runs like any other, and nothing is judged.
    let mut machine = Machine::outside();
    let now = machine.wall();
    let mut stranger = machine.draft(rich_offer(1, now));
    stranger.signer = BOB;
    machine.session(vec![signed(rich_offer(1, now), stranger.sign())]);
    assert_eq!((machine.spawned(), machine.ended(1)), (1, Some((AgentJobState::Finished, None))));
}

#[test]
fn pr_144_no_secret_and_no_salt_is_left_or_shown() {
    let (mut machine, _) = waiting();
    let kept = machine.driver.storage.raw_file(&job_params_path(&job(1))).expect("kept while it waits");
    assert!(!kept.is_empty());
    machine.session(Vec::new());
    assert!(machine.driver.storage.raw_file(&job_params_path(&job(1))).is_none());
    assert!(!machine.driver.log.contains_text(SECRET));
    let core = machine.core.lock().expect("the server");
    assert!(core.all_agent_frames.iter().all(|sent| !format!("{:?}", sent.frame).contains(SECRET)));
    assert!(core.all_agent_frames.iter().any(|sent| matches!(sent.frame, AgentFrame::JobResult(_))));
}

#[test]
fn si_26_two_signed_jobs_at_once_each_run_once() {
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    let frames = [1, 2, 3].map(|byte| machine.offered(rich_offer(byte, now)));
    machine.session(frames.to_vec());
    machine.session(Vec::new());
    assert_eq!(machine.spawned(), 3);
    machine.session(frames.to_vec());
    assert_eq!(machine.spawned(), 3);
    let late = IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 1 });
    machine.session_then(Vec::new(), vec![late]);
    assert_eq!(machine.spawned(), 3);
}

/// Offers `frame` again after the journal has forgotten the job, which a false time makes it do (`PR-81`).
fn offered_once_more(mut machine: Machine, frame: ServerFrame) -> (Vec<JobAck>, u64) {
    machine.lie_ms = i64::try_from(2 * HOUR).expect("small");
    machine.session(Vec::new());
    machine.session(Vec::new());
    assert_eq!(machine.state(1), None, "the journal has forgotten it");
    machine.lie_ms = 0;
    machine.session(vec![frame]);
    (machine.acks(1), machine.spawned())
}

#[test]
fn si_71_a_job_whose_file_cannot_be_read_is_over_for_good_whatever_its_end() {
    let gone = (vec![refused(1, "withdrawn", None)], 0);
    let damage = |machine: &Machine| assert!(machine.driver.storage.truncate_file(&job_params_path(&job(1)), 9));
    let failed = Some((AgentJobState::FailedToStart, None));

    // Its cancel comes after the agent has found the file damaged. Nobody says that it was not signed.
    let (machine, offer) = waiting();
    let frame = machine.offered(offer);
    damage(&machine);
    let mut machine = machine.restarted();
    machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
    assert!(matches!(machine.ended(1), Some((_, None))), "{:?}", machine.ended(1));
    assert_eq!(offered_once_more(machine, frame), gone);

    // The same process of the agent wants to ask for the start.
    let (mut machine, offer) = waiting();
    let frame = machine.offered(offer);
    damage(&machine);
    machine.session(Vec::new());
    assert_eq!(machine.ended(1), failed);
    assert_eq!(offered_once_more(machine, frame), gone);

    // The server says that its time is up.
    let (mut machine, offer) = waiting();
    let frame = machine.offered(offer.clone());
    damage(&machine);
    machine.lie_ms = i64::try_from(2 * HOUR).expect("small");
    machine.session(Vec::new());
    assert_eq!(machine.ended(1), Some((AgentJobState::Expired, None)));
    let record = format!("{:?}", Trust::read(&machine.driver.storage, &TrustText::Absent, 0));
    let latest = format!("signed_ms: {}", offer.expires_ms - 1);
    assert!(record.contains(&latest), "SI-25: as late as a signature could be: {record}");
    assert_eq!(offered_once_more(machine, frame), gone);

    // A refusal by the check is an end like any other.
    let (mut machine, offer) = waiting();
    let frame = machine.offered(offer);
    let name = std::mem::replace(&mut machine.driver.hostname, "RENAMED".to_owned());
    machine.session(Vec::new());
    assert_eq!(machine.ended(1), Some((AgentJobState::FailedToStart, Some("wrong_hostname".to_owned()))));
    machine.driver.hostname = name;
    assert_eq!(offered_once_more(machine, frame), gone);
}

#[test]
fn si_71_a_lost_journal_does_not_give_back_what_waited() {
    let (machine, offer) = waiting();
    let frame = machine.offered(offer);
    assert!(machine.driver.storage.truncate_file("journal.cache", 9));
    let mut machine = machine.restarted();
    machine.session(vec![frame]);
    assert_eq!((machine.acks(1), machine.spawned()), (vec![refused(1, "withdrawn", None)], 0));
}

#[test]
fn si_71_a_record_that_cannot_be_read_or_written_holds_the_end_back() {
    // It cannot be read: the cancel is not answered, and nothing starts.
    let (machine, _) = waiting();
    let whole = machine.driver.storage.raw_file(TRUST_RECORD_PATH).expect("a record");
    assert!(machine.driver.storage.truncate_file(TRUST_RECORD_PATH, 9));
    let mut machine = machine.restarted();
    machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
    assert_eq!((machine.ended(1), machine.spawned()), (None, 0));
    // After the cure and a restart the honest server sends its cancel again (PR-156, item 4).
    machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, whole);
    let mut machine = machine.restarted();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
    assert_eq!((machine.ended(1), machine.spawned()), (Some((AgentJobState::Cancelled, None)), 0));

    // It cannot be written: it is tried again, and not at every turn of the loop.
    let (mut machine, _) = waiting();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let fault = WriteFault::SyncFile(StorageError::NoSpace);
    machine.driver.storage.inject_fault(FaultRule::persistent(TRUST_RECORD_PATH, fault));
    let ticks = (0..200).map(|_| IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 100 })).collect();
    machine.session_then(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })], ticks);
    let failures =
        machine.driver.log.events().iter().filter(|event| matches!(event, LogEvent::StoreFailure { .. })).count();
    assert!((1..=4).contains(&failures), "{failures} in 20 seconds");
    assert_eq!(machine.ended(1), None);
}

#[test]
fn si_72_what_came_unsigned_waits_while_the_record_cannot_be_read() {
    let mut machine = Machine::outside();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let now = machine.wall();
    machine.session(vec![unsigned(make_offer(job(1), now, now + HOUR))]);
    machine.driver.set_trust_text(&TrustText::Line(anchor(1).to_string())).expect("a configuration");
    machine.driver.storage.overwrite_raw(TRUST_RECORD_PATH, b"damaged".to_vec());
    let mut machine = machine.restarted();
    machine.core.lock().expect("the server").auto_answer_start_requests = true;
    machine.session(Vec::new());
    assert_eq!((machine.state(1), machine.spawned()), (Some(AgentJobState::Accepted), 0));
    // An administrator takes the PC out of the mode. The job was never over, so it runs.
    assert_eq!(machine.ask(LocalTrustAction::Leave), LocalTrustOutcome::Done);
    machine.session(Vec::new());
    assert_eq!((machine.ended(1), machine.spawned()), (Some((AgentJobState::Finished, None)), 1));
}

#[test]
fn si_69_the_last_word_is_spoken_after_the_journal_says_running() {
    // Between the journal's `running` and the process, the PC's clock passes the end of the script.
    let (mut machine, offer) = waiting();
    let (storage, clock) = (machine.driver.storage.clone(), Arc::clone(&machine.driver.clock));
    machine.on_request = Some(Box::new(move |_, _| {
        let clock = Arc::clone(&clock);
        storage.on_commit_once("journal.cache", move || clock.set_wall_ms(offer.expires_ms + 1));
    }));
    machine.session(Vec::new());
    let expired = (AgentJobState::Expired, Some("expired".to_owned()));
    assert_eq!((machine.spawned(), machine.ended(1)), (0, Some(expired)));
}

#[test]
fn si_68_a_start_that_the_ledger_could_not_take_gives_its_place_up() {
    let (mut machine, _) = waiting();
    let storage = machine.driver.storage.clone();
    machine.on_request = Some(Box::new(move |_, _| {
        storage.inject_fault(FaultRule::persistent(TRUST_RECORD_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    }));
    machine.session(Vec::new());
    let engine = machine.agent.job_handler();
    assert!(engine.has_unspent_attempt(&job(1)));
    assert_eq!((engine.active_attempt_count(), machine.spawned()), (0, 0));
}

#[test]
fn si_67_the_check_answers_before_busy() {
    let mut machine = Machine::in_mode();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let now = machine.wall();
    let mut frames: Vec<_> = (1..=4).map(|byte| machine.offered(rich_offer(byte, now))).collect();
    frames.push(unsigned(rich_offer(5, now)));
    frames.push(machine.offered(rich_offer(6, now)));
    machine.session(frames);
    assert_eq!(machine.agent.store().journal().active_count(), 4);
    assert_eq!(machine.acks(5), [refused(5, "unsigned", None)]);
    assert_eq!(machine.acks(6), [JobAck::Refused { job_id: job(6), reason: AckReason::Busy }]);
}

#[test]
fn si_24_si_27_a_start_moves_the_floor_and_forgets_what_is_long_over() {
    let mut machine = Machine::in_mode();
    let now = machine.wall();
    let frame = machine.offered(rich_offer(1, now));
    machine.session(vec![frame]);
    // Signed five minutes ahead, which SI-25 allows. What ended before that has ended, whatever the clocks say.
    let mut ahead = machine.draft(rich_offer(2, now));
    ahead.signed_ms = now + 5 * MINUTE;
    let frame = signed(ahead.offer.clone(), ahead.sign());
    machine.session(vec![frame]);
    assert_eq!(machine.spawned(), 2);
    let short = FullOffer { expires_ms: now + 4 * MINUTE, ..rich_offer(3, now) };
    let frame = machine.offered(short);
    machine.session(vec![frame]);
    assert_eq!(machine.acks(3), [refused(3, "expired", Some("signed_floor"))]);

    // Two entries, until something is signed a day after both have ended.
    let used = |machine: &Machine| used_in(&Trust::read(&machine.driver.storage, &TrustText::Absent, 0));
    assert_eq!(used(&machine), 2);
    machine.driver.clock.advance_both_ms(3 * DAY);
    let later = machine.wall();
    let frame = machine.offered(rich_offer(4, later));
    machine.session(vec![frame]);
    assert_eq!((machine.spawned(), used(&machine)), (3, 1));
}

#[test]
fn pr_74_a_statement_that_no_file_takes_leaves_nothing_behind() {
    let mut machine = Machine::outside();
    let now = machine.wall();
    let mut signature = machine.draft(rich_offer(1, now)).sign();
    signature.statement.payload = Bytes(vec![7; 80_000]);
    machine.session(vec![signed(rich_offer(1, now), signature)]);
    assert_eq!(machine.acks(1), [JobAck::Refused { job_id: job(1), reason: AckReason::Invalid }]);
    assert!(machine.driver.storage.all_paths().iter().all(|path| !path.starts_with("jobs/")));
}

#[test]
fn f012_si_71_pr_137_unreadable_params_survives_journal_loss_until_withdrawn() {
    // 1. Transient read failure on surviving params.bin during journal-loss startup MUST preserve params.bin
    //    and retry withdrawal once readable, refusing re-offers of the waiting statement.
    let (machine, offer) = waiting();
    let frame = machine.offered(offer);
    let params_path = job_params_path(&job(1));
    assert!(machine.driver.storage.raw_file(&params_path).is_some());
    assert!(machine.driver.storage.truncate_file("journal.cache", 9));
    machine.driver.storage.inject_read_fault_persistent(params_path.clone(), StorageError::PermissionDenied);

    let mut machine = machine.restarted();
    assert!(
        machine.driver.storage.raw_file(&params_path).is_some(),
        "F012: transiently unreadable params.bin must NOT be deleted during journal-loss cleanup"
    );

    // Clear the transient read fault and reconnect with a re-offer of the same signed statement.
    machine.driver.storage.clear_faults();
    machine.session(vec![frame]);
    assert_eq!(
        (machine.acks(1), machine.spawned()),
        (vec![refused(1, "withdrawn", None)], 0),
        "F012: preserved params.bin must withdraw statement before re-offer can run"
    );
    assert!(
        machine.driver.storage.raw_file(&params_path).is_none(),
        "F012: params.bin must be cleaned up once withdrawn"
    );

    // 2. Control: permanently corrupt params.bin on journal loss IS cleaned up immediately.
    let (machine_corrupt, _) = waiting();
    let corrupt_path = job_params_path(&job(1));
    machine_corrupt.driver.storage.overwrite_raw(corrupt_path.clone(), b"{corrupt".to_vec());
    assert!(machine_corrupt.driver.storage.truncate_file("journal.cache", 9));
    let machine_corrupt = machine_corrupt.restarted();
    assert!(
        machine_corrupt.driver.storage.raw_file(&corrupt_path).is_none(),
        "F012 control: corrupt params.bin must still be cleaned up on journal loss"
    );

    // 3. Control (`SI-71` item 3): readable params.bin whose ledger write fails keeps SI-71 item 3 semantics.
    let (machine_ledger_fail, offer_lf) = waiting();
    let frame_lf = machine_ledger_fail.offered(offer_lf);
    let lf_path = job_params_path(&job(1));
    assert!(machine_ledger_fail.driver.storage.truncate_file("journal.cache", 9));
    machine_ledger_fail
        .driver
        .storage
        .inject_fault(FaultRule::once(TRUST_RECORD_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    let mut machine_ledger_fail = machine_ledger_fail.restarted();
    assert!(
        machine_ledger_fail.driver.storage.raw_file(&lf_path).is_none(),
        "SI-71 item 3: readable params.bin is deleted even when trust ledger write fails"
    );
    machine_ledger_fail.session(vec![frame_lf]);
    assert_eq!(machine_ledger_fail.spawned(), 1);
}

#[test]
fn h14_01_pr_231_7_si_71_2_failing_journal_end_does_not_starve_ledger_end() {
    // 1. Failing Ending::Journal (job 1) MUST NOT starve Ending::Ledger (job 2) retries after 30 s.
    let mut machine = Machine::in_mode();
    machine.core.lock().expect("server").auto_answer_start_requests = false;
    let now = machine.wall();
    let o1 = rich_offer(1, now);
    let o2 = rich_offer(2, now);
    let f1 = machine.offered(o1);
    let f2 = machine.offered(o2);
    machine.session(vec![f1, f2]);
    assert_eq!(machine.state(1), Some(AgentJobState::Accepted));
    assert_eq!(machine.state(2), Some(AgentJobState::Accepted));

    // Start only job 1; once it enters running, fail journal.cache writes persistently so its exit enters Ending::Journal.
    machine.core.lock().expect("server").auto_answer_start_requests = true;
    let storage_cb = machine.driver.storage.clone();
    let j1 = job(1);
    machine.on_request = Some(Box::new(move |_, req| {
        if req.job_id == j1 {
            storage_cb.on_commit_once("journal.cache", {
                let s = storage_cb.clone();
                move || {
                    s.inject_fault(FaultRule::persistent("journal.cache", WriteFault::SyncFile(StorageError::NoSpace)));
                }
            });
        }
    }));
    // Fail trust.cache writes for job 2's cancel so job 2 enters Ending::Ledger.
    machine
        .driver
        .storage
        .inject_fault(FaultRule::once(TRUST_RECORD_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    // Wait until job 1 finishes (into Ending::Journal), cancel job 2 (into Ending::Ledger), then advance 35 s
    // while keeping journal.cache failing persistently (trust.cache is now healthy because its fault was `once`).
    let idle = vec![
        IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 }),
        IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 }),
        IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 35_000 }),
        IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 1_000 }),
    ];
    machine.session_then(vec![ServerFrame::JobCancel(JobRef { job_id: job(2) })], idle);

    assert_eq!(
        machine.ended(2),
        Some((AgentJobState::Cancelled, None)),
        "H14-01: job 2 Ending::Ledger must retry and complete independently of job 1's failing Ending::Journal"
    );
    assert_eq!(
        machine.ended(1),
        Some((AgentJobState::Finished, None)),
        "job 1 must still report Finished via unspooled/spooled path"
    );

    // 2. Per-job deadlines: two Ending::Journal failures 25 s apart must let the earlier one retry at t=30 s (not t=55 s).
    let mut m2 = Machine::outside();
    let now2 = m2.wall();
    let a1 = unsigned(make_offer(job(11), now2, now2 + HOUR));
    let a2 = unsigned(make_offer(job(12), now2, now2 + HOUR));
    m2.core.lock().expect("server").auto_answer_start_requests = false;
    m2.session(vec![a1, a2]);
    // Fail journal writes persistently and cancel job 11 at t=0.
    m2.driver.storage.inject_fault(FaultRule::persistent("journal.cache", WriteFault::SyncFile(StorageError::NoSpace)));
    m2.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(11) })]);
    assert_eq!(m2.state(11), Some(AgentJobState::Accepted));
    // Advance 25 s and cancel job 12 (registers Ending::Journal with deadline t=55 s).
    m2.driver.clock.advance_both_ms(25_000);
    m2.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(12) })]);
    assert_eq!(m2.state(12), Some(AgentJobState::Accepted));
    // Restore journal writes and advance 5 s (total t=30 s: job 11 is due, job 12 is not due until t=55 s).
    m2.driver.storage.clear_faults();
    m2.driver.clock.advance_both_ms(5_000);
    let mut offline_transport = SimulatedTransport::new(Arc::clone(&m2.driver.clock));
    offline_transport
        .push_channel_error(crate::transport::TransportError::TcpFailed(std::io::ErrorKind::ConnectionRefused));
    let _ = m2.agent.step(&mut m2.driver, &mut offline_transport);
    assert_eq!(
        m2.state(11),
        Some(AgentJobState::Cancelled),
        "H14-01: job 11 must retry at its own 30 s deadline instead of being pushed to 55 s by job 12"
    );
}
