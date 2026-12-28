//! The job by which an operator installs updates by name, against a server that lies (`docs/spec/patching.md`, `WU-140` to
//! `WU-147`; `docs/spec/protocol.md`, `PR-230` to `PR-232`). What counts is what was ordered of Windows.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ownrmm_policy::{DefenderBuiltins, DefenderCompileInput, WindowsUpdateInput, WindowsUpdateLayer, compile_families};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, ServerFrame, Welcome, decode_agent_frame};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::install::{INSTALL_FEATURE, INSTALL_LIFE_MS, InstallEnd, InstallOffer};
use ownrmm_proto::job::{
    AckReason, AgentJobState, JobAck, JobOffer, JobOutputAck, JobRef, JobResult, Reminder, START_GRANT_FEATURE,
    StartGrant, StartNonce, Stream,
};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::patch::{PATCH_FEATURE, UpdateIdentity};
use ownrmm_proto::policy::{
    ApprovalLimit, AwaySessions, DEFENDER_FAMILY, EnforcementMode, LicenceTerms, MaintenanceWindow, PolicyLevel,
    ScalarOverride, UpdateDecision, WINDOWS_UPDATE_FAMILY, Weekday, WindowsUpdatePolicyDocument,
};
use ownrmm_proto::restart::{RESTART_FEATURE, RestartEnd, RestartOffer, RestartReason};
use ownrmm_proto::update::Phase;

use super::journal_and_grant::{IdleAction, MockJobSession, ServerJobState, make_offer};
use super::patch::*;
use super::patch_work::{boot, downloaded, item, operation, tenant_decides, who};
use super::signed_jobs::{DEVICE, HOUR as SERVER_HOUR, Machine, job, unsigned};
use crate::agent::{AgentLoop, AgentLoopConfig, JobOfferHandler, LoopStep};
use crate::clock::MonotonicClock;
use crate::journal::{JOURNAL_PATH, job_dir_path, job_install_path};
use crate::os::{AgentDriver, LogEvent, ProcessExit, Storage, StorageError};
use crate::patch::*;
use crate::sim::{
    FaultRule, ScriptedRecv, SimulatedPatchBackend, SimulatedProcessPlan, SimulatedTransport, WriteFault,
};
use crate::store::{RESULTS_SPOOL_PATH, SpooledOutputChunk};
use crate::trust::LocalTrustAction;

const GIB: u64 = 1024 * 1024 * 1024;

/// One PC that installs by name, beside what Windows does there.
struct Pc {
    machine: Machine,
    windows: SimulatedPatchBackend,
    policies: u64,
}

fn open(driver: &crate::sim::SimulatedDriver, installs: bool) -> AgentLoop {
    let mut config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)).with_installs(installs);
    config.patch.start_spread_ms = 0;
    AgentLoop::open(config, driver).expect("an agent")
}

impl Pc {
    /// A PC in order, whose policy says `enforce` and which is offered these, downloaded already.
    fn new(offered: &[u32]) -> Self {
        Self::with(Machine::outside(), offered)
    }

    fn with(mut machine: Machine, offered: &[u32]) -> Self {
        let windows = SimulatedPatchBackend::default();
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment = RawEnvironment { boot: boot(1), ..plain() };
            inside.search = Some(found(2, &[], offered.iter().map(|n| downloaded(*n)).collect()));
            inside.works = true;
            inside.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(false),
                free_bytes: Some(100 * GIB),
                metered: Some(false),
                ..RawMachine::default()
            };
        }
        machine.driver.patch = Some(Box::new(windows.clone()));
        machine.driver.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
        machine.agent = open(&machine.driver, true);
        machine.features.extend([INSTALL_FEATURE, RESTART_FEATURE, PATCH_FEATURE]);
        let mut pc = Self { machine, windows, policies: 0 };
        let policy = pc.policy(EnforcementMode::Enforce, Vec::new());
        pc.session(vec![policy]);
        pc
    }

    fn restarted(mut self, installs: bool) -> Self {
        self.machine.agent = open(&self.machine.driver, installs);
        self
    }

    /// The next policy of this PC, as a server compiles it.
    fn policy(&mut self, mode: EnforcementMode, decisions: Vec<ownrmm_policy::DecisionLayer>) -> ServerFrame {
        let document = WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(mode)),
            ..WindowsUpdatePolicyDocument::default()
        };
        self.policy_of(document, decisions)
    }

    fn policy_of(
        &mut self,
        document: WindowsUpdatePolicyDocument,
        decisions: Vec<ownrmm_policy::DecisionLayer>,
    ) -> ServerFrame {
        let layers = vec![WindowsUpdateLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, document)];
        let updates = WindowsUpdateInput { ring: DeviceRing::Standard, layers, decisions };
        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1), (WINDOWS_UPDATE_FAMILY.to_owned(), 1)]);
        let defender = DefenderCompileInput::new(Id::from_bytes(DEVICE));
        let compiled =
            compile_families(&defender, Some(&updates), &schemas, &DefenderBuiltins::v1()).expect("a document");
        self.policies += 1;
        ServerFrame::PolicySet(compiled.to_policy_set(self.policies))
    }

    fn offer(&self, byte: u8, updates: &[UpdateIdentity]) -> InstallOffer {
        let mut updates = updates.to_vec();
        updates.sort();
        let now = self.machine.wall();
        InstallOffer { job_id: job(byte), created_ms: now, expires_ms: now + 4 * SERVER_HOUR, updates }
    }

    fn asks(&self, byte: u8, updates: &[UpdateIdentity]) -> ServerFrame {
        install(self.offer(byte, updates))
    }

    /// One connection with these frames. It stays long enough for a scan and an install.
    fn session(&mut self, frames: Vec<ServerFrame>) {
        self.session_then(frames, Vec::new());
    }

    fn session_then(&mut self, frames: Vec<ServerFrame>, then: Vec<IdleAction>) {
        let wait = || IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 1_000 });
        let mut idle: Vec<IdleAction> = (0..60).map(|_| wait()).collect();
        idle.extend(then);
        idle.extend((0..30).map(|_| wait()));
        self.machine.session_then(frames, idle);
    }

    /// What was installed, in this order.
    fn installs(&self) -> Vec<UpdateIdentity> {
        let machine = self.windows.0.lock().expect("machine");
        let is_install = |number| {
            machine.requests.iter().any(|r| r.number == number && r.kind == ownrmm_proto::patch::OperationKind::Install)
        };
        let orders = machine.orders.iter().filter(|order| is_install(order.number));
        orders.flat_map(|order| order.updates.clone()).collect()
    }

    fn result(&self, byte: u8) -> Option<JobResult> {
        self.machine.core.lock().expect("the server").jobs.get(&job(byte))?.results.first().cloned()
    }

    /// How the job ended and what became of each name.
    fn told(&self, byte: u8) -> (AgentJobState, Vec<String>) {
        let result = self.result(byte).expect("a result");
        assert_eq!((result.exit_code, result.output_bytes, result.check), (None, 0, None));
        let tell = |end: InstallEnd| match end {
            InstallEnd::Began(_) => "began".to_owned(),
            InstallEnd::NotTried { reason, .. } => reason,
        };
        let updates = result.updates.unwrap_or_default();
        (result.state, updates.into_iter().map(|answer| tell(answer.end)).collect())
    }

    fn statuses(&self) -> usize {
        let core = self.machine.core.lock().expect("the server");
        core.all_agent_frames.iter().filter(|framed| matches!(framed.frame, AgentFrame::JobStatus(_))).count()
    }
}

fn install(offer: InstallOffer) -> ServerFrame {
    ServerFrame::JobOffer(JobOffer::Install(Box::new(offer)))
}

fn finished(told: &[&str]) -> (AgentJobState, Vec<String>) {
    (AgentJobState::Finished, told.iter().map(|one| (*one).to_owned()).collect())
}

fn refusal(byte: u8, reason: AckReason) -> JobAck {
    JobAck::Refused { job_id: job(byte), reason }
}

#[test]
fn pr_231_a_request_is_accepted_granted_carried_out_and_answered_once() {
    let mut pc = Pc::new(&[1, 2]);
    let frame = pc.asks(1, &[who(1, 1), who(2, 1)]);
    pc.session(vec![frame.clone()]);
    assert_eq!(pc.machine.acks(1), [JobAck::Accepted { job_id: job(1) }]);
    assert_eq!(pc.told(1), finished(&["began", "began"]));
    assert_eq!(pc.installs(), [who(1, 1), who(2, 1)]);
    assert_eq!(pc.statuses(), 1, "PR-79");
    assert_eq!(pc.machine.spawned(), 0, "no process was created for it");
    let outcomes = pc.machine.agent.patch_engine().report().expect("a report").outcomes.clone();
    let named: Vec<_> = pc.result(1).and_then(|result| result.updates).expect("answers");
    for answer in named {
        let InstallEnd::Began(outcome_id) = answer.end else { panic!("it began") };
        assert!(outcomes.iter().any(|one| one.outcome_id == outcome_id && one.identity == answer.update));
    }
    // Nothing of it stays behind but the entry that makes the same offer a duplicate.
    assert!(pc.machine.driver.storage.raw_file(&job_install_path(&job(1))).is_none());

    // The same offer again, on this connection, on another one, and after a restart of the agent.
    pc.session(vec![frame.clone(), frame.clone()]);
    let mut pc = pc.restarted(true);
    pc.session(vec![frame]);
    let duplicate = JobAck::Duplicate { job_id: job(1), state: AgentJobState::Finished };
    assert_eq!(pc.machine.acks(1).last(), Some(&duplicate));
    assert_eq!(pc.installs().len(), 2, "TM-15: each was installed once");
}

#[test]
fn pr_231_a_result_that_was_acknowledged_comes_again_without_its_answers() {
    let mut pc = Pc::new(&[1]);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.told(1), finished(&["began"]));
    // The server was restored from a backup and knows nothing of the result.
    let reminder = Reminder { job_id: job(1), expires_ms: pc.machine.wall() + SERVER_HOUR, received: 0 };
    pc.session(vec![ServerFrame::JobOffer(JobOffer::Reminder(reminder))]);
    let result = pc.result(1).expect("it comes again");
    assert_eq!((result.state, result.updates), (AgentJobState::Finished, None));
}

#[test]
fn wu_146_a_server_that_lies_gets_only_what_windows_offers_and_the_policy_allows() {
    // Step by step, as `WU-146` lists it. Update 9 is offered nowhere, 2 is held, 3 is a feature update.
    let mut pc = Pc::new(&[1, 2]);
    let feature = RawUpdate { category_ids: vec!["3689bdc8-b205-4af4-8d4a-a63924c5e9d5".to_owned()], ..downloaded(3) };
    pc.windows.0.lock().expect("machine").search = Some(found(2, &[], vec![downloaded(1), downloaded(2), feature]));
    // By now the list that the PC made at its start is too old to go by.
    pc.machine.driver.clock.advance_both_ms(5 * HOUR);
    let hold = pc.policy(EnforcementMode::Enforce, vec![tenant_decides(2, UpdateDecision::Hold, 7)]);
    // 1 and 2: names of its own choosing, and of every kind.
    let frame = pc.asks(1, &[who(2, 1), who(3, 1), who(9, 1), who(1, 7)]);
    pc.session(vec![hold, frame]);
    let (state, told) = pc.told(1);
    assert_eq!(state, AgentJobState::Finished);
    assert_eq!(told, ["not_offered", "held", "excluded", "not_offered"], "1 has another revision");
    assert_eq!(pc.installs(), []);

    // 4: a hold is no protection against the server, because it can take it away first. The rule says so, and so does this.
    let lifted = pc.policy(EnforcementMode::Enforce, Vec::new());
    let frame = pc.asks(2, &[who(2, 1)]);
    pc.session(vec![lifted, frame]);
    assert_eq!((pc.told(2), pc.installs()), (finished(&["began"]), vec![who(2, 1)]));

    // 5: a policy that observes stops it, and one that was refused changes nothing.
    let observes = pc.policy(EnforcementMode::Observe, Vec::new());
    let frame = pc.asks(3, &[who(1, 1)]);
    pc.session(vec![observes, frame]);
    assert_eq!(pc.told(3), finished(&["observe"]));
    let ServerFrame::PolicySet(mut forged) = pc.policy(EnforcementMode::Enforce, Vec::new()) else {
        panic!("a policy")
    };
    forged.sha256 = ownrmm_proto::encoding::Sha256Hex::of(b"another");
    let frame = pc.asks(4, &[who(1, 1)]);
    pc.session(vec![ServerFrame::PolicySet(forged), frame]);
    assert_eq!(pc.told(4), finished(&["observe"]));
    assert_eq!(pc.installs(), [who(2, 1)]);

    // 6: it can accept licence terms in the operator's name.
    let terms = RawUpdate { licence_accepted: Some(false), ..downloaded(5) };
    pc.windows.0.lock().expect("machine").search = Some(found(2, &[], vec![terms]));
    let enforces = pc.policy(EnforcementMode::Enforce, Vec::new());
    pc.machine.driver.clock.advance_both_ms(5 * HOUR);
    let frame = pc.asks(5, &[who(5, 1)]);
    pc.session(vec![enforces, frame]);
    assert_eq!(pc.told(5), finished(&["needs_attention"]));
    let accepts = pc.policy_of(
        WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
            licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
            ..WindowsUpdatePolicyDocument::default()
        },
        Vec::new(),
    );
    let frame = pc.asks(6, &[who(5, 1)]);
    pc.session(vec![accepts, frame]);
    assert_eq!((pc.told(6), pc.installs()), (finished(&["began"]), vec![who(2, 1), who(5, 1)]));
    // 7: nothing of this restarted anything, and no process was created.
    assert_eq!(pc.machine.spawned(), 0);
}

#[test]
fn wu_146_what_is_wrong_with_an_offer_ends_it_before_it_is_kept() {
    let mut pc = Pc::new(&[1]);
    let good = pc.offer(1, &[who(1, 1)]);
    let now = pc.machine.wall();
    // A life of 24 hours that lies in the future, and one that is over.
    let ahead = InstallOffer {
        job_id: job(2),
        created_ms: now + SERVER_HOUR,
        expires_ms: now + SERVER_HOUR + INSTALL_LIFE_MS,
        ..good.clone()
    };
    let over = InstallOffer { job_id: job(3), created_ms: now - 2, expires_ms: now - 1, ..good.clone() };
    pc.session(vec![install(ahead), install(over)]);
    assert_eq!(pc.machine.acks(2), [refusal(2, AckReason::Invalid)]);
    assert_eq!(pc.machine.acks(3), [refusal(3, AckReason::Expired)]);

    // A grant that answers nothing, one for another job, and one with another nonce.
    let grant = |byte: u8| {
        ServerFrame::JobStartGrant(StartGrant {
            job_id: job(byte),
            nonce: StartNonce(ownrmm_proto::encoding::FixedBytes([7; 32])),
        })
    };
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let then = (1..=4).map(|seq| IdleAction::SendFrame(Some(seq), grant(1))).collect();
    pc.session_then(vec![install(good.clone())], then);
    assert_eq!((pc.installs(), pc.machine.state(1)), (Vec::new(), Some(AgentJobState::Accepted)));
    // It started nothing until a real grant came, and then once.
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = true;
    pc.session(vec![install(good)]);
    assert_eq!(pc.installs(), [who(1, 1)]);
}

#[test]
fn wu_145_not_now_starts_nothing_and_holds_nobody_up() {
    let mut pc = Pc::new(&[1]);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.machine.core.lock().expect("the server").error_next_start_request = Some("not_ready".to_owned());
    let agent_is_free = |pc: &Pc| {
        let jobs = pc.machine.agent.job_handler();
        (jobs.active_attempt_count(), jobs.holds_machine(), jobs.is_busy_for_update())
    };
    let now = pc.machine.wall();
    pc.machine.session(vec![frame]);
    assert_eq!((pc.installs(), pc.result(1)), (Vec::new(), None));
    assert_eq!(pc.machine.asked_to_start(1), 1);
    assert_eq!(agent_is_free(&pc), (0, false, false), "WU-144: it holds no place, no machine and no update up");
    // It asks again on its own, and then it is time.
    pc.session(Vec::new());
    assert!(pc.machine.wall() - now < 4 * SERVER_HOUR);
    assert_eq!((pc.told(1), pc.installs()), (finished(&["began"]), vec![who(1, 1)]));
}

#[test]
fn wu_144_a_script_runs_beside_a_request_that_only_waits_and_a_second_request_after_it() {
    let mut pc = Pc::new(&[1, 2]);
    pc.windows.0.lock().expect("machine").machine.busy = Some(true);
    let (first, second) = (pc.asks(1, &[who(1, 1)]), pc.asks(2, &[who(2, 1)]));
    let script = unsigned(make_offer(job(3), pc.machine.wall(), pc.machine.wall() + SERVER_HOUR));
    pc.session(vec![first, second, script]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Running));
    assert_eq!(pc.machine.state(2), Some(AgentJobState::Accepted), "one at a time");
    assert_eq!((pc.machine.spawned(), pc.installs()), (1, Vec::new()), "the script did not wait for it");
    assert_eq!(pc.machine.agent.job_handler().running_count(), 1);
    pc.windows.0.lock().expect("machine").machine.busy = Some(false);
    pc.machine.driver.clock.advance_both_ms(HOUR);
    pc.session(Vec::new());
    pc.session(Vec::new());
    assert_eq!((pc.told(1), pc.told(2)), (finished(&["began"]), finished(&["began"])));
    assert_eq!(pc.installs(), [who(1, 1), who(2, 1)]);
}

#[test]
fn pr_231_an_agent_that_ends_in_the_middle_never_goes_on_with_it() {
    let mut pc = Pc::new(&[1, 2]);
    pc.windows.0.lock().expect("machine").work_hangs = true;
    let frame = pc.asks(1, &[who(1, 1), who(2, 1)]);
    pc.session(vec![frame.clone()]);
    assert_eq!((pc.installs().len(), pc.machine.state(1)), (1, Some(AgentJobState::Running)));
    let mut pc = pc.restarted(true);
    pc.windows.0.lock().expect("machine").work_hangs = false;
    pc.session(Vec::new());
    let result = pc.result(1).expect("a result");
    assert_eq!((result.state, result.updates), (AgentJobState::Interrupted, None));
    // The same offer again, soon, and after everything that Windows was at is over (`WU-31`).
    pc.session(vec![frame.clone()]);
    pc.machine.driver.clock.advance_both_ms(3 * HOUR);
    pc.session(vec![frame]);
    let duplicate = JobAck::Duplicate { job_id: job(1), state: AgentJobState::Interrupted };
    assert_eq!(pc.machine.acks(1), [duplicate]);
    assert_eq!(pc.installs().len(), 1, "nothing of it begins again");
}

#[test]
fn pr_231_a_grant_that_was_written_down_and_never_used_starts_nothing_later() {
    // The connection goes away between the grant and its arrival. The same process may go on with it, another one may not.
    let mut pc = Pc::new(&[1]);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.machine.core.lock().expect("the server").drop_conn_after_recording_grant = true;
    pc.session(vec![frame]);
    assert_eq!((pc.installs(), pc.machine.state(1)), (Vec::new(), Some(AgentJobState::Accepted)));
    let mut pc = pc.restarted(true);
    pc.session(Vec::new());
    assert_eq!(pc.result(1).map(|result| result.state), Some(AgentJobState::Interrupted), "PR-154");
    assert_eq!(pc.installs(), []);
}

#[test]
fn pr_231_a_cancel_before_the_start_and_one_after_it() {
    let mut pc = Pc::new(&[1, 2]);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.machine.core.lock().expect("the server").cancel_before_grant_job = Some(job(1));
    pc.session(vec![frame]);
    assert_eq!(pc.told(1), (AgentJobState::Cancelled, Vec::new()));
    pc.windows.0.lock().expect("machine").work_hangs = true;
    let frame = pc.asks(2, &[who(1, 1), who(2, 1)]);
    let cancel = IdleAction::SendFrame(None, ServerFrame::JobCancel(JobRef { job_id: job(2) }));
    pc.session_then(vec![frame], vec![cancel]);
    assert_eq!(pc.told(2), (AgentJobState::Cancelled, vec!["began".to_owned(), "cancelled".to_owned()]));
    pc.windows.end_work();
    pc.session(Vec::new());
    assert_eq!(pc.installs(), [who(1, 1)], "what ran went on, and nothing follows it");
}

#[test]
fn pr_230_without_the_feature_on_both_sides_an_offer_is_unsupported() {
    // The server does not announce it.
    let mut pc = Pc::new(&[1]);
    pc.machine.features.retain(|feature| *feature != INSTALL_FEATURE);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.acks(1), [refusal(1, AckReason::Unsupported)]);
    // The agent does not, as none that ships.
    let mut pc = Pc::new(&[1]).restarted(false);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.acks(1), [refusal(1, AckReason::Unsupported)]);
    assert_eq!(pc.installs(), []);
}

#[test]
fn pr_231_a_build_without_the_feature_ends_what_another_one_has_accepted() {
    let mut pc = Pc::new(&[1]);
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Accepted));
    let mut pc = pc.restarted(false);
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = true;
    let asked = pc.machine.asked_to_start(1);
    pc.session(Vec::new());
    assert_eq!(pc.told(1), (AgentJobState::FailedToStart, Vec::new()));
    assert_eq!(pc.machine.asked_to_start(1), asked, "it does not even ask");
}

#[test]
fn pr_231_names_that_somebody_changed_on_the_disk_are_not_used() {
    let mut pc = Pc::new(&[1, 2]);
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    let path = job_install_path(&job(1));
    let names = pc.machine.driver.storage.raw_file(&path).expect("the names");
    let other = String::from_utf8(names).expect("text").replace("00000001", "00000002");
    pc.machine.driver.storage.overwrite_raw(path, other.into_bytes());
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = true;
    let mut pc = pc.restarted(true);
    pc.session(Vec::new());
    assert_eq!((pc.told(1), pc.installs()), ((AgentJobState::FailedToStart, Vec::new()), Vec::new()));
    assert!(!pc.machine.driver.storage.list_dir("jobs").unwrap_or_default().contains(&job_dir_path(&job(1))));
}

#[test]
fn wu_140_signed_script_mode_stops_scripts_and_not_a_request() {
    // A PC in the mode, with a list. Then one that has joined and has none, where no script can be judged.
    for lists in [true, false] {
        let machine = if lists { Machine::in_mode() } else { Machine::outside() };
        let mut pc = Pc::with(machine, &[1, 2]);
        if !lists {
            let line = super::signed_jobs::anchor(1).to_string();
            pc.machine.driver.set_trust_text(&crate::trust::TrustText::Line(line)).expect("a configuration");
            let held = pc.machine.agent.store().policy().map(|p| &p.compiled);
            let (record, _) =
                crate::trust::TrustRecord::joining_with_policy(super::signed_jobs::anchor(1), None, None, 0, held);
            record.write(pc.machine.driver.storage(), pc.machine.driver.rng(), 0).expect("a record");
            pc = pc.restarted(true);
        } else {
            // `Pc::with` runs before a signed `update_plan` exists; establish an enforcing plan under its floor
            // as if the PC had joined with that policy already held (`protection-floor.md`, section 4).
            let enforce_doc = {
                let mut tmp = Pc::with(Machine::outside(), &[1, 2]);
                let ServerFrame::PolicySet(set) = tmp.policy(EnforcementMode::Enforce, Vec::new()) else {
                    panic!("policy")
                };
                crate::store::validate_policy_set(
                    &set,
                    tmp.machine.agent.store().identity().device_id(),
                    &tmp.machine.driver.policy_schemas,
                    ownrmm_proto::limits::POLICY_BYTES,
                )
                .expect("valid")
            };
            let (record, _) = crate::trust::TrustRecord::joining_with_policy(
                super::signed_jobs::anchor(1),
                None,
                None,
                0,
                Some(&enforce_doc.compiled),
            );
            record.write(pc.machine.driver.storage(), pc.machine.driver.rng(), 0).expect("a record");
            pc = pc.restarted(true);
            let policy = pc.policy(EnforcementMode::Enforce, Vec::new());
            pc.session(vec![policy]);
        }
        let script = unsigned(make_offer(job(3), pc.machine.wall(), pc.machine.wall() + SERVER_HOUR));
        let frame = pc.asks(1, &[who(1, 1)]);
        pc.session(vec![script, frame]);
        assert_eq!(pc.machine.spawned(), 0, "nobody signed the script");
        assert_eq!((pc.told(1), pc.installs()), (finished(&["began"]), vec![who(1, 1)]), "lists: {lists}");
    }
}

/// A policy with a window on these days, from midnight to midnight, and an approval of the first update.
fn with_window(pc: &mut Pc, mode: EnforcementMode, days: &[Weekday]) -> ServerFrame {
    let window = MaintenanceWindow::new(days.iter().copied(), 0, 1_440).expect("a window");
    let document = WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(mode)),
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
        ..WindowsUpdatePolicyDocument::default()
    };
    let approve = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(1));
    pc.policy_of(document, vec![tenant_decides(1, approve, 7)])
}

#[test]
fn wu_150_a_policy_from_the_server_works_through_the_whole_agent_and_from_its_cache() {
    // `Machine` lives on a Thursday.
    let all = [Weekday::Thursday, Weekday::Friday];
    for (mode, days, expected) in [
        (EnforcementMode::Enforce, &all[..], vec![who(1, 1)]),
        (EnforcementMode::Enforce, &all[1..], vec![]),
        (EnforcementMode::Observe, &all[..], vec![]),
    ] {
        let mut pc = Pc::new(&[1, 2]);
        let policy = with_window(&mut pc, mode, days);
        pc.session(vec![policy]);
        assert_eq!(pc.installs(), expected, "{mode:?} {days:?}");
        // The next process has the policy from the disk, and nothing for the first time that it is connected.
        let mut pc = pc.restarted(true);
        pc.session(Vec::new());
        assert_eq!(pc.installs(), expected, "{mode:?} {days:?}");
        let report = pc.machine.agent.patch_engine().report().expect("a report");
        assert_eq!(report.policy_sha256, pc.machine.agent.store().policy().map(|policy| policy.sha256));
        assert_eq!(report.next_window.is_some(), mode == EnforcementMode::Enforce);
    }
}

/// The whole agent, second by second, with somebody at the desk who answers nothing. Gives how long it took until the PC was
/// told to restart, or nothing within `at_most` seconds.
fn until_restart(pc: &mut Pc, desk: &super::notice::SimDesk, room: &super::restart::Room, at_most: u64) -> Option<u64> {
    let before = pc.machine.driver.restarts.len();
    for second in 1..=at_most {
        pc.machine.driver.clock.advance_both_ms(1_000);
        let starting: Vec<usize> = {
            let mut desk = desk.pc();
            desk.now_ms = pc.machine.driver.awake_ms();
            let is_new = |(index, process): (usize, &mut super::notice::Process)| {
                (!process.was_ended && !std::mem::replace(&mut process.is_seen, true)).then_some(index)
            };
            desk.processes.iter_mut().enumerate().filter_map(is_new).collect()
        };
        starting.into_iter().for_each(|index| desk.say(index, crate::notice::Said::Shown));
        room.look();
        pc.machine.agent.tick_patch(&mut pc.machine.driver);
        pc.machine.agent.tick_restart(&mut pc.machine.driver, false);
        if pc.machine.driver.restarts.len() > before {
            return Some(second);
        }
    }
    None
}

#[test]
fn wu_73_the_whole_agent_installs_by_policy_asks_and_restarts() {
    let desk = super::notice::SimDesk::with(&[1]);
    let room = super::restart::Room::with(desk.clone());
    let mut pc = Pc::new(&[1, 2]);
    pc.machine.driver.notices = Some(Box::new(room.clone()));
    pc.windows.0.lock().expect("machine").outcome = operation(2, true, vec![item(2, 0, true)]);
    let approve = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(1));
    let document = super::restart::document(ownrmm_proto::policy::RestartPolicy::Notify);
    let policy = pc.policy_of(document, vec![tenant_decides(1, approve, 7)]);
    pc.session(vec![policy]);
    assert_eq!(pc.installs(), [who(1, 1)]);
    // Half an hour after the start of the agent comes the notice, and half an hour later the restart.
    let took = until_restart(&mut pc, &desk, &room, 2 * 3_600).expect("a restart");
    assert!((3_300..3_800).contains(&took), "{took}");
    assert!(pc.machine.agent.restart().holds_machine(), "nothing begins any more");
    let now = pc.machine.wall();
    pc.session(vec![unsigned(make_offer(job(8), now, now + SERVER_HOUR))]);
    assert_eq!(pc.machine.spawned(), 0, "a script would be cut off");
    let frame = pc.asks(1, &[who(2, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.installs(), [who(1, 1)], "and so would what an operator asks for");
    desk.pc().people.clear();
    pc.machine.driver.notices = None;
    assert!(pc.machine.agent.is_at_work(&mut pc.machine.driver), "and so does the agent's own update (UP-13)");
}

/// An agent whose first update waits for a restart, with one person at the desk, a moment before the first notice.
fn waiting_for_a_restart() -> (Pc, super::notice::SimDesk, super::restart::Room) {
    let desk = super::notice::SimDesk::with(&[1]);
    let room = super::restart::Room::with(desk.clone());
    let mut pc = Pc::new(&[1, 2]);
    pc.machine.driver.notices = Some(Box::new(room.clone()));
    pc.windows.0.lock().expect("machine").outcome = operation(2, true, vec![item(2, 0, true)]);
    let approve = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(1));
    let document = super::restart::document(ownrmm_proto::policy::RestartPolicy::Notify);
    let policy = pc.policy_of(document, vec![tenant_decides(1, approve, 7)]);
    pc.session(vec![policy]);
    assert_eq!(until_restart(&mut pc, &desk, &room, 20 * 60), None);
    (pc, desk, room)
}

#[test]
fn wu_155_the_whole_agent_reads_the_battery() {
    let (mut pc, desk, room) = waiting_for_a_restart();
    pc.machine.driver.on_battery = true;
    assert_eq!(until_restart(&mut pc, &desk, &room, 3 * 3_600), None);
    assert!(desk.pc().processes.is_empty());
    pc.machine.driver.on_battery = false;
    assert!(until_restart(&mut pc, &desk, &room, 3_600).is_some());
}

#[test]
fn wu_79_the_whole_agent_does_not_cut_off_what_an_operator_installs() {
    let (mut pc, desk, room) = waiting_for_a_restart();
    // The second update never comes to an end.
    pc.windows.0.lock().expect("machine").work_hangs = true;
    let frame = pc.asks(1, &[who(2, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.agent.patch_engine().runs().map(|(_, by_request)| by_request), Some(true));
    assert_eq!(until_restart(&mut pc, &desk, &room, 3 * 3_600), None);
}

#[test]
fn wu_79_the_whole_agent_restarts_under_no_script() {
    let (mut pc, desk, room) = waiting_for_a_restart();
    pc.machine.driver.processes.clear_plans();
    pc.machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(3 * 3_600_000),
        exit: ProcessExit::Exited(0),
    });
    let now = pc.machine.wall();
    let mut offer = make_offer(job(9), now, now + 4 * SERVER_HOUR);
    offer.timeout_s = 4 * 3_600;
    pc.session(vec![unsigned(offer)]);
    assert_eq!(pc.machine.state(9), Some(AgentJobState::Running));
    assert_eq!(until_restart(&mut pc, &desk, &room, 2 * 3_600), None);
    assert!(pc.machine.agent.what_runs().is_at_work);
}

#[test]
fn wu_116_a_device_that_is_revoked_loses_its_notice() {
    let (mut pc, desk, room) = waiting_for_a_restart();
    assert_eq!(until_restart(&mut pc, &desk, &room, 12 * 60), None);
    assert!(desk.pc().processes.iter().any(|process| !process.was_ended));
    pc.machine.agent.handle_revoked(&mut pc.machine.driver);
    assert_eq!(until_restart(&mut pc, &desk, &room, 3 * 3_600), None);
    assert!(desk.pc().processes.iter().all(|process| process.was_ended));
}

#[test]
fn wu_116_the_whole_agent_takes_the_notice_away_with_the_identity() {
    let (mut pc, desk, room) = waiting_for_a_restart();
    assert_eq!(until_restart(&mut pc, &desk, &room, 12 * 60), None);
    assert!(desk.pc().processes.iter().any(|process| !process.was_ended), "it is on the screen");
    pc.machine.agent.local_reset_identity(&mut pc.machine.driver).expect("a reset");
    room.look();
    assert!(desk.pc().processes.iter().all(|process| process.was_ended));
}

#[test]
fn wu_73_both_loops_of_the_agent_go_on_with_a_restart() {
    // With a connection, and without one. Nobody is signed in, and the window is open.
    for is_connected in [true, false] {
        let (mut pc, desk, room) = waiting_for_a_restart();
        desk.pc().people.clear();
        room.lives_by(&pc.machine.driver.clock);
        pc.machine.driver.clock.advance_both_ms(12 * 60_000);
        if is_connected {
            pc.session(Vec::new());
        } else {
            pc.machine.agent.wait_offline(&mut pc.machine.driver, 90_000);
        }
        assert_eq!(pc.machine.driver.restarts, [false], "connected: {is_connected}");
        let events = pc.machine.driver.log.events();
        let last = |is: fn(&LogEvent) -> bool| events.iter().rposition(is).expect("an event");
        let (asked, ended) = (
            last(|event| matches!(event, LogEvent::Restart { .. })),
            last(|event| matches!(event, LogEvent::ChannelEnded { .. })),
        );
        assert_eq!(asked < ended, is_connected, "while the connection was there");
    }
}

/// The offer of a restart (`PR-300`).
fn restart(pc: &Pc, byte: u8) -> ServerFrame {
    let now = pc.machine.wall();
    let offer = RestartOffer {
        job_id: job(byte),
        created_ms: now,
        expires_ms: now + 4 * SERVER_HOUR,
        away_sessions: AwaySessions::Wait,
    };
    ServerFrame::JobOffer(JobOffer::Restart(Box::new(offer)))
}

/// An agent whose policy lets it restart nothing by itself, with one person at the desk.
fn with_somebody_at_the_desk() -> (Pc, super::notice::SimDesk, super::restart::Room) {
    with_somebody_and(&[])
}

fn with_somebody_and(offered: &[u32]) -> (Pc, super::notice::SimDesk, super::restart::Room) {
    let desk = super::notice::SimDesk::with(&[1]);
    let room = super::restart::Room::with(desk.clone());
    let mut pc = Pc::new(offered);
    pc.machine.driver.notices = Some(Box::new(room.clone()));
    let document = super::restart::document(ownrmm_proto::policy::RestartPolicy::Suppress);
    let policy = pc.policy_of(document, Vec::new());
    pc.session(vec![policy]);
    (pc, desk, room)
}

#[test]
fn pr_300_to_pr_302_the_whole_agent_takes_a_request_asks_restarts_and_says_so_after_the_boot() {
    let (mut pc, desk, room) = with_somebody_at_the_desk();
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Running));
    assert!(pc.result(1).is_none(), "nothing has come of it yet");
    let took = until_restart(&mut pc, &desk, &room, 3_600).expect("a restart");
    // During the connection nobody at the desk was simulated, so the first notice was lost. After the wait of 15 minutes
    // the next one has the whole half hour of the policy.
    assert!((1_800..2_800).contains(&took), "{took}");
    // The PC boots.
    pc.windows.0.lock().expect("machine").environment.boot = crate::patch::RawBoot::Absent;
    let mut pc = pc.restarted(true);
    pc.session(Vec::new());
    let result = pc.result(1).expect("a result");
    assert_eq!((result.state, result.restart), (AgentJobState::Finished, Some(RestartEnd::Restarted)));
    assert_eq!(pc.machine.driver.restarts.len(), 1);
    assert_eq!(pc.machine.agent.patch_engine().restart_notes().request, None, "and the note of it is gone");
    // The same offer again starts nothing (`TM-15`).
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(until_restart(&mut pc, &desk, &room, 2 * 3_600), None);
}

#[test]
fn wu_177_the_note_of_a_request_stays_until_its_end_is_on_the_disk() {
    let (mut pc, desk, room) = with_somebody_at_the_desk();
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    until_restart(&mut pc, &desk, &room, 3_600).expect("a restart");
    pc.windows.0.lock().expect("machine").environment.boot = crate::patch::RawBoot::Absent;
    let mut pc = pc.restarted(true);
    // The disk is full while the next agent finds out, and that agent ends too.
    let full = crate::sim::WriteFault::CreateTemp(crate::os::StorageError::NoSpace);
    pc.machine.driver.storage.inject_fault(crate::sim::FaultRule::persistent(crate::journal::JOURNAL_PATH, full));
    until_restart(&mut pc, &desk, &room, 5 * 60);
    assert!(
        pc.machine.agent.patch_engine().restart_notes().request.is_some(),
        "nothing else says what the boot was for"
    );
    pc.machine.driver.storage.clear_faults();
    let mut pc = pc.restarted(true);
    pc.session(Vec::new());
    assert_eq!(pc.result(1).expect("a result").restart, Some(RestartEnd::Restarted));
    assert_eq!(pc.machine.agent.patch_engine().restart_notes().request, None);
}

#[test]
fn wu_177_a_cancel_reaches_the_whole_agent() {
    let (mut pc, desk, room) = with_somebody_at_the_desk();
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(until_restart(&mut pc, &desk, &room, 10 * 60), None);
    pc.session(vec![ServerFrame::JobCancel(ownrmm_proto::job::JobRef { job_id: job(1) })]);
    let result = pc.result(1).expect("a result");
    let cancelled = RestartEnd::not_restarted(RestartReason::Cancelled);
    assert_eq!((result.state, result.restart), (AgentJobState::Cancelled, Some(cancelled)));
    assert_eq!(until_restart(&mut pc, &desk, &room, 3 * 3_600), None);
}

#[test]
fn wu_177_a_revoked_device_ends_its_request_in_the_whole_agent() {
    let (mut pc, desk, room) = with_somebody_at_the_desk();
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(until_restart(&mut pc, &desk, &room, 16 * 60), None);
    assert!(desk.pc().processes.iter().any(|process| !process.was_ended), "it is on the screen");
    pc.machine.agent.handle_revoked(&mut pc.machine.driver);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Cancelled));
    assert!(pc.machine.agent.job_handler().restart_request().is_none(), "nothing goes on with it");
    assert_eq!(until_restart(&mut pc, &desk, &room, 3 * 3_600), None);
    assert!(desk.pc().processes.iter().all(|process| process.was_ended));
}

#[test]
fn wu_29_the_whole_agent_restarts_on_request_when_what_an_operator_installs_hangs() {
    let (mut pc, desk, room) = with_somebody_and(&[1]);
    pc.windows.0.lock().expect("machine").work_hangs = true;
    let frame = pc.asks(2, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.installs().len(), 1);
    // 3 hours of its limit, and 15 minutes after the request to stop.
    assert_eq!(until_restart(&mut pc, &desk, &room, 4 * 3_600), None);
    let engine = pc.machine.agent.patch_engine();
    let by_an_operator = Some((ownrmm_proto::patch::OperationKind::Install, true));
    assert_eq!((engine.is_stuck(), engine.runs()), (true, by_an_operator));
    pc.session(Vec::new());
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Running));
    until_restart(&mut pc, &desk, &room, 3_600).expect("a restart");
}

#[test]
fn wu_144_an_install_waits_for_a_restart_that_an_operator_asked_for() {
    let (mut pc, _desk, _room) = with_somebody_at_the_desk();
    let (first, second) = (restart(&pc, 1), pc.asks(2, &[who(2, 1)]));
    pc.session(vec![first, second]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Running));
    assert_eq!(pc.machine.state(2), Some(AgentJobState::Accepted), "one at a time");
}

#[test]
fn wu_79_the_whole_agent_lets_a_script_end_before_a_requested_restart() {
    let (mut pc, desk, room) = with_somebody_at_the_desk();
    pc.machine.driver.processes.clear_plans();
    pc.machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(3 * 3_600_000),
        exit: ProcessExit::Exited(0),
    });
    let now = pc.machine.wall();
    let mut offer = make_offer(job(9), now, now + 4 * SERVER_HOUR);
    offer.timeout_s = 4 * 3_600;
    pc.session(vec![unsigned(offer)]);
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Running), "it is taken up, and waits");
    assert_eq!(until_restart(&mut pc, &desk, &room, 2 * 3_600), None);
    assert!(desk.pc().processes.is_empty(), "nobody is asked for nothing");
}

#[test]
fn pr_300_an_agent_without_the_feature_restarts_nothing() {
    let (pc, desk, room) = with_somebody_at_the_desk();
    let mut pc = pc.restarted(false);
    let frame = restart(&pc, 1);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.state(1), None, "it is not in the journal");
    assert_eq!(until_restart(&mut pc, &desk, &room, 3 * 3_600), None);
}

#[test]
fn wu_18_the_agent_scans_as_often_as_its_policy_says() {
    let mut pc = Pc::new(&[]);
    let document = WindowsUpdatePolicyDocument {
        scan_interval_hours: Some(ScalarOverride::unlocked(4)),
        ..WindowsUpdatePolicyDocument::default()
    };
    let policy = pc.policy_of(document, Vec::new());
    pc.session(vec![policy]);
    let before = pc.windows.0.lock().expect("machine").started.len();
    for _ in 0..24 * 60 {
        pc.machine.driver.clock.advance_both_ms(60_000);
        pc.machine.agent.tick_patch(&mut pc.machine.driver);
    }
    let scans = pc.windows.0.lock().expect("machine").started.len() - before;
    assert!((5..=6).contains(&scans), "{scans}");
}

#[test]
fn wu_57_an_agent_that_starts_without_a_connection_installs_nothing_from_its_cache() {
    let mut pc = Pc::new(&[1]);
    pc.windows.0.lock().expect("machine").machine.busy = Some(true);
    let policy = with_window(&mut pc, EnforcementMode::Enforce, &[Weekday::Thursday]);
    pc.session(vec![policy]);
    pc.windows.0.lock().expect("machine").machine.busy = Some(false);
    let mut pc = pc.restarted(true);
    let ticks = |pc: &mut Pc| {
        for _ in 0..200 {
            pc.machine.driver.clock.advance_both_ms(10_000);
            pc.machine.agent.tick_patch(&mut pc.machine.driver);
        }
    };
    ticks(&mut pc);
    assert_eq!(pc.installs(), []);
    assert!(pc.machine.agent.store().policy().is_some_and(|policy| policy.windows_update().is_some()));
    // Once it was connected it goes on alone.
    pc.windows.0.lock().expect("machine").machine.busy = Some(true);
    pc.session(Vec::new());
    pc.windows.0.lock().expect("machine").machine.busy = Some(false);
    ticks(&mut pc);
    assert_eq!(pc.installs(), [who(1, 1)]);
}

#[test]
fn pf_27_a_server_that_lies_about_the_day_opens_no_window_in_the_mode() {
    // Helper: accept a policy with the given window, then optionally join signed-script mode over that held policy
    // so `PF-27` dual-clock checking is exercised under a valid floor (`protection-floor.md`, section 4).
    for (in_mode, expected) in [(false, vec![who(1, 1)]), (true, vec![])] {
        let mut pc = Pc::with(Machine::outside(), &[1]);
        let policy = with_window(&mut pc, EnforcementMode::Enforce, &[Weekday::Friday]);
        pc.session(vec![policy]);
        if in_mode {
            let line = super::signed_jobs::anchor(1).to_string();
            pc.machine.driver.set_trust_text(&crate::trust::TrustText::Line(line)).expect("a configuration");
            let held = pc.machine.agent.store().policy().map(|p| &p.compiled);
            let (record, _) =
                crate::trust::TrustRecord::joining_with_policy(super::signed_jobs::anchor(1), None, None, 0, held);
            record.write(pc.machine.driver.storage(), pc.machine.driver.rng(), 0).expect("a record");
            pc = pc.restarted(true);
        }
        pc.machine.lie_ms = 24 * 3_600_000;
        pc.session(Vec::new());
        assert_eq!(pc.installs(), expected);
    }
    // In the mode an honest server opens it.
    let mut pc = Pc::with(Machine::outside(), &[1]);
    let policy = with_window(&mut pc, EnforcementMode::Enforce, &[Weekday::Thursday]);
    pc.session(vec![policy]);
    let line = super::signed_jobs::anchor(1).to_string();
    pc.machine.driver.set_trust_text(&crate::trust::TrustText::Line(line)).expect("a configuration");
    let held = pc.machine.agent.store().policy().map(|p| &p.compiled);
    let (record, _) =
        crate::trust::TrustRecord::joining_with_policy(super::signed_jobs::anchor(1), None, None, 0, held);
    record.write(pc.machine.driver.storage(), pc.machine.driver.rng(), 0).expect("a record");
    pc = pc.restarted(true);
    pc.session(Vec::new());
    assert_eq!(pc.installs(), [who(1, 1)]);
}

#[test]
fn wu_151_an_operators_request_does_not_wait_for_the_mains() {
    let mut pc = Pc::new(&[1]);
    pc.windows.0.lock().expect("machine").machine.on_battery = true;
    let policy = with_window(&mut pc, EnforcementMode::Enforce, &[Weekday::Thursday]);
    pc.session(vec![policy]);
    assert_eq!(pc.installs(), []);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!((pc.told(1), pc.installs()), (finished(&["began"]), vec![who(1, 1)]));
}

#[test]
fn wu_140_joining_the_mode_ends_waiting_scripts_and_not_a_waiting_request() {
    let mut pc = Pc::new(&[1]);
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let script = unsigned(make_offer(job(3), pc.machine.wall(), pc.machine.wall() + SERVER_HOUR));
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![script, frame]);
    pc.machine.ask(LocalTrustAction::Join(super::signed_jobs::anchor(1)));
    assert_eq!(pc.machine.state(3), Some(AgentJobState::FailedToStart));
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Accepted));
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = true;
    pc.session(Vec::new());
    assert_eq!(pc.told(1), finished(&["began"]));
}

#[test]
fn pr_112_a_device_that_leaves_drops_the_request() {
    let mut pc = Pc::new(&[1, 2]);
    pc.windows.0.lock().expect("machine").machine.busy = Some(true);
    let frame = pc.asks(1, &[who(1, 1)]);
    let gone = IdleAction::Recv(ScriptedRecv::Closed { code: Some(4403), reason: String::new() });
    pc.session_then(vec![frame], vec![gone]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Cancelled));
    pc.windows.0.lock().expect("machine").machine.busy = Some(false);
    pc.session(Vec::new());
    pc.machine.driver.clock.advance_both_ms(HOUR);
    pc.session(Vec::new());
    assert_eq!(pc.installs(), []);
}

#[test]
fn wu_16_a_revoked_agent_gives_windows_its_updating_back_before_it_waits_for_its_next_try() {
    let mut pc = Pc::new(&[]);
    pc.windows.0.lock().expect("machine").hold = Some(crate::sim::SimulatedHoldStore {
        group_policy: Some(BTreeMap::new()),
        ..crate::sim::SimulatedHoldStore::default()
    });
    let policy = pc.policy_of(super::patch_plan::enforcing_document(), Vec::new());
    pc.session(vec![policy]);
    let is_held = |pc: &Pc| {
        let machine = pc.windows.0.lock().expect("machine");
        machine.hold.as_ref().is_some_and(crate::sim::SimulatedHoldStore::holds_windows)
    };
    assert!(is_held(&pc));
    // The wait after this close is an hour, in parts. The agent ends after two of them: a moment for the look, and one until
    // the policy of another family is due.
    let gone = IdleAction::Recv(ScriptedRecv::Closed { code: Some(4403), reason: String::new() });
    pc.machine.driver.total_waited_ms = 0;
    pc.machine.driver.stops_after_waits = Some(2);
    pc.session_then(Vec::new(), vec![gone]);
    let waited_ms = pc.machine.driver.total_waited_ms;
    assert!(waited_ms < 15 * 60_000, "{waited_ms} ms: nobody woke for the look");
    assert!(!is_held(&pc));
    let machine = pc.windows.0.lock().expect("machine");
    let store = machine.hold.as_ref().expect("a store");
    assert!(store.values.is_empty() && store.net.is_none());
}

#[test]
fn pr_154_any_error_but_not_allowed_lets_it_ask_again() {
    let mut pc = Pc::new(&[1]);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.machine.core.lock().expect("the server").error_next_start_request = Some(ErrorFrame::NOT_ALLOWED.to_owned());
    pc.session(vec![frame]);
    assert_eq!((pc.told(1), pc.installs()), ((AgentJobState::Cancelled, Vec::new()), Vec::new()));
}

#[test]
fn wu_94_a_hold_from_the_policy_level_of_one_device_counts_as_well() {
    let mut pc = Pc::new(&[1]);
    let mut own = tenant_decides(1, UpdateDecision::Hold, 9);
    own.source.level = PolicyLevel::Device;
    own.source.target = Some(Id::from_bytes(DEVICE).as_str().to_owned());
    let hold = pc.policy(EnforcementMode::Enforce, vec![own]);
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![hold, frame]);
    assert_eq!((pc.told(1), pc.installs()), (finished(&["held"]), Vec::new()));
}

// ---------------------------------------------------------------------------------------------------------
// What the disk, the agent's own update and other jobs do to it
// ---------------------------------------------------------------------------------------------------------

#[test]
fn up_19_a_candidate_takes_and_begins_no_request_until_its_update_is_over() {
    for (phase, begins) in [(Phase::Probation, false), (Phase::Committed, false), (Phase::NoUpdate, true)] {
        let mut pc = Pc::new(&[1, 2]);
        // The version before it has accepted one, and was replaced before that began.
        pc.machine.core.lock().expect("the server").error_next_start_request = Some("not_ready".to_owned());
        let frame = pc.asks(1, &[who(1, 1)]);
        pc.machine.session(vec![frame]);
        assert_eq!(pc.machine.state(1), Some(AgentJobState::Accepted));
        *pc.machine.driver.update_phase.lock().expect("a phase") = phase;
        let mut pc = pc.restarted(true);
        let frame = pc.asks(2, &[who(2, 1)]);
        pc.session(vec![frame]);
        assert_eq!(!pc.installs().is_empty(), begins, "{phase:?}");
        assert_eq!(pc.machine.state(1) != Some(AgentJobState::Accepted), begins, "{phase:?}: it still waits");
        // At `committed` it is taken, because a refusal would hold up the scripts behind it. It waits like the first one.
        let expected = match phase {
            Phase::Probation => refusal(2, AckReason::Busy),
            _ => JobAck::Accepted { job_id: job(2) },
        };
        assert_eq!(pc.machine.acks(2), [expected], "{phase:?}");
        assert_eq!(pc.machine.agent.job_handler().active_attempt_count(), 0, "{phase:?}: it holds nothing up");
    }
}

#[test]
fn pr_74_a_result_that_waits_answers_the_same_offer_also_when_the_journal_is_gone() {
    let mut pc = Pc::new(&[1]);
    pc.machine.core.lock().expect("the server").auto_ack_results = false;
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame.clone()]);
    assert_eq!(pc.installs(), [who(1, 1)]);
    pc.machine.driver.storage.remove_file(JOURNAL_PATH).expect("the journal is lost");
    let mut pc = pc.restarted(true);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.acks(1), [JobAck::Duplicate { job_id: job(1), state: AgentJobState::Finished }]);
    assert_eq!(pc.installs().len(), 1, "TM-15");
}

#[test]
fn pr_141_nothing_begins_unless_the_journal_says_so_first() {
    let mut pc = Pc::new(&[1]);
    let frame = pc.asks(1, &[who(1, 1)]);
    let storage = pc.machine.driver.storage.clone();
    // It is accepted, and from then on the journal cannot be written.
    pc.machine.driver.storage.on_commit_once(JOURNAL_PATH, move || {
        storage.inject_fault(FaultRule::persistent(JOURNAL_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    });
    pc.session(vec![frame]);
    assert_eq!((pc.installs(), pc.statuses(), pc.result(1)), (Vec::new(), 0, None));
    pc.machine.driver.storage.clear_faults();
    pc.session(Vec::new());
    assert_eq!((pc.told(1), pc.installs()), (finished(&["began"]), vec![who(1, 1)]));
}

#[test]
fn pr_153_a_grant_that_is_too_old_once_the_journal_is_written_starts_nothing() {
    let mut pc = Pc::new(&[1]);
    let frame = pc.asks(1, &[who(1, 1)]);
    let clock = std::sync::Arc::clone(&pc.machine.driver.clock);
    // The disk takes five hours for the entry that says `running`.
    pc.machine.driver.storage.on_commit_once(JOURNAL_PATH, || {});
    pc.machine.driver.storage.on_commit_once(JOURNAL_PATH, move || clock.advance_both_ms(5 * HOUR));
    pc.session(vec![frame]);
    assert_eq!(pc.result(1).map(|result| result.state), Some(AgentJobState::Expired));
    assert_eq!((pc.installs(), pc.statuses()), (Vec::new(), 0));
}

#[test]
fn pr_232_an_end_that_cannot_be_written_is_told_with_its_answers_and_never_as_if_nothing_had_begun() {
    let mut pc = Pc::new(&[1]);
    pc.windows.0.lock().expect("machine").work_hangs = true;
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame]);
    assert_eq!(pc.machine.state(1), Some(AgentJobState::Running));
    for path in [JOURNAL_PATH, RESULTS_SPOOL_PATH] {
        let full = WriteFault::CreateTemp(StorageError::NoSpace);
        pc.machine.driver.storage.inject_fault(FaultRule::persistent(path, full));
    }
    pc.windows.end_work();
    pc.session(Vec::new());
    // Its time passes as well.
    pc.machine.driver.clock.advance_both_ms(5 * HOUR);
    pc.session(Vec::new());
    assert_eq!(pc.told(1), finished(&["began"]), "the server hears it all the same");
    pc.machine.driver.storage.clear_faults();
    pc.session(Vec::new());
    assert_eq!((pc.told(1), pc.installs().len()), (finished(&["began"]), 1));
}

#[test]
fn wu_144_a_running_request_holds_one_of_two_places_and_the_agents_own_update() {
    let mut pc = Pc::new(&[1]);
    pc.windows.0.lock().expect("machine").machine.busy = Some(true);
    let request = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![request]);
    let jobs = pc.machine.agent.job_handler();
    assert_eq!((jobs.running_count(), jobs.is_busy_for_update(), jobs.holds_machine()), (1, true, false));
    // Two scripts that go on for an hour: one finds a place beside it, and the other waits.
    pc.machine.driver.processes.clear_plans();
    for _ in 0..2 {
        pc.machine.driver.processes.push_plan(crate::sim::SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(HOUR),
            exit: crate::os::ProcessExit::Exited(0),
        });
    }
    let now = pc.machine.wall();
    let script = |byte: u8| {
        let offer = make_offer(job(byte), now, now + 9 * SERVER_HOUR);
        unsigned(ownrmm_proto::job::FullOffer { timeout_s: 3_600, ..offer })
    };
    pc.session(vec![script(2), script(3)]);
    assert_eq!(pc.machine.spawned(), 1, "PR-76");

    // One that has asked and has no answer yet is no script that waits for the machine (`WU-39`), and holds an update up.
    let mut pc = Pc::new(&[1]);
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let request = pc.asks(1, &[who(1, 1)]);
    pc.machine.session(vec![request]);
    let jobs = pc.machine.agent.job_handler();
    assert_eq!((jobs.active_attempt_count(), jobs.is_busy_for_update(), jobs.holds_machine()), (1, true, false));
}

#[test]
fn pr_232_the_longest_result_arrives_whole_and_has_its_room_before_the_request_is_accepted() {
    let mut pc = Pc::new(&[]);
    let names: Vec<_> = (1..=64).map(|n| who(n, 1)).collect();
    let frame = pc.asks(1, &names);
    pc.session(vec![frame]);
    assert_eq!(pc.told(1), finished(&["not_offered"; 64]));
    let reserved = pc.machine.agent.store().journal().active_reserved_bytes();
    assert_eq!(reserved, 0);
    // One that is accepted and waits keeps the room for its answers.
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let frame = pc.asks(2, &names);
    pc.machine.session(vec![frame]);
    let reserved = pc.machine.agent.store().journal().active_reserved_bytes();
    assert!(reserved >= 16 * 1024, "{reserved}");
}

#[test]
fn pr_85_the_output_of_a_script_is_kept_until_the_spool_has_room_for_its_end() {
    let mut pc = Pc::new(&[]);
    pc.machine.driver.processes.clear_plans();
    pc.machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"done".to_vec() }],
        exit_after_ms: Some(1),
        exit: ProcessExit::Exited(0),
    });
    // The journal and the spool are full from the moment in which it runs, and no answer of the server arrives.
    let storage = pc.machine.driver.storage.clone();
    pc.machine.driver.processes.on_spawn_once(move |_| {
        for path in [JOURNAL_PATH, RESULTS_SPOOL_PATH] {
            storage.inject_fault(FaultRule::persistent(path, WriteFault::CreateTemp(StorageError::NoSpace)));
        }
    });
    pc.machine.core.lock().expect("the server").auto_ack_results = false;
    let now = pc.machine.wall();
    pc.session(vec![unsigned(make_offer(job(1), now, now + 4 * SERVER_HOUR))]);
    let seen = |pc: &Pc| {
        let core = pc.machine.core.lock().expect("the server");
        let job = core.jobs.get(&job(1)).expect("a job");
        (job.results.iter().map(|result| result.state).collect::<Vec<_>>(), job.output_bytes.clone())
    };
    assert_eq!(seen(&pc).0, [AgentJobState::Finished]);
    // There is room again. The spool has the end now, and what the script wrote.
    pc.machine.driver.storage.clear_faults();
    pc.session(Vec::new());
    let store = pc.machine.agent.store();
    let output = store.read_spooled_output(pc.machine.driver.storage(), &job(1)).expect("its output");
    assert_eq!(output.iter().flat_map(|chunk| chunk.data.clone()).collect::<Vec<_>>(), b"done");
    // And then the server answers.
    pc.machine.core.lock().expect("the server").auto_ack_results = true;
    pc.session(Vec::new());
    // Without an answer it was told on each connection, and once more when it came into the spool.
    assert_eq!(seen(&pc), (vec![AgentJobState::Finished; 4], b"done".to_vec()));
    assert_eq!((pc.machine.agent.store().journal().active_count(), pc.machine.agent.store().spool_len()), (0, 0));
}

#[test]
fn pr_148_a_server_that_has_forgotten_an_end_hears_it_again_while_the_journal_cannot_be_written() {
    let mut pc = Pc::new(&[1]);
    pc.windows.0.lock().expect("machine").work_hangs = true;
    let frame = pc.asks(1, &[who(1, 1)]);
    pc.session(vec![frame.clone()]);
    pc.machine
        .driver
        .storage
        .inject_fault(FaultRule::persistent(JOURNAL_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    pc.windows.end_work();
    pc.session(Vec::new());
    assert_eq!(pc.told(1), finished(&["began"]));
    // It was restored from a backup, and asks. Or it lies, and offers the job as if it were new.
    let reminder = Reminder { job_id: job(1), expires_ms: pc.machine.wall() + SERVER_HOUR, received: 0 };
    for frame in [ServerFrame::JobOffer(JobOffer::Reminder(reminder)), frame] {
        pc.session(vec![frame]);
        let duplicate = JobAck::Duplicate { job_id: job(1), state: AgentJobState::Finished };
        assert_eq!(pc.machine.acks(1), [duplicate]);
        assert_eq!(pc.machine.core.lock().expect("the server").jobs[&job(1)].results.len(), 1);
    }
    assert_eq!(pc.installs().len(), 1, "TM-15");
}

/// How a job comes to its end while a file cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// It waited until its time was over.
    Expires,
    /// It waited, and an operator took it back.
    IsCancelled,
    /// It waited, and what it needs has gone from the disk.
    CannotStart,
    /// It had begun, and comes to an end by itself.
    Finishes,
}

#[test]
fn pr_81_a_job_whose_end_cannot_be_written_is_told_once_and_ends_when_the_disk_has_room() {
    let (journal, spool): (&[&str], &[&str]) = (&[JOURNAL_PATH], &[RESULTS_SPOOL_PATH]);
    for full in [journal, spool, &[JOURNAL_PATH, RESULTS_SPOOL_PATH]] {
        for end in [End::Expires, End::IsCancelled, End::CannotStart, End::Finishes] {
            for is_install in [true, false] {
                let case = format!("{full:?} {end:?} install {is_install}");
                ends_on_a_full_disk(full, end, is_install, &case);
            }
        }
    }
}

fn ends_on_a_full_disk(full: &[&str], end: End, is_install: bool, case: &str) {
    let mut pc = Pc::new(&[1]);
    pc.windows.0.lock().expect("machine").work_hangs = true;
    pc.machine.driver.processes.clear_plans();
    pc.machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"done".to_vec() }],
        exit_after_ms: Some(HOUR / 2),
        exit: ProcessExit::Exited(0),
    });
    let has_begun = end == End::Finishes;
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = has_begun;
    let now = pc.machine.wall();
    let offer = make_offer(job(1), now, now + 4 * SERVER_HOUR);
    let script = unsigned(ownrmm_proto::job::FullOffer { timeout_s: 3_600, ..offer });
    let frame = if is_install { pc.asks(1, &[who(1, 1)]) } else { script };
    pc.session(vec![frame]);
    let before = if has_begun { AgentJobState::Running } else { AgentJobState::Accepted };
    assert_eq!(pc.machine.state(1), Some(before), "{case}");
    for path in full {
        let no_room = WriteFault::CreateTemp(StorageError::NoSpace);
        pc.machine.driver.storage.inject_fault(FaultRule::persistent(*path, no_room));
    }
    let mut frames = Vec::new();
    match end {
        End::Expires => pc.machine.driver.clock.advance_both_ms(5 * HOUR),
        End::IsCancelled => frames.push(ServerFrame::JobCancel(JobRef { job_id: job(1) })),
        End::CannotStart => {
            pc.machine.driver.storage.remove_dir(&job_dir_path(&job(1))).expect("removed");
            pc.machine.driver.clock.advance_both_ms(60_000);
        }
        End::Finishes => {
            pc.windows.end_work();
            pc.machine.driver.clock.advance_both_ms(HOUR / 2);
        }
    }
    let told = |pc: &Pc| {
        let core = pc.machine.core.lock().expect("the server");
        core.jobs.get(&job(1)).expect("a job").results.iter().map(|result| result.state).collect::<Vec<_>>()
    };
    // The server takes every result, up to 50. Two connections of 90 seconds, and its time passes between them.
    pc.machine.core.lock().expect("the server").result_acks_left = Some(50);
    pc.session(frames);
    pc.machine.driver.clock.advance_both_ms(5 * HOUR);
    // Nobody can give it another end now.
    pc.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
    let expected = match end {
        End::Expires => AgentJobState::Expired,
        End::IsCancelled => AgentJobState::Cancelled,
        End::CannotStart => AgentJobState::FailedToStart,
        End::Finishes => AgentJobState::Finished,
    };
    assert_eq!(told(&pc), [expected], "{case}: told once, and as it was");
    // It rests between two tries: once when it ends, and then every 30 seconds of the three minutes.
    let events = pc.machine.driver.log.events();
    let is_failure = |event: &&LogEvent| matches!(event, LogEvent::StoreFailure { area: "journal", .. });
    let failures = events.iter().filter(is_failure).count();
    assert!(failures <= 9, "{case}: {failures} tries");
    assert_eq!(failures > 0, full.contains(&JOURNAL_PATH), "{case}");
    // There is room again.
    pc.machine.driver.storage.clear_faults();
    pc.session(Vec::new());
    assert_eq!(pc.machine.agent.store().journal().active_count(), 0, "{case}: it is over in the journal too");
    assert_eq!(pc.machine.agent.store().spool_len(), 0, "{case}: and leaves nothing behind");
    pc.session(Vec::new());
    assert_eq!(told(&pc), [expected], "{case}: nothing more is said of it");
    let begun = usize::from(has_begun);
    let (installs, processes) = if is_install { (begun, 0) } else { (0, begun) };
    assert_eq!((pc.installs().len(), pc.machine.spawned()), (installs, processes as u64), "{case}");
    // The agent starts anew, and still knows what is over.
    let mut pc = pc.restarted(true);
    pc.session(Vec::new());
    assert_eq!(told(&pc), [expected], "{case}: also not after a restart");
}

/// Runs one authenticated session with exact monotonic-clock control (no random PR-104 post-session sleep).
fn short_session(pc: &mut Pc, frames: Vec<ServerFrame>, mut idle: Vec<IdleAction>) {
    let server_ms = pc.machine.wall();
    let clock = Arc::clone(&pc.machine.driver.clock);
    let open = Arc::new(AtomicBool::new(true));
    let mut session = MockJobSession::new(Arc::clone(&pc.machine.core), Arc::clone(&clock), server_ms, open);
    session.max_idle_ticks = 6;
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
            pc.machine.core.lock().expect("the server").jobs.insert(id, ServerJobState::new(expires_ms));
        }
        session.enqueue_frame(None, frame);
    }
    // End the session cleanly without advancing the monotonic clock via PR-104 reconnect backoff.
    idle.push(IdleAction::Recv(ScriptedRecv::Resume {
        advance_ms: 0,
        flag: Arc::clone(&pc.machine.driver.shutdown_requested),
    }));
    idle.push(IdleAction::Recv(ScriptedRecv::Closed { code: Some(1006), reason: "cut".to_owned() }));
    session.scripted_idle.extend(idle);

    let welcome = Welcome {
        session_id: job(0xaa),
        server_time_ms: server_ms,
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: pc.machine.features.iter().map(|name| (*name).to_owned()).collect(),
    };
    let mut transport = SimulatedTransport::new(clock);
    transport.push_custom_session(welcome, Box::new(session));
    pc.machine.driver.shutdown_requested.store(false, Ordering::SeqCst);
    let step = pc.machine.agent.step(&mut pc.machine.driver, &mut transport);
    pc.machine.driver.shutdown_requested.store(false, Ordering::SeqCst);
    assert!(matches!(step, LoopStep::Shutdown | LoopStep::SessionEnded { .. }), "{step:?}");
}

fn wire_job_results(pc: &Pc, byte: u8) -> Vec<JobResult> {
    let id = job(byte);
    let core = pc.machine.core.lock().expect("the server");
    core.all_agent_frames
        .iter()
        .filter_map(|framed| match &framed.frame {
            AgentFrame::JobResult(result) if result.job_id == id => Some(result.clone()),
            _ => None,
        })
        .collect()
}

fn wire_job_acks(pc: &Pc, byte: u8) -> Vec<JobAck> {
    let id = job(byte);
    let core = pc.machine.core.lock().expect("the server");
    core.all_agent_frames
        .iter()
        .filter_map(|framed| match &framed.frame {
            AgentFrame::JobAck(ack) => {
                let ack_id = match ack {
                    JobAck::Accepted { job_id }
                    | JobAck::Duplicate { job_id, .. }
                    | JobAck::Refused { job_id, .. }
                    | JobAck::Unauthorized { job_id, .. } => job_id,
                };
                if ack_id == &id { Some(ack.clone()) } else { None }
            }
            _ => None,
        })
        .collect()
}

#[test]
fn pr_231_unspooled_result_enforces_30s_floor_across_rapid_reconnects() {
    for (is_install, full, label) in [
        (false, &[JOURNAL_PATH, RESULTS_SPOOL_PATH][..], "script journal+spool full"),
        (true, &[JOURNAL_PATH, RESULTS_SPOOL_PATH][..], "install journal+spool full"),
        (false, &[RESULTS_SPOOL_PATH][..], "script spool-only full"),
    ] {
        let mut pc = Pc::new(&[1]);
        pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
        let now = pc.machine.wall();
        let expires_ms = now + 4 * SERVER_HOUR;
        let frame = if is_install { pc.asks(1, &[who(1, 1)]) } else { unsigned(make_offer(job(1), now, expires_ms)) };
        short_session(&mut pc, vec![frame], Vec::new());
        assert_eq!(pc.machine.state(1), Some(AgentJobState::Accepted), "{label}");

        for path in full {
            pc.machine
                .driver
                .storage
                .inject_fault(FaultRule::persistent(*path, WriteFault::CreateTemp(StorageError::NoSpace)));
        }
        pc.machine.core.lock().expect("the server").auto_ack_results = false;
        pc.machine.driver.clock.advance_both_ms(5 * HOUR);

        // Session 1 (t = t0): expires and sends unspooled `job.result` #1 without ack.
        let t0 = pc.machine.driver.clock.now_ms();
        short_session(&mut pc, Vec::new(), Vec::new());
        assert_eq!(pc.machine.driver.clock.now_ms(), t0, "{label}: session 1 keeps exact monotonic time");
        let results = wire_job_results(&pc, 1);
        assert_eq!(results.len(), 1, "{label}: initial unspooled send");
        assert_eq!(results[0].state, AgentJobState::Expired, "{label}");

        // Session 2 (t = t0 + 10 s < 30 s): rapid unacked reconnect sends ZERO unsolicited `job.result`.
        pc.machine.driver.clock.advance_both_ms(10_000);
        short_session(&mut pc, Vec::new(), Vec::new());
        assert_eq!(pc.machine.driver.clock.now_ms(), t0 + 10_000, "{label}: session 2 at exact t0 + 10 s");
        assert_eq!(
            wire_job_results(&pc, 1).len(),
            1,
            "{label}: PR-231 item 7 must suppress unsolicited unspooled resend inside 30 s across reconnects"
        );

        // Session 3 (t = t0 + 10 s): explicit PR-148 reminder still triggers an immediate resend (#2).
        let reminder = ServerFrame::JobOffer(JobOffer::Reminder(Reminder { job_id: job(1), expires_ms, received: 0 }));
        short_session(&mut pc, Vec::new(), vec![IdleAction::SendFrame(None, reminder)]);
        assert_eq!(pc.machine.driver.clock.now_ms(), t0 + 10_000, "{label}: reminder at exact t0 + 10 s");
        assert_eq!(
            wire_job_acks(&pc, 1).last(),
            Some(&JobAck::Duplicate { job_id: job(1), state: AgentJobState::Expired }),
            "{label}: duplicate ack on PR-148 reminder"
        );
        assert_eq!(
            wire_job_results(&pc, 1).len(),
            2,
            "{label}: explicit PR-148 reminder must resend immediately inside 30 s"
        );

        // Session 4 (29,999 ms after send #2): still below 30,000 ms floor -> zero unsolicited resend.
        pc.machine.driver.clock.advance_both_ms(29_999);
        short_session(&mut pc, Vec::new(), Vec::new());
        assert_eq!(pc.machine.driver.clock.now_ms(), t0 + 39_999, "{label}: session 4 at exact 29,999 ms");
        assert_eq!(wire_job_results(&pc, 1).len(), 2, "{label}: 29,999 ms is still below the 30 s floor");

        // Session 5 (30,000 ms after send #2, staying open 35 s): sends once on reconnect (#3) and keeps
        // once-per-connection for the rest of the connection.
        pc.machine.driver.clock.advance_both_ms(1);
        let ticks_35s: Vec<IdleAction> =
            (0..35).map(|_| IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 1_000 })).collect();
        short_session(&mut pc, Vec::new(), ticks_35s);
        assert_eq!(pc.machine.driver.clock.now_ms(), t0 + 75_000, "{label}: session 5 stayed open 35 s");
        assert_eq!(
            wire_job_results(&pc, 1).len(),
            3,
            "{label}: reconnect at >= 30 s sends once and does not repeat on the same connection"
        );

        // Session 6 (immediate reconnect 35 s after send #3): >= 30 s elapsed -> sends once (#4).
        short_session(&mut pc, Vec::new(), Vec::new());
        assert_eq!(wire_job_results(&pc, 1).len(), 4, "{label}: next reconnect >= 30 s after #3 sends once");

        // Session 7 (rapid reconnect at +10 s staying open through +35 s): suppresses at connect, then sends
        // once (#5) when monotonic time crosses 30 s mid-session.
        pc.machine.driver.clock.advance_both_ms(10_000);
        let ticks_25s: Vec<IdleAction> =
            (0..25).map(|_| IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 1_000 })).collect();
        short_session(&mut pc, Vec::new(), ticks_25s);
        assert_eq!(
            wire_job_results(&pc, 1).len(),
            5,
            "{label}: session staying open across 30 s boundary sends once when floor elapses"
        );

        // Session 8 (ack + disk recovery): cleans up and never sends again.
        pc.machine.driver.clock.advance_both_ms(30_000);
        pc.machine.core.lock().expect("the server").auto_ack_results = true;
        pc.machine.driver.storage.clear_faults();
        pc.session(Vec::new());
        assert_eq!(wire_job_results(&pc, 1).len(), 6, "{label}: final send acknowledged");
        assert_eq!(pc.machine.agent.store().journal().active_count(), 0, "{label}: journal finalized");
        assert_eq!(pc.machine.agent.store().spool_len(), 0, "{label}: spool empty");
        pc.session(Vec::new());
        assert_eq!(wire_job_results(&pc, 1).len(), 6, "{label}: no further sends after ack");
    }
}

#[test]
fn pr_231_unspooled_result_after_30s_and_reminder_positive_control() {
    let mut pc = Pc::new(&[1]);
    pc.machine.core.lock().expect("the server").auto_answer_start_requests = false;
    let now = pc.machine.wall();
    let expires_ms = now + 4 * SERVER_HOUR;
    short_session(&mut pc, vec![unsigned(make_offer(job(1), now, expires_ms))], Vec::new());
    for path in [JOURNAL_PATH, RESULTS_SPOOL_PATH] {
        pc.machine
            .driver
            .storage
            .inject_fault(FaultRule::persistent(path, WriteFault::CreateTemp(StorageError::NoSpace)));
    }
    pc.machine.core.lock().expect("the server").auto_ack_results = false;
    pc.machine.driver.clock.advance_both_ms(5 * HOUR);

    // Session 1: initial unspooled send.
    short_session(&mut pc, Vec::new(), Vec::new());
    assert_eq!(wire_job_results(&pc, 1).len(), 1);

    // Session 2 after >= 30 s: sends once on the new connection and gets acknowledged.
    pc.machine.driver.clock.advance_both_ms(30_000);
    pc.machine.core.lock().expect("the server").auto_ack_results = true;
    short_session(&mut pc, Vec::new(), Vec::new());
    assert_eq!(wire_job_results(&pc, 1).len(), 2);

    // PR-148 reminder after ack still resends immediately while journal remains unwritable.
    let reminder = ServerFrame::JobOffer(JobOffer::Reminder(Reminder { job_id: job(1), expires_ms, received: 0 }));
    short_session(&mut pc, Vec::new(), vec![IdleAction::SendFrame(None, reminder)]);
    assert_eq!(wire_job_results(&pc, 1).len(), 3);

    pc.machine.driver.storage.clear_faults();
    pc.session(Vec::new());
    assert_eq!(pc.machine.agent.store().journal().active_count(), 0);
}

fn encode_server_json(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode server frame")
}

fn setup_spooled_multichunk_script(journal_full: bool, payload: &[u8]) -> (Pc, u64) {
    let mut pc = Pc::new(&[]);
    pc.machine.driver.processes.clear_plans();
    pc.machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: payload.to_vec() }],
        exit_after_ms: Some(10),
        exit: ProcessExit::Exited(0),
    });
    if journal_full {
        let storage = pc.machine.driver.storage.clone();
        pc.machine.driver.processes.on_spawn_once(move |_| {
            storage.inject_fault(FaultRule::persistent(JOURNAL_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
        });
    }
    pc.machine.core.lock().expect("the server").auto_ack_results = false;
    let now = pc.machine.wall();
    let expires_ms = now + 4 * SERVER_HOUR;
    let offer = ownrmm_proto::job::FullOffer { output_cap_bytes: 131_072, ..make_offer(job(1), now, expires_ms) };
    let ticks: Vec<IdleAction> = (0..5).map(|_| IdleAction::Recv(ScriptedRecv::Tick { advance_ms: 50 })).collect();
    short_session(&mut pc, vec![unsigned(offer)], ticks);

    let spooled = pc.machine.agent.store().spooled_result(&job(1)).expect("result spooled");
    assert_eq!(spooled.result.output_kept_bytes, payload.len() as u64);
    assert_eq!(pc.machine.state(1), Some(if journal_full { AgentJobState::Running } else { AgentJobState::Finished }),);
    (pc, expires_ms)
}

fn run_spooled_reminder_reconnect(
    pc: &mut Pc,
    expires_ms: u64,
    received: u64,
    total_bytes: u64,
    send_output_ack: bool,
) -> Vec<Framed<AgentFrame>> {
    let welcome = Welcome {
        session_id: job(0xbb),
        server_time_ms: pc.machine.wall(),
        heartbeat_interval_s: 60,
        limits: Limits::defaults(),
        features: vec![START_GRANT_FEATURE.to_owned()],
    };
    let mut scripted = vec![ScriptedRecv::Text(encode_server_json(
        1,
        None,
        ServerFrame::JobOffer(JobOffer::Reminder(Reminder { job_id: job(1), expires_ms, received })),
    ))];
    let mut seq = 2;
    if send_output_ack {
        scripted.push(ScriptedRecv::Text(encode_server_json(
            seq,
            None,
            ServerFrame::JobOutputAck(JobOutputAck { job_id: job(1), received: total_bytes }),
        )));
        seq += 1;
    }
    scripted.push(ScriptedRecv::Text(encode_server_json(
        seq,
        None,
        ServerFrame::JobResultAck(JobRef { job_id: job(1) }),
    )));
    scripted.push(ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() });

    let mut transport = SimulatedTransport::new(std::sync::Arc::clone(&pc.machine.driver.clock));
    let transcript = transport.push_session(welcome, scripted);
    let _ = pc.machine.agent.step(&mut pc.machine.driver, &mut transport);

    transcript
        .sent_frames()
        .iter()
        .map(|bytes| decode_agent_frame(bytes, &EffectiveLimits::BUILT_IN).expect("decode agent frame"))
        .collect()
}

fn assert_reminder_resumes_from_mid(journal_full: bool) {
    // 81,920 bytes = 5 * 16,384 (exceeds the 65,536-byte PR-88 output window).
    let payload: Vec<u8> = (0..81_920u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let total = payload.len() as u64;
    let mid = 32_768u64;
    let (mut pc, expires_ms) = setup_spooled_multichunk_script(journal_full, &payload);

    let sent = run_spooled_reminder_reconnect(&mut pc, expires_ms, mid, total, true);

    let dup_idx = sent
        .iter()
        .position(|f| {
            matches!(&f.frame, AgentFrame::JobAck(JobAck::Duplicate { job_id, state: AgentJobState::Finished }) if job_id == &job(1))
        })
        .expect("duplicate ack after reminder");
    let result_idx = sent[dup_idx..]
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == job(1)))
        .map(|off| dup_idx + off)
        .expect("job.result sent after output ack");

    let resumed: Vec<(u64, Vec<u8>)> = sent[dup_idx + 1..result_idx]
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::JobOutput(o) if o.job_id == job(1) => Some((o.offset, o.data.0.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        resumed.iter().map(|(off, bytes)| (*off, bytes.len())).collect::<Vec<_>>(),
        vec![(32_768, 16_384), (49_152, 16_384), (65_536, 16_384)],
        "PR-89/PR-136: reminder with received={mid} must resume contiguously from {mid} through {total}"
    );
    let rejoined: Vec<u8> = resumed.into_iter().flat_map(|(_, b)| b).collect();
    assert_eq!(rejoined, payload[mid as usize..]);

    let AgentFrame::JobResult(res) = &sent[result_idx].frame else {
        panic!("expected job.result");
    };
    assert_eq!(res.state, AgentJobState::Finished);
    assert_eq!(res.output_kept_bytes, total);
    assert_eq!(res.output_sha256, Sha256Hex::of(&payload));

    assert_eq!(pc.machine.agent.store().spool_len(), 0, "JobResultAck clears spool");
    assert!(pc.machine.driver.storage.raw_file(&format!("jobs/{}/output.spool", job(1))).is_none());

    if journal_full {
        // Journal still says `Running` while disk is full, and `Ending::Journal { acked: true }` prevents resends.
        assert_eq!(pc.machine.state(1), Some(AgentJobState::Running));
        let before_count = wire_job_results(&pc, 1).len();
        pc.machine.driver.clock.advance_both_ms(30_000);
        short_session(&mut pc, Vec::new(), Vec::new());
        assert_eq!(wire_job_results(&pc, 1).len(), before_count, "acked Ending::Journal must not resend");

        // Once disk recovers, journal records the finalized acked entry cleanly.
        pc.machine.driver.storage.clear_faults();
        pc.machine.driver.clock.advance_both_ms(30_000);
        pc.session(Vec::new());
        assert_eq!(pc.machine.state(1), Some(AgentJobState::Finished));
        assert_eq!(pc.machine.agent.store().journal().active_count(), 0);
        assert_eq!(wire_job_results(&pc, 1).len(), before_count);
    }
}

#[test]
fn pr_89_pr_136_pr_231_ending_journal_reminder_resumes_spooled_output_from_received() {
    assert_reminder_resumes_from_mid(true);

    // Also verify `received >= total` (exact and clamped) advances `acked_offset` so `job.result` sends immediately
    // without re-streaming any `job.output` after `JobAck::Duplicate`.
    let payload: Vec<u8> = (0..40_000u32).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    let total = payload.len() as u64;
    for received in [total, total + 10_000] {
        let (mut pc, expires_ms) = setup_spooled_multichunk_script(true, &payload);
        let sent = run_spooled_reminder_reconnect(&mut pc, expires_ms, received, total, false);
        let dup_idx = sent
            .iter()
            .position(|f| {
                matches!(&f.frame, AgentFrame::JobAck(JobAck::Duplicate { job_id, state: AgentJobState::Finished }) if job_id == &job(1))
            })
            .expect("duplicate ack after reminder");
        let after_dup_outputs: Vec<u64> = sent[dup_idx + 1..]
            .iter()
            .filter_map(|f| match &f.frame {
                AgentFrame::JobOutput(o) if o.job_id == job(1) => Some(o.offset),
                _ => None,
            })
            .collect();
        assert!(after_dup_outputs.is_empty(), "received={received} must not re-stream output after duplicate ack");
        assert!(
            sent[dup_idx + 1..].iter().any(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == job(1))),
            "received={received} must allow job.result immediately after duplicate ack"
        );
        assert_eq!(pc.machine.agent.store().spool_len(), 0);
    }
}

#[test]
fn pr_89_pr_136_finalized_journal_reminder_resumes_spooled_output_positive_control() {
    assert_reminder_resumes_from_mid(false);
}
