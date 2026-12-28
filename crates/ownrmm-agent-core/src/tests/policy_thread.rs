//! A policy cycle on a thread of its own (`RT-51`): the loop goes on while Windows does not answer, and nothing that a
//! cycle has done is forgotten.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_proto::channel::{AgentFrame, Capability, OsInfo, ServerFrame};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::policy::{DEFENDER_FAMILY, DefenderPolicyDocument, ScalarOverride};
use ownrmm_proto::policy_report::{POLICY_REPORT_FEATURE, PolicyReportAck, PolicyReportAckStatus};
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};

use super::offline_policy::{
    compile_policy_set, decode_sent_frames, encode_server_frame, make_welcome, seed_enrolled_driver, test_id,
};
use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::clock::MonotonicClock;
use crate::defender::{
    DefenderAsrRuleWrite, DefenderExclusionWrite, DefenderObservationSnapshot, DefenderScalarWrite, DefenderWriteError,
    RawDefenderPreferences, RawDefenderStatus,
};
use crate::os::{AgentDriver as _, DefenderBackend, LogEvent, Storage as _, StorageError};
use crate::policy_engine::{POLICY_REPORTS_SPOOL_PATH, PolicyMachine};
use crate::sim::{
    FaultRule, ScriptedRecv, SimulatedClock, SimulatedDefenderBackend, SimulatedDriver, SimulatedTransport, WriteFault,
};
use crate::store::{AgentStore, IdentityState, POLICY_CACHE_PATH, SpoolLimits, validate_policy_set, write_atomic};

/// Windows, which answers when the test lets it.
struct Pc {
    /// The Defender of this PC. A cycle works on it and leaves it here.
    defender: Mutex<SimulatedDefenderBackend>,
    /// Each question says that it has come, and waits here.
    asked: Mutex<Sender<()>>,
    may_answer: Mutex<Receiver<Say>>,
    at_once: AtomicU32,
    most_at_once: AtomicU32,
    /// Each write waits too, after it was made.
    holds_writes: AtomicBool,
    clock: Arc<SimulatedClock>,
}

impl Pc {
    /// Says that something has come, and waits for the test.
    fn wait(&self) {
        self.asked.lock().expect("the test").send(()).expect("the test listens");
        // The lock is given back before anything can panic.
        let say = self.may_answer.lock().expect("the test").recv();
        assert!(matches!(say, Ok(Say::Answer)), "a test's panic");
    }

    fn wait_after_a_write(&self) {
        if self.holds_writes.load(Ordering::SeqCst) {
            self.wait();
        }
    }
}

enum Say {
    Answer,
    Panic,
}

struct Machine {
    pc: Arc<Pc>,
    driver: SimulatedDriver,
    defender: SimulatedDefenderBackend,
}

impl Drop for Machine {
    fn drop(&mut self) {
        // On a busy machine this takes a while, and nobody may go on before it.
        thread::sleep(Duration::from_millis(5));
        *self.pc.defender.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = self.defender.clone();
        self.pc.at_once.fetch_sub(1, Ordering::SeqCst);
    }
}

impl PolicyMachine for Machine {
    fn os_info(&self) -> OsInfo {
        self.driver.os_info()
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        // The first thing that every question asks for.
        self.pc.wait();
        self.driver.capabilities()
    }

    fn observe_defender(&mut self) -> DefenderObservationSnapshot {
        self.defender.observe_defender()
    }

    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        Some(self)
    }

    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        Some(Box::new(ThisClock(Arc::clone(&self.pc.clock))))
    }
}

#[derive(Debug)]
struct ThisClock(Arc<SimulatedClock>);

impl MonotonicClock for ThisClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }

    fn counts_sleep(&self) -> bool {
        self.0.counts_sleep()
    }
}

impl std::fmt::Debug for Machine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Machine")
    }
}

impl DefenderBackend for Machine {
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        self.defender.observe_defender()
    }

    fn read_defender_status(&self) -> Result<RawDefenderStatus, String> {
        self.defender.read_defender_status()
    }

    fn read_defender_preferences(&self) -> Result<RawDefenderPreferences, String> {
        self.defender.read_defender_preferences()
    }

    fn write_defender_scalar(&mut self, write: &DefenderScalarWrite) -> Result<(), DefenderWriteError> {
        let done = self.defender.write_defender_scalar(write);
        self.pc.wait_after_a_write();
        done
    }

    fn write_defender_asr_rules(&mut self, rules: &[DefenderAsrRuleWrite]) -> Result<(), DefenderWriteError> {
        let done = self.defender.write_defender_asr_rules(rules);
        self.pc.wait_after_a_write();
        done
    }

    fn write_defender_exclusion(&mut self, write: &DefenderExclusionWrite) -> Result<(), DefenderWriteError> {
        let done = self.defender.write_defender_exclusion(write);
        self.pc.wait_after_a_write();
        done
    }
}

struct Scene {
    driver: SimulatedDriver,
    agent: AgentLoop,
    pc: Arc<Pc>,
    asked: Receiver<()>,
    say: Sender<Say>,
}

fn timeout_policy(seconds: u64) -> DefenderPolicyDocument {
    DefenderPolicyDocument {
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(seconds)),
        ..DefenderPolicyDocument::default()
    }
}

const DEVICE: u8 = 0x31;

impl Scene {
    /// An enrolled PC with this policy in its cache, and with a Defender that differs from it.
    fn new(is_damaged: bool, grace_ms: u64) -> Self {
        let mut driver = SimulatedDriver::new(7);
        let mut defender = SimulatedDefenderBackend::default_win11();
        defender.status_mut().expect("a status").is_tamper_protected = Some(false);
        defender.prefs_mut().expect("preferences").cloud_extended_timeout_s = Some(5);
        let (asked_sender, asked) = channel();
        let (say, may_answer) = channel();
        let pc = Arc::new(Pc {
            defender: Mutex::new(defender),
            asked: Mutex::new(asked_sender),
            may_answer: Mutex::new(may_answer),
            at_once: AtomicU32::new(0),
            most_at_once: AtomicU32::new(0),
            holds_writes: AtomicBool::new(false),
            clock: Arc::clone(&driver.clock),
        });
        let device_id = test_id(DEVICE);
        seed_enrolled_driver(&driver, &device_id);
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("a store");
        let set = compile_policy_set(&device_id, 1, timeout_policy(37));
        let policy = validate_policy_set(&set, Some(&device_id), &driver.policy_schemas, 262_144).expect("a policy");
        store.save_policy(&driver.storage, policy, &*driver.rng).expect("saved");
        if is_damaged {
            let mut raw = driver.storage.read_file(POLICY_CACHE_PATH, 1 << 20).expect("the cache");
            let middle = raw.len() / 2;
            raw[middle] ^= 0x5a;
            write_atomic(&driver.storage, POLICY_CACHE_PATH, &raw, &*driver.rng).expect("damaged");
        }
        let here = Arc::clone(&pc);
        driver.machine = Some(Arc::new(move || {
            let running = here.at_once.fetch_add(1, Ordering::SeqCst) + 1;
            here.most_at_once.fetch_max(running, Ordering::SeqCst);
            let defender = here.defender.lock().expect("the PC").clone();
            Box::new(Machine { pc: Arc::clone(&here), driver: SimulatedDriver::new(7), defender })
        }));
        let mut config = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
        config.policy_startup_grace_ms = grace_ms;
        let agent = AgentLoop::open(config, &driver).expect("an agent");
        Self { driver, agent, pc, asked, say }
    }

    fn tick(&mut self) {
        self.agent.tick_policy_offline(&mut self.driver);
    }

    fn is_asked(&self) {
        self.asked.recv_timeout(Duration::from_secs(20)).expect("Windows is asked");
    }

    fn is_not_asked(&self) {
        assert!(self.asked.recv_timeout(Duration::from_millis(100)).is_err(), "Windows is asked");
    }

    fn answer(&self) {
        self.say.send(Say::Answer).expect("the thread listens");
    }

    /// Waits until no thread has a part of the driver any more. Only for one that the agent has given up: every other is gone
    /// before its answer is in.
    fn is_left_alone(&self) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.pc.at_once.load(Ordering::SeqCst) > 0 {
            assert!(Instant::now() < end, "a thread never ended");
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// Ticks until the answer is in.
    fn settles(&mut self, count: u64) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.agent.enforced_count() < count {
            assert!(Instant::now() < end, "the answer never came in");
            thread::sleep(Duration::from_millis(2));
            self.tick();
        }
    }

    fn timeout_s(&self) -> Option<u64> {
        self.pc.defender.lock().expect("the PC").snapshot.preferences.as_ref().ok()?.cloud_extended_timeout_s
    }

    fn reports(&self) -> Vec<u64> {
        self.agent.store().policy_store().queued_reports().iter().map(|report| report.sequence).collect()
    }
}

#[test]
fn rt_51_the_loop_goes_on_while_defender_does_not_answer() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    // Windows says nothing until the test lets it, and every tick comes back. One that waited for it would never do that.
    for _ in 0..50 {
        scene.tick();
        scene.driver.clock.advance_both_ms(1_000);
    }
    assert!(scene.agent.policy_engine().is_asking());
    assert!(scene.reports().is_empty());
    scene.answer();
    scene.settles(1);
    assert_eq!((scene.timeout_s(), scene.reports()), (Some(37), vec![1]));
    assert!(!scene.agent.policy_engine().is_asking());
    scene.tick();
    scene.is_not_asked();
}

#[test]
fn rt_51_what_comes_meanwhile_gets_a_cycle_of_its_own_after_it() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    // The PC wakes, and the security center speaks up. One cycle runs, and one more follows.
    scene.driver.trigger_wsc_change();
    for _ in 0..5 {
        scene.tick();
    }
    scene.is_not_asked();
    scene.answer();
    scene.settles(1);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.settles(2);
    scene.tick();
    scene.is_not_asked();
    assert_eq!(scene.pc.most_at_once.load(Ordering::SeqCst), 1);
    assert_eq!(scene.reports(), [1, 2]);
}

#[test]
fn rt_51_a_new_policy_waits_for_the_cycle_of_the_old_one() {
    let mut scene = Scene::new(false, 0);
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    scene.tick();
    scene.is_asked();
    let set = compile_policy_set(&test_id(DEVICE), 2, timeout_policy(44));
    let session = transport.push_session(
        make_welcome(1_760_000_010_000, vec![]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(set.clone()))),
            ScriptedRecv::Tick { advance_ms: 40_000 },
            ScriptedRecv::Tick { advance_ms: 1 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(scene.agent.step(&mut scene.driver, &mut transport), LoopStep::SessionEnded { .. }));
    // The server heard at once that the policy was stored, and got its heartbeat, with Defender still silent.
    let sent = decode_sent_frames(&session.sent_frames());
    assert!(sent.iter().any(|frame| matches!(&frame.frame, AgentFrame::PolicyAck(ack) if ack.accepted)));
    assert!(sent.iter().any(|frame| matches!(frame.frame, AgentFrame::Heartbeat(_))));
    scene.is_not_asked();
    scene.answer();
    scene.settles(1);
    // The old one writes nothing more, and says nothing more about a policy that is gone (`DF-64`).
    assert_eq!((scene.timeout_s(), scene.reports()), (Some(5), vec![]));
    scene.tick_until_asked();
    scene.answer();
    scene.settles(2);
    assert_eq!((scene.timeout_s(), scene.reports()), (Some(44), vec![1]));
    assert_eq!(scene.pc.most_at_once.load(Ordering::SeqCst), 1);
}

/// Answers a little later, from another thread. Gives what has to be joined.
fn answers_later(scene: &Scene) -> thread::JoinHandle<()> {
    let say = scene.say.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        say.send(Say::Answer).expect("the thread listens");
    })
}

/// What the next process finds on the disk of what a cycle has to remember.
fn remembers_a_write(scene: &Scene) -> bool {
    let driver = &scene.driver;
    let (store, _) =
        AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng).expect("a store");
    !store.policy_store().defender_state().last_write_utc_ms.is_empty()
}

#[test]
fn rt_51_every_way_to_stop_waits_for_what_the_cycle_has_written() {
    // With a connection to be had, without one, and right after a step that knew nothing of the stop.
    for way in 0..3 {
        let mut scene = Scene::new(false, 0);
        scene.pc.holds_writes.store(true, Ordering::SeqCst);
        scene.tick();
        scene.is_asked();
        scene.answer();
        scene.is_asked();
        assert!(!remembers_a_write(&scene), "the first write was made, and is not known yet");
        let later = answers_later(&scene);
        let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
        match way {
            0 => {
                scene.driver.shutdown_requested.store(true, Ordering::SeqCst);
                assert!(matches!(scene.agent.step(&mut scene.driver, &mut transport), LoopStep::Shutdown));
            }
            1 => {
                // The stop comes while the agent waits before it dials again.
                transport.push_channel_error(crate::transport::TransportError::DnsFailed);
                scene.driver.stops_after_waits = Some(3);
                let step = scene.agent.step(&mut scene.driver, &mut transport);
                assert!(!matches!(step, LoopStep::Shutdown), "this way out of the loop has another name: {step:?}");
            }
            _ => {
                scene.driver.shutdown_requested.store(true, Ordering::SeqCst);
                scene.agent.run(&mut scene.driver, &mut transport);
            }
        }
        later.join().expect("joined");
        assert!(!scene.agent.policy_engine().is_asking(), "way {way}");
        assert!(remembers_a_write(&scene), "way {way}");
        assert_eq!(scene.pc.at_once.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn rt_51_a_reset_of_the_identity_waits_too_and_leaves_nothing_of_the_old_one() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    let later = answers_later(&scene);
    scene.agent.local_reset_identity(&mut scene.driver).expect("reset");
    later.join().expect("joined");
    assert_eq!(scene.pc.at_once.load(Ordering::SeqCst), 0, "nobody writes for the old identity any more");
    assert!(!scene.agent.policy_engine().is_asking());
    assert!(scene.reports().is_empty());
    assert_eq!(scene.agent.enforced_count(), 1);
}

#[test]
fn rt_51_a_cycle_that_stands_down_writes_no_more() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    scene.agent.policy_engine().stand_down();
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(5));
    // The report says what is there: the setting differs.
    assert_eq!(scene.reports(), [1]);
}

#[test]
fn df_50_the_deadline_for_writes_holds_on_the_thread() {
    for (ms, timeout_s) in [(15 * 60_000 - 1, Some(37)), (15 * 60_000, Some(5))] {
        let mut scene = Scene::new(false, 0);
        scene.tick();
        scene.is_asked();
        scene.driver.clock.advance_both_ms(ms);
        scene.answer();
        scene.settles(1);
        assert_eq!(scene.timeout_s(), timeout_s, "after {ms} ms");
    }
}

#[test]
fn df_47_with_defender_off_the_next_cycle_counts_from_the_beginning_of_this_one() {
    let mut scene = Scene::new(false, 0);
    scene.pc.defender.lock().expect("the PC").status_mut().expect("a status").am_service_enabled = Some(false);
    let begin = scene.driver.awake_ms();
    scene.tick();
    scene.is_asked();
    scene.driver.clock.advance_both_ms(10 * 60_000);
    scene.answer();
    scene.settles(1);
    let next = scene.agent.policy_engine().next_cycle_mono_ms().expect("a time");
    assert!((begin + 27 * 60_000..=begin + 30 * 60_000).contains(&next), "{}", next - begin);
}

#[test]
fn rt_51_the_loop_wakes_for_the_answer_and_not_all_the_time() {
    let mut scene = Scene::new(false, 300_000);
    scene.pc.defender.lock().expect("the PC").status_mut().expect("a status").am_service_enabled = Some(false);
    scene.tick();
    scene.is_asked();
    let wake = |scene: &Scene| {
        let now = scene.driver.awake_ms();
        let store = scene.agent.store();
        scene.agent.policy_engine().next_wake_mono_ms(now, store, false, 30_000).expect("a time") - now
    };
    assert_eq!(wake(&scene), 250);
    // Something happens meanwhile. The look after this one is due at once, and after that the loop has its rest.
    scene.driver.trigger_wsc_change();
    scene.tick();
    scene.answer();
    scene.tick_until_asked();
    assert_eq!(scene.agent.enforced_count(), 0, "it was another look, and not a cycle");
    scene.answer();
    scene.tick_until_answered();
    assert!(wake(&scene) >= 9_000, "{}", wake(&scene));
}

#[test]
fn rt_51_a_cycle_that_never_answers_is_given_up() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    // Half of the 30 minutes for the writes, and 10 more.
    scene.driver.clock.advance_both_ms(25 * 60_000 - 1);
    scene.tick();
    assert!(scene.agent.policy_engine().is_asking());
    scene.driver.clock.advance_both_ms(1);
    scene.tick();
    let lost = |scene: &Scene| scene.driver.log.events().iter().any(|event| matches!(event, LogEvent::PolicyCheckLost));
    assert!(lost(&scene));
    // If Windows does answer in the end, the old cycle finds that it has to stand down.
    scene.answer();
    scene.is_left_alone();
    scene.driver.clock.advance_both_ms(35 * 60_000);
    scene.tick_until_asked();
    assert_eq!(scene.timeout_s(), Some(5));
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(37));
}

#[test]
fn rt_51_a_full_disk_brings_no_storm_of_looks() {
    let mut scene = Scene::new(true, 0);
    let full = WriteFault::ReplaceFile { error: StorageError::NoSpace, leave_temp_orphan: false };
    scene.driver.storage.inject_fault(FaultRule::persistent(POLICY_REPORTS_SPOOL_PATH, full));
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.tick_until_answered();
    scene.tick();
    scene.is_not_asked();
    assert!(scene.driver.storage.read_file(POLICY_CACHE_PATH, 1 << 20).is_ok(), "not erased without a report");
    scene.driver.storage.clear_faults();
    scene.driver.clock.advance_both_ms(10_000);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.tick_until_answered();
    assert!(!scene.agent.policy_engine().is_corrupt_cache_report_pending());
}

#[test]
fn rt_51_a_thread_that_dies_is_followed_by_another_try() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    scene.say.send(Say::Panic).expect("the thread listens");
    let lost = |scene: &Scene| scene.driver.log.events().iter().any(|event| matches!(event, LogEvent::PolicyCheckLost));
    let end = Instant::now() + Duration::from_secs(20);
    while !lost(&scene) {
        assert!(Instant::now() < end, "nobody noticed");
        thread::sleep(Duration::from_millis(2));
        scene.tick();
    }
    assert!(!scene.agent.policy_engine().is_asking());
    scene.tick();
    scene.is_not_asked();
    scene.driver.clock.advance_both_ms(35 * 60_000);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(37));
}

#[test]
fn rt_51_a_policy_that_comes_while_a_damaged_cache_is_reported_is_not_erased() {
    let mut scene = Scene::new(true, 0);
    assert!(scene.agent.store().policy().is_none());
    scene.tick();
    scene.is_asked();
    let set = compile_policy_set(&test_id(DEVICE), 2, timeout_policy(44));
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    transport.push_session(
        make_welcome(1_760_000_010_000, vec![]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(set))),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    let _ = scene.agent.step(&mut scene.driver, &mut transport);
    assert!(scene.agent.store().policy().is_some());
    scene.answer();
    // The report on the damaged cache is not needed any more. The new policy is enforced.
    scene.tick_until_asked();
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(44));
    assert!(scene.driver.storage.read_file(POLICY_CACHE_PATH, 1 << 20).is_ok(), "the new policy is still there");
    assert!(scene.agent.store().policy_store().queued_reports().iter().all(|report| report.policy_sha256.is_some()));
}

#[test]
fn rt_51_a_damaged_cache_is_reported_from_the_thread_and_then_erased() {
    let mut scene = Scene::new(true, 0);
    scene.tick();
    scene.is_asked();
    assert!(scene.driver.storage.read_file(POLICY_CACHE_PATH, 1 << 20).is_ok(), "not before the report is on the disk");
    scene.answer();
    let end = Instant::now() + Duration::from_secs(20);
    while scene.agent.policy_engine().is_corrupt_cache_report_pending() {
        assert!(Instant::now() < end, "never reported");
        thread::sleep(Duration::from_millis(2));
        scene.tick();
    }
    assert_eq!(scene.agent.store().policy_store().queued_reports()[0].policy_sha256, None);
    assert!(scene.driver.storage.read_file(POLICY_CACHE_PATH, 1 << 20).is_err());
}

#[test]
fn rt_51_the_startup_grace_is_asked_about_on_the_thread_too() {
    let mut scene = Scene::new(false, 300_000);
    scene.pc.defender.lock().expect("the PC").status_mut().expect("a status").am_service_enabled = Some(false);
    scene.tick();
    scene.is_asked();
    scene.answer();
    let end = Instant::now() + Duration::from_secs(20);
    while scene.agent.policy_engine().is_asking() {
        assert!(Instant::now() < end, "no answer came in");
        thread::sleep(Duration::from_millis(2));
        scene.tick();
    }
    scene.tick();
    scene.is_not_asked();
    assert_eq!(scene.agent.enforced_count(), 0, "Defender is not there yet");
    scene.pc.defender.lock().expect("the PC").status_mut().expect("a status").am_service_enabled = Some(true);
    scene.driver.clock.advance_both_ms(10_000);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.tick_until_asked();
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(37));
}

#[test]
fn rt_51_a_report_takes_the_number_that_is_due_when_it_is_stored() {
    let mut scene = Scene::new(false, 0);
    // One report is on its way when the second cycle begins.
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.settles(1);
    scene.driver.trigger_wsc_change();
    scene.tick();
    scene.is_asked();
    let first: Id = scene.agent.store().policy_store().queued_reports()[0].report_id.clone();
    let ack = PolicyReportAck {
        report_id: first,
        family: DEFENDER_FAMILY.to_owned(),
        sequence: 1,
        status: PolicyReportAckStatus::Stale,
        accepted_sequence: Some(9),
        accepted_report_id: Some(test_id(0x77)),
        reason: None,
    };
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    transport.push_session(
        make_welcome(1_760_000_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(1, Some(2), ServerFrame::PolicyReportAck(ack))),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    let _ = scene.agent.step(&mut scene.driver, &mut transport);
    let next = scene.agent.store().policy_store().peek_next_sequence(DEFENDER_FAMILY);
    assert!(next >= 10);
    scene.answer();
    scene.settles(2);
    assert_eq!(scene.reports(), [next]);
}

impl Scene {
    fn tick_until_answered(&mut self) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.agent.policy_engine().is_asking() {
            assert!(Instant::now() < end, "no answer came in");
            thread::sleep(Duration::from_millis(2));
            self.tick();
        }
    }

    fn tick_until_asked(&mut self) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.asked.try_recv().is_err() {
            assert!(Instant::now() < end, "Windows is never asked");
            thread::sleep(Duration::from_millis(2));
            self.tick();
        }
    }
}

#[test]
fn rt_51_a_remote_uninstall_waits_for_the_cycle() {
    let mut scene = Scene::new(false, 0);
    scene.pc.holds_writes.store(true, Ordering::SeqCst);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.is_asked();
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    let connect = |scene: &mut Scene, transport: &mut SimulatedTransport, frames: Vec<ServerFrame>| {
        let frames = frames.into_iter().enumerate();
        let mut script: Vec<ScriptedRecv> =
            frames.map(|(i, frame)| ScriptedRecv::Text(encode_server_frame(i as u64 + 1, None, frame))).collect();
        script.extend((0..3).map(|_| ScriptedRecv::Tick { advance_ms: 500 }));
        script.push(ScriptedRecv::Closed { code: Some(1001), reason: String::new() });
        let welcome = make_welcome(1_760_000_010_000, vec![UNINSTALL_FEATURE.to_owned()]);
        let session = transport.push_session(welcome, script);
        let _ = scene.agent.step(&mut scene.driver, transport);
        let sent = decode_sent_frames(&session.sent_frames());
        sent.iter().filter(|frame| matches!(frame.frame, AgentFrame::AgentUninstallReport(_))).count()
    };
    let uninstall = AgentUninstall { request_id: test_id(0x55), requested_at_ms: 1_760_000_010_000, statement: None };
    assert_eq!(connect(&mut scene, &mut transport, vec![ServerFrame::AgentUninstall(uninstall)]), 0);
    assert_eq!(connect(&mut scene, &mut transport, vec![]), 0, "also after a new connection");
    scene.answer();
    scene.tick_until_answered();
    assert!(remembers_a_write(&scene));
    assert!(connect(&mut scene, &mut transport, vec![]) >= 1);
}

#[test]
fn rt_51_a_device_that_enrolls_again_lets_the_old_cycle_end_first() {
    let mut scene = Scene::new(false, 0);
    scene.pc.holds_writes.store(true, Ordering::SeqCst);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.is_asked();
    let revoked = match scene.agent.store().identity() {
        IdentityState::Enrolled { device_id, public_key, .. } => IdentityState::Enrolled {
            device_id: device_id.clone(),
            public_key: *public_key,
            revoked: true,
            pending_reenroll: None,
        },
        other => panic!("{other:?}"),
    };
    let rng = Arc::clone(&scene.driver.rng);
    scene.agent.store_mut().save_identity(&scene.driver.storage, revoked, &*rng).expect("saved");
    scene.driver.enrollment_token = Some(EnrollmentToken::from_random(&[5; 32]));
    let later = answers_later(&scene);
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    let _ = scene.agent.step(&mut scene.driver, &mut transport);
    later.join().expect("joined");
    assert_eq!(scene.pc.at_once.load(Ordering::SeqCst), 0, "before the new identity is asked for");
    assert!(remembers_a_write(&scene));
}

/// `UP-13`: the agent is not replaced while a cycle may be writing.
#[test]
fn rt_51_a_running_cycle_counts_as_work() {
    let mut scene = Scene::new(false, 0);
    assert!(!scene.agent.is_at_work(&mut scene.driver));
    scene.tick();
    scene.is_asked();
    assert!(scene.agent.is_at_work(&mut scene.driver) && scene.agent.what_runs().is_briefly_at_work);
    scene.answer();
    scene.tick_until_answered();
    assert!(!scene.agent.is_at_work(&mut scene.driver));
}

#[test]
fn df_49_an_answer_about_the_grace_counts_for_its_own_policy() {
    let mut scene = Scene::new(false, 300_000);
    scene.tick();
    scene.is_asked();
    let set = compile_policy_set(&test_id(DEVICE), 2, timeout_policy(44));
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    transport.push_session(
        make_welcome(1_760_000_010_000, vec![]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(set))),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    let _ = scene.agent.step(&mut scene.driver, &mut transport);
    // Defender is ready, by the policy that was there when it was asked. It is asked again for the new one.
    scene.answer();
    scene.tick_until_asked();
    scene.answer();
    scene.tick_until_asked();
    assert_eq!(scene.agent.enforced_count(), 0, "the second question was about the grace too");
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(44));
}

#[test]
fn rt_51_a_cycle_that_stood_down_for_nothing_is_soon_made_up_for() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    scene.agent.policy_engine().stand_down();
    scene.answer();
    scene.settles(1);
    scene.driver.clock.advance_both_ms(9_999);
    scene.tick();
    scene.is_not_asked();
    scene.driver.clock.advance_both_ms(1);
    scene.tick();
    scene.is_asked();
    scene.answer();
    scene.settles(2);
    assert_eq!(scene.timeout_s(), Some(37));
}

/// An event that came while Windows did not answer neither makes the loop spin nor starts another thread at once.
#[test]
fn rt_51_after_a_lost_look_the_loop_waits_for_the_next_time() {
    for grace_ms in [0, 24 * 3_600_000] {
        let mut scene = Scene::new(false, grace_ms);
        scene.tick();
        scene.is_asked();
        scene.driver.trigger_wsc_change();
        scene.tick();
        scene.driver.clock.advance_both_ms(25 * 60_000);
        scene.tick();
        assert!(!scene.agent.policy_engine().is_asking());
        scene.is_not_asked();
        let now = scene.driver.clock.now_ms();
        let wake = scene.agent.policy_engine().next_wake_mono_ms(now, scene.agent.store(), false, 30_000);
        assert!(wake.expect("a time") >= now + 60_000 || grace_ms > 0 && wake == Some(now + 10_000), "{wake:?}, {now}");
        scene.answer();
    }
}

/// Windows may keep a thread for ever. Three at most are there at once.
#[test]
fn rt_51_threads_that_never_come_back_do_not_pile_up() {
    let mut scene = Scene::new(false, 0);
    for lost in 1..=5 {
        let end = Instant::now() + Duration::from_secs(20);
        while scene.driver.log.events().iter().filter(|event| matches!(event, LogEvent::PolicyCheckLost)).count() < lost
        {
            assert!(Instant::now() < end, "never given up");
            scene.tick();
            scene.driver.clock.advance_both_ms(60_000);
        }
    }
    for _ in 0..3 {
        scene.is_asked();
        scene.answer();
    }
    scene.is_not_asked();
}

/// The operator wants the agent gone, so a cycle that has not written yet does not begin to.
#[test]
fn rt_51_a_remote_uninstall_lets_the_cycle_write_no_more() {
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    let mut transport = SimulatedTransport::new(Arc::clone(&scene.driver.clock));
    let uninstall = AgentUninstall { request_id: test_id(0x55), requested_at_ms: 1_760_000_010_000, statement: None };
    transport.push_session(
        make_welcome(1_760_000_010_000, vec![UNINSTALL_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::AgentUninstall(uninstall))),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    let _ = scene.agent.step(&mut scene.driver, &mut transport);
    scene.answer();
    scene.settles(1);
    assert_eq!(scene.timeout_s(), Some(5));
}

#[test]
fn df_50_q_264_detached_cycle_spanning_session_boundary_stamps_collected_offline_and_refreshes() {
    // 1. Cycle starts OFFLINE (`began_session = None`), session S1 opens while cycle is in flight ->
    //    cycle settles on S1 with `collected_offline = true`, AND `on_session_started` triggers a
    //    non-overlapping online refresh cycle (`collected_offline = false`) right after!
    let mut scene = Scene::new(false, 0);
    scene.tick();
    scene.is_asked();
    let now = scene.driver.clock.now_ms();
    scene.agent.policy_session_started_for_test(1, true, now);

    // Let the pre-session cycle finish while online on S1: must stamp `collected_offline = true`!
    scene.answer();
    let deadline = Instant::now() + Duration::from_secs(10);
    while scene.agent.enforced_count() < 1 {
        assert!(Instant::now() < deadline, "pre-session cycle never settled");
        scene.agent.tick_policy_online_for_test(&mut scene.driver);
        thread::sleep(Duration::from_millis(5));
    }
    let first = &scene.agent.store().policy_store().queued_reports()[0];
    assert_eq!(first.sequence, 1);
    assert!(first.collected_offline, "cycle started before session S1 must stamp collected_offline = true");

    // Immediate non-overlapping online refresh (`seq 2`) must now be asked on S1 and settle with `collected_offline = false`!
    scene.is_asked();
    scene.answer();
    let deadline2 = Instant::now() + Duration::from_secs(10);
    while scene.agent.enforced_count() < 2 {
        assert!(Instant::now() < deadline2, "post-session refresh never settled");
        scene.agent.tick_policy_online_for_test(&mut scene.driver);
        thread::sleep(Duration::from_millis(5));
    }
    let second = &scene.agent.store().policy_store().queued_reports()[1];
    assert_eq!(second.sequence, 2);
    assert!(!second.collected_offline, "cycle begun and settled on S1 must stamp collected_offline = false");

    // 2. Cycle starts ONLINE on S1 (`began_session = Some(1)`), S1 ends (`on_session_ended`), and S2 opens
    //    before it settles -> `began_session (Some(1)) != active_session (Some(2))` -> `collected_offline = true`!
    scene.driver.trigger_wsc_change();
    scene.agent.tick_policy_online_for_test(&mut scene.driver);
    scene.is_asked();
    scene.agent.policy_engine_mut().on_session_ended();
    let now2 = scene.driver.clock.now_ms();
    scene.agent.policy_session_started_for_test(2, true, now2);
    scene.answer();
    let deadline3 = Instant::now() + Duration::from_secs(10);
    while scene.agent.enforced_count() < 3 {
        assert!(Instant::now() < deadline3, "cross-session cycle never settled");
        scene.agent.tick_policy_online_for_test(&mut scene.driver);
        thread::sleep(Duration::from_millis(5));
    }
    let third = &scene.agent.store().policy_store().queued_reports()[2];
    assert_eq!(third.sequence, 3);
    assert!(third.collected_offline, "cycle spanning S1 -> S2 must stamp collected_offline = true");

    // Cleanly settle the follow-up online refresh scheduled for S2.
    scene.is_asked();
    scene.answer();
    let deadline4 = Instant::now() + Duration::from_secs(10);
    while scene.agent.enforced_count() < 4 {
        assert!(Instant::now() < deadline4, "S2 refresh never settled");
        scene.agent.tick_policy_online_for_test(&mut scene.driver);
        thread::sleep(Duration::from_millis(5));
    }
    let fourth = &scene.agent.store().policy_store().queued_reports()[3];
    assert_eq!(fourth.sequence, 4);
    assert!(!fourth.collected_offline, "cycle begun and settled on S2 must stamp collected_offline = false");
}
