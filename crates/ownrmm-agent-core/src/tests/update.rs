//! The agent's own update up to the hand-over (`docs/spec/self-update.md`, `UP-3` to `UP-13`, `UP-19`, `UP-30`), and a server
//! that lies about it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ownrmm_proto::channel::{
    AgentFrame, Framed, HeartbeatAck, PolicySet, ServerFrame, UpdateOffer, UpdateState, UpdateStatus, Welcome, close,
    decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, Version};
use ownrmm_proto::job::{AckReason, FullOffer, JobAck, JobOffer};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::manifest::{ReleaseManifest, sign_manifest};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, SigningKey};
use ownrmm_proto::uninstall::AgentUninstall;
use ownrmm_proto::update::{
    KNOWS_MODE, Outcome, Phase, RollbackReason, SelfCheckAnswer, UPDATE_FEATURE, UpdateFailure, UpdateRecord,
};

use super::journal_and_grant::make_offer;
use crate::agent::{AgentLoop, AgentLoopConfig, JobOfferHandler, LoopStep};
use crate::clock::WallClock as _;
use crate::jobs::JobEngine;
use crate::notice::{NoticeBackend, NoticeContent, NoticeFacts};
use crate::os::{AgentDriver, KeyCustody as _, KeySlot, LogEvent, StorageError};
use crate::retry::MeteredState;
use crate::sim::{FaultRule, ScriptedRecv, SimulatedDriver, SimulatedTransport, SimulatedUpdates, WriteFault};
use crate::store::{AgentStore, IdentityState, SpoolLimits};
use crate::transport::{ChannelStep, EnrollResult, TransportError};
use crate::update::{FetchOrder, Own, Stage, UpdateEngine};
use crate::update::{
    Kept, Moment, NewRecordOutcome, NewRecordRequest, UPDATE_RECORD_PATH, read_record, unreadable_state,
};
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const TARGET: &str = "x86_64-pc-windows-msvc";
const OWN: Version = Version::new(1, 5, 0);
const FILE: &[u8] = b"the program of version 1.6.0";

/// A throwaway release key. The owner's are never near a test (D-12).
pub(super) fn release_key(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Release, &[seed; 32])
}

fn key_id(seed: u8) -> String {
    release_key(seed).public_key().key_id()
}

pub(super) fn trusted(seeds: &[u8]) -> Vec<PublicKey> {
    seeds.iter().map(|seed| release_key(*seed).public_key()).collect()
}

pub(super) fn release(minor: u16, file: &[u8]) -> ReleaseManifest {
    ReleaseManifest {
        format: 1,
        version: Version::new(1, minor, 0),
        target_triple: TARGET.to_owned(),
        sha256: Sha256Hex::of(file),
        size_bytes: file.len() as u64,
        min_version: Version::new(1, 0, 0),
        created_ms: 1,
        retired_keys: Vec::new(),
    }
}

pub(super) fn offer(signer: u8, manifest: &ReleaseManifest) -> ServerFrame {
    ServerFrame::UpdateOffer(UpdateOffer { manifest: sign_manifest(&release_key(signer), manifest).expect("signs") })
}

pub(super) fn answer(minor: u16) -> SelfCheckAnswer {
    SelfCheckAnswer {
        version: Version::new(1, minor, 0),
        target_triple: TARGET.to_owned(),
        knows: vec![KNOWS_MODE.to_owned()],
        unreadable: Vec::new(),
        release_keys: vec![key_id(1), key_id(2), key_id(3)],
    }
}

/// What a server does next.
enum Next {
    Sends(ServerFrame),
    Waits(u64),
    /// Acknowledges a heartbeat.
    Acks,
}

struct Pc<H = JobEngine> {
    driver: SimulatedDriver,
    transport: SimulatedTransport,
    agent: AgentLoop<H>,
    sent: Vec<Framed<AgentFrame>>,
}

/// An enrolled PC with an updater.
pub(super) fn enrolled(seed: u64) -> SimulatedDriver {
    let mut driver = SimulatedDriver::new(seed);
    let schemas = driver.policy_schemas();
    let (mut store, _) =
        AgentStore::open(driver.storage(), &schemas, SpoolLimits::DEFAULT, driver.rng()).expect("a store");
    driver.keys.store_seed(KeySlot::Active, &[0x33; 32]).expect("a key");
    let identity = IdentityState::Enrolled {
        device_id: Id::from_bytes([0x22; 16]),
        public_key: SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]).public_key().to_bytes(),
        revoked: false,
        pending_reenroll: None,
    };
    store.save_identity(driver.storage(), identity, driver.rng()).expect("an identity");
    driver.updates = Some(updates_for(&driver, 6));
    driver
}

fn updates_for(driver: &SimulatedDriver, minor: u16) -> SimulatedUpdates {
    SimulatedUpdates { opens: Some(Arc::clone(&driver.update_phase)), ..SimulatedUpdates::answering(&answer(minor)) }
}

impl Pc {
    fn new() -> Self {
        Self::start(enrolled(45), OWN, &[1, 2])
    }

    fn start(driver: SimulatedDriver, version: Version, keys: &[u8]) -> Self {
        let mut config = AgentLoopConfig::new("agent.test.invalid", version);
        config.release_keys = trusted(keys);
        let agent = AgentLoop::open(config, &driver).expect("an agent");
        let mut transport = SimulatedTransport::new(driver.clock.clone());
        transport.releases.push_back(Some(FILE.to_vec()));
        Self { driver, transport, agent, sent: Vec::new() }
    }

    /// The process ends and starts again, with what is on the disk.
    fn restarted(self) -> Self {
        Self::start(self.driver, OWN, &[1, 2])
    }
}

impl<H: JobOfferHandler> Pc<H> {
    fn updates(&mut self) -> &mut SimulatedUpdates {
        self.driver.updates.as_mut().expect("an updater")
    }

    fn set_phase(&self, phase: Phase) {
        *self.driver.update_phase.lock().expect("a phase") = phase;
    }

    fn session(&mut self, does: Vec<Next>) -> Vec<UpdateStatus> {
        let features = self.features();
        self.session_with(features, does)
    }

    fn features(&self) -> Vec<String> {
        let mut features = AgentLoopConfig::new("x.invalid", OWN).features;
        features.push(UPDATE_FEATURE.to_owned());
        features
    }

    fn welcome(&self, features: Vec<String>) -> Welcome {
        Welcome {
            session_id: Id::from_bytes([0x44; 16]),
            server_time_ms: self.driver.clock.unix_ms(),
            heartbeat_interval_s: 300,
            limits: Limits::defaults(),
            features,
        }
    }

    /// One connection. Gives what the agent said about updates on it.
    fn session_with(&mut self, features: Vec<String>, does: Vec<Next>) -> Vec<UpdateStatus> {
        let now = self.driver.clock.unix_ms();
        let mut seq = 0;
        let mut events: Vec<ScriptedRecv> = does
            .into_iter()
            .map(|next| {
                let frame = match next {
                    Next::Waits(advance_ms) => return ScriptedRecv::Tick { advance_ms },
                    Next::Sends(frame) => frame,
                    Next::Acks => ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: now }),
                };
                seq += 1;
                let re = matches!(frame, ServerFrame::HeartbeatAck(_)).then_some(1);
                ScriptedRecv::Text(Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("a frame"))
            })
            .collect();
        events.push(ScriptedRecv::Tick { advance_ms: 1 });
        events.push(ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: String::new() });
        let welcome = self.welcome(features);
        let transcript = self.transport.push_session(welcome, events);
        let step = self.agent.step(&mut self.driver, &mut self.transport);
        assert!(matches!(step, LoopStep::SessionEnded { .. }), "{step:?}");
        self.sent = transcript
            .sent_frames()
            .iter()
            .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("a valid frame"))
            .collect();
        self.said()
    }

    fn said(&self) -> Vec<UpdateStatus> {
        let status = |sent: &Framed<AgentFrame>| match &sent.frame {
            AgentFrame::UpdateStatus(status) => Some(status.clone()),
            _ => None,
        };
        self.sent.iter().filter_map(status).collect()
    }

    /// The reason for which this offer alone is refused.
    fn refusal(&mut self, frame: ServerFrame) -> String {
        let said = self.session(vec![Next::Sends(frame)]);
        let last = said.last().expect("PR-102: a refusal is reported");
        assert_eq!(last.state, UpdateState::Refused, "{said:?}");
        last.reason.clone().expect("a reason")
    }

    fn record(&self) -> UpdateRecord {
        read_record(self.driver.storage()).expect("a record that can be read").unwrap_or_default()
    }

    fn remember(&mut self, change: impl FnOnce(&mut UpdateRecord)) {
        let mut record = self.record();
        change(&mut record);
        crate::update::write_record(self.driver.storage(), self.driver.rng(), &record).expect("written");
    }
}

fn status(minor: u16, state: UpdateState, reason: Option<&str>) -> UpdateStatus {
    UpdateStatus { version: Version::new(1, minor, 0), state, reason: reason.map(str::to_owned) }
}

/// Everything from the offer to the hand-over in one connection.
fn whole_way(frame: ServerFrame) -> Vec<Next> {
    vec![Next::Sends(frame), Next::Waits(1), Next::Acks, Next::Waits(1), Next::Waits(1), Next::Waits(1)]
}

fn a_transaction(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

#[test]
fn up_6_to_up_13_a_genuine_release_is_fetched_checked_and_handed_over() {
    let mut pc = Pc::new();
    let mut manifest = release(6, FILE);
    manifest.retired_keys = vec![key_id(2)];
    let said = pc.session(whole_way(offer(1, &manifest)));
    let expected = [status(6, UpdateState::Downloading, None), status(6, UpdateState::Verified, None)];
    assert_eq!(said, expected);
    assert_eq!(pc.transport.fetched, [manifest.sha256]);
    assert_eq!(pc.updates().handed_over, [manifest]);
    assert_eq!(pc.updates().on_disk().as_deref(), Some(FILE));
    // UP-4: before the swap, so that the predecessor refuses the key too.
    assert_eq!(pc.record().retired_keys(), [key_id(2)]);
    assert_eq!(pc.record().barred(), None);
    // PR-130: one at a time.
    assert_eq!(pc.refusal(offer(1, &release(7, FILE))), "busy");
}

#[test]
fn pr_209_only_an_agent_that_can_update_and_trusts_a_key_announces_it() {
    let announces = |driver: SimulatedDriver, keys: &[u8]| {
        let mut config = AgentLoopConfig::new("agent.test.invalid", OWN);
        config.release_keys = trusted(keys);
        // Whoever puts it there by hand gets nothing by it.
        config.features.push(UPDATE_FEATURE.to_owned());
        let mut pc = Pc {
            agent: AgentLoop::open(config, &driver).expect("an agent"),
            transport: SimulatedTransport::new(driver.clock.clone()),
            driver,
            sent: Vec::new(),
        };
        pc.session(Vec::new());
        pc.sent.iter().any(|sent| match &sent.frame {
            AgentFrame::Hello(hello) => hello.features.iter().any(|feature| feature == UPDATE_FEATURE),
            _ => false,
        })
    };
    assert!(announces(enrolled(45), &[1]));
    assert!(!announces(enrolled(45), &[]), "no key is compiled in yet");
    let mut cannot = enrolled(45);
    cannot.updates = None;
    assert!(!announces(cannot, &[1]));

    // An offer where it is not in force is answered with `not_allowed`, and does nothing else.
    let mut pc = Pc::new();
    let old_server = AgentLoopConfig::new("x.invalid", OWN).features;
    let said = pc.session_with(old_server, whole_way(offer(1, &release(6, FILE))));
    assert!(said.is_empty());
    assert!(pc.sent.iter().any(|sent| matches!(&sent.frame, AgentFrame::Error(error) if error.code == "not_allowed")));
    assert!(pc.transport.fetched.is_empty());
}

#[test]
fn up_6_each_refusal_before_the_download_has_its_name_and_fetches_nothing() {
    let good = release(6, FILE);
    let mut other_target = good.clone();
    other_target.target_triple = "aarch64-pc-windows-msvc".to_owned();
    let mut too_new = good.clone();
    too_new.min_version = Version::new(1, 5, 1);
    let mut changed = sign_manifest(&release_key(1), &good).expect("signs");
    changed.payload.0[20] ^= 1;
    let mut nonsense = sign_manifest(&release_key(1), &good).expect("signs");
    let sealed = Envelope::seal(
        &release_key(1),
        ownrmm_proto::sign::Purpose::ReleaseManifest,
        &key_id(1),
        b"{\"format\":1}".to_vec(),
    );
    nonsense.clone_from(&sealed.expect("sealed"));
    let frames = [
        (offer(9, &good), "untrusted_key"),
        (offer(1, &release(4, FILE)), "not_newer"),
        (offer(1, &release(5, FILE)), "not_newer"),
        (offer(1, &other_target), "target_triple"),
        (offer(1, &too_new), "min_version"),
        (ServerFrame::UpdateOffer(UpdateOffer { manifest: changed }), "signature"),
        (ServerFrame::UpdateOffer(UpdateOffer { manifest: nonsense }), "malformed"),
    ];
    let mut pc = Pc::new();
    for (frame, reason) in frames {
        assert_eq!(pc.refusal(frame), reason);
    }
    pc.updates().no_room = true;
    assert_eq!(pc.refusal(offer(1, &good)), "disk_full");
    assert!(pc.transport.fetched.is_empty());
    assert_eq!(pc.record(), UpdateRecord::default(), "no refusal is written down");
}

#[test]
fn up_3_up_21_a_barred_version_is_refused_after_a_restart_and_only_a_higher_one_helps() {
    let mut pc = Pc::new();
    let outcome = Outcome::RolledBack(RollbackReason::TimeoutConnect);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    let mut pc = pc.restarted();
    for _ in 0..3 {
        assert_eq!(pc.refusal(offer(1, &release(6, FILE))), "previously_failed");
        pc.driver.clock.advance_both_ms(30 * 24 * HOUR);
    }
    let mut below = release(5, FILE);
    below.version = Version::new(1, 5, 9);
    assert_eq!(pc.refusal(offer(2, &below)), "previously_failed", "one below it, by the other key");
    let mut pc = pc.restarted();
    assert_eq!(pc.refusal(offer(1, &release(6, FILE))), "previously_failed");
    pc.updates().prints = answer(7).to_bytes().ok();
    let said = pc.session(whole_way(offer(1, &release(7, FILE))));
    assert!(said.contains(&status(7, UpdateState::Verified, None)), "{said:?}");
    assert_eq!(pc.updates().handed_over.len(), 1);
}

#[test]
fn up_4_a_retired_key_stays_retired_through_a_rollback_and_the_other_goes_on() {
    let mut pc = Pc::new();
    let mut retires = release(6, FILE);
    retires.retired_keys = vec![key_id(1)];
    pc.session(whole_way(offer(2, &retires)));
    assert_eq!(pc.updates().handed_over.len(), 1);
    // The candidate does not work, and the predecessor, which has both keys compiled in, comes back.
    let outcome = Outcome::RolledBack(RollbackReason::Exited);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    pc.set_phase(Phase::NoUpdate);
    let mut pc = pc.restarted();
    assert_eq!(pc.refusal(offer(1, &release(7, FILE))), "retired_key");
    // It could otherwise retire the good one.
    let mut back = release(7, FILE);
    back.retired_keys = vec![key_id(2)];
    assert_eq!(pc.refusal(offer(1, &back)), "retired_key");
    pc.updates().prints = answer(7).to_bytes().ok();
    pc.session(whole_way(offer(2, &release(7, FILE))));
    assert_eq!(pc.updates().handed_over.len(), 2);
}

#[test]
fn up_4_a_manifest_that_retires_its_own_signer_leaves_everything_as_it_was() {
    let mut pc = Pc::new();
    let mut manifest = release(6, FILE);
    manifest.retired_keys = vec![key_id(1)];
    // The signing side refuses to make one, so a thief of the key makes it by hand.
    let payload = ownrmm_proto::json::encode(&manifest, 4096).expect("json");
    let purpose = ownrmm_proto::sign::Purpose::ReleaseManifest;
    let sealed = Envelope::seal(&release_key(1), purpose, &key_id(1), payload).expect("sealed");
    assert_eq!(pc.refusal(ServerFrame::UpdateOffer(UpdateOffer { manifest: sealed })), "retires_signer");
    assert!(pc.record().retired_keys().is_empty());
    let said = pc.session(whole_way(offer(1, &release(6, FILE))));
    assert!(said.contains(&status(6, UpdateState::Verified, None)), "the key is good: {said:?}");
}

#[test]
fn pr_151_a_pc_that_slept_through_a_change_of_keys_takes_the_way_over_the_release_that_brings_the_new_one() {
    // It holds key 1 alone. Release 1.6 brings key 3, and 1.8, signed by key 3 only, says that it needs 1.6.
    let mut asleep = Pc::start(enrolled(45), OWN, &[1]);
    let mut last = release(8, FILE);
    last.min_version = Version::new(1, 6, 0);
    last.retired_keys = vec![key_id(1)];
    assert_eq!(asleep.refusal(offer(3, &last)), "untrusted_key");
    asleep.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(asleep.updates().handed_over.len(), 1);
    // Now it runs 1.6, with both keys.
    asleep.set_phase(Phase::NoUpdate);
    let mut driver = asleep.driver;
    driver.updates = Some(updates_for(&driver, 8));
    let mut awake = Pc::start(driver, Version::new(1, 6, 0), &[1, 3]);
    awake.session(whole_way(offer(3, &last)));
    assert_eq!(awake.updates().handed_over.len(), 1);
    assert_eq!(awake.record().retired_keys(), [key_id(1)]);
}

#[test]
fn q_27_up_4_emergency_release_key_rotation_key_a_to_b_to_c_survives_restart_and_rollback() {
    // Throwaway scratch keys ONLY (never production keys, D-12 / Q-9):
    //   Key A (seed 11) -> compromised/lost
    //   Key B (seed 12) -> surviving backup key that retires Key A and ships replacement Key C
    //   Key C (seed 13) -> new replacement backup key compiled into 0.3.0
    let (key_a, key_b, key_c) = (11_u8, 12_u8, 13_u8);
    let mut pc = Pc::start(enrolled(88), Version::new(0, 1, 0), &[key_a, key_b]);

    // 1. Key A is refused if it tries to retire itself (UP-4 self-retirement guard).
    let mut self_retire = ReleaseManifest {
        version: Version::new(0, 2, 0),
        min_version: Version::new(0, 0, 0),
        retired_keys: vec![key_id(key_a)],
        ..release(2, FILE)
    };
    let payload = ownrmm_proto::json::encode(&self_retire, 4096).expect("json");
    let bad_env = ownrmm_proto::sign::Envelope::seal(
        &release_key(key_a),
        ownrmm_proto::sign::Purpose::ReleaseManifest,
        &key_id(key_a),
        payload,
    )
    .expect("sealed");
    assert_eq!(pc.refusal(ServerFrame::UpdateOffer(UpdateOffer { manifest: bad_env })), "retires_signer");
    assert!(pc.record().retired_keys().is_empty());

    // 2. Key B signs 0.2.0 retiring Key A (UP-4). Update record persists Key A as retired before swap.
    self_retire.version = Version::new(0, 2, 0);
    let mut ans_020 = answer(2);
    ans_020.version = Version::new(0, 2, 0);
    ans_020.release_keys = vec![key_id(key_b)];
    pc.updates().prints = ans_020.to_bytes().ok();
    let said = pc.session(whole_way(offer(key_b, &self_retire)));
    assert!(said.iter().any(|s| s.state == UpdateState::Verified && s.version == Version::new(0, 2, 0)), "{said:?}");
    assert_eq!(pc.updates().handed_over.len(), 1);
    assert_eq!(pc.record().retired_keys(), [key_id(key_a)]);

    // 3. Even if 0.2.0 rolls back and the PC restarts on 0.1.0 (which still has [Key A, Key B] compiled in),
    //    Key A remains permanently retired in update-trust.cache and any 0.3.0 signed by Key A is REFUSED!
    pc.remember(|record| {
        record.end(&a_transaction(1), Version::new(0, 2, 0), Outcome::RolledBack(RollbackReason::Exited))
    });
    pc.set_phase(Phase::NoUpdate);
    let mut driver = pc.driver;
    driver.updates = Some(updates_for(&driver, 3));
    let mut pc_after_rollback = Pc::start(driver, Version::new(0, 1, 0), &[key_a, key_b]);
    let mut release_030 =
        ReleaseManifest { version: Version::new(0, 3, 0), min_version: Version::new(0, 0, 0), ..release(3, FILE) };
    assert_eq!(pc_after_rollback.refusal(offer(key_a, &release_030)), "retired_key");

    // 4. Surviving Key B signs 0.3.0 (carrying [Key B, Key C] compiled in) -> ACCEPTED!
    let mut ans_030 = answer(3);
    ans_030.version = Version::new(0, 3, 0);
    ans_030.release_keys = vec![key_id(key_b), key_id(key_c)];
    pc_after_rollback.updates().prints = ans_030.to_bytes().ok();
    let said_030 = pc_after_rollback.session(whole_way(offer(key_b, &release_030)));
    assert!(
        said_030.iter().any(|s| s.state == UpdateState::Verified && s.version == Version::new(0, 3, 0)),
        "{said_030:?}"
    );
    pc_after_rollback.remember(|record| record.end(&a_transaction(2), Version::new(0, 3, 0), Outcome::Installed));
    pc_after_rollback.set_phase(Phase::NoUpdate);

    // 5. After upgrading to 0.3.0 ([Key B, Key C]), Key A is still refused (untrusted_key / retired_key)
    //    and replacement Key C signs 0.4.0 -> ACCEPTED!
    let mut driver = pc_after_rollback.driver;
    driver.updates = Some(updates_for(&driver, 4));
    let mut pc_on_030 = Pc::start(driver, Version::new(0, 3, 0), &[key_b, key_c]);
    release_030.version = Version::new(0, 4, 0);
    assert_eq!(pc_on_030.refusal(offer(key_a, &release_030)), "untrusted_key");

    let mut ans_040 = answer(4);
    ans_040.version = Version::new(0, 4, 0);
    ans_040.release_keys = vec![key_id(key_b), key_id(key_c)];
    pc_on_030.updates().prints = ans_040.to_bytes().ok();
    let said_040 = pc_on_030.session(whole_way(offer(key_c, &release_030)));
    assert!(
        said_040.iter().any(|s| s.state == UpdateState::Verified && s.version == Version::new(0, 4, 0)),
        "{said_040:?}"
    );
    assert_eq!(pc_on_030.record().retired_keys(), [key_id(key_a)]);
}

#[test]
fn up_7_up_8_a_file_that_is_not_the_release_is_deleted_and_reported() {
    let longer = [FILE, b"x"].concat();
    let mut other = FILE.to_vec();
    other[3] ^= 1;
    for (served, reason) in [
        (Some(other), "hash_mismatch"),
        (Some(longer), "size_mismatch"),
        (Some(FILE[..FILE.len() - 1].to_vec()), "size_mismatch"),
        (Some(Vec::new()), "size_mismatch"),
        (None, "download"),
    ] {
        let mut pc = Pc::new();
        pc.transport.releases = [served].into();
        let said = pc.session(whole_way(offer(1, &release(6, FILE))));
        assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some(reason))));
        assert_eq!(pc.updates().on_disk(), None, "{reason}: it is gone");
        assert_eq!((pc.updates().self_checks, pc.updates().handed_over.len()), (0, 0), "{reason}: nothing was started");
        let record = pc.record();
        assert_eq!((record.barred(), record.failed_swaps(), record.last_transaction()), (None, 0, None));
        // UP-30: said again on the next connection, also after a restart.
        let mut pc = pc.restarted();
        assert_eq!(pc.session(Vec::new()), [status(6, UpdateState::Failed, Some(reason))]);
    }
    // What the disk gives back counts, not what came over the network.
    let mut pc = Pc::new();
    pc.updates().damages_file = true;
    let said = pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("hash_mismatch"))));
    let mut pc = Pc::new();
    pc.updates().disk_bytes = Some(5);
    let said = pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("disk_full"))));
}

#[test]
fn up_7_the_fourth_download_in_a_day_is_refused() {
    let mut pc = Pc::new();
    pc.transport.releases = [None].into();
    for _ in 0..3 {
        let said = pc.session(whole_way(offer(1, &release(6, FILE))));
        assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("download"))));
    }
    assert_eq!(pc.refusal(offer(1, &release(6, FILE))), "too_often");
    assert_eq!(pc.transport.fetched.len(), 3);
    pc.driver.clock.advance_both_ms(24 * HOUR);
    pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(pc.transport.fetched.len(), 4);
}

#[test]
fn up_7_a_server_that_is_full_costs_no_try_and_is_asked_again() {
    let mut pc = Pc::new();
    // Twice as often as there are tries in a day.
    pc.transport.busy = vec![Some(40); 6].into();
    let mut said = pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(1)]);
    assert_eq!(pc.transport.fetched.len(), 1);
    assert_eq!(pc.refusal(offer(1, &release(7, FILE))), "busy", "it is still at this one");
    for _ in 0..6 {
        said.extend(pc.session(vec![Next::Waits(30_000), Next::Waits(30_000), Next::Waits(1)]));
    }
    assert_eq!(pc.transport.fetched.len(), 7);
    let expected = [status(6, UpdateState::Downloading, None), status(6, UpdateState::Verified, None)];
    assert_eq!(said, expected, "each once");
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1), Next::Waits(1)]);
    assert_eq!(pc.updates().handed_over.len(), 1);
}

#[test]
fn up_7_once_a_server_was_full_a_moment_without_a_network_does_not_end_the_try() {
    for (is_full, begins, asked, end) in [
        (true, false, 3, UpdateState::Verified),
        // Without a full answer the first failure ends it, and so does a file that is cut off.
        (false, false, 1, UpdateState::Failed),
        (true, true, 2, UpdateState::Failed),
    ] {
        let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
        let mut driver = enrolled(45);
        let keys = trusted(&[1]);
        let own = Own { version: OWN, trusted: &keys };
        let mut engine = UpdateEngine::open(&driver);
        engine.on_offer(&sign_manifest(&release_key(1), &release(6, FILE)).expect("signs"), own, &mut driver);
        let (mut requests, mut reached) = (0, UpdateState::Downloading);
        for _ in 0..200 {
            let mut fetch = |order: FetchOrder| {
                requests += 1;
                order.carry_out(|_, _, file, _| match requests {
                    1 if is_full => Err(TransportError::RateLimited { retry_after_s: Some(30) }),
                    1 | 2 => {
                        if begins {
                            file.write_all(b"x").expect("written");
                        }
                        Err(TransportError::TcpFailed(std::io::ErrorKind::ConnectionReset))
                    }
                    _ => {
                        file.write_all(FILE).expect("written");
                        Ok(FILE.len() as u64)
                    }
                });
            };
            engine.tick(&mut driver, own, moment, Some(&mut fetch));
            while let Some(status) = engine.next_report() {
                reached = status.state;
            }
            driver.clock.advance_both_ms(1_000);
        }
        assert_eq!((requests, reached), (asked, end), "full: {is_full}, begins: {begins}");
    }
}

#[test]
fn up_7_a_download_that_is_whole_counts_also_when_the_agent_looks_after_the_hour() {
    let mut pc = Pc::new();
    pc.transport.stalls = true;
    pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(1)]);
    pc.transport.stalled.pop().expect("an order").carry_out(|_, _, file, _| {
        file.write_all(FILE).expect("written");
        Ok(FILE.len() as u64)
    });
    pc.driver.clock.advance_both_ms(HOUR);
    let said = pc.session(vec![Next::Waits(1)]);
    assert_eq!(said, [status(6, UpdateState::Verified, None)]);
}

/// Asks in steps of one second what an engine does after one offer. `answer` is the `retry-after` of each `503`.
fn asked_at(answer: Option<u64>, seconds: u64) -> (Vec<u64>, SimulatedDriver, UpdateEngine) {
    let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
    let mut driver = enrolled(45);
    let keys = trusted(&[1]);
    let own = Own { version: OWN, trusted: &keys };
    let mut engine = UpdateEngine::open(&driver);
    engine.on_offer(&sign_manifest(&release_key(1), &release(6, FILE)).expect("signs"), own, &mut driver);
    let mut asked = Vec::new();
    for second in 0..=seconds {
        let mut fetch = |order: FetchOrder| {
            asked.push(second);
            order.carry_out(|_, _, _, _| Err(TransportError::RateLimited { retry_after_s: answer }));
        };
        engine.tick(&mut driver, own, moment, Some(&mut fetch));
        driver.clock.advance_both_ms(1_000);
    }
    (asked, driver, engine)
}

#[test]
fn up_7_the_server_says_how_long_to_wait_within_bounds() {
    // At least 30 seconds and at most 10 minutes, a minute if nothing is said, and up to a quarter more.
    for (answer, least) in [(None, 60), (Some(0), 30), (Some(45), 45), (Some(3_600), 600)] {
        let (asked, ..) = asked_at(answer, 45 * 60);
        assert!(asked.len() >= 3, "{answer:?}: {asked:?}");
        for pair in asked.windows(2) {
            let waited = pair[1] - pair[0];
            assert!((least..=least + least / 4 + 2).contains(&waited), "{answer:?}: {asked:?}");
        }
    }
}

#[test]
fn up_7_a_server_that_is_always_full_gets_an_hour_and_one_try_for_each_offer() {
    let (asked, mut driver, mut engine) = asked_at(Some(0), 60 * 60);
    assert!(asked.last().is_some_and(|last| *last < 60 * 60) && (90..=121).contains(&asked.len()), "{}", asked.len());
    assert!(!engine.is_working(), "the hour counts from the first request");
    let record = read_record(driver.storage()).expect("readable").expect("a record");
    let last = record.last_outcome().expect("an outcome");
    assert_eq!(last.state, Outcome::Failed(UpdateFailure::Download).state());
    // Two more offers in this day, and no fourth: a server that lies gains no request by it.
    let keys = trusted(&[1]);
    let own = Own { version: OWN, trusted: &keys };
    let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
    let offered = sign_manifest(&release_key(1), &release(6, FILE)).expect("signs");
    let mut begun = 0;
    for _ in 0..4 {
        engine.on_offer(&offered, own, &mut driver);
        let mut fetch = |order: FetchOrder| {
            begun += 1;
            order.carry_out(|_, _, _, _| Err(TransportError::GivenUp));
        };
        for _ in 0..3 {
            engine.tick(&mut driver, own, moment, Some(&mut fetch));
        }
    }
    assert_eq!(begun, 2);
}

#[test]
fn up_7_the_hour_also_ends_without_a_connection() {
    let (_, mut driver, mut engine) = asked_at(None, 10);
    assert!(engine.is_working());
    let keys = trusted(&[1]);
    let own = Own { version: OWN, trusted: &keys };
    driver.clock.advance_both_ms(HOUR);
    engine.tick(&mut driver, own, Moment::offline(false), None);
    assert!(!engine.is_working());
    assert_eq!(driver.updates.as_ref().and_then(SimulatedUpdates::on_disk), None);
}

#[test]
fn up_7_a_download_that_does_not_end_is_given_up_after_an_hour_and_writes_nothing_more() {
    let mut pc = Pc::new();
    pc.transport.stalls = true;
    let said = pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(59 * MINUTE), Next::Waits(1)]);
    assert_eq!(said, [status(6, UpdateState::Downloading, None)]);
    assert_eq!(pc.refusal(offer(1, &release(6, FILE))), "busy");
    pc.driver.clock.advance_both_ms(MINUTE);
    let said = pc.session(Vec::new());
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("download"))));
    // Whoever fetched comes back late, with the whole file. It is written nowhere, and changes nothing.
    let late = pc.transport.stalled.pop().expect("an order");
    late.carry_out(|_, _, file, gives_up| {
        assert!(gives_up(), "it is told to stop");
        let error = file.write_all(FILE).expect_err("nothing is written any more");
        Err(crate::transport::TransportError::SinkIo(error.kind()))
    });
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1)]);
    assert_eq!((pc.updates().self_checks, pc.updates().on_disk()), (0, None));
}

#[test]
fn up_9_a_candidate_that_does_not_fit_this_pc_is_never_handed_over() {
    let wrong_version = answer(7);
    let blind = SelfCheckAnswer { unreadable: vec!["journal".to_owned()], ..answer(6) };
    for prints in [wrong_version.to_bytes().ok(), blind.to_bytes().ok(), Some(b"no answer".to_vec()), Some(Vec::new())]
    {
        let mut pc = Pc::new();
        pc.updates().prints = prints;
        let said = pc.session(whole_way(offer(1, &release(6, FILE))));
        assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("self_check"))));
        assert!(pc.updates().handed_over.is_empty());
        assert_eq!(pc.record().barred(), None, "it never took over");
        assert_eq!(pc.updates().on_disk(), None);
    }
    // The system does not start it, because of a policy or for another reason. The outcome tells the two apart.
    for (kind, reason) in
        [(std::io::ErrorKind::PermissionDenied, "not_allowed"), (std::io::ErrorKind::NotFound, "self_check")]
    {
        let mut pc = Pc::new();
        pc.updates().not_started = Some(kind);
        let said = pc.session(whole_way(offer(1, &release(6, FILE))));
        assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some(reason))));
        assert_eq!((pc.record().barred(), pc.updates().on_disk()), (None, None));
        assert!(pc.updates().handed_over.is_empty());
    }
    // One that does not end is stopped after 30 seconds, and no job begins meanwhile.
    let mut pc = Pc::new();
    pc.updates().prints = None;
    let mut does = whole_way(offer(1, &release(6, FILE)));
    let now = pc.driver.clock.unix_ms();
    let job = ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(a_transaction(7), now, now + HOUR))));
    does.extend([Next::Sends(job), Next::Waits(29_000), Next::Waits(1_000), Next::Waits(1)]);
    let said = pc.session(does);
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("self_check"))));
    assert_eq!((pc.updates().self_checks, pc.updates().stopped), (1, 1));
    let busy = JobAck::Refused { job_id: a_transaction(7), reason: AckReason::Busy };
    assert!(pc.sent.iter().any(|sent| sent.frame == AgentFrame::JobAck(busy.clone())), "UP-12, item 2");
}

#[test]
fn up_9_si_10_a_pc_in_the_mode_takes_no_candidate_that_does_not_know_it() {
    for (text, record, passes) in
        [(None, false, true), (Some("a trust line that nobody can read"), false, false), (None, true, false)]
    {
        let mut pc = Pc::new();
        if let Some(text) = text {
            let line = crate::trust::TrustText::Line(text.to_owned());
            pc.driver.set_trust_text(&line).expect("a configuration");
        }
        if record {
            pc.driver.storage.overwrite_raw(crate::trust::TRUST_RECORD_PATH, b"unreadable".to_vec());
        }
        let ignorant = SelfCheckAnswer { knows: Vec::new(), ..answer(6) };
        pc.updates().prints = ignorant.to_bytes().ok();
        pc.session(whole_way(offer(1, &release(6, FILE))));
        assert_eq!(pc.updates().handed_over.len(), usize::from(passes), "{text:?}, {record}");
    }
}

#[test]
fn up_13_the_agent_waits_for_a_quiet_moment_and_not_for_ever() {
    // Nothing is acknowledged: a server that does not answer never gets a PC to stop its agent.
    let mut pc = Pc::new();
    let mut silent = vec![Next::Sends(offer(1, &release(6, FILE)))];
    silent.extend((0..10).map(|_| Next::Waits(1_000)));
    let said = pc.session(silent);
    assert_eq!(said.last(), Some(&status(6, UpdateState::Verified, None)));
    assert_eq!(pc.updates().self_checks, 0);
    // Windows Installer is at work while the acknowledgment is fresh.
    pc.updates().installer_at_work.store(true, Ordering::SeqCst);
    let installer = Arc::clone(&pc.updates().installer_at_work);
    pc.session(vec![Next::Acks, Next::Waits(10_001)]);
    installer.store(false, Ordering::SeqCst);
    assert_eq!(pc.updates().self_checks, 0, "Windows Installer was at work");
    pc.session(vec![Next::Waits(1)]);
    assert_eq!(pc.updates().self_checks, 0, "it was another connection's");
    // After 6 hours it gives up, also without a connection, and says so on the next one.
    pc.driver.clock.advance_both_ms(6 * HOUR);
    let said = pc.session(Vec::new());
    assert_eq!(said, [status(6, UpdateState::Failed, Some("never_idle"))]);
    assert_eq!(pc.updates().on_disk(), None);
}

#[test]
fn up_13_each_thing_that_makes_a_moment_busy_is_enough() {
    let quiet = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(10_000) };
    assert!(quiet.is_quiet(false) && quiet.still_quiet(false));
    for busy in [
        Moment { at_work: true, ..quiet },
        Moment { connected: false, ..quiet },
        Moment { acknowledged_ago_ms: Some(10_001), ..quiet },
        Moment { acknowledged_ago_ms: None, ..quiet },
    ] {
        assert!(!busy.is_quiet(false), "{busy:?}");
    }
    assert!(!quiet.is_quiet(true) && !quiet.still_quiet(true), "Windows Installer is at work");
    // UP-12, item 3: after the self-check only the 10 seconds do not count any more.
    assert!(Moment { acknowledged_ago_ms: Some(60_000), ..quiet }.still_quiet(false));
    assert!(!Moment { acknowledged_ago_ms: None, ..quiet }.still_quiet(false), "it was another connection's");
    assert!(!Moment { at_work: true, ..quiet }.still_quiet(false));
    assert!(!Moment { connected: false, ..quiet }.still_quiet(false));
}

/// Jobs that never end.
#[derive(Debug)]
struct AlwaysAtWork;

impl JobOfferHandler for AlwaysAtWork {
    fn on_valid_offer(&mut self, offer: FullOffer, _server_now_ms: u64) -> JobAck {
        JobAck::Refused { job_id: offer.job_id, reason: AckReason::Busy }
    }

    fn is_busy_for_update(&self) -> bool {
        true
    }
}

#[test]
fn pr_130_no_update_goes_on_while_a_job_runs() {
    let driver = enrolled(45);
    let mut config = AgentLoopConfig::new("agent.test.invalid", OWN);
    config.release_keys = trusted(&[1]);
    let agent = AgentLoop::open_with_handler(config, &driver, AlwaysAtWork).expect("an agent");
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    transport.releases.push_back(Some(FILE.to_vec()));
    let mut pc = Pc { driver, transport, agent, sent: Vec::new() };
    let said = pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Verified, None)));
    assert_eq!(pc.updates().self_checks, 0);
}

#[test]
fn up_12_when_the_moment_is_gone_after_the_self_check_the_agent_takes_work_again() {
    let mut pc = Pc::new();
    pc.updates().prints = None;
    pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(1), Next::Acks, Next::Waits(1)]);
    assert_eq!(pc.updates().self_checks, 1);
    assert!(pc.agent.updates().holds_work(), "UP-12, item 2: no job begins from here on");
    // Windows Installer is at work when the candidate answers.
    pc.updates().prints = answer(6).to_bytes().ok();
    pc.driver.updates.as_ref().expect("an updater").installer_at_work.store(true, Ordering::SeqCst);
    pc.session(vec![Next::Waits(1)]);
    assert!(pc.updates().handed_over.is_empty());
    assert!(!pc.agent.updates().holds_work(), "it takes jobs again");
    pc.updates().installer_at_work.store(false, Ordering::SeqCst);
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1)]);
    assert_eq!((pc.updates().self_checks, pc.updates().handed_over.len()), (2, 1));
}

/// A notice to a user that is open or not (`WU-134`).
#[derive(Debug)]
struct OpenNotice(Arc<AtomicBool>);

impl NoticeBackend for OpenNotice {
    fn show(&mut self, _content: &NoticeContent, _waits_for_away: bool) {}
    fn withdraw(&mut self) {}
    fn ask(&mut self) -> u64 {
        0
    }
    fn facts(&self) -> Option<NoticeFacts> {
        None
    }
    fn is_open(&self, _now_ms: u64) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn up_13_no_update_goes_on_while_a_notice_is_open() {
    let mut pc = Pc::new();
    let is_open = Arc::new(AtomicBool::new(true));
    pc.driver.notices = Some(Box::new(OpenNotice(Arc::clone(&is_open))));
    pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(1), Next::Acks, Next::Waits(1)]);
    assert_eq!(pc.updates().self_checks, 0);
    is_open.store(false, Ordering::SeqCst);
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1)]);
    assert_eq!(pc.updates().self_checks, 1);
}

#[test]
fn up_9_an_answer_after_the_30_seconds_does_not_count_even_in_a_quiet_moment() {
    let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
    for (away_ms, handed_over) in [(29_999, 1), (30_000, 0)] {
        let mut driver = enrolled(45);
        let keys = trusted(&[1]);
        let own = Own { version: OWN, trusted: &keys };
        let mut engine = UpdateEngine::open(&driver);
        let manifest = sign_manifest(&release_key(1), &release(6, FILE)).expect("signs");
        engine.on_offer(&manifest, own, &mut driver);
        let mut fetch = |order: FetchOrder| {
            order.carry_out(|_, _, file, _| {
                file.write_all(FILE).expect("written");
                Ok(FILE.len() as u64)
            });
        };
        for _ in 0..3 {
            engine.tick(&mut driver, own, moment, Some(&mut fetch));
        }
        assert_eq!(driver.updates.as_ref().expect("an updater").self_checks, 1);
        driver.clock.advance_both_ms(away_ms);
        engine.tick(&mut driver, own, moment, Some(&mut fetch));
        assert_eq!(driver.updates.as_ref().expect("an updater").handed_over.len(), handed_over, "{away_ms}");
    }
}

#[test]
fn up_9_after_a_new_connection_the_candidate_is_asked_again() {
    let mut pc = Pc::new();
    pc.updates().prints = None;
    pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(1), Next::Acks, Next::Waits(1)]);
    // The agent was away for minutes, and the candidate had answered meanwhile.
    pc.updates().prints = answer(6).to_bytes().ok();
    pc.driver.clock.advance_both_ms(5 * MINUTE);
    pc.session(vec![Next::Waits(1)]);
    assert!(pc.updates().handed_over.is_empty());
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1)]);
    assert_eq!((pc.updates().self_checks, pc.updates().handed_over.len()), (2, 1));
}

#[test]
fn up_9_a_candidate_that_could_never_be_replaced_is_refused() {
    let without = |keys: Vec<String>| SelfCheckAnswer { release_keys: keys, ..answer(6) };
    for (keys, passes) in [(vec![], false), (vec![key_id(1)], false), (vec![key_id(1), key_id(2)], true)] {
        let mut pc = Pc::new();
        // This PC has retired key 1.
        pc.remember(|record| record.retire(&[key_id(1)]).expect("room"));
        let mut pc = pc.restarted();
        pc.updates().prints = without(keys.clone()).to_bytes().ok();
        pc.session(whole_way(offer(2, &release(6, FILE))));
        assert_eq!(pc.updates().handed_over.len(), usize::from(passes), "{keys:?}");
    }
}

#[test]
fn up_9_what_the_predecessor_cannot_read_either_is_no_fault_of_the_candidate() {
    let blind = SelfCheckAnswer { unreadable: vec!["trust".to_owned(), "x\n".to_owned()], ..answer(6) };
    for (here, passes) in [(vec![], false), (vec!["trust".to_owned()], false), (blind.unreadable.clone(), true)] {
        let mut pc = Pc::new();
        pc.updates().prints = blind.to_bytes().ok();
        pc.updates().unreadable_here.clone_from(&here);
        pc.session(whole_way(offer(1, &release(6, FILE))));
        assert_eq!(pc.updates().handed_over.len(), usize::from(passes), "{here:?}");
        let logged: Vec<_> = pc
            .driver
            .log
            .events()
            .into_iter()
            .filter_map(|event| if let LogEvent::CandidateCannotRead { file } = event { Some(file) } else { None })
            .collect();
        assert_eq!(logged, ["trust"], "a name that is not ours never reaches the log");
    }
}

#[test]
fn up_2_a_policy_that_comes_after_the_self_check_waits_until_it_is_clear_what_becomes_of_it() {
    let mut pc = Pc::new();
    pc.updates().prints = None;
    let document = policy_for(&pc);
    let policy = PolicySet { version: 1, sha256: Sha256Hex::of(&document), document: Bytes(document), statement: None };
    let mut does = whole_way(offer(1, &release(6, FILE)));
    does.extend([Next::Sends(ServerFrame::PolicySet(policy)), Next::Waits(1_000)]);
    pc.session(does);
    assert!(pc.agent.updates().holds_policy() && pc.agent.store().policy().is_none());
    let accepted = |pc: &Pc| pc.sent.iter().filter(|sent| matches!(sent.frame, AgentFrame::PolicyAck(_))).count();
    assert_eq!(accepted(&pc), 0, "it is not answered, so the server sends it again");
    // The candidate never answers, and the policy that comes now is taken in the same connection.
    let document = policy_for(&pc);
    let policy = PolicySet { version: 1, sha256: Sha256Hex::of(&document), document: Bytes(document), statement: None };
    pc.session(vec![Next::Sends(ServerFrame::PolicySet(policy)), Next::Waits(30_000), Next::Waits(1), Next::Waits(1)]);
    assert_eq!(accepted(&pc), 1);
    assert!(pc.agent.store().policy().is_some());
}

#[test]
fn q_170_a_release_goes_over_a_metered_connection_too() {
    let mut pc = Pc::new();
    pc.driver.metered_state = MeteredState::Metered;
    let said = pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(said, [status(6, UpdateState::Downloading, None), status(6, UpdateState::Verified, None)]);
    assert_eq!(pc.updates().handed_over.len(), 1);
    // Also when the connection becomes one on the way.
    let mut pc = Pc::new();
    pc.transport.stalls = true;
    pc.session(vec![Next::Sends(offer(1, &release(6, FILE))), Next::Waits(1), Next::Waits(1)]);
    pc.driver.metered_state = MeteredState::Metered;
    pc.session(vec![Next::Waits(1)]);
    pc.transport.stalled.pop().expect("an order").carry_out(|_, _, file, gives_up| {
        assert!(!gives_up());
        file.write_all(FILE).expect("written");
        Ok(FILE.len() as u64)
    });
    assert_eq!(pc.session(vec![Next::Waits(1), Next::Waits(1)]), [status(6, UpdateState::Verified, None)]);
}

#[test]
fn up_3_a_new_identity_does_not_speak_of_the_old_ones_update() {
    let mut pc = Pc::new();
    let outcome = Outcome::RolledBack(RollbackReason::TimeoutConnect);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    let mut pc = pc.restarted();
    // Also when the disk does not take it at first.
    let fault = WriteFault::CreateTemp(StorageError::NoSpace);
    pc.driver.storage.inject_fault(FaultRule::once(UPDATE_RECORD_PATH, fault));
    pc.agent.local_reset_identity(&mut pc.driver).expect("reset");
    let identity = IdentityState::Enrolled {
        device_id: a_transaction(0x23),
        public_key: SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]).public_key().to_bytes(),
        revoked: false,
        pending_reenroll: None,
    };
    pc.driver.keys.store_seed(KeySlot::Active, &[0x33; 32]).expect("a key");
    pc.agent.store_mut().save_identity(&pc.driver.storage, identity, &*pc.driver.rng).expect("an identity");
    assert!(pc.record().last_outcome().is_some(), "the disk was full");
    assert!(pc.session(vec![Next::Waits(2 * MINUTE), Next::Waits(1)]).is_empty());
    let record = pc.record();
    assert_eq!((record.last_outcome(), record.barred()), (None, Some(Version::new(1, 6, 0))));
    assert_eq!(record.last_transaction(), Some(&a_transaction(1)));
    assert!(pc.restarted().session(Vec::new()).is_empty());
}

#[test]
fn up_3_a_pc_that_enrolls_anew_does_not_speak_of_the_old_ones_update() {
    let mut pc = Pc::new();
    let outcome = Outcome::RolledBack(RollbackReason::TimeoutConnect);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    let mut pc = pc.restarted();
    let revoked = IdentityState::Enrolled {
        device_id: Id::from_bytes([0x22; 16]),
        public_key: SigningKey::from_seed(KeyFamily::Device, &[0x33; 32]).public_key().to_bytes(),
        revoked: true,
        pending_reenroll: None,
    };
    pc.agent.store_mut().save_identity(&pc.driver.storage, revoked, &*pc.driver.rng).expect("an identity");
    pc.driver.enrollment_token = Some(EnrollmentToken::from_random(&[7; 32]));
    let response = EnrollResponse { device_id: a_transaction(0x24), server_time_ms: pc.driver.clock.unix_ms() };
    pc.transport.push_enroll(Ok(EnrollResult::Enrolled(response)));
    let step = pc.agent.step(&mut pc.driver, &mut pc.transport);
    assert_eq!(step, LoopStep::Enrolled(a_transaction(0x24)));
    assert!(pc.session(Vec::new()).is_empty());
    assert_eq!((pc.record().last_outcome(), pc.record().barred()), (None, Some(Version::new(1, 6, 0))));
}

#[test]
fn pr_185_a_removal_that_the_console_asked_for_goes_before_the_update() {
    let mut pc = Pc::new();
    let removal =
        AgentUninstall { request_id: a_transaction(8), requested_at_ms: pc.driver.clock.unix_ms(), statement: None };
    // The candidate is being asked when the request arrives, so that waits. Then the update must not go on.
    pc.updates().prints = None;
    let mut does = whole_way(offer(1, &release(6, FILE)));
    does.extend([Next::Sends(ServerFrame::AgentUninstall(removal)), Next::Waits(1)]);
    pc.session(does);
    assert_eq!(pc.updates().self_checks, 1);
    pc.updates().prints = answer(6).to_bytes().ok();
    // On the next connection the candidate has answered, and the server acknowledges.
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1), Next::Waits(1)]);
    assert!(pc.updates().handed_over.is_empty());
}

#[test]
fn up_19_after_a_probation_the_waits_are_the_ordinary_ones_again() {
    let pc = Pc::new();
    pc.set_phase(Phase::Probation);
    let mut pc = pc.restarted();
    pc.set_phase(Phase::NoUpdate);
    pc.session(vec![Next::Waits(11_000), Next::Waits(1)]);
    let mut longest = 0;
    for _ in 0..12 {
        pc.transport.push_channel_error(TransportError::DnsFailed);
        if let LoopStep::SessionEnded { wait_ms, .. } = pc.agent.step(&mut pc.driver, &mut pc.transport) {
            longest = longest.max(wait_ms);
        }
    }
    assert!(longest > MINUTE, "PR-104: a fleet spreads its attempts through an outage, {longest}");
    assert!(!pc.transport.on_probation);
}

#[test]
fn up_10_what_cannot_be_laid_ready_ends_as_failed_and_the_key_stays_retired() {
    let mut pc = Pc::new();
    pc.updates().hand_over = Some(UpdateFailure::NotPrepared);
    let mut manifest = release(6, FILE);
    manifest.retired_keys = vec![key_id(2)];
    let said = pc.session(whole_way(offer(1, &manifest)));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("not_prepared"))));
    assert_eq!(pc.record().retired_keys(), [key_id(2)], "UP-4: whatever becomes of the update");
    assert_eq!(pc.record().failed_swaps(), 0, "UP-7: it did not get as far as `prepared`");
    assert!(!pc.agent.updates().holds_work());
    // If the keys cannot be written down, nothing is handed over.
    let mut pc = Pc::new();
    let fault = WriteFault::CreateTemp(StorageError::NoSpace);
    pc.driver.storage.inject_fault(FaultRule::persistent(UPDATE_RECORD_PATH, fault));
    let said = pc.session(whole_way(offer(1, &manifest)));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("not_prepared"))));
    assert!(pc.updates().handed_over.is_empty());
}

#[test]
fn up_3_an_unreadable_record_refuses_every_update_until_an_administrator_starts_a_new_one() {
    let mut pc = Pc::new();
    pc.remember(|record| record.bar(Version::new(1, 6, 0)));
    let good = pc.driver.storage.raw_file(UPDATE_RECORD_PATH).expect("a file");
    pc.driver.storage.overwrite_raw(UPDATE_RECORD_PATH, b"damaged".to_vec());
    let mut pc = pc.restarted();
    assert_eq!(pc.agent.updates().kept(), &Kept::Unreadable);
    assert_eq!(pc.refusal(offer(1, &release(7, FILE))), "record_unreadable");
    pc.driver.clock.advance_both_ms(10 * HOUR);
    pc.session(vec![Next::Acks, Next::Waits(2 * MINUTE), Next::Waits(MINUTE)]);
    assert_eq!(pc.driver.storage.raw_file(UPDATE_RECORD_PATH).as_deref(), Some(&b"damaged"[..]), "never by itself");

    let ask = |pc: &mut Pc, retired_keys: Vec<String>| {
        pc.driver.new_record_requests.push_back(NewRecordRequest { request_id: a_transaction(9), retired_keys });
        pc.session(vec![Next::Waits(1)]);
        pc.driver.new_record_answers.pop().expect("an answer")
    };
    assert_eq!(ask(&mut pc, vec!["not a key".to_owned()]), NewRecordOutcome::TooManyKeys);
    pc.driver.storage.inject_fault(FaultRule::once(UPDATE_RECORD_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    assert_eq!(ask(&mut pc, Vec::new()), NewRecordOutcome::NotStored);
    assert_eq!(ask(&mut pc, vec![key_id(2)]), NewRecordOutcome::Done);
    let record = pc.record();
    assert_eq!((record.barred(), record.proven(), record.retired_keys()), (None, Some(OWN), &[key_id(2)][..]));
    assert_eq!(pc.refusal(offer(2, &release(7, FILE))), "retired_key");
    // UP-21: one that can be read is not thrown away, also when that has only just become so.
    pc.driver.storage.overwrite_raw(UPDATE_RECORD_PATH, good);
    let mut pc = pc.restarted();
    assert_eq!(ask(&mut pc, Vec::new()), NewRecordOutcome::Readable);
    assert_eq!(pc.record().barred(), Some(Version::new(1, 6, 0)));
}

#[test]
fn up_3_a_version_is_proven_after_an_acknowledged_heartbeat_and_a_minute_and_never_during_an_update() {
    let mut pc = Pc::new();
    pc.session(vec![Next::Waits(2 * MINUTE), Next::Waits(MINUTE), Next::Waits(1)]);
    assert_eq!(pc.record().proven(), None, "nothing was acknowledged");
    pc.session(vec![Next::Acks, Next::Waits(2 * MINUTE), Next::Waits(1)]);
    assert_eq!(pc.record().proven(), Some(OWN));
    let written = pc.driver.storage.raw_file(UPDATE_RECORD_PATH);

    let pc = Pc::start(pc.driver, Version::new(1, 6, 0), &[1, 2]);
    pc.set_phase(Phase::Probation);
    let mut pc = Pc::start(pc.driver, Version::new(1, 6, 0), &[1, 2]);
    pc.session(vec![Next::Acks, Next::Waits(2 * MINUTE), Next::Waits(MINUTE)]);
    assert_eq!(pc.driver.storage.raw_file(UPDATE_RECORD_PATH), written, "only the recovery service writes it now");
}

#[test]
fn up_30_the_outcome_is_said_when_the_update_is_over_and_on_every_connection_after() {
    let pc = Pc::new();
    pc.set_phase(Phase::Beside);
    let mut pc = pc.restarted();
    assert_eq!(pc.refusal(offer(1, &release(6, FILE))), "busy", "the predecessor beside an open update");
    // The recovery service ends it during a connection.
    let outcome = Outcome::RolledBack(RollbackReason::TimeoutAck);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    pc.set_phase(Phase::NoUpdate);
    let rolled_back = status(6, UpdateState::RolledBack, Some("timeout_ack"));
    let said = pc.session(vec![Next::Waits(10_000), Next::Waits(1)]);
    assert_eq!(said, [rolled_back], "UP-30: at once");
    for _ in 0..2 {
        assert_eq!(pc.session(Vec::new()), [status(6, UpdateState::RolledBack, Some("timeout_ack"))]);
    }
    // It comes after `hello`, and to a server that does not know it nothing is said.
    let place = |pc: &Pc, wanted: fn(&AgentFrame) -> bool| pc.sent.iter().position(|sent| wanted(&sent.frame));
    let hello = place(&pc, |frame| matches!(frame, AgentFrame::Hello(_)));
    assert!(hello < place(&pc, |frame| matches!(frame, AgentFrame::UpdateStatus(_))));
    assert!(pc.session_with(AgentLoopConfig::new("x.invalid", OWN).features, Vec::new()).is_empty());
}

#[test]
fn up_30_while_an_update_is_under_way_nothing_is_said_of_the_last_one() {
    let mut pc = Pc::new();
    pc.remember(|record| {
        record.end(&a_transaction(1), Version::new(1, 6, 0), Outcome::Failed(UpdateFailure::Interrupted));
    });
    let mut pc = pc.restarted();
    let failed = status(6, UpdateState::Failed, Some("interrupted"));
    assert_eq!(pc.session(Vec::new()), std::slice::from_ref(&failed));
    // A second try of the same version, and its connection comes and goes while the agent waits for a quiet moment.
    let mut tries = vec![Next::Sends(offer(1, &release(6, FILE)))];
    tries.extend((0..10).map(|_| Next::Waits(1_000)));
    let said = pc.session(tries);
    assert_eq!(said.first(), Some(&failed));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Verified, None)));
    assert_eq!(pc.session(vec![Next::Waits(1)]), [], "the server would take it for the end of this one");

    // The candidate on probation, and its predecessor beside an update that is not over.
    for phase in [Phase::Probation, Phase::Beside] {
        pc.set_phase(phase);
        pc = pc.restarted();
        assert_eq!(pc.session(vec![Next::Waits(1)]), [], "{phase:?}");
    }
    pc.set_phase(Phase::NoUpdate);
    let mut pc = pc.restarted();
    assert_eq!(pc.session(Vec::new()), [failed]);
}

#[test]
fn up_19_a_candidate_on_probation_takes_no_work_and_stores_nothing() {
    let pc = Pc::new();
    pc.set_phase(Phase::Probation);
    let mut pc = pc.restarted();
    let now = pc.driver.clock.unix_ms();
    let document = policy_for(&pc);
    let policy = ServerFrame::PolicySet(PolicySet {
        version: 1,
        sha256: Sha256Hex::of(&document),
        document: Bytes(document.clone()),
        statement: None,
    });
    let everything = |policy: ServerFrame| {
        vec![
            Next::Sends(ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(a_transaction(7), now, now + HOUR))))),
            Next::Sends(offer(1, &release(7, FILE))),
            Next::Sends(ServerFrame::AgentUninstall(AgentUninstall {
                request_id: a_transaction(8),
                requested_at_ms: now,
                statement: None,
            })),
            Next::Sends(policy),
            Next::Waits(1),
        ]
    };
    let said = pc.session(everything(policy.clone()));
    assert_eq!(
        said,
        [UpdateStatus { version: Version::new(0, 0, 0), state: UpdateState::Refused, reason: Some("busy".to_owned()) }]
    );
    // UP-18, PR-59: the first heartbeat comes at once.
    let kinds: Vec<&str> = pc.sent.iter().map(|sent| sent.frame.type_name()).collect();
    assert_eq!(kinds[..2], ["hello", "heartbeat"]);
    let busy = JobAck::Refused { job_id: a_transaction(7), reason: AckReason::Busy };
    assert!(pc.sent.iter().any(|sent| sent.frame == AgentFrame::JobAck(busy.clone())));
    for silent in ["policy.ack", "agent.uninstall_report", "error"] {
        assert!(!kinds.contains(&silent), "{silent}: {kinds:?}");
    }
    assert!(pc.agent.store().policy().is_none());
    assert!(pc.transport.on_probation, "UP-19: shorter steps");
    assert!(pc.driver.remote_uninstall_requests.lock().expect("a list").is_empty());

    // The update ends during a connection: what this connection has sent is taken now, and the newest counts.
    let phase = Arc::clone(&pc.driver.update_phase);
    let old = ServerFrame::PolicySet(PolicySet {
        version: 0,
        sha256: Sha256Hex::of(b"{}"),
        document: Bytes(b"{}".to_vec()),
        statement: None,
    });
    *phase.lock().expect("a phase") = Phase::NoUpdate;
    pc.driver.clock.advance_both_ms(1);
    let mut does = vec![Next::Sends(old), Next::Sends(policy)];
    does.extend([Next::Waits(9_000), Next::Waits(2_000), Next::Waits(1)]);
    // The offline wait after the last session has looked already, so begin again on probation.
    *phase.lock().expect("a phase") = Phase::Probation;
    let mut pc = pc.restarted();
    *phase.lock().expect("a phase") = Phase::NoUpdate;
    pc.session(does);
    let acks: Vec<_> = pc
        .sent
        .iter()
        .filter_map(|sent| if let AgentFrame::PolicyAck(ack) = &sent.frame { Some(ack.accepted) } else { None })
        .collect();
    assert_eq!(acks, [true], "one answer, to the newest");
    assert_eq!(pc.agent.store().policy().map(|policy| policy.sha256), Some(Sha256Hex::of(&document)));
}

fn policy_for(pc: &Pc) -> Vec<u8> {
    let device = pc.agent.store().identity().device_id().expect("an identity");
    super::cache_and_loop::make_policy_doc(device, &[("defender", "1.0")], "x")
}

#[test]
fn up_19_once_it_stays_a_candidate_takes_jobs_and_what_is_to_be_stored_still_waits() {
    let pc = Pc::new();
    pc.set_phase(Phase::Committed);
    let mut pc = pc.restarted();
    let now = pc.driver.clock.unix_ms();
    let document = policy_for(&pc);
    let policy = PolicySet { version: 1, sha256: Sha256Hex::of(&document), document: Bytes(document), statement: None };
    pc.session(vec![
        Next::Sends(ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(a_transaction(7), now, now + HOUR))))),
        Next::Sends(ServerFrame::PolicySet(policy)),
        Next::Waits(1),
    ]);
    let accepted = JobAck::Accepted { job_id: a_transaction(7) };
    assert!(pc.sent.iter().any(|sent| sent.frame == AgentFrame::JobAck(accepted.clone())));
    assert!(pc.agent.store().policy().is_none());
}

#[test]
fn up_19_the_waits_of_a_candidate_are_short_and_a_wait_that_the_server_states_holds() {
    use crate::retry::{ConnectionEnding, ReconnectBackoff};
    use ownrmm_proto::channel::ByeReason;
    let driver = SimulatedDriver::new(3);
    let mut backoff = ReconnectBackoff::new();
    backoff.set_on_probation(true);
    let mut wait = |ending: &ConnectionEnding| backoff.next_wait_ms(ending, 0, false, driver.rng()).expect("a wait");
    for _ in 0..200 {
        for ending in [ConnectionEnding::NetworkError, ConnectionEnding::Timeout, ConnectionEnding::CloseCode(4401)] {
            assert!((2_000..=10_000).contains(&wait(&ending)), "{ending:?}");
        }
        let bye = ConnectionEnding::Bye { reason: ByeReason::Restart, retry_after_s: 30 };
        assert!((32_000..=40_000).contains(&wait(&bye)));
    }
    assert!(wait(&ConnectionEnding::CloseCode(4403)) > HOUR / 2, "a revoked agent has nothing to hurry for");
    backoff.set_on_probation(false);
    let first = backoff.next_wait_ms(&ConnectionEnding::NetworkError, 0, false, driver.rng()).expect("a wait");
    assert!((1_000..=30_000).contains(&first), "PR-104 begins where it was");
    let timeouts = crate::transport::TransportTimeouts::PROTOCOL_DEFAULTS.on_probation();
    let step = std::time::Duration::from_secs(15);
    assert_eq!((timeouts.connect, timeouts.tls, timeouts.headers), (step, step, step));
}

#[test]
fn up_9_the_self_check_names_each_file_that_it_cannot_read_and_writes_nothing() {
    let mut pc = Pc::new();
    pc.remember(|record| record.bar(Version::new(1, 6, 0)));
    let now = pc.driver.clock.unix_ms();
    let job = ServerFrame::JobOffer(JobOffer::Full(Box::new(make_offer(a_transaction(7), now, now + HOUR))));
    let document = policy_for(&pc);
    let policy = PolicySet { version: 1, sha256: Sha256Hex::of(&document), document: Bytes(document), statement: None };
    pc.session(vec![Next::Sends(job), Next::Sends(ServerFrame::PolicySet(policy)), Next::Waits(1)]);
    let schemas = pc.driver.policy_schemas();
    let storage = &pc.driver.storage;
    let look = || unreadable_state(storage, None, &schemas);
    let before: Vec<_> = storage.all_paths().into_iter().map(|path| (storage.raw_file(&path), path)).collect();
    assert_eq!(look(), Vec::<String>::new());
    let mut named = 0;
    for (path, name) in [
        ("identity.cache", "identity"),
        ("policy.cache", "policy"),
        ("journal.cache", "journal"),
        ("results.spool", "results"),
        ("inventory.cache", "inventory"),
        ("defender_state.cache", "defender_state"),
        ("policy_reports.spool", "policy_reports"),
        ("patch_state.cache", "patch_state"),
        ("patch_journal.cache", "patch_journal"),
        ("trust.cache", "trust"),
        (UPDATE_RECORD_PATH, "update_record"),
        ("jobs/07070707-0707-0707-0707-070707070707/params.bin", "jobs"),
    ] {
        let good = storage.raw_file(path);
        storage.overwrite_raw(path, b"from a newer version".to_vec());
        let found = look();
        assert!(found.contains(&name.to_owned()), "{path}: {found:?}");
        named += 1;
        match good {
            Some(good) => storage.overwrite_raw(path, good),
            None => crate::os::Storage::remove_file(storage, path).expect("removed"),
        }
    }
    assert_eq!(named, 12);
    let output = "jobs/07070707-0707-0707-0707-070707070707/output.spool";
    storage.overwrite_raw(output, b"from a newer version".to_vec());
    assert_eq!(look(), ["jobs"]);
    crate::os::Storage::remove_file(storage, output).expect("removed");
    // UP-2: a policy in a schema that the candidate does not enforce is one that it cannot read.
    assert_eq!(unreadable_state(storage, None, &std::collections::BTreeMap::new()), ["policy"]);
    let after: Vec<_> = storage.all_paths().into_iter().map(|path| (storage.raw_file(&path), path)).collect();
    assert_eq!(before, after, "it wrote nothing");
}

#[test]
fn up_10_up_12_nothing_is_tried_out_before_both_copies_lie_there() {
    let mut pc = Pc::new();
    pc.updates().copies = None;
    pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(pc.updates().self_checks, 0);
    assert!(!pc.agent.updates().holds_work(), "the agent works meanwhile");
    pc.updates().copies = Some(Ok(()));
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1), Next::Waits(1)]);
    assert_eq!(pc.updates().handed_over.len(), 1);

    let mut pc = Pc::new();
    pc.updates().copies = Some(Err(UpdateFailure::DiskFull));
    let said = pc.session(whole_way(offer(1, &release(6, FILE))));
    assert_eq!(said.last(), Some(&status(6, UpdateState::Failed, Some("disk_full"))));
    assert_eq!(pc.updates().self_checks, 0);
}

fn candidate_on_probation() -> Pc {
    let pc = Pc::new();
    pc.set_phase(Phase::Probation);
    pc.restarted()
}

fn interrupted_attempt(pc: &mut Pc, during: ChannelStep, error: TransportError) -> (Stage, RollbackReason) {
    let expected = error.to_connection_ending();
    match during {
        ChannelStep::Connection => pc.transport.push_channel_error(error),
        ChannelStep::Handshake => pc.transport.push_handshake_error(error),
        ChannelStep::Setup => pc.transport.push_setup_error(pc.welcome(pc.features()), error),
    }
    let step = pc.agent.step(&mut pc.driver, &mut pc.transport);
    assert!(matches!(step, LoopStep::SessionEnded { ending, .. } if ending == expected));
    let stage = pc.updates().health.last().expect("the candidate reported progress").0;
    (stage, stage.too_late())
}

#[test]
fn up_18_a_redirect_during_proxy_connect_does_not_reach_the_server() {
    let mut pc = candidate_on_probation();
    let progress =
        interrupted_attempt(&mut pc, ChannelStep::Connection, TransportError::RedirectRefused { status: 302 });
    assert_eq!(progress, (Stage::Started, RollbackReason::TimeoutConnect));
}

#[test]
fn up_18_a_reset_during_http_upgrade_does_not_undo_tls() {
    let mut pc = candidate_on_probation();
    let progress = interrupted_attempt(
        &mut pc,
        ChannelStep::Handshake,
        TransportError::TcpFailed(std::io::ErrorKind::ConnectionReset),
    );
    assert_eq!(progress, (Stage::Reached, RollbackReason::TimeoutWelcome));
}

#[test]
fn up_18_a_reset_after_accepting_welcome_still_waits_for_an_acknowledgment() {
    let mut pc = candidate_on_probation();
    let progress = interrupted_attempt(
        &mut pc,
        ChannelStep::Setup,
        TransportError::TcpFailed(std::io::ErrorKind::ConnectionReset),
    );
    assert_eq!(progress, (Stage::Welcomed, RollbackReason::TimeoutAck));
    assert!(pc.agent.time_estimator().estimate_ms(pc.driver.mono_clock().now_ms()).is_some());
    assert!(!pc.driver.log.events().iter().any(|event| matches!(event, LogEvent::ChannelAuthenticated { .. })));
}

#[test]
fn up_18_a_later_attempt_keeps_the_furthest_progress_until_a_heartbeat_is_acknowledged() {
    let mut pc = candidate_on_probation();
    // The same errors in the other stages: a reset during CONNECT, then a redirect during HTTP upgrade.
    let reset = interrupted_attempt(
        &mut pc,
        ChannelStep::Connection,
        TransportError::TcpFailed(std::io::ErrorKind::ConnectionReset),
    );
    assert_eq!(reset, (Stage::Started, RollbackReason::TimeoutConnect));
    let redirect =
        interrupted_attempt(&mut pc, ChannelStep::Handshake, TransportError::RedirectRefused { status: 302 });
    assert_eq!(redirect, (Stage::Reached, RollbackReason::TimeoutWelcome));
    assert_eq!(interrupted_attempt(&mut pc, ChannelStep::Connection, TransportError::DnsFailed), redirect);
    pc.session(vec![Next::Waits(1)]);
    let after_welcome = interrupted_attempt(&mut pc, ChannelStep::Connection, TransportError::DnsFailed);
    assert_eq!(after_welcome, (Stage::Welcomed, RollbackReason::TimeoutAck));
    pc.session(vec![Next::Acks, Next::Waits(1)]);
    let stages = pc.updates().health.iter().map(|(stage, _)| *stage).collect::<Vec<_>>();
    assert_eq!(stages, [Stage::Started, Stage::Reached, Stage::Welcomed, Stage::Acknowledged]);
}

#[test]
fn up_18_a_candidate_says_how_far_it_has_come_and_tries_again_when_it_cannot() {
    let stages = |pc: &mut Pc| pc.updates().health.iter().map(|(stage, _)| *stage).collect::<Vec<_>>();
    let mut pc = candidate_on_probation();
    pc.transport.push_channel_error(TransportError::DnsFailed);
    pc.agent.step(&mut pc.driver, &mut pc.transport);
    assert_eq!(stages(&mut pc), [Stage::Started]);
    pc.transport.push_handshake_error(TransportError::ChannelClosed { code: None });
    pc.agent.step(&mut pc.driver, &mut pc.transport);
    assert_eq!(stages(&mut pc), [Stage::Started, Stage::Reached]);
    pc.session(vec![Next::Waits(1), Next::Waits(1), Next::Acks, Next::Waits(1), Next::Acks, Next::Waits(1)]);
    assert_eq!(stages(&mut pc), [Stage::Started, Stage::Reached, Stage::Welcomed, Stage::Acknowledged]);
    pc.session(vec![Next::Acks, Next::Waits(1)]);
    assert_eq!(stages(&mut pc).len(), 4, "only the first acknowledgment counts");

    // What it could not write it writes later, with the time at which it happened.
    let mut pc = candidate_on_probation();
    pc.updates().no_room_for_health = true;
    let begun_ms = pc.driver.awake_ms();
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1), Next::Waits(1)]);
    let acknowledged_ms = pc.driver.awake_ms();
    let most = usize::try_from((acknowledged_ms - begun_ms) / 1_000).expect("few") + 4;
    assert!((2..=most).contains(&pc.updates().health_tries), "once a second, and not at every turn");
    pc.updates().no_room_for_health = false;
    pc.driver.clock.advance_both_ms(5_000);
    pc.session(vec![Next::Waits(1_001), Next::Waits(1)]);
    let (stage, at_ms) = *pc.updates().health.last().expect("written");
    assert!(stage == Stage::Acknowledged && at_ms <= acknowledged_ms, "{at_ms}, not after {acknowledged_ms}");

    // Whoever is no candidate says nothing.
    let mut pc = Pc::new();
    pc.session(vec![Next::Acks, Next::Waits(1), Next::Waits(1)]);
    assert_eq!(pc.updates().health_tries, 0);
}

#[test]
fn up_24_an_agent_beside_an_open_update_looks_after_it_and_hears_when_it_is_over() {
    let pc = Pc::new();
    pc.set_phase(Phase::Beside);
    let mut pc = pc.restarted();
    let begun_ms = pc.driver.awake_ms();
    pc.session(vec![Next::Waits(1), Next::Waits(1), Next::Waits(10_001), Next::Waits(1)]);
    let most = usize::try_from((pc.driver.awake_ms() - begun_ms) / 10_000).expect("few");
    assert!((1..=most).contains(&pc.updates().tended), "every 10 seconds");
    // The recovery service has written the outcome, and wakes the agent.
    let outcome = Outcome::RolledBack(RollbackReason::TimeoutConnect);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    pc.set_phase(Phase::NoUpdate);
    pc.driver.update_wake = true;
    let said = pc.session(vec![Next::Waits(1), Next::Waits(1)]);
    assert!(said.contains(&status(6, UpdateState::RolledBack, Some("timeout_connect"))), "{said:?}");
}

#[test]
fn up_24_an_agent_that_did_not_know_of_an_update_hears_when_it_is_over() {
    let mut pc = Pc::new();
    pc.session(vec![Next::Waits(1), Next::Waits(1)]);
    // The recovery service ends an update that this process has not seen, and wakes it.
    let outcome = Outcome::Failed(UpdateFailure::SwapDenied);
    pc.remember(|record| record.end(&a_transaction(1), Version::new(1, 6, 0), outcome));
    *pc.updates().candidate.lock().expect("the file") = Some(b"what is left".to_vec());
    pc.driver.update_wake = true;
    let said = pc.session(vec![Next::Waits(1), Next::Waits(1)]);
    let told = status(6, UpdateState::Failed, Some("swap_denied"));
    assert!(said.contains(&told), "{said:?}");
    assert_eq!(pc.updates().on_disk(), None);
    // The same wake comes for every request of an administrator, and says nothing then.
    let before = pc.updates().tended;
    pc.driver.update_wake = true;
    let said = pc.session(vec![Next::Waits(1), Next::Waits(1)]);
    assert_eq!(said, [told], "once, at the start of the connection");
    assert_eq!(pc.updates().tended, before);
}

#[test]
fn up_3_a_new_record_knows_the_transaction_that_is_left_in_the_folder() {
    let pc = Pc::new();
    pc.driver.storage.overwrite_raw(UPDATE_RECORD_PATH, b"damaged".to_vec());
    let mut pc = pc.restarted();
    pc.updates().known_transaction = Some(a_transaction(4));
    pc.driver
        .new_record_requests
        .push_back(NewRecordRequest { request_id: a_transaction(9), retired_keys: Vec::new() });
    pc.session(vec![Next::Waits(1)]);
    assert_eq!(pc.record().last_transaction(), Some(&a_transaction(4)));
}

#[test]
fn up_24_an_agent_without_a_connection_still_deletes_what_an_update_has_left() {
    let mut driver = enrolled(45);
    let updates = driver.updates.as_mut().expect("an updater");
    *updates.candidate.lock().expect("the file") = Some(b"what is left".to_vec());
    // The recovery service is just ending, and runs from the folder.
    updates.held_for = 1;
    let mut engine = UpdateEngine::open(&driver);
    let keys = trusted(&[1]);
    let own = Own { version: OWN, trusted: &keys };
    engine.tick(&mut driver, own, Moment::offline(false), None);
    // Nothing else may wake the agent for minutes.
    let again_ms = engine.looks_again_in(250).expect("it asks again by itself");
    assert!((1_000..=10_000).contains(&again_ms), "{again_ms}");
    driver.clock.advance_both_ms(again_ms);
    engine.tick(&mut driver, own, Moment::offline(false), None);
    assert_eq!(driver.updates.as_ref().and_then(SimulatedUpdates::on_disk), None);
    assert_eq!(engine.looks_again_in(250), None, "and is quiet then");
}

#[test]
fn f184_pr_151_up_30_transient_unreadable_record_at_end_emits_outcome_on_same_connection() {
    let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
    let keys = trusted(&[1, 2]);
    let own = Own { version: OWN, trusted: &keys };

    // Case 1: Open update finishes while `update-trust.cache` has a transient read error;
    // when readability returns on the SAME connection (`+AGAIN_MS`), the outcome is emitted once.
    let mut driver = enrolled(45);
    *driver.update_phase.lock().expect("phase") = Phase::Beside;
    let mut engine = UpdateEngine::open(&driver);
    engine.on_session_start();
    assert_eq!(engine.next_report(), None);

    let mut record = UpdateRecord::default();
    record.end(&a_transaction(1), Version::new(1, 6, 0), Outcome::RolledBack(RollbackReason::TimeoutAck));
    crate::update::write_record(driver.storage(), driver.rng(), &record).expect("written");
    *driver.update_phase.lock().expect("phase") = Phase::NoUpdate;

    // Persistent read fault during the tick where phase transitions to NoUpdate.
    driver.storage.inject_read_fault_persistent(UPDATE_RECORD_PATH, StorageError::Io(std::io::ErrorKind::Other));
    driver.clock.advance_both_ms(10_000);
    assert!(engine.tick(&mut driver, own, moment, None), "phase changed to NoUpdate");
    assert_eq!(engine.kept(), &Kept::Unreadable);
    assert_eq!(engine.next_report(), None, "cannot read outcome yet");

    // Readability returns on the SAME live connection; after AGAIN_MS, keep_up -> read_again recovers and reports.
    driver.storage.clear_faults();
    driver.clock.advance_both_ms(MINUTE);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(
        engine.next_report(),
        Some(status(6, UpdateState::RolledBack, Some("timeout_ack"))),
        "recovered outcome must be emitted on the current live connection"
    );
    assert_eq!(engine.next_report(), None, "emitted only once on the current connection");
    // Further ticks on the same connection do not duplicate the report.
    driver.clock.advance_both_ms(2 * MINUTE);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(engine.next_report(), None);
    // Subsequent reconnect still reports the last outcome normally (`UP-30`).
    engine.on_session_start();
    assert_eq!(engine.next_report(), Some(status(6, UpdateState::RolledBack, Some("timeout_ack"))));

    // Case 2: If identity resets before recovery, the old identity's outcome is never replayed (`UP-3`).
    let mut driver = enrolled(46);
    *driver.update_phase.lock().expect("phase") = Phase::Beside;
    let mut engine = UpdateEngine::open(&driver);
    engine.on_session_start();
    let mut record = UpdateRecord::default();
    record.end(&a_transaction(2), Version::new(1, 6, 0), Outcome::RolledBack(RollbackReason::TimeoutConnect));
    crate::update::write_record(driver.storage(), driver.rng(), &record).expect("written");
    *driver.update_phase.lock().expect("phase") = Phase::NoUpdate;
    driver.storage.inject_read_fault_persistent(UPDATE_RECORD_PATH, StorageError::Io(std::io::ErrorKind::Other));
    driver.clock.advance_both_ms(10_000);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(engine.next_report(), None);
    engine.on_new_identity(&driver);
    driver.storage.clear_faults();
    driver.clock.advance_both_ms(MINUTE);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(engine.next_report(), None, "old identity outcome must never be replayed");

    // Case 3: An active update's prior outcome is never emitted while working (`UP-30`).
    let mut driver = enrolled(47);
    let mut record = UpdateRecord::default();
    record.end(&a_transaction(3), Version::new(1, 6, 0), Outcome::Failed(UpdateFailure::Interrupted));
    crate::update::write_record(driver.storage(), driver.rng(), &record).expect("written");
    driver.storage.inject_read_fault_persistent(UPDATE_RECORD_PATH, StorageError::Io(std::io::ErrorKind::Other));
    let mut engine = UpdateEngine::open(&driver);
    engine.on_session_start();
    driver.storage.clear_faults();
    driver.clock.advance_both_ms(MINUTE);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(engine.next_report(), None, "not triggered without a pending outcome from an ending update");
}

#[test]
fn f552_up_7_pr_7_pr_211_post_rate_limit_terminal_http_errors_fail_immediately() {
    let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
    let keys = trusted(&[1]);
    let own = Own { version: OWN, trusted: &keys };

    // Terminal HTTP answers after an initial 503/429 must end the try immediately with Failed(download),
    // never looping for an hour as NotReached.
    for follow_up in [
        TransportError::RedirectRefused { status: 302 },
        TransportError::CaptivePortal { status: 404 },
        TransportError::UnsupportedContentEncoding,
        TransportError::CaptivePortal { status: 503 },
        TransportError::UnexpectedHttpStatus { status: 404 },
    ] {
        let mut driver = enrolled(45);
        let mut engine = UpdateEngine::open(&driver);
        engine.on_offer(&sign_manifest(&release_key(1), &release(6, FILE)).expect("signs"), own, &mut driver);
        let mut requests = 0usize;
        let mut reports = Vec::new();
        for _ in 0..200 {
            let mut fetch = |order: FetchOrder| {
                requests += 1;
                let err = if requests == 1 {
                    TransportError::RateLimited { retry_after_s: Some(30) }
                } else {
                    follow_up.clone()
                };
                order.carry_out(|_, _, _, _| Err(err));
            };
            engine.tick(&mut driver, own, moment, Some(&mut fetch));
            while let Some(report) = engine.next_report() {
                reports.push(report);
            }
            driver.clock.advance_both_ms(1_000);
        }
        assert_eq!(requests, 2, "{follow_up:?}: must not retry past the terminal HTTP response");
        assert_eq!(
            reports.last(),
            Some(&status(6, UpdateState::Failed, Some("download"))),
            "{follow_up:?}: must fail immediately as download"
        );
        assert!(!engine.is_working(), "{follow_up:?}: engine must be idle");
    }

    // Genuine network non-answers and 5xx with no bytes received still retry after 503/429 and succeed.
    for transient in [
        TransportError::TcpFailed(std::io::ErrorKind::ConnectionReset),
        TransportError::Timeout(crate::transport::TimeoutStage::HttpHeaders),
        TransportError::UnexpectedHttpStatus { status: 502 },
    ] {
        let mut driver = enrolled(45);
        let mut engine = UpdateEngine::open(&driver);
        engine.on_offer(&sign_manifest(&release_key(1), &release(6, FILE)).expect("signs"), own, &mut driver);
        let mut requests = 0usize;
        let mut reached = UpdateState::Downloading;
        for _ in 0..200 {
            let mut fetch = |order: FetchOrder| {
                requests += 1;
                order.carry_out(|_, _, file, _| match requests {
                    1 => Err(TransportError::RateLimited { retry_after_s: Some(30) }),
                    2 => Err(transient.clone()),
                    _ => {
                        file.write_all(FILE).expect("written");
                        Ok(FILE.len() as u64)
                    }
                });
            };
            engine.tick(&mut driver, own, moment, Some(&mut fetch));
            while let Some(report) = engine.next_report() {
                reached = report.state;
            }
            driver.clock.advance_both_ms(1_000);
        }
        assert_eq!((requests, reached), (3, UpdateState::Verified), "{transient:?}: must retry and succeed");
    }
}

#[test]
fn f608_up_9_pr_151_missing_identity_cache_refuses_self_check() {
    use ownrmm_proto::update::SelfCheckNeeds;

    // Case 1: Enrolled PC whose `identity.cache` is missing (both with and without `policy.cache`).
    for with_policy in [false, true] {
        let mut pc = Pc::new();
        if with_policy {
            let document = policy_for(&pc);
            let policy =
                PolicySet { version: 1, sha256: Sha256Hex::of(&document), document: Bytes(document), statement: None };
            pc.session(vec![Next::Sends(ServerFrame::PolicySet(policy)), Next::Waits(1)]);
        }
        let schemas = pc.driver.policy_schemas();
        let storage = &pc.driver.storage;
        crate::os::Storage::remove_file(storage, "identity.cache").expect("removed identity.cache");

        let unreadable = unreadable_state(storage, None, &schemas);
        assert!(
            unreadable.iter().any(|name| name == "identity"),
            "with_policy={with_policy}: missing identity.cache must appear in unreadable_state: {unreadable:?}"
        );
        let candidate_answer = SelfCheckAnswer { unreadable: unreadable.clone(), ..answer(6) };
        assert_eq!(
            candidate_answer.judge(&release(6, FILE), SelfCheckNeeds::default(), &[], &unreadable),
            Err(UpdateFailure::SelfCheck),
            "with_policy={with_policy}: missing identity.cache must never be excused even when both see it"
        );
    }

    // Case 2 (control): Valid `identity.cache` present while all optional state files are absent -> allowed.
    let pc = Pc::new();
    let schemas = pc.driver.policy_schemas();
    let storage = &pc.driver.storage;
    for path in storage.all_paths() {
        if path != "identity.cache" {
            let _ = crate::os::Storage::remove_file(storage, &path);
        }
    }
    let unreadable = unreadable_state(storage, None, &schemas);
    assert_eq!(unreadable, Vec::<String>::new(), "absent optional files remain excused when identity.cache is valid");
    assert_eq!(
        answer(6).judge(&release(6, FILE), SelfCheckNeeds::default(), &[], &unreadable),
        Ok(()),
        "self-check passes when identity.cache is present and optional files are absent"
    );
}

#[test]
fn f462_up_9_self_check_timeout_stops_cleans_up_and_ignores_late_answer() {
    use ownrmm_proto::update::SELF_CHECK_MS;

    let moment = Moment { at_work: false, connected: true, acknowledged_ago_ms: Some(0) };
    let keys = trusted(&[1, 2]);
    let own = Own { version: OWN, trusted: &keys };

    let mut driver = enrolled(48);
    {
        let updates = driver.updates.as_mut().expect("an updater");
        // Self-check stays pending/unresponsive and the killed binary briefly holds the folder on first discard.
        updates.prints = None;
        updates.held_for = 1;
    }

    let mut engine = UpdateEngine::open(&driver);
    let manifest_6 = release(6, FILE);
    engine.on_offer(&sign_manifest(&release_key(1), &manifest_6).expect("signs"), own, &mut driver);

    let mut fetch_ok = |order: FetchOrder| {
        order.carry_out(|_, _, file, _| {
            file.write_all(FILE).expect("written");
            Ok(FILE.len() as u64)
        });
    };
    // Tick 1: Accepted -> Fetching (completes synchronously via closure).
    engine.tick(&mut driver, own, moment, Some(&mut fetch_ok));
    // Tick 2: Fetching -> Waiting (copies ready).
    engine.tick(&mut driver, own, moment, None);
    // Tick 3: Waiting -> Checking (starts self-check).
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(driver.updates.as_ref().expect("an updater").self_checks, 1);
    assert!(engine.holds_work() && engine.holds_policy() && engine.holds_trust());
    while engine.next_report().is_some() {}

    // At SELF_CHECK_MS - 1 ms, still waiting without stopping.
    driver.clock.advance_both_ms(SELF_CHECK_MS - 1);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(driver.updates.as_ref().expect("an updater").stopped, 0);
    assert_eq!(engine.next_report(), None);
    assert!(engine.is_working() && engine.holds_work());

    // At exact SELF_CHECK_MS, transitions promptly to Failed(self_check), calls stop_self_check(), and releases holds.
    driver.clock.advance_both_ms(1);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(driver.updates.as_ref().expect("an updater").stopped, 1);
    assert_eq!(engine.next_report(), Some(status(6, UpdateState::Failed, Some("self_check"))));
    assert!(!engine.is_working());
    assert!(!engine.holds_work() && !engine.holds_policy() && !engine.holds_trust());
    assert!(driver.updates.as_ref().expect("an updater").handed_over.is_empty());

    // A late valid answer arriving after stop_self_check() is completely ignored, and deferred cleanup finishes.
    driver.updates.as_mut().expect("an updater").prints = answer(6).to_bytes().ok();
    driver.clock.advance_both_ms(1_000);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(engine.next_report(), None, "late answer must be ignored");
    assert!(driver.updates.as_ref().expect("an updater").handed_over.is_empty(), "late answer must not hand over");
    assert_eq!(
        driver.updates.as_ref().and_then(SimulatedUpdates::on_disk),
        None,
        "deferred discard removes candidate once the terminated tree releases the file"
    );

    // A subsequent valid offer on the same engine proceeds normally.
    let manifest_7 = release(7, FILE);
    driver.updates.as_mut().expect("an updater").prints = answer(7).to_bytes().ok();
    engine.on_offer(&sign_manifest(&release_key(1), &manifest_7).expect("signs"), own, &mut driver);
    engine.tick(&mut driver, own, moment, Some(&mut fetch_ok));
    engine.tick(&mut driver, own, moment, None);
    engine.tick(&mut driver, own, moment, None);
    engine.tick(&mut driver, own, moment, None);
    assert_eq!(driver.updates.as_ref().expect("an updater").handed_over, vec![manifest_7]);
}
