//! Cross-platform tests for `P2.4b` offline policy enforcement, protected integrity-verified cache,
//! `DF-64` observation-only mode (`P6.4`), monotonic-clock scheduling (`DF-47`, `DF-49`, `DF-50`),
//! crash-safe `DF-55` state & report spooling, and `PR-108`/`PR-149`/`PR-173`–`PR-177` wire delivery.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use ownrmm_policy::{ComplianceState, DefenderCompileInput, DefenderLayer, compile_defender};
use ownrmm_proto::channel::{
    AgentFrame, ErrorFrame, Framed, PolicyRefusal, PolicySet, ServerFrame, Welcome, decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, Version};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::policy::{
    DEFENDER_FAMILY, DefenderPolicyDocument, EnforcementMode, ExclusionKind, ScalarOverride, SetOverride, Toggle,
};
use ownrmm_proto::policy_report::{
    POLICY_REPORT_FEATURE, PolicyReportAck, PolicyReportAckStatus, PolicyReportRejectReason,
};
use ownrmm_proto::sign::{KeyFamily, SigningKey};

use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::clock::{MonotonicClock, RandomError, RandomSource};
use crate::defender::{
    DefenderAsrRuleWrite, DefenderExclusionWrite, DefenderObservationSnapshot, DefenderScalarWrite, DefenderWriteError,
    RawDefenderPreferences, RawDefenderStatus, enforce_defender_cycle_with_deadline,
};
use crate::os::{DefenderBackend, KeyCustody, KeySlot, LogEvent, Storage};
use crate::policy_engine::{
    DEFENDER_STATE_PATH, MAX_POLICY_REPORT_SPOOL_ENTRIES, POLICY_REPORTS_SPOOL_PATH,
    compute_next_cycle_deadline_mono_ms,
};
use crate::sim::{ScriptedRecv, SimulatedClock, SimulatedDefenderBackend, SimulatedDriver, SimulatedTransport};
use crate::store::{AgentStore, IdentityState, POLICY_CACHE_PATH, SpoolLimits, validate_policy_set, write_atomic};
use crate::transport::TransportError;

// ---------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------

pub(super) fn test_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

pub(super) fn encode_server_frame(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("valid server frame")
}

pub(super) fn decode_sent_frames(raw: &[Vec<u8>]) -> Vec<Framed<AgentFrame>> {
    raw.iter().map(|b| decode_agent_frame(b, &EffectiveLimits::BUILT_IN).expect("valid agent frame")).collect()
}

pub(super) fn make_welcome(server_time_ms: u64, features: Vec<String>) -> Welcome {
    Welcome {
        session_id: test_id(0xaa),
        server_time_ms,
        heartbeat_interval_s: 30,
        limits: Limits::defaults(),
        features,
    }
}

pub(super) fn compile_policy_set(device_id: &Id, version: u64, doc: DefenderPolicyDocument) -> PolicySet {
    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers.push(DefenderLayer::tenant(&test_id(0x11), test_id(0x22), 1, doc));
    let compiled = compile_defender(&input).expect("compile defender policy");
    compiled.to_policy_set(version)
}

/// Seeds an enrolled device identity + real Ed25519 key in `driver`.
pub(super) fn seed_enrolled_driver(driver: &SimulatedDriver, device_id: &Id) {
    let seed = [0x42; 32];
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

#[derive(Debug)]
struct FixedU64Random(u64);

impl RandomSource for FixedU64Random {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        let bytes = self.0.to_le_bytes();
        for (i, slot) in dest.iter_mut().enumerate() {
            *slot = bytes[i % 8];
        }
        Ok(())
    }
}

/// Wrapper backend that advances a `SimulatedClock` on every write so we can test the `DF-50` half-drift-interval
/// write cutoff deterministically.
#[derive(Debug)]
struct SlowWriteBackend {
    inner: SimulatedDefenderBackend,
    clock: Arc<SimulatedClock>,
    ms_per_write: u64,
}

impl DefenderBackend for SlowWriteBackend {
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        self.inner.observe_defender()
    }

    fn read_defender_status(&self) -> Result<RawDefenderStatus, String> {
        self.inner.read_defender_status()
    }

    fn read_defender_preferences(&self) -> Result<RawDefenderPreferences, String> {
        self.inner.read_defender_preferences()
    }

    fn write_defender_scalar(&mut self, write: &DefenderScalarWrite) -> Result<(), DefenderWriteError> {
        self.clock.advance_both_ms(self.ms_per_write);
        self.inner.write_defender_scalar(write)
    }

    fn write_defender_asr_rules(&mut self, rules: &[DefenderAsrRuleWrite]) -> Result<(), DefenderWriteError> {
        self.clock.advance_both_ms(self.ms_per_write);
        self.inner.write_defender_asr_rules(rules)
    }

    fn write_defender_exclusion(&mut self, write: &DefenderExclusionWrite) -> Result<(), DefenderWriteError> {
        self.clock.advance_both_ms(self.ms_per_write);
        self.inner.write_defender_exclusion(write)
    }
}

fn current_prefs(driver: &SimulatedDriver) -> &RawDefenderPreferences {
    driver.defender_backend.as_ref().expect("backend").snapshot.preferences.as_ref().expect("preferences")
}

fn total_recorded_writes(driver: &SimulatedDriver) -> usize {
    let b = driver.defender_backend.as_ref().expect("backend");
    b.recorded_writes.len() + b.recorded_asr_writes.len() + b.recorded_exclusion_writes.len()
}

// ---------------------------------------------------------------------------------------------------------
// Test 1: Offline drift check + repair + queued report upload on reconnect & all ack statuses
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_pr_173_pr_176_offline_drift_repair_and_queued_report_upload_on_reconnect() {
    let device_id = test_id(0x01);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    let mut driver = SimulatedDriver::new(101).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");

    // 1. Online session 1: receive `policy.set` -> verify `policy.ack(accepted: true)` + immediate cycle + report upload.
    let ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(37)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..Default::default()
        },
    );
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript1 = transport.push_session(
        make_welcome(1_760_000_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(ps.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0x91),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 1,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(1),
                    accepted_report_id: Some(test_id(0x91)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    let frames1 = decode_sent_frames(&transcript1.sent_frames());
    assert!(
        frames1.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::PolicyAck(a) if a.sha256 == ps.sha256 && a.accepted && a.reason.is_none()
        )),
        "must send policy.ack(accepted: true) after storing policy.set"
    );
    assert!(
        frames1.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::PolicyReport(r) if r.sequence == 1 && r.policy_sha256 == Some(ps.sha256)
        )),
        "must upload sequence 1 policy.report immediately when online"
    );
    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(37),
        "online cycle must repair cloud_extended_timeout_s to 37"
    );
    assert_eq!(agent.store().policy_store().queued_reports().len(), 0, "accepted report removed from spool");

    // 2. Introduce local Defender drift while completely disconnected (server unreachable).
    driver.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").cloud_extended_timeout_s = Some(12);
    // Advance past one full 15-min drift interval + 10% max jitter (16.5 min = 990s).
    driver.clock.advance_both_ms(1_000_000);
    transport.push_channel_error(TransportError::DnsFailed);
    let _ = agent.step(&mut driver, &mut transport);

    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(37),
        "offline cycle must repair drifted Defender setting with zero network connection"
    );
    assert_eq!(
        agent.store().policy_store().queued_reports().len(),
        1,
        "offline cycle must spool policy.report locally"
    );
    assert_eq!(agent.store().policy_store().queued_reports()[0].sequence, 2);

    // 3. Introduce a second drift offline and run another cycle -> two queued reports (seq 2, seq 3).
    driver.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").cloud_extended_timeout_s = Some(19);
    driver.clock.advance_both_ms(1_000_000);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(current_prefs(&driver).cloud_extended_timeout_s, Some(37));
    let queued_seqs: Vec<u64> = agent.store().policy_store().queued_reports().iter().map(|r| r.sequence).collect();
    assert_eq!(queued_seqs, vec![2, 3]);
    let rep2_id = agent.store().policy_store().queued_reports()[0].report_id.clone();
    let rep3_id = agent.store().policy_store().queued_reports()[1].report_id.clone();

    // 4. Reconnect: verify queued reports upload in strict ascending sequence order (2 then 3),
    //    `duplicate` removes seq 2, `stale` with `accepted_sequence = 10` drops seq 3, bumps next_sequence to 11,
    //    and triggers an immediate fresh cycle emitting sequence 11 (`PR-176`)!
    let transcript2 = transport.push_session(
        make_welcome(1_760_002_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(1),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: rep2_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 2,
                    status: PolicyReportAckStatus::Duplicate,
                    accepted_sequence: Some(2),
                    accepted_report_id: Some(rep2_id),
                    reason: None,
                }),
            )),
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: rep3_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 3,
                    status: PolicyReportAckStatus::Stale,
                    accepted_sequence: Some(10),
                    accepted_report_id: Some(test_id(0x9a)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                3,
                Some(3),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0x9b),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 11,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(11),
                    accepted_report_id: Some(test_id(0x9b)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    let frames2 = decode_sent_frames(&transcript2.sent_frames());
    let report_seqs: Vec<u64> = frames2
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::PolicyReport(r) => Some(r.sequence),
            _ => None,
        })
        .collect();
    assert_eq!(
        report_seqs,
        vec![2, 3, 11],
        "queued reports must upload in ascending order, and stale must jump to accepted_sequence + 1 and re-run immediately"
    );
    assert!(agent.store().policy_store().queued_reports().is_empty());
    assert!(driver.log.events().iter().any(|e| matches!(e, LogEvent::PolicyReportStale { accepted_sequence: 10, .. })));

    // 5. Verify `rejected(invalid_report)` drops only the bad report, whereas `rejected(archived_tenant)` keeps the
    //    report queued and pauses uploads for the rest of the session (`PR-176`).
    driver.clock.advance_both_ms(1_000_000);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    let bad_seq = agent.store().policy_store().queued_reports()[0].sequence;
    let bad_id = agent.store().policy_store().queued_reports()[0].report_id.clone();
    assert_eq!(bad_seq, 12);

    let _t3 = transport.push_session(
        make_welcome(1_760_003_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(1),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: bad_id,
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: bad_seq,
                    status: PolicyReportAckStatus::Rejected,
                    accepted_sequence: None,
                    accepted_report_id: None,
                    reason: Some(PolicyReportRejectReason::InvalidReport),
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    assert!(agent.store().policy_store().queued_reports().is_empty(), "invalid_report must drop that single report");

    // Now test `archived_tenant`: report stays queued and is not re-sent during the same session.
    driver.clock.advance_both_ms(1_000_000);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    let archived_seq = agent.store().policy_store().queued_reports()[0].sequence;
    let archived_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

    let transcript4 = transport.push_session(
        make_welcome(1_760_004_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(1),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: archived_id,
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: archived_seq,
                    status: PolicyReportAckStatus::Rejected,
                    accepted_sequence: None,
                    accepted_report_id: None,
                    reason: Some(PolicyReportRejectReason::ArchivedTenant),
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    assert_eq!(
        agent.store().policy_store().queued_reports().len(),
        1,
        "archived_tenant must pause uploads without dropping queued report"
    );
    let sent4_reports = decode_sent_frames(&transcript4.sent_frames())
        .into_iter()
        .filter(|f| matches!(f.frame, AgentFrame::PolicyReport(_)))
        .count();
    assert_eq!(sent4_reports, 1, "must not resend after archived_tenant pause in the same session");
}

// ---------------------------------------------------------------------------------------------------------
// Test 2: Corrupt cache discarded & reported (never applied) + corrupt incoming policy preserves good cache
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_df_55_pr_108_corrupt_cache_discarded_reported_never_applied_and_corrupt_incoming_preserves_good_cache() {
    let device_id = test_id(0x02);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(9); // Deliberately drifted from policy.
    }
    let mut driver = SimulatedDriver::new(202).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    // Save a valid policy first so `policy.cache` exists on storage.
    let good_ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(41)), ..Default::default() },
    );
    {
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("open store");
        let verified = validate_policy_set(&good_ps, Some(&device_id), &driver.policy_schemas, 262_144)
            .expect("validate good policy");
        store.save_policy(&driver.storage, verified, &*driver.rng).expect("save good policy");
    }

    // Corrupt one byte inside `policy.cache`!
    let mut raw = driver.storage.read_file(POLICY_CACHE_PATH, 1024 * 1024).expect("read policy.cache");
    let mid = raw.len() / 2;
    raw[mid] ^= 0x5a;
    write_atomic(&driver.storage, POLICY_CACHE_PATH, &raw, &*driver.rng)
        .expect("overwrite with corrupted policy.cache");

    // Open `AgentLoop`: corrupt cache MUST NOT be loaded, MUST NOT be applied, and MUST spool a `policy_sha256: null`
    // corrupt-cache report BEFORE erasing the corrupt cache file (`DF-55`, `PR-108`).
    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent with corrupt cache");
    assert!(agent.store().policy().is_none(), "corrupt cached policy must never be loaded");
    assert!(agent.policy_engine().is_corrupt_cache_report_pending());
    assert!(driver.log.events().iter().any(|e| matches!(e, LogEvent::PolicyCacheCorrupt)));

    // Run offline tick: ZERO writes to Defender, corrupt report spooled, corrupt file deleted!
    agent.tick_policy_offline(&mut driver);
    assert_eq!(total_recorded_writes(&driver), 0, "corrupt cache must never trigger any Defender writes");
    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(9),
        "Defender setting must remain untouched when cache is corrupt"
    );
    assert!(
        driver.storage.read_file(POLICY_CACHE_PATH, 1024 * 1024).is_err(),
        "corrupt policy.cache must be discarded from disk after corrupt report is persisted"
    );
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    let corrupt_rep = &agent.store().policy_store().queued_reports()[0];
    let corrupt_rep_id = corrupt_rep.report_id.clone();
    assert_eq!(corrupt_rep.policy_sha256, None);
    assert!(corrupt_rep.settings.is_empty());

    // Now reconnect: agent declares `policy_sha256: null` in `hello`, uploads corrupt-cache report, accepts a fresh
    // good `policy.set`, and then rejects corrupt incoming `policy.set` frames WITHOUT touching the good cache!
    let mut bad_hash_ps = good_ps.clone();
    bad_hash_ps.version = 2;
    bad_hash_ps.document.0[0] = b'X';

    let bad_json_bytes = b"not-valid-json".to_vec();
    let bad_json_ps = PolicySet {
        version: 3,
        sha256: Sha256Hex::of(&bad_json_bytes),
        document: Bytes(bad_json_bytes),
        statement: None,
    };

    let wrong_device_ps = compile_policy_set(&test_id(0xee), 4, DefenderPolicyDocument::default());

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(1_760_000_050_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(1),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: corrupt_rep_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 1,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(1),
                    accepted_report_id: Some(corrupt_rep_id),
                    reason: None,
                }),
            )),
            ScriptedRecv::Text(encode_server_frame(2, None, ServerFrame::PolicySet(good_ps.clone()))),
            ScriptedRecv::Text(encode_server_frame(3, None, ServerFrame::PolicySet(bad_hash_ps.clone()))),
            ScriptedRecv::Text(encode_server_frame(4, None, ServerFrame::PolicySet(bad_json_ps.clone()))),
            ScriptedRecv::Text(encode_server_frame(5, None, ServerFrame::PolicySet(wrong_device_ps.clone()))),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    let frames = decode_sent_frames(&transcript.sent_frames());
    assert!(
        frames.iter().any(|f| matches!(&f.frame, AgentFrame::Hello(h) if h.policy_sha256.is_none())),
        "hello after corrupt cache must declare policy_sha256: null"
    );
    assert!(
        frames.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::PolicyReport(r) if r.sequence == 1 && r.policy_sha256.is_none() && r.settings.is_empty()
        )),
        "corrupt-cache report must be uploaded on reconnect"
    );
    assert!(frames.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::PolicyAck(a)
            if a.sha256 == bad_hash_ps.sha256 && !a.accepted && a.reason == Some(PolicyRefusal::HashMismatch)
    )));
    assert!(frames.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::PolicyAck(a)
            if a.sha256 == bad_json_ps.sha256 && !a.accepted && a.reason == Some(PolicyRefusal::Invalid)
    )));
    assert!(frames.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::PolicyAck(a)
            if a.sha256 == wrong_device_ps.sha256 && !a.accepted && a.reason == Some(PolicyRefusal::Invalid)
    )));
    // And the good cached policy MUST remain intact in memory AND on storage!
    assert_eq!(agent.store().policy_sha256(), Some(good_ps.sha256));
    let (reopened_store, load_rep) =
        AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
            .expect("reopen store");
    assert!(!load_rep.policy_corrupt);
    assert_eq!(reopened_store.policy_sha256(), Some(good_ps.sha256));
}

// ---------------------------------------------------------------------------------------------------------
// Test 3: `DF-64` / `P6.4` observation-only policy makes ZERO local writes across crash and reboot
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_df_64_p6_4_observation_only_zero_writes_across_crash_and_reboot() {
    let device_id = test_id(0x03);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        // Heavily drifted settings + unlisted exclusions + remove_unlisted_exclusions = on!
        prefs.disable_realtime_monitoring = Some(true);
        prefs.cloud_extended_timeout_s = Some(5);
        prefs.enable_network_protection = Some(0);
        prefs.exclusion_paths = Some(vec![r"C:\LegacyClinicApp".to_owned()]);
    }
    let prefs_before = backend.snapshot.preferences.clone();
    let mut driver = SimulatedDriver::new(303).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    // Store an explicit observation-only policy (`enforcement_mode = observe`, `remove_unlisted_exclusions = on`).
    let observe_ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
            remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
            exclusion_paths: Some(SetOverride::unlocked([r"C:\PolicyOnlyPath".to_owned()])),
            ..Default::default()
        },
    );
    {
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("open store");
        let verified = validate_policy_set(&observe_ps, Some(&device_id), &driver.policy_schemas, 262_144)
            .expect("validate observe policy");
        store.save_policy(&driver.storage, verified, &*driver.rng).expect("save observe policy");
    }

    // Boot 1: open agent, run offline cycle -> ZERO writes, full report emitted with `observation_only` + unlisted exclusions!
    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent1 = AgentLoop::open(cfg.clone(), &driver).expect("open boot 1");
    assert!(agent1.store().policy().expect("policy").is_defender_observation_only());
    agent1.tick_policy_offline(&mut driver);

    assert_eq!(
        total_recorded_writes(&driver),
        0,
        "DF-64: observation-only mode must perform ZERO Defender writes on boot 1"
    );
    assert_eq!(
        driver.defender_backend.as_ref().expect("backend").snapshot.preferences,
        prefs_before,
        "Defender preferences must be bit-for-bit unchanged"
    );
    let rep1 = agent1.store().policy_store().last_report().expect("last report boot 1");
    assert_eq!(rep1.policy_sha256, Some(observe_ps.sha256));
    assert_eq!(
        rep1.settings.get("cloud_extended_timeout_s").and_then(|s| s.reason.as_deref()),
        Some("observation_only")
    );
    assert_eq!(rep1.settings.get("enforcement_mode").map(|s| s.state), Some(ComplianceState::Compliant));
    assert!(
        rep1.defender
            .as_ref()
            .and_then(|d| d.unlisted_exclusions.get(&ExclusionKind::Path))
            .is_some_and(|bucket| bucket.entries.iter().any(|e| e.value.eq_ignore_ascii_case(r"C:\LegacyClinicApp"))),
        "observation-only mode must still report unlisted exclusions read-only"
    );

    // Simulate OS crash + full reboot: drop `agent1`, bump `boot_time_ms`, reset monotonic clock to fresh boot,
    // keep the exact same persisted `driver.storage` + `driver.defender_backend`.
    drop(agent1);
    driver.boot_time_ms += 300_000;
    driver.clock = Arc::new(SimulatedClock::new(5_000, 1_760_000_300_000, true));

    // Boot 2: reopen `AgentLoop`, run offline cycle -> STILL ZERO writes!
    let mut agent2 = AgentLoop::open(cfg, &driver).expect("open boot 2 after reboot");
    assert_eq!(agent2.store().policy_sha256(), Some(observe_ps.sha256));
    assert!(agent2.store().policy().expect("policy").is_defender_observation_only());
    agent2.tick_policy_offline(&mut driver);

    assert_eq!(
        total_recorded_writes(&driver),
        0,
        "DF-64: observation-only mode must perform ZERO Defender writes across crash and reboot"
    );
    assert_eq!(driver.defender_backend.as_ref().expect("backend").snapshot.preferences, prefs_before);
    assert_eq!(
        agent2.store().policy_store().queued_reports().len(),
        2,
        "both pre-reboot and post-reboot observation reports must be queued"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Test 4: Monotonic clock deadlines, ±10% DF-50 jitter, DF-47 handover deadline clamp, and half-interval cutoff
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_df_47_df_50_monotonic_clock_jitter_handover_deadline_clamp_and_half_interval_cutoff() {
    let interval_ms = 30 * 60 * 1_000; // 30 minutes = 1_800_000 ms
    let status_read_mono_ms = 100_000;
    let cycle_end_mono_ms = 102_000;

    // 1. Active mode (`defender_was_active = true`): jitter spans [0.9 * interval, 1.1 * interval] from cycle_end.
    let active_span = 2 * (interval_ms / 10);
    let min_active = compute_next_cycle_deadline_mono_ms(
        status_read_mono_ms,
        cycle_end_mono_ms,
        interval_ms,
        true,
        &FixedU64Random(0),
    );
    let max_active = compute_next_cycle_deadline_mono_ms(
        status_read_mono_ms,
        cycle_end_mono_ms,
        interval_ms,
        true,
        &FixedU64Random(active_span),
    );
    assert_eq!(min_active, cycle_end_mono_ms + (interval_ms - interval_ms / 10));
    assert_eq!(max_active, cycle_end_mono_ms + (interval_ms + interval_ms / 10));

    // 2. Handover mode (`defender_was_active = false`): `DF-47` deadline (`status_read_mono_ms + drift_interval_ms`)
    //    MUST WIN over `DF-50`'s +10% jitter even at worst-case RNG extremes!
    let handover_span = interval_ms / 10;
    for raw in [0u64, 1, handover_span / 2, handover_span, active_span, u64::MAX] {
        let deadline = compute_next_cycle_deadline_mono_ms(
            status_read_mono_ms,
            cycle_end_mono_ms,
            interval_ms,
            false,
            &FixedU64Random(raw),
        );
        assert!(
            deadline <= status_read_mono_ms + interval_ms,
            "DF-47 deadline ({}) must never be exceeded by DF-50 jitter (got {deadline} for rng={raw})",
            status_read_mono_ms + interval_ms
        );
        assert!(
            deadline >= status_read_mono_ms + (interval_ms - interval_ms / 10),
            "handover deadline should stay within [-10%, 0%] below status_read + interval"
        );
    }

    // Even if the cycle itself ran longer than the drift interval, deadline clamps safely to `cycle_end_mono_ms`
    // (immediate re-check, never wrapping or panicking).
    let overdue =
        compute_next_cycle_deadline_mono_ms(100_000, 2_500_000, interval_ms, false, &FixedU64Random(u64::MAX));
    assert_eq!(overdue, 2_500_000);

    // 3. Verify wall-clock jumps NEVER affect monotonic cycle scheduling (`DF-50`)!
    let device_id = test_id(0x04);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    let mut driver = SimulatedDriver::new(404).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);
    let ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument { drift_interval_minutes: Some(ScalarOverride::unlocked(15)), ..Default::default() },
    );
    {
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("open store");
        let verified = validate_policy_set(&ps, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid");
        store.save_policy(&driver.storage, verified, &*driver.rng).expect("save");
    }
    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    let scheduled_deadline = agent
        .policy_engine()
        .next_wake_mono_ms(driver.clock.now_ms(), agent.store(), false, 15_000)
        .expect("scheduled deadline");

    // Jump wall clock forward by +24 hours WITHOUT advancing monotonic clock -> cycle MUST NOT fire early!
    driver.clock.set_wall_ms(1_760_000_000_000 + 86_400_000);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        agent.store().policy_store().queued_reports().len(),
        1,
        "huge forward wall-clock jump must NOT trigger a monotonic-clock cycle"
    );
    // Jump wall clock backward by -24 hours WITHOUT advancing monotonic clock -> deadline unchanged!
    driver.clock.set_wall_ms(1_760_000_000_000 - 86_400_000);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        agent.policy_engine().next_wake_mono_ms(driver.clock.now_ms(), agent.store(), false, 15_000),
        Some(scheduled_deadline)
    );

    // WSC provider change event (`DF-47`) triggers an immediate cycle before the monotonic deadline!
    driver.trigger_wsc_change();
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        agent.store().policy_store().queued_reports().len(),
        2,
        "WSC antivirus change event must trigger an immediate handover check"
    );

    // 4. Verify `DF-50` half-drift-interval cutoff stops issuing writes and tags remaining drifted settings
    //    with `reason: Some("cycle_timeout")`!
    let slow_clock = Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true));
    let mut inner = SimulatedDefenderBackend::default_win11();
    if let Some(st) = inner.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = inner.prefs_mut() {
        prefs.disable_realtime_monitoring = Some(true);
        prefs.disable_behavior_monitoring = Some(true);
        prefs.disable_ioav_protection = Some(true);
        prefs.disable_script_scanning = Some(true);
        prefs.cloud_extended_timeout_s = Some(1);
    }
    let mut slow_backend = SlowWriteBackend { inner, clock: Arc::clone(&slow_clock), ms_per_write: 400_000 };
    let compiled = compile_defender(&DefenderCompileInput::new(device_id)).expect("compile");
    let ownrmm_proto::policy::CompiledFamily::Defender { schema_version, settings } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender")
    else {
        panic!("the defender family")
    };
    let profile = ownrmm_policy::DeviceProfile::from_hello(&driver.os_info, &driver.capabilities);
    let ctx = crate::defender::DefenderObservationContext::read_only(
        test_id(0x99),
        1,
        1_760_000_000_000,
        ownrmm_proto::inventory::InventoryTimeSource::ServerEstimate,
        1_000_000,
    );
    let mut state = crate::defender::DefenderEnforcementState::default();
    let outcome = enforce_defender_cycle_with_deadline(
        &mut slow_backend,
        settings,
        compiled.sha256,
        *schema_version,
        &profile,
        &ctx,
        &mut state,
        crate::defender::DefenderEnforcementScope::All,
        Some((slow_clock.as_ref(), 10_000 + 450_000)),
    )
    .expect("enforce with deadline");
    assert!(outcome.stopped_on_cycle_deadline, "cycle must stop when monotonic clock passes half-interval deadline");
    assert!(
        outcome.evaluation.report.settings.values().any(|s| s.reason.as_deref() == Some("cycle_timeout")),
        "skipped drifted settings must report reason = cycle_timeout"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Test 5: Resume from sleep immediate trigger + `DF-49` non-blocking startup grace
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_df_49_df_50_resume_from_sleep_and_startup_grace() {
    let device_id = test_id(0x05);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
        st.am_running_mode = Some("Not running".to_owned()); // Defender still starting on boot!
        st.am_service_enabled = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(11);
    }
    let mut driver = SimulatedDriver::new(505).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    let ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(44)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(60)),
            ..Default::default()
        },
    );
    {
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("open store");
        let verified = validate_policy_set(&ps, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid");
        store.save_policy(&driver.storage, verified, &*driver.rng).expect("save");
    }

    // Open with real 5-minute `DF-49` startup grace (`300_000 ms`).
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    // 1. Tick during startup grace while Defender is `Off`: MUST defer (zero writes, zero reports queued yet)!
    agent.tick_policy_offline(&mut driver);
    assert_eq!(total_recorded_writes(&driver), 0);
    assert_eq!(agent.store().policy_store().queued_reports().len(), 0);

    // 2. Defender finishes starting (`Normal`) 20 s into startup grace: MUST exit grace early and repair immediately!
    driver.clock.advance_both_ms(20_000);
    if let Some(st) = driver.defender_backend.as_mut().expect("backend").status_mut() {
        st.am_running_mode = Some("Normal".to_owned());
        st.am_service_enabled = Some(true);
    }
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(44),
        "DF-49 grace must exit early as soon as Defender reports Active"
    );
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);

    // 3. Introduce drift while 60-minute monotonic deadline is far in the future, then trigger resume from sleep!
    driver.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").cloud_extended_timeout_s = Some(13);
    driver.clock.advance_both_ms(60_000); // Only 1 minute elapsed (< 54 min min jitter).
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(13),
        "must not fire before 60-min monotonic deadline without resume"
    );

    // Trigger resume from sleep -> immediate check + repair during offline retry wait!
    driver.resume_pending.store(true, Ordering::SeqCst);
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    transport.push_channel_error(TransportError::DnsFailed);
    let _ = agent.step(&mut driver, &mut transport);
    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(44),
        "resume from sleep must immediately trigger offline drift check and repair"
    );
    assert_eq!(agent.store().policy_store().queued_reports().len(), 2);
}

// ---------------------------------------------------------------------------------------------------------
// Test 6: All `DF-55` state (`DF-63`, `DF-41`, `DF-53`, last report, bounded spool) survives simulated crash
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_df_55_df_63_df_41_df_53_state_survives_crash_and_bounded_spool_evicts_oldest() {
    let device_id = test_id(0x06);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        // Pre-existing non-OwnRMM exclusion + drifted scalar + silent-ignore setting (`DF-41`).
        prefs.exclusion_paths = Some(vec![r"C:\PreExistingAdminExclusion".to_owned()]);
        prefs.cloud_extended_timeout_s = Some(10);
        prefs.disable_realtime_monitoring = Some(true);
    }
    // Cause `realtime_protection` write to silently not stick so `DF-41` suppression is recorded & persisted!
    backend.silent_ignore_settings.insert("realtime_protection".to_owned());
    let mut driver = SimulatedDriver::new(606).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    // Policy 1: adds OwnRMM exclusion `C:\OwnRMMManaged`, repairs `cloud_extended_timeout_s = 33`,
    // and suppresses `realtime_protection` (`DF-41`).
    let ps1 = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMMManaged".to_owned()])),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(33)),
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..Default::default()
        },
    );
    {
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("open store");
        let verified = validate_policy_set(&ps1, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid");
        store.save_policy(&driver.storage, verified, &*driver.rng).expect("save");
    }

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent1 = AgentLoop::open(cfg.clone(), &driver).expect("open before crash");
    agent1.tick_policy_offline(&mut driver);

    // Confirm `defender_state.cache` and `policy_reports.spool` were persisted atomically.
    assert!(driver.storage.read_file(DEFENDER_STATE_PATH, 1024 * 1024).is_ok());
    assert!(driver.storage.read_file(POLICY_REPORTS_SPOOL_PATH, 4 * 1024 * 1024).is_ok());
    assert!(
        agent1
            .store()
            .policy_store()
            .defender_state()
            .agent_added_exclusions
            .paths
            .iter()
            .any(|e| e.policy_text.eq_ignore_ascii_case(r"C:\OwnRMMManaged")),
        "DF-63 OwnRMM-added exclusion must be recorded"
    );
    assert!(
        agent1.store().policy_store().defender_state().suppressed.contains_key("realtime_protection"),
        "DF-41 suppression must be recorded"
    );
    assert!(
        agent1.store().policy_store().defender_state().last_write_utc_ms.contains_key("cloud_extended_timeout_s"),
        "DF-53 repair/last-write timestamp must be recorded"
    );

    // Simulate sudden process crash by dropping `agent1` immediately and opening fresh `agent2`!
    drop(agent1);
    let mut agent2 = AgentLoop::open(cfg, &driver).expect("reopen after crash");
    let ds = agent2.store().policy_store().defender_state();
    assert!(
        ds.agent_added_exclusions.paths.iter().any(|e| e.policy_text.eq_ignore_ascii_case(r"C:\OwnRMMManaged")),
        "DF-63 OwnRMM-added exclusions must survive crash"
    );
    assert!(ds.suppressed.contains_key("realtime_protection"), "DF-41 suppression must survive crash");
    assert!(ds.last_write_utc_ms.contains_key("cloud_extended_timeout_s"), "DF-53 timestamps must survive crash");
    assert!(agent2.store().policy_store().last_report().is_some(), "last_report must survive crash");
    assert_eq!(agent2.store().policy_store().queued_reports().len(), 1, "queued report must survive crash");

    // Now replace policy with empty `exclusion_paths` (and `remove_unlisted_exclusions = off`):
    // because `DF-63` state survived the crash, OwnRMM MUST remove `C:\OwnRMMManaged` while preserving
    // `C:\PreExistingAdminExclusion`!
    let ps2 = compile_policy_set(
        &device_id,
        2,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(33)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..Default::default()
        },
    );
    let verified2 = validate_policy_set(&ps2, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid ps2");
    agent2.store_mut().save_policy(&driver.storage, verified2, &*driver.rng).expect("save ps2");
    let now = driver.clock.now_ms();
    agent2.policy_engine_mut().on_policy_accepted(now);
    agent2.tick_policy_offline(&mut driver);

    let paths = current_prefs(&driver).exclusion_paths.as_deref().unwrap_or(&[]);
    assert!(
        !paths.iter().any(|p| p.eq_ignore_ascii_case(r"C:\OwnRMMManaged")),
        "OwnRMM-added exclusion must be removed"
    );
    assert!(
        paths.iter().any(|p| p.eq_ignore_ascii_case(r"C:\PreExistingAdminExclusion")),
        "Pre-existing non-OwnRMM exclusion must be preserved"
    );

    // Bounded spool overflow test: push > MAX_POLICY_REPORT_SPOOL_ENTRIES offline reports -> oldest evicted,
    // newest retained in strict ascending sequence order!
    let total_cycles = MAX_POLICY_REPORT_SPOOL_ENTRIES + 5;
    for _ in 0..total_cycles {
        driver.clock.advance_both_ms(1_000_000);
        agent2.tick_policy_offline(&mut driver);
    }
    let queued = agent2.store().policy_store().queued_reports();
    assert_eq!(queued.len(), MAX_POLICY_REPORT_SPOOL_ENTRIES);
    for pair in queued.windows(2) {
        assert!(pair[0].sequence < pair[1].sequence, "spooled reports must remain in ascending sequence order");
    }
    let expected_last_seq = (2 + total_cycles) as u64;
    assert_eq!(queued.last().expect("last").sequence, expected_last_seq);
    assert_eq!(queued.first().expect("first").sequence, expected_last_seq + 1 - MAX_POLICY_REPORT_SPOOL_ENTRIES as u64);
}

// ---------------------------------------------------------------------------------------------------------
// Test 7: `PR-149` / `PR-177` old server without `policy.report.v1` feature
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4b_pr_149_pr_177_old_server_without_policy_report_feature() {
    let device_id = test_id(0x07);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(14);
    }
    let mut driver = SimulatedDriver::new(707).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    let ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(39)), ..Default::default() },
    );
    {
        let (mut store, _) =
            AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
                .expect("open store");
        let verified = validate_policy_set(&ps, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid");
        store.save_policy(&driver.storage, verified, &*driver.rng).expect("save");
    }

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    // Enforce locally first -> repairs Defender and spools report 1.
    agent.tick_policy_offline(&mut driver);
    assert_eq!(current_prefs(&driver).cloud_extended_timeout_s, Some(39));
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    let rep1_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

    // Connect to an older server whose `welcome.features` does NOT include `policy.report.v1`, and also inject an
    // unexpected `policy.report_ack` to prove the agent replies with `error(not_allowed)` (`PR-149`, `PR-177`).
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(1_760_000_100_000, Vec::new()), // No `policy.report.v1` feature!
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(1),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: rep1_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 1,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(1),
                    accepted_report_id: Some(rep1_id),
                    reason: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    let frames = decode_sent_frames(&transcript.sent_frames());
    assert!(
        frames.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::Hello(h) if h.features.iter().any(|feat| feat == POLICY_REPORT_FEATURE)
        )),
        "agent hello must advertise policy.report.v1"
    );
    assert!(
        !frames.iter().any(|f| matches!(&f.frame, AgentFrame::PolicyReport(_))),
        "agent must send ZERO policy.report frames when server omitted policy.report.v1"
    );
    assert!(
        frames.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::Error(ErrorFrame { code, .. }) if code == ErrorFrame::NOT_ALLOWED
        )),
        "agent must answer unexpected policy.report_ack with error(not_allowed) when feature not negotiated"
    );
    assert_eq!(
        agent.store().policy_store().queued_reports().len(),
        1,
        "queued report must stay spooled until connected to a server supporting policy.report.v1"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Test 8: `P2.4` duplicate `policy.set` causes NO repeated action (`PR-93`, `PR-94`, `DF-54`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4_pr_94_duplicate_policy_set_causes_no_repeated_action() {
    let device_id = test_id(0x08);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(10);
    }
    let mut driver = SimulatedDriver::new(808).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");

    let ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(41)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(30)),
            ..Default::default()
        },
    );

    // 1. First delivery: accept, persist, enforce ONCE, and upload seq 1.
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript1 = transport.push_session(
        make_welcome(1_760_000_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(ps.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(3),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0x88),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 1,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(1),
                    accepted_report_id: Some(test_id(0x88)),
                    reason: None,
                }),
            )),
            // Duplicate `policy.set` on the SAME connection with identical `sha256`!
            ScriptedRecv::Text(encode_server_frame(3, None, ServerFrame::PolicySet(ps.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            // Tampered `policy.set` claiming the SAME `sha256` with altered bytes MUST STILL be refused (`PR-93`).
            ScriptedRecv::Text(encode_server_frame(
                4,
                None,
                ServerFrame::PolicySet(PolicySet {
                    version: 1,
                    sha256: ps.sha256,
                    document: Bytes(b"{\"tampered\":true}".to_vec()),
                    statement: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    assert_eq!(current_prefs(&driver).cloud_extended_timeout_s, Some(41));
    let writes_after_first = total_recorded_writes(&driver);
    assert!(writes_after_first > 0, "initial policy enforcement must repair Defender");
    assert_eq!(
        agent.enforced_count(),
        1,
        "duplicate policy.set on the same connection must NOT trigger a second enforcement cycle"
    );
    assert_eq!(agent.store().policy_store().queued_reports().len(), 0);

    let frames1 = decode_sent_frames(&transcript1.sent_frames());
    let acks_accepted = frames1
        .iter()
        .filter(|f| matches!(&f.frame, AgentFrame::PolicyAck(a) if a.sha256 == ps.sha256 && a.accepted))
        .count();
    let acks_hash_mismatch = frames1
        .iter()
        .filter(|f| {
            matches!(
                &f.frame,
                AgentFrame::PolicyAck(a)
                    if a.sha256 == ps.sha256 && !a.accepted && a.reason == Some(PolicyRefusal::HashMismatch)
            )
        })
        .count();
    let reports_sent = frames1.iter().filter(|f| matches!(&f.frame, AgentFrame::PolicyReport(_))).count();
    assert_eq!(acks_accepted, 2, "both initial and duplicate policy.set must be acknowledged idempotently");
    assert_eq!(acks_hash_mismatch, 1, "tampered frame claiming same sha256 must still be refused with HashMismatch");
    assert_eq!(reports_sent, 1, "duplicate policy.set must NOT generate a second policy.report");

    // 2. Reconnect and receive another duplicate `policy.set` (e.g., lost ack retry): still ZERO repeated action!
    driver.clock.advance_both_ms(5_000);
    let transcript2 = transport.push_session(
        make_welcome(1_760_000_020_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(ps.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    let frames2 = decode_sent_frames(&transcript2.sent_frames());
    assert!(
        frames2.iter().any(|f| matches!(&f.frame, AgentFrame::PolicyAck(a) if a.sha256 == ps.sha256 && a.accepted)),
        "duplicate policy.set after reconnect must still be acknowledged"
    );
    assert!(
        !frames2.iter().any(|f| matches!(&f.frame, AgentFrame::PolicyReport(_))),
        "duplicate policy.set after reconnect must NOT generate a repeated policy.report"
    );
    assert_eq!(agent.enforced_count(), 1, "duplicate policy.set after reconnect must NOT run a second cycle");
    assert_eq!(
        total_recorded_writes(&driver),
        writes_after_first,
        "duplicate policy.set after reconnect must issue ZERO Defender writes"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Test 9: `P2.4` 180-day stale peer offline cycles, timezone change, spool cap, stale ack & reconvergence (`TM-52`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_4_tm_52_pr_146_pr_149_180_day_stale_peer_offline_cycles_and_reconvergence() {
    const ONE_DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    const DAYS_180_MS: u64 = 180 * ONE_DAY_MS;

    let device_id = test_id(0x09);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(10);
    }
    let mut driver = SimulatedDriver::new(909).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");

    // Day 0: online session delivers P1 (`cloud_extended_timeout_s = 35`, `drift_interval_minutes = 30`).
    let t0_ms: u64 = 1_760_000_000_000;
    let ps1 = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(35)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(30)),
            ..Default::default()
        },
    );
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let _t1 = transport.push_session(
        make_welcome(t0_ms, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(ps1.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(3),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0x91),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 1,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(1),
                    accepted_report_id: Some(test_id(0x91)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    assert_eq!(current_prefs(&driver).cloud_extended_timeout_s, Some(35));
    assert_eq!(agent.store().policy_store().queued_reports().len(), 0);

    // Offline for 180 days (zero real sleep — simulated clock only!):
    // - Run 70 periodic offline cycles across 180 days, mutating settings on days 1, 2, 3 (triggering DF-53
    //   flapping), then advancing past 7 days + 180 days total to prove DF-53 history prunes cleanly and
    //   a day-179 drift is repaired immediately without overflow.
    // - Change endpoint timezone (`TM-52`).
    for day in 1..=3u64 {
        driver.clock.advance_both_ms(ONE_DAY_MS);
        driver.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").cloud_extended_timeout_s =
            Some(12);
        agent.tick_policy_offline(&mut driver);
        assert_eq!(current_prefs(&driver).cloud_extended_timeout_s, Some(35), "day {day} repair must hold");
    }
    // Pump 65 more offline cycles spread across the remaining 176 days so spool evicts oldest (>64 cap).
    let remaining_days_ms = DAYS_180_MS - 4 * ONE_DAY_MS;
    let step_ms = remaining_days_ms / 65;
    for _ in 0..65 {
        driver.clock.advance_both_ms(step_ms);
        agent.tick_policy_offline(&mut driver);
    }
    // Day 179: timezone changes (`TM-52`), manual drift introduced -> old 7-day flapping window has long expired
    // so setting MUST repair immediately offline!
    driver.timezone.iana = Some("UTC".to_owned());
    driver.timezone.utc_offset_s = 0;
    driver.clock.advance_both_ms(ONE_DAY_MS);
    driver.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").cloud_extended_timeout_s = Some(9);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        current_prefs(&driver).cloud_extended_timeout_s,
        Some(35),
        "after 180 days offline, expired DF-53 history must not block repairing day-179 drift"
    );
    assert_eq!(
        agent.store().policy_store().queued_reports().len(),
        MAX_POLICY_REPORT_SPOOL_ENTRIES,
        "180-day offline spool must stay bounded at 64 entries"
    );
    let head_seq = agent.store().policy_store().queued_reports()[0].sequence;
    let head_id = agent.store().policy_store().queued_reports()[0].report_id.clone();
    assert!(head_seq > 1, "oldest reports must have been evicted during 180-day absence (head_seq={head_seq})");

    // Day 180: reconnect with server clock 180 days later (`T0 + 180d`)!
    // Server answers head report with `Stale` (accepted_sequence = 500) AND delivers updated policy `P2`!
    let t180_ms = t0_ms + DAYS_180_MS;
    let ps2 = compile_policy_set(
        &device_id,
        2,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(48)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(30)),
            ..Default::default()
        },
    );
    let transcript180 = transport.push_session(
        make_welcome(t180_ms, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(ps2.clone()))),
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: head_id,
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: head_seq,
                    status: PolicyReportAckStatus::Stale,
                    accepted_sequence: Some(500),
                    accepted_report_id: Some(test_id(0xfe)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                3,
                Some(4),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0xff),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 501,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(501),
                    accepted_report_id: Some(test_id(0xff)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    // Verify 180-day reconvergence:
    // - ServerTimeEstimator synchronized cleanly to T0 + 180d (no backward-jump error)
    // - P2 stored and enforced (`cloud_extended_timeout_s = 48`)
    // - Stale spool cleared, sequence fast-forwarded to 501, and fresh P2 report uploaded and accepted!
    let mono_now = driver.clock.now_ms();
    let est = agent.time_estimator().estimate_ms(mono_now).expect("time estimator synchronized at day 180");
    assert!(est >= t180_ms, "estimate {est} must be >= day-180 welcome {t180_ms}");
    assert_eq!(agent.store().policy_sha256(), Some(ps2.sha256));
    assert_eq!(current_prefs(&driver).cloud_extended_timeout_s, Some(48));
    assert_eq!(agent.store().policy_store().queued_reports().len(), 0);
    let frames180 = decode_sent_frames(&transcript180.sent_frames());
    assert!(
        frames180.iter().any(|f| matches!(
            &f.frame,
            AgentFrame::PolicyReport(r) if r.sequence == 501 && r.policy_sha256 == Some(ps2.sha256)
        )),
        "after 180-day stale ack + P2 delivery, agent must emit fresh seq 501 report for P2"
    );
}

#[test]
fn df_50_df_55_q_264_collected_offline_provenance_persistence_reconnect_refresh_and_lost_ack_replay() {
    use ownrmm_proto::policy_report::PolicyReport;
    let device_id = test_id(0x26);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(30);
    }
    let mut driver = SimulatedDriver::new(264).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open agent");

    let ps = compile_policy_set(
        &device_id,
        1,
        DefenderPolicyDocument {
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(30)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..DefenderPolicyDocument::default()
        },
    );
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // 1. Connected cycle (`seq 1`): `collected_offline == false`, omitted on wire.
    let t1 = transport.push_session(
        make_welcome(1_760_000_000_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(ps.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(3),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0x01),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 1,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(1),
                    accepted_report_id: Some(test_id(0x01)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    let rep1 = decode_sent_frames(&t1.sent_frames())
        .into_iter()
        .find_map(|f| match f.frame {
            AgentFrame::PolicyReport(r) => Some(*r),
            _ => None,
        })
        .expect("seq 1 report");
    assert_eq!(rep1.sequence, 1);
    assert!(!rep1.collected_offline, "online cycle must stamp collected_offline = false");
    assert!(!agent.store().policy_store().last_report().expect("last").collected_offline);

    // 2. Offline cycle (`seq 2`): `collected_offline == true`, preserved across restart in BOTH
    //    `last_report` and `policy_reports.spool` (`DF-55`).
    driver.clock.advance_both_ms(5_000);
    driver.trigger_wsc_change();
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    assert!(agent.store().policy_store().queued_reports()[0].collected_offline);
    assert!(agent.store().policy_store().last_report().expect("last").collected_offline);

    drop(agent);
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("reopen after offline cycle");
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    assert!(
        agent.store().policy_store().queued_reports()[0].collected_offline,
        "DF-55: queued report must preserve collected_offline = true across restart"
    );
    assert!(
        agent.store().policy_store().last_report().expect("last").collected_offline,
        "DF-55: last_report must preserve collected_offline = true across restart"
    );
    let rep2_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

    // 3. Reconnect after restart: on cold start `step` runs the pre-dial startup cycle offline (`seq 3`,
    //    `collected_offline == true`), so `t2` flushes offline `seq 2` and `seq 3` in ascending order, and once
    //    both drain `DF-50` immediately runs online `seq 4` (`collected_offline == false`) without waiting for
    //    `drift_interval`! Leave `seq 4`'s ACK unreceived on this session to verify lost-ACK online replay next!
    driver.clock.advance_both_ms(1_000);
    let t2 = transport.push_session(
        make_welcome(1_760_000_006_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: rep2_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 2,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(2),
                    accepted_report_id: Some(rep2_id),
                    reason: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(3),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: test_id(0x03),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 3,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(3),
                    accepted_report_id: Some(test_id(0x03)),
                    reason: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    let reports_t2: Vec<PolicyReport> = decode_sent_frames(&t2.sent_frames())
        .into_iter()
        .filter_map(|f| match f.frame {
            AgentFrame::PolicyReport(r) => Some(*r),
            _ => None,
        })
        .collect();
    assert_eq!(reports_t2.len(), 3, "must send offline seq 2, offline post-restart seq 3, then online refresh seq 4");
    assert_eq!((reports_t2[0].sequence, reports_t2[0].collected_offline), (2, true));
    assert_eq!((reports_t2[1].sequence, reports_t2[1].collected_offline), (3, true));
    assert_eq!((reports_t2[2].sequence, reports_t2[2].collected_offline), (4, false));
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1, "unacked online seq 4 stays queued");
    assert!(
        !agent.store().policy_store().queued_reports()[0].collected_offline,
        "online seq 4 must retain collected_offline = false across disconnect"
    );
    let rep4_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

    // 4. Reconnect to replay unacked online `seq 4`: keeps `collected_offline = false` and triggers ZERO extra cycle!
    let enforced_before_replay = agent.enforced_count();
    driver.clock.advance_both_ms(2_000);
    let t3 = transport.push_session(
        make_welcome(1_760_000_008_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: rep4_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 4,
                    status: PolicyReportAckStatus::Duplicate,
                    accepted_sequence: Some(4),
                    accepted_report_id: Some(rep4_id),
                    reason: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    let reports_t3: Vec<PolicyReport> = decode_sent_frames(&t3.sent_frames())
        .into_iter()
        .filter_map(|f| match f.frame {
            AgentFrame::PolicyReport(r) => Some(*r),
            _ => None,
        })
        .collect();
    assert_eq!(reports_t3.len(), 1, "lost-ACK online replay must trigger ZERO extra cycle");
    assert_eq!((reports_t3[0].sequence, reports_t3[0].collected_offline), (4, false));
    assert_eq!(agent.enforced_count(), enforced_before_replay);
    assert!(agent.store().policy_store().queued_reports().is_empty());

    // 5. Disconnect right after offline `seq 5` is ACKed (so spool is empty, `last_report.collected_offline == true`):
    //    reconnecting on the next session MUST STILL trigger an immediate online refresh (`seq 6`)!
    driver.clock.advance_both_ms(2_000);
    driver.trigger_wsc_change();
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.store().policy_store().queued_reports().len(), 1);
    let rep5_id = agent.store().policy_store().queued_reports()[0].report_id.clone();
    assert_eq!(agent.store().policy_store().queued_reports()[0].sequence, 5);

    let _t4 = transport.push_session(
        make_welcome(1_760_000_010_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: rep5_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: 5,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(5),
                    accepted_report_id: Some(rep5_id),
                    reason: None,
                }),
            )),
            // Close immediately before the next tick runs the refresh (simulating disconnect right after ACK).
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    if agent.store().policy_store().last_report().expect("last").collected_offline {
        let t5 = transport.push_session(
            make_welcome(1_760_000_012_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
            vec![
                ScriptedRecv::Tick { advance_ms: 10 },
                ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
            ],
        );
        assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
        let reports_t5: Vec<PolicyReport> = decode_sent_frames(&t5.sent_frames())
            .into_iter()
            .filter_map(|f| match f.frame {
                AgentFrame::PolicyReport(r) => Some(*r),
                _ => None,
            })
            .collect();
        assert!(
            reports_t5.iter().any(|r| r.sequence == 6 && !r.collected_offline),
            "last_report.collected_offline == true must trigger immediate online refresh on reconnect"
        );
    } else {
        assert_eq!(agent.store().policy_store().last_report().expect("last").sequence, 6);
    }
}

#[test]
fn f558_df_50_df_57_pr_140_pr_173_queued_report_trimmed_under_reduced_frame_bytes_to_server() {
    use ownrmm_proto::policy_report::PolicyReport;

    let device_id = test_id(0x58);
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = backend.prefs_mut() {
        // Seed large unlisted exclusions across multiple buckets so the offline report (~60 KiB) fits 256 KiB
        // cleanly but exceeds a reduced negotiated `frame_bytes_to_server = 32 KiB`.
        let make_entries = |prefix: &str, count: usize| -> Vec<String> {
            (0..count).map(|i| format!(r"C:\LongExclusionPath\{prefix}\{i:04}\{}", "a".repeat(220))).collect()
        };
        prefs.exclusion_paths = Some(make_entries("paths", 64));
        prefs.exclusion_processes = Some(make_entries("procs", 64));
        prefs.asr_exclusions = Some(make_entries("asr", 64));
    }

    let mut driver = SimulatedDriver::new(5580).with_defender_backend(backend);
    seed_enrolled_driver(&driver, &device_id);
    let pset = compile_policy_set(&device_id, 1, DefenderPolicyDocument::default());
    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    {
        let verified =
            validate_policy_set(&pset, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid policy");
        agent.store_mut().save_policy(&driver.storage, verified, &*driver.rng).expect("save policy");
    }

    // Produce offline report against default 256 KiB budget.
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.store().policy_store().queued_len(), 1);
    let queued = agent.store().policy_store().queued_reports()[0].clone();
    let full_len = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(queued.clone())) }
        .encode(&EffectiveLimits::BUILT_IN)
        .expect("fits 256 KiB")
        .len();
    assert!(full_len > 32 * 1024, "test setup must exceed 32 KiB (got {full_len} B)");

    let mut reduced_limits = Limits::defaults();
    reduced_limits.frame_bytes_to_server = Some(32 * 1024);
    let reduced_eff = EffectiveLimits { frame_bytes_to_server: 32 * 1024, ..EffectiveLimits::BUILT_IN };

    // Session 1: connect with reduced 32 KiB limit, leave ACK undelivered to verify idempotent replay too.
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let mut w1 = make_welcome(1_760_050_000_000, vec![POLICY_REPORT_FEATURE.to_owned()]);
    w1.limits = reduced_limits;
    let t1 = transport.push_session(
        w1,
        vec![ScriptedRecv::Tick { advance_ms: 10 }, ScriptedRecv::Closed { code: Some(1001), reason: String::new() }],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));

    let sent_1: Vec<PolicyReport> = t1
        .sent_frames()
        .iter()
        .filter_map(|raw| {
            assert!(raw.len() <= 32 * 1024, "sent frame exceeded negotiated 32 KiB cap");
            match decode_agent_frame(raw, &reduced_eff).expect("valid reduced frame").frame {
                AgentFrame::PolicyReport(r) => Some(*r),
                _ => None,
            }
        })
        .collect();
    assert_eq!(sent_1.len(), 1, "F558: queued report MUST be trimmed and sent instead of dropped");
    let trimmed = &sent_1[0];
    assert_eq!(trimmed.report_id, queued.report_id, "F558: trimmed report must preserve report_id");
    assert_eq!(trimmed.sequence, queued.sequence, "F558: trimmed report must preserve sequence");
    assert_eq!(trimmed.settings.len(), queued.settings.len(), "F558: trimmed report must preserve all settings");
    let orig_unlisted = &queued.defender.as_ref().expect("orig defender").unlisted_exclusions;
    let trim_unlisted = &trimmed.defender.as_ref().expect("trim defender").unlisted_exclusions;
    for kind in [ExclusionKind::Path, ExclusionKind::Process, ExclusionKind::AsrPath] {
        assert_eq!(
            trim_unlisted.get(&kind).map(|b| b.total_count),
            orig_unlisted.get(&kind).map(|b| b.total_count),
            "F558: exact unlisted total_count must be preserved for {kind:?}"
        );
    }

    // Session 2: replay on same reduced limit and ACK; verify idempotent replay and clean spool drain.
    let mut w2 = make_welcome(1_760_050_005_000, vec![POLICY_REPORT_FEATURE.to_owned()]);
    w2.limits = reduced_limits;
    let t2 = transport.push_session(
        w2,
        vec![
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(2),
                ServerFrame::PolicyReportAck(PolicyReportAck {
                    report_id: queued.report_id.clone(),
                    family: DEFENDER_FAMILY.to_owned(),
                    sequence: queued.sequence,
                    status: PolicyReportAckStatus::Accepted,
                    accepted_sequence: Some(queued.sequence),
                    accepted_report_id: Some(queued.report_id.clone()),
                    reason: None,
                }),
            )),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
        ],
    );
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
    let sent_2: Vec<PolicyReport> = t2
        .sent_frames()
        .iter()
        .filter_map(|raw| match decode_agent_frame(raw, &reduced_eff).expect("valid reduced frame").frame {
            AgentFrame::PolicyReport(r) => Some(*r),
            _ => None,
        })
        .collect();
    assert!(!sent_2.is_empty());
    assert_eq!(sent_2[0].report_id, queued.report_id);
    assert_eq!(sent_2[0].sequence, queued.sequence);
    assert_eq!(
        sent_2[0].defender.as_ref().expect("def").unlisted_exclusions,
        trimmed.defender.as_ref().expect("def").unlisted_exclusions,
        "F558: trimming must be deterministic across replays"
    );
}

#[test]
fn f559_df_50_df_55_pr_174_storage_failure_on_ack_or_drop_backs_off_without_flood_or_spin() {
    use crate::os::StorageError;
    use crate::sim::{FaultRule, WriteFault};
    use ownrmm_proto::policy_report::PolicyReport;

    let device_id = test_id(0x59);
    let run_case = |ack_frame: Box<dyn Fn(&PolicyReport) -> ServerFrame>, label: &str| {
        let mut driver = SimulatedDriver::new(5590).with_defender_backend(SimulatedDefenderBackend::default_win11());
        seed_enrolled_driver(&driver, &device_id);
        let pset = compile_policy_set(&device_id, 1, DefenderPolicyDocument::default());
        let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
        cfg.policy_startup_grace_ms = 0;
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        {
            let verified =
                validate_policy_set(&pset, Some(&device_id), &driver.policy_schemas, 262_144).expect("valid policy");
            agent.store_mut().save_policy(&driver.storage, verified, &*driver.rng).expect("save policy");
        }

        // Enqueue 2 offline reports: seq 1 and seq 2.
        agent.tick_policy_offline(&mut driver);
        driver.clock.advance_both_ms(5_000);
        driver.trigger_wsc_change();
        agent.tick_policy_offline(&mut driver);
        assert_eq!(agent.store().policy_store().queued_len(), 2, "{label}: setup 2 queued reports");
        let rep1 = agent.store().policy_store().queued_reports()[0].clone();
        let rep2 = agent.store().policy_store().queued_reports()[1].clone();
        assert_eq!((rep1.sequence, rep2.sequence), (1, 2));

        // Fail spool writes while ACK/error for seq 1 arrives.
        driver.storage.inject_fault(FaultRule::persistent(
            POLICY_REPORTS_SPOOL_PATH,
            WriteFault::SyncFile(StorageError::NoSpace),
        ));

        let t_before_session = driver.clock.now_ms();
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        let t1 = transport.push_session(
            make_welcome(1_760_060_000_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
            vec![
                ScriptedRecv::Tick { advance_ms: 10 },
                ScriptedRecv::Text(encode_server_frame(1, Some(2), ack_frame(&rep1))),
                // Several short ticks well under 30 s must NOT retransmit seq 1 or spin!
                ScriptedRecv::Tick { advance_ms: 500 },
                ScriptedRecv::Tick { advance_ms: 500 },
                ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
            ],
        );
        assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
        let sent_1: Vec<u64> = decode_sent_frames(&t1.sent_frames())
            .into_iter()
            .filter_map(|f| match f.frame {
                AgentFrame::PolicyReport(r) => Some(r.sequence),
                _ => None,
            })
            .collect();
        assert_eq!(
            sent_1,
            vec![1],
            "F559 ({label}): storage failure on settlement MUST NOT immediately retransmit seq 1"
        );

        let probe_now = t_before_session + 500;
        let wake = agent
            .policy_engine()
            .next_wake_mono_ms(probe_now, agent.store(), true, 30_000)
            .expect("must have bounded settlement wake");
        assert!(
            wake >= t_before_session + 30_000,
            "F559 ({label}): next_wake_mono_ms must back off 30 s instead of 1 ms spin (t_before={t_before_session}, probe_now={probe_now}, wake={wake})"
        );

        // Restore storage, advance past 30 s backoff, reconnect -> settles seq 1 locally and flushes seq 2 (not seq 1)!
        driver.storage.clear_faults();
        driver.clock.advance_both_ms(31_000);
        let t2 = transport.push_session(
            make_welcome(1_760_060_040_000, vec![POLICY_REPORT_FEATURE.to_owned()]),
            vec![
                ScriptedRecv::Tick { advance_ms: 10 },
                ScriptedRecv::Closed { code: Some(1001), reason: String::new() },
            ],
        );
        assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::SessionEnded { .. }));
        let sent_2: Vec<u64> = decode_sent_frames(&t2.sent_frames())
            .into_iter()
            .filter_map(|f| match f.frame {
                AgentFrame::PolicyReport(r) => Some(r.sequence),
                _ => None,
            })
            .collect();
        assert!(
            !sent_2.contains(&1),
            "F559 ({label}): after storage recovery, already-settled seq 1 MUST NOT be retransmitted (got {sent_2:?})"
        );
        if label != "Stale(2)" {
            assert!(
                sent_2.contains(&2),
                "F559 ({label}): after settling seq 1, seq 2 MUST flush in order (got {sent_2:?})"
            );
        }
    };

    run_case(
        Box::new(|r| {
            ServerFrame::PolicyReportAck(PolicyReportAck {
                report_id: r.report_id.clone(),
                family: DEFENDER_FAMILY.to_owned(),
                sequence: r.sequence,
                status: PolicyReportAckStatus::Accepted,
                accepted_sequence: Some(r.sequence),
                accepted_report_id: Some(r.report_id.clone()),
                reason: None,
            })
        }),
        "Accepted",
    );
    run_case(
        Box::new(|r| {
            ServerFrame::PolicyReportAck(PolicyReportAck {
                report_id: r.report_id.clone(),
                family: DEFENDER_FAMILY.to_owned(),
                sequence: r.sequence,
                status: PolicyReportAckStatus::Duplicate,
                accepted_sequence: Some(r.sequence),
                accepted_report_id: Some(r.report_id.clone()),
                reason: None,
            })
        }),
        "Duplicate",
    );
    run_case(
        Box::new(|r| {
            ServerFrame::PolicyReportAck(PolicyReportAck {
                report_id: r.report_id.clone(),
                family: DEFENDER_FAMILY.to_owned(),
                sequence: r.sequence,
                status: PolicyReportAckStatus::Stale,
                accepted_sequence: Some(1),
                accepted_report_id: Some(r.report_id.clone()),
                reason: None,
            })
        }),
        "Stale(1)",
    );
    run_case(
        Box::new(|r| {
            ServerFrame::PolicyReportAck(PolicyReportAck {
                report_id: r.report_id.clone(),
                family: DEFENDER_FAMILY.to_owned(),
                sequence: r.sequence,
                status: PolicyReportAckStatus::Rejected,
                accepted_sequence: None,
                accepted_report_id: None,
                reason: Some(PolicyReportRejectReason::InvalidReport),
            })
        }),
        "Rejected(InvalidReport)",
    );
    run_case(
        Box::new(|_| {
            ServerFrame::Error(ErrorFrame { code: ErrorFrame::INVALID.to_owned(), message: "bad report".to_owned() })
        }),
        "ErrorFrame::INVALID",
    );
}

#[test]
fn h03_02_df_50_df_55_pr_173_policy_reports_spool_accepts_legal_under_4mib_reports() {
    use crate::policy_engine::{MAX_POLICY_REPORT_SPOOL_BYTES, PolicyStore};
    use ownrmm_proto::inventory::InventoryTimeSource;
    use ownrmm_proto::policy::DEFENDER_SCHEMA_V1_0;
    use ownrmm_proto::policy_report::{
        DefenderReportObservation, PolicyReport, PolicySettingReport, UnlistedExclusionBucket, UnlistedExclusionEntry,
    };
    use std::collections::BTreeMap;

    let driver = SimulatedDriver::new(3020);
    let (mut store, load_rep) = PolicyStore::open(&driver.storage);
    assert!(!load_rep.policy_reports_corrupt);

    // Build a legal ~192 KiB canonical-JSON PolicyReport (well under PR-173's 256 KiB cap):
    // 4 buckets × 50 entries × ~940 B = ~192 KiB.
    let make_large_report = |seq: u64| -> PolicyReport {
        let mut unlisted = BTreeMap::new();
        for (kind, tag) in [
            (ExclusionKind::Path, "p"),
            (ExclusionKind::Process, "r"),
            (ExclusionKind::Extension, "e"),
            (ExclusionKind::AsrPath, "a"),
        ] {
            let entries: Vec<UnlistedExclusionEntry> = (0..50)
                .map(|i| UnlistedExclusionEntry {
                    value: format!(r"C:\SpoolCap\{tag}\{seq:03}\{i:02}\{}", "x".repeat(900)),
                    owner: None,
                })
                .collect();
            unlisted.insert(kind, UnlistedExclusionBucket { total_count: 50, entries });
        }
        let mut settings = BTreeMap::new();
        settings.insert(
            "realtime_protection".to_owned(),
            PolicySettingReport {
                state: ComplianceState::Compliant,
                reason: None,
                owner: None,
                desired: Some(ownrmm_proto::json::Value::Str("on".to_owned())),
                actual: Some(ownrmm_proto::json::Value::Str("on".to_owned())),
                unmet_dependencies: Vec::new(),
            },
        );
        let report = PolicyReport {
            report_id: Id::from_bytes([u8::try_from(seq & 0xff).unwrap_or(1); 16]),
            sequence: seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: DEFENDER_SCHEMA_V1_0,
            policy_sha256: Some(Sha256Hex::of(b"h03-02-large-report-policy")),
            collected_at_ms: 1_760_100_000_000 + seq * 1_000,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: true,
            settings,
            defender: Some(DefenderReportObservation {
                running_mode: ownrmm_policy::DefenderRunningMode::Active,
                raw_running_mode: Some("Normal".to_owned()),
                disable_antispyware_gpo: Some(false),
                tamper_protected: Some(true),
                tamper_protection_source: Some("Signatures".to_owned()),
                signature_age_hours: Some(1),
                signature_never_updated: false,
                signature_version: Some("1.425.100.0".to_owned()),
                product_version: Some("4.18.26110.10".to_owned()),
                engine_version: Some("1.1.26110.10".to_owned()),
                managed_defender_product_type: Some(0),
                controlled_configuration_state: None,
                security_center_available: Some(true),
                registered_antivirus: Vec::new(),
                unmanaged_asr_rules: BTreeMap::new(),
                unlisted_exclusions: unlisted,
            }),
            raised_settings: Vec::new(),
        };
        report.validate().expect("legal PR-173 report");
        let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) }
            .encode(&EffectiveLimits::BUILT_IN)
            .expect("must fit 256 KiB frame cap");
        assert!(framed.len() > 180 * 1024 && framed.len() < 240 * 1024, "size={}", framed.len());
        report
    };

    // Enqueue 22 legal ~192 KiB reports: report #20 sits around ~3.84 MiB (< 4 MiB) which previously hit the
    // 5 MiB sealed base64 cap (`StoreError::EncodeFailed`), and #21-#22 exercise clean oldest eviction.
    for seq in 1..=22u64 {
        let rep = make_large_report(seq);
        store.enqueue_report(&driver.storage, rep, &*driver.rng).unwrap_or_else(|e| {
            panic!("H03-02: enqueue seq {seq} failed with {e:?} (queued_bytes={})", store.queued_bytes())
        });
        assert!(store.queued_len() <= MAX_POLICY_REPORT_SPOOL_ENTRIES);
        assert!(store.queued_bytes() <= MAX_POLICY_REPORT_SPOOL_BYTES);
    }
    assert_eq!(store.last_report().expect("last").sequence, 22);
    assert_eq!(store.peek_next_sequence(DEFENDER_FAMILY), 23);

    // Reopen from disk: zero corruption, ascending sequences, exact last_report & next_sequence preserved.
    let (reopened, rep_open) = PolicyStore::open(&driver.storage);
    assert!(!rep_open.policy_reports_corrupt, "H03-02: reopened 6 MiB spool must decode cleanly");
    assert_eq!(reopened.last_report().expect("last").sequence, 22);
    assert_eq!(reopened.peek_next_sequence(DEFENDER_FAMILY), 23);
    assert_eq!(reopened.queued_len(), store.queued_len());
    assert!(reopened.queued_reports().windows(2).all(|w| w[0].sequence < w[1].sequence));
    assert_eq!(reopened.queued_reports().last().expect("newest").sequence, 22);
}
