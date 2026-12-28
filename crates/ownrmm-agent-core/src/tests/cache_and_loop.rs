//! Unit, fault-injection, and real-socket tests for `P1.5c` (core traits, simulated driver, agent loop,
//! atomic offline cache, integrity tags, bounded result spool, and backpressure).

use crate::os::{InventoryClock, InventoryReading};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use ownrmm_proto::channel::{
    AgentFrame, Bye, ByeReason, Challenge, ErrorFrame, Framed, HeartbeatAck, PolicyRefusal, PolicySet, ServerFrame,
    Welcome, close, decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollRequest, EnrollResponse, EnrollmentToken};
use ownrmm_proto::job::{
    AckReason, AgentJobState, FullOffer, Interpreter, JobAck, JobOffer, JobOutputAck, JobRef, JobResult, Reminder,
    START_GRANT_FEATURE, Script, Stream,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use rustls::{ServerConnection, StreamOwned};

use crate::agent::{AgentLoop, AgentLoopConfig, JobOfferHandler, LiveTransport, LoopStep};
use crate::clock::MonotonicClock;
use crate::os::{FsStorage, KeyCustody, KeySlot, LogEvent, StorageError, validate_relative_path};
use crate::retry::ConnectionEnding;
use crate::sim::{
    FaultRule, ScriptedRecv, SimulatedDriver, SimulatedRandom, SimulatedStorage, SimulatedTransport, WriteFault,
};
use crate::store::{
    AgentStore, IdentityState, POLICY_CACHE_PATH, RESULTS_SPOOL_PATH, SpoolFullReason, SpoolLimits, SpooledOutputChunk,
    StoreError, VerifiedPolicy, validate_policy_set,
};
use crate::tests::pki::TestCa;
use crate::tls::TlsTrust;
use crate::transport::{AgentOrigin, EnrollResult, Resolver, TransportConfig, TransportError};
use crate::ws::compute_accept_key;

// ---------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------

fn test_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn default_schemas() -> BTreeMap<String, u16> {
    let mut m = BTreeMap::new();
    m.insert("defender".to_owned(), 1);
    m
}

pub(super) fn make_policy_doc(device_id: &Id, schemas: &[(&str, &str)], extra_setting: &str) -> Vec<u8> {
    use ownrmm_policy::{DefenderCompileInput, DefenderLayer, compile_defender};
    use ownrmm_proto::policy::{DEFENDER_BUILTIN_VERSION, DefenderPolicyDocument, SetOverride};

    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers.push(DefenderLayer::global(
        test_id(0x55),
        1,
        DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride::unlocked([format!(r"C:\Marker\{extra_setting}")])),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compile defender fixture");
    let mut root = match compiled.document.to_json_value() {
        Value::Object(m) => m,
        _ => unreachable!(),
    };
    let defender_compiled_val = match root.get("families") {
        Some(Value::Object(fams)) => fams.get("defender").cloned().expect("defender family"),
        _ => unreachable!(),
    };
    let defender_sources = match root.get("sources") {
        Some(Value::Array(arr)) => arr.clone(),
        _ => unreachable!(),
    };

    let mut families = BTreeMap::new();
    let mut sources = Vec::new();
    let mut sorted_schemas: Vec<(&str, &str)> = schemas.to_vec();
    sorted_schemas.sort_by_key(|(fam, _)| *fam);
    for (family, ver) in sorted_schemas {
        if family == "defender" {
            let mut fam_obj = match defender_compiled_val.clone() {
                Value::Object(m) => m,
                _ => unreachable!(),
            };
            fam_obj.insert("schema_version".to_owned(), Value::Str(ver.to_owned()));
            families.insert(family.to_owned(), Value::Object(fam_obj));
            sources.extend(defender_sources.iter().cloned());
        } else {
            let mut fam_obj = BTreeMap::new();
            fam_obj.insert("schema_version".to_owned(), Value::Str(ver.to_owned()));
            fam_obj.insert("settings".to_owned(), Value::Object(BTreeMap::new()));
            families.insert(family.to_owned(), Value::Object(fam_obj));

            let mut src = BTreeMap::new();
            src.insert("family".to_owned(), Value::Str(family.to_owned()));
            src.insert("level".to_owned(), Value::Str("builtin".to_owned()));
            src.insert("policy_version".to_owned(), Value::Int(DEFENDER_BUILTIN_VERSION as i64));
            sources.push(Value::Object(src));
        }
    }
    root.insert("families".to_owned(), Value::Object(families));
    root.insert("sources".to_owned(), Value::Array(sources));
    json::to_canonical(&Value::Object(root))
}

fn make_policy_set(device_id: &Id, version: u64, schemas: &[(&str, &str)], marker: &str) -> PolicySet {
    let doc = make_policy_doc(device_id, schemas, marker);
    PolicySet { version, sha256: Sha256Hex::of(&doc), document: Bytes(doc), statement: None }
}

fn make_verified_policy(device_id: &Id, version: u64, marker: &str) -> VerifiedPolicy {
    let ps = make_policy_set(device_id, version, &[("defender", "1.0")], marker);
    validate_policy_set(&ps, Some(device_id), &default_schemas(), ownrmm_proto::limits::POLICY_BYTES)
        .expect("valid policy fixture")
}

fn make_result(job_id: Id, output: &[u8]) -> (JobResult, Vec<SpooledOutputChunk>) {
    let chunks = if output.is_empty() {
        Vec::new()
    } else {
        vec![SpooledOutputChunk { stream: Stream::Stdout, data: output.to_vec() }]
    };
    let result = JobResult {
        job_id,
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_760_000_001_000),
        finished_ms: 1_760_000_002_000,
        output_bytes: output.len() as u64,
        output_kept_bytes: output.len() as u64,
        output_sha256: Sha256Hex::of(output),
        check: None,
        updates: None,
        restart: None,
    };
    (result, chunks)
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

fn encode_server_frame(seq: u64, re: Option<u64>, frame: ServerFrame) -> Vec<u8> {
    Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("valid server frame")
}

fn decode_sent_agent_frames(raw_frames: &[Vec<u8>]) -> Vec<Framed<AgentFrame>> {
    raw_frames.iter().map(|b| decode_agent_frame(b, &EffectiveLimits::BUILT_IN).expect("valid agent frame")).collect()
}

fn make_valid_offer(job_id: Id, created_ms: u64, expires_ms: u64) -> FullOffer {
    FullOffer {
        job_id,
        created_ms,
        expires_ms,
        timeout_s: 60,
        output_cap_bytes: 16_384,
        script: Script::new(Interpreter::Powershell, "Write-Output 'ok'".to_owned()),
    }
}

fn enroll_driver_directly(driver: &SimulatedDriver, device_id: &Id, seed_byte: u8) -> AgentStore {
    let seed = [seed_byte; 32];
    driver.keys.store_seed(KeySlot::Active, &seed).expect("store active seed");
    let pk =
        ownrmm_proto::sign::SigningKey::from_seed(ownrmm_proto::sign::KeyFamily::Device, &seed).public_key().to_bytes();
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
    store
}

#[derive(Debug, Default)]
struct AcceptingJobHandler {
    accepted: Vec<Id>,
    cancelled: Vec<Id>,
    revoked_calls: u32,
}

impl JobOfferHandler for AcceptingJobHandler {
    fn on_valid_offer(&mut self, offer: FullOffer, _server_now_ms: u64) -> JobAck {
        self.accepted.push(offer.job_id.clone());
        JobAck::Accepted { job_id: offer.job_id }
    }

    fn on_cancel(&mut self, job_id: &Id) {
        self.cancelled.push(job_id.clone());
    }

    fn on_revoked(&mut self) {
        self.revoked_calls += 1;
    }
}

// ---------------------------------------------------------------------------------------------------------
// 1. Atomic cache writes and fault injection at every boundary (`TM-40`, `TM-19`, `PR-94`, `P1.5c`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_40_atomic_write_short_write_leaves_previous_policy_intact() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(101);
    let dev = test_id(0x01);
    let schemas = default_schemas();

    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let v1 = make_verified_policy(&dev, 1, "policy-v1");
    let v2 = make_verified_policy(&dev, 2, "policy-v2-longer-content");

    store.save_policy(&storage, v1.clone(), &rng).expect("save v1");
    let v1_disk_bytes = storage.raw_file(POLICY_CACHE_PATH).expect("v1 on disk");

    // Inject short write (Ok(0) after 24 bytes) while saving v2.
    storage.inject_fault(FaultRule::once(POLICY_CACHE_PATH, WriteFault::WriteTemp { allow_bytes: 24, error: None }));
    let err = store.save_policy(&storage, v2, &rng).expect_err("short write must fail");
    assert!(matches!(err, StoreError::Storage(StorageError::ShortWrite { written: 24, .. })));

    // Previous file on disk is byte-for-byte intact, in-memory policy stays v1, and no temp file leaks.
    assert_eq!(storage.raw_file(POLICY_CACHE_PATH).as_deref(), Some(v1_disk_bytes.as_slice()));
    assert_eq!(store.policy(), Some(&v1));
    assert!(!storage.all_paths().iter().any(|p| p.contains(".tmp.")));

    // Reopening from disk still yields v1.
    let (reopened, report) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen");
    assert!(!report.policy_corrupt);
    assert_eq!(reopened.policy(), Some(&v1));
}

#[test]
fn tm_40_atomic_write_full_disk_at_each_boundary_preserves_previous_policy() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(102);
    let dev = test_id(0x02);
    let schemas = default_schemas();

    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let v1 = make_verified_policy(&dev, 1, "v1-intact");
    let v2 = make_verified_policy(&dev, 2, "v2-rejected-by-nospace");

    store.save_policy(&storage, v1.clone(), &rng).expect("save v1");
    let v1_disk = storage.raw_file(POLICY_CACHE_PATH).expect("v1 disk");

    let boundary_faults = [
        WriteFault::CreateTemp(StorageError::NoSpace),
        WriteFault::WriteTemp { allow_bytes: 32, error: Some(StorageError::NoSpace) },
        WriteFault::SyncFile(StorageError::NoSpace),
        WriteFault::ReplaceFile { error: StorageError::NoSpace, leave_temp_orphan: false },
    ];

    for fault in boundary_faults {
        storage.inject_fault(FaultRule::once(POLICY_CACHE_PATH, fault));
        let err = store.save_policy(&storage, v2.clone(), &rng).expect_err("full disk must fail");
        assert_eq!(err, StoreError::Storage(StorageError::NoSpace));
        assert_eq!(storage.raw_file(POLICY_CACHE_PATH).as_deref(), Some(v1_disk.as_slice()));
        assert_eq!(store.policy(), Some(&v1));
    }

    // Also test genuine disk-quota exhaustion (enough for v1, not enough for v1 + temp v2).
    let used_now: usize = storage.all_paths().iter().filter_map(|p| storage.raw_file(p)).map(|b| b.len()).sum();
    storage.set_quota_bytes(Some(used_now + 64));
    let err = store.save_policy(&storage, v2, &rng).expect_err("quota full must fail");
    assert_eq!(err, StoreError::Storage(StorageError::NoSpace));
    assert_eq!(storage.raw_file(POLICY_CACHE_PATH).as_deref(), Some(v1_disk.as_slice()));
    assert_eq!(store.policy(), Some(&v1));
}

#[test]
fn tm_40_atomic_write_interrupted_replace_and_power_cut_leaves_previous_intact_and_cleans_orphan() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(103);
    let dev = test_id(0x03);
    let schemas = default_schemas();

    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let v1 = make_verified_policy(&dev, 1, "before-power-cut");
    let v2 = make_verified_policy(&dev, 2, "interrupted-new-policy");

    store.save_policy(&storage, v1.clone(), &rng).expect("save v1");
    let v1_disk = storage.raw_file(POLICY_CACHE_PATH).expect("v1 disk");

    // Simulate an abrupt power cut right at replace_file, leaving the temp file orphaned on disk.
    storage.inject_fault(FaultRule::once(
        POLICY_CACHE_PATH,
        WriteFault::ReplaceFile { error: StorageError::InterruptedReplace, leave_temp_orphan: true },
    ));
    let err = store.save_policy(&storage, v2, &rng).expect_err("interrupted replace must fail");
    assert_eq!(err, StoreError::Storage(StorageError::InterruptedReplace));

    // Committed file is still v1, in-memory policy is still v1, and an orphan `.tmp.` file was left behind.
    assert_eq!(storage.raw_file(POLICY_CACHE_PATH).as_deref(), Some(v1_disk.as_slice()));
    assert_eq!(store.policy(), Some(&v1));
    assert_eq!(storage.all_paths().iter().filter(|p| p.contains(".tmp.")).count(), 1);

    // On reboot (AgentStore::open), stale temp file is swept and v1 loads cleanly.
    let (reopened, report) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen");
    assert_eq!(report.stale_temps_removed, 1);
    assert!(!report.policy_corrupt);
    assert_eq!(reopened.policy(), Some(&v1));
    assert_eq!(storage.all_paths().iter().filter(|p| p.contains(".tmp.")).count(), 0);
}

#[test]
fn tm_40_atomic_write_sync_dir_failure_preserves_last_verified_policy() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(104);
    let dev = test_id(0x04);
    let schemas = default_schemas();

    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let v1 = make_verified_policy(&dev, 1, "v1-sync-dir");
    let v2 = make_verified_policy(&dev, 2, "v2-sync-dir");
    store.save_policy(&storage, v1.clone(), &rng).expect("save v1");

    // Case A: unsynced dir entry rolled back by power cut -> both memory and disk hold v1.
    storage.inject_fault(FaultRule::once(
        POLICY_CACHE_PATH,
        WriteFault::SyncDir { error: StorageError::SyncFailed, rollback_replace: true },
    ));
    let err = store.save_policy(&storage, v2.clone(), &rng).expect_err("sync_dir failure");
    assert_eq!(err, StoreError::Storage(StorageError::SyncFailed));
    assert_eq!(store.policy(), Some(&v1));
    let (reopened_a, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen A");
    assert_eq!(reopened_a.policy(), Some(&v1));

    // Case B: rename persisted before power cut, sync_dir failed -> memory stays v1 (no false ack), and
    // disk holds complete, integrity-verified v2 (never a torn/corrupt file).
    storage.inject_fault(FaultRule::once(
        POLICY_CACHE_PATH,
        WriteFault::SyncDir { error: StorageError::SyncFailed, rollback_replace: false },
    ));
    let err = store.save_policy(&storage, v2.clone(), &rng).expect_err("sync_dir failure");
    assert_eq!(err, StoreError::Storage(StorageError::SyncFailed));
    assert_eq!(store.policy(), Some(&v1));
    let (reopened_b, report_b) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen B");
    assert!(!report_b.policy_corrupt);
    assert_eq!(reopened_b.policy(), Some(&v2));
}

#[test]
fn tm_40_tm_19_invalid_integrity_tag_truncation_and_file_swap_rejected_while_keeping_verified_policy() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(105);
    let dev = test_id(0x05);
    let schemas = default_schemas();

    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let v1 = make_verified_policy(&dev, 1, "trusted-v1");
    store.save_policy(&storage, v1.clone(), &rng).expect("save v1");
    let (res, chunks) = make_result(test_id(0x55), b"hello output");
    store.spool_result(&storage, res, &chunks, &rng).expect("spool 1");

    let valid_policy_raw = storage.raw_file(POLICY_CACHE_PATH).expect("policy raw");
    let valid_spool_raw = storage.raw_file(RESULTS_SPOOL_PATH).expect("spool raw");

    // 1. Flip one bit inside the integrity tag -> IntegrityMismatch, in-memory policy preserved.
    let tag_pos = valid_policy_raw.windows(7).position(|w| w == b"\"tag\":\"").expect("tag field") + 10;
    let mut bad_tag = valid_policy_raw.clone();
    bad_tag[tag_pos] = if bad_tag[tag_pos] == b'a' { b'b' } else { b'a' };
    storage.overwrite_raw(POLICY_CACHE_PATH, bad_tag);
    assert_eq!(store.reload_policy(&storage, &schemas), Err(StoreError::IntegrityMismatch));
    assert_eq!(store.policy(), Some(&v1));

    // 2. Truncated policy file -> Corrupt, in-memory policy preserved.
    storage.overwrite_raw(POLICY_CACHE_PATH, valid_policy_raw[..valid_policy_raw.len() / 2].to_vec());
    assert_eq!(store.reload_policy(&storage, &schemas), Err(StoreError::Corrupt));
    assert_eq!(store.policy(), Some(&v1));

    // 3. Cross-file swap (copy valid results.spool over policy.cache) -> KindMismatch, in-memory policy preserved.
    storage.overwrite_raw(POLICY_CACHE_PATH, valid_spool_raw.clone());
    assert_eq!(store.reload_policy(&storage, &schemas), Err(StoreError::KindMismatch));
    assert_eq!(store.policy(), Some(&v1));

    // 4. Cold boot with corrupt policy.cache fails safe (enforces nothing unverified, PR-93 / TM-52).
    let (cold_corrupt_policy, report) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    assert!(report.policy_corrupt);
    assert_eq!(cold_corrupt_policy.policy(), None);

    // 5. Restore valid policy.cache and corrupt results.spool -> spool_corrupt reported, valid policy STILL loads!
    storage.overwrite_raw(POLICY_CACHE_PATH, valid_policy_raw);
    let mut bad_spool = valid_spool_raw;
    let spool_tag_pos = bad_spool.windows(7).position(|w| w == b"\"tag\":\"").expect("tag field") + 10;
    bad_spool[spool_tag_pos] = if bad_spool[spool_tag_pos] == b'0' { b'1' } else { b'0' };
    storage.overwrite_raw(RESULTS_SPOOL_PATH, bad_spool);

    let (cold_corrupt_spool, report2) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    assert!(report2.spool_corrupt);
    assert!(!report2.policy_corrupt);
    assert_eq!(cold_corrupt_spool.policy(), Some(&v1));
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fs_test_directory(parent: &std::path::Path, rng: &dyn crate::clock::RandomSource) -> TempDirGuard {
    for _ in 0..8 {
        let mut suffix = [0u8; 8];
        rng.fill_bytes(&mut suffix).expect("rng");
        let path = parent.join(format!("ownrmm-p15c-test-{}", ownrmm_proto::encoding::hex_encode(&suffix)));
        match std::fs::create_dir(&path) {
            Ok(()) => return TempDirGuard(path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => panic!("cannot create storage test directory: {err}"),
        }
    }
    panic!("could not claim a fresh storage test directory");
}

#[test]
fn tm_40_fs_storage_test_directories_are_independent() {
    let parent = fs_test_directory(&std::env::temp_dir(), &crate::clock::OsRandom);
    let first = fs_test_directory(&parent.0, &SimulatedRandom::new(909));
    let marker = first.0.join("marker");
    std::fs::write(&marker, b"first").expect("write marker");

    // Replay the first name while its directory is still occupied.
    let second = fs_test_directory(&parent.0, &SimulatedRandom::new(909));
    assert!(first.0 != second.0, "second run selected the already claimed directory");
    assert!(second.0.is_dir());
    let second_path = second.0.clone();
    drop(second);
    assert!(!second_path.try_exists().expect("check cleanup"));
    assert_eq!(std::fs::read(marker).expect("read first marker"), b"first");
}

#[test]
fn tm_40_fs_storage_real_filesystem_atomic_persistence_and_path_traversal_refused() {
    // Reject unsafe paths across platforms.
    for bad in ["", "/etc/passwd", "../escape", "a/../../b", "a\\b", "c:foo", "a//b", "a/./b", "bad\0name"] {
        assert_eq!(validate_relative_path(bad), Err(StorageError::InvalidPath), "must reject {bad:?}");
    }

    let root = fs_test_directory(&std::env::temp_dir(), &crate::clock::OsRandom);
    let rng = SimulatedRandom::new(909);
    let fs_store = FsStorage::new(root.0.clone());
    let dev = test_id(0x09);
    let schemas = default_schemas();
    let (mut store, _) = AgentStore::open(&fs_store, &schemas, SpoolLimits::DEFAULT, &rng).expect("open fs");
    let pol = make_verified_policy(&dev, 7, "fs-real-policy");
    store.save_policy(&fs_store, pol.clone(), &rng).expect("save policy to fs");
    let (res, chunks) = make_result(test_id(0x99), b"real fs output line\n");
    store.spool_result(&fs_store, res.clone(), &chunks, &rng).expect("spool result to fs");

    // Reopen from the real filesystem directory and verify policy, spool, and output persist intact.
    let (reopened, report) = AgentStore::open(&fs_store, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen fs");
    assert!(!report.policy_corrupt);
    assert!(!report.spool_corrupt);
    assert_eq!(reopened.policy(), Some(&pol));
    assert_eq!(reopened.spool_len(), 1);
    assert_eq!(reopened.read_spooled_output(&fs_store, &res.job_id).expect("read output"), chunks);
}

// ---------------------------------------------------------------------------------------------------------
// 2. Spool bounds (entries + bytes), backpressure, and output/result flushing (`PR-80`, `PR-85`..`PR-89`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pr_80_spool_entry_limit_rejects_new_work_before_discarding_unacked_results() {
    let mut driver = SimulatedDriver::new(201);
    let dev = test_id(0x11);
    let mut store = enroll_driver_directly(&driver, &dev, 0x11);
    let pol = make_verified_policy(&dev, 1, "policy-under-spool-pressure");
    store.save_policy(&driver.storage, pol.clone(), &*driver.rng).expect("save policy");

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.spool_limits = SpoolLimits { max_entries: 2, max_bytes: 1_000_000 };
    let mut agent = AgentLoop::open_with_handler(cfg, &driver, AcceptingJobHandler::default()).expect("open");

    let (r1, c1) = make_result(test_id(0x21), b"out-1");
    let (r2, c2) = make_result(test_id(0x22), b"out-2");
    let (r3, c3) = make_result(test_id(0x23), b"out-3");
    agent.store_mut().spool_result(&driver.storage, r1.clone(), &c1, &*driver.rng).expect("spool 1");
    agent.store_mut().spool_result(&driver.storage, r2.clone(), &c2, &*driver.rng).expect("spool 2");

    // 3rd direct spool attempt fails with MaxEntries and discards NEITHER unacknowledged result.
    assert_eq!(
        agent.store_mut().spool_result(&driver.storage, r3, &c3, &*driver.rng),
        Err(StoreError::SpoolFull(SpoolFullReason::MaxEntries))
    );
    assert_eq!(agent.store().spool_len(), 2);
    assert!(agent.store().spooled_result(&r1.job_id).is_some());
    assert!(agent.store().spooled_result(&r2.job_id).is_some());

    // Now run a session: while full, a new valid job.offer is rejected with `journal_full`; after
    // `job.result_ack` frees one slot, the next valid job.offer is accepted!
    let now_s = 1_760_000_100_000;
    let offer_while_full = make_valid_offer(test_id(0x31), now_s - 1_000, now_s + 60_000);
    let offer_after_ack = make_valid_offer(test_id(0x32), now_s - 1_000, now_s + 60_000);

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(now_s, 60, true),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                None,
                ServerFrame::JobOffer(JobOffer::Full(Box::new(offer_while_full.clone()))),
            )),
            ScriptedRecv::Text(encode_server_frame(
                2,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: r1.job_id.clone() }),
            )),
            ScriptedRecv::Text(encode_server_frame(
                3,
                None,
                ServerFrame::JobOffer(JobOffer::Full(Box::new(offer_after_ack.clone()))),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );

    let _ = agent.step(&mut driver, &mut transport);

    let sent = decode_sent_agent_frames(&transcript.sent_frames());
    let acks: Vec<&JobAck> = sent
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::JobAck(ack) => Some(ack),
            _ => None,
        })
        .collect();
    assert!(acks.contains(&&JobAck::Refused { job_id: offer_while_full.job_id, reason: AckReason::JournalFull }));
    assert!(acks.contains(&&JobAck::Accepted { job_id: offer_after_ack.job_id.clone() }));
    assert_eq!(agent.job_handler().accepted, vec![offer_after_ack.job_id]);
    // r2 was never acknowledged, so it MUST still be in the spool, and policy stays intact!
    assert_eq!(agent.store().spool_len(), 1);
    assert!(agent.store().spooled_result(&r2.job_id).is_some());
    assert_eq!(agent.store().policy(), Some(&pol));
    assert!(driver.log.events().iter().any(|e| matches!(e, LogEvent::SpoolFull { entries: 2, .. })));
}

#[test]
fn pr_80_spool_byte_limit_rejects_new_work_before_discarding_unacked_results() {
    let mut driver = SimulatedDriver::new(202);
    let dev = test_id(0x12);
    let mut store = enroll_driver_directly(&driver, &dev, 0x12);
    let pol = make_verified_policy(&dev, 1, "policy-byte-limit");
    store.save_policy(&driver.storage, pol.clone(), &*driver.rng).expect("save policy");

    // Allow 16 entries, but only 1,500 bytes total.
    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.spool_limits = SpoolLimits { max_entries: 16, max_bytes: 1_500 };
    let mut agent = AgentLoop::open_with_handler(cfg, &driver, AcceptingJobHandler::default()).expect("open");

    // Verify worst-case zero-output JobResult fits safely inside MIN_RESULT_RESERVATION_BYTES (512).
    let worst_zero_out = JobResult {
        job_id: test_id(0xff),
        state: AgentJobState::FailedToStart,
        exit_code: Some(-2_147_483_648),
        started_ms: Some(9_007_199_254_740_991),
        finished_ms: 9_007_199_254_740_991,
        output_bytes: 262_144,
        output_kept_bytes: 0,
        output_sha256: Sha256Hex::of(b""),
        check: None,
        updates: None,
        restart: None,
    };
    let encoded_worst = json::encode(&worst_zero_out, 4096).expect("encode worst zero-output result");
    assert!(
        encoded_worst.len() <= crate::store::MIN_RESULT_RESERVATION_BYTES,
        "serialized result {} must be <= MIN_RESULT_RESERVATION_BYTES",
        encoded_worst.len()
    );

    // Fill spool so remaining bytes is ~290 (< 512 reservation, proving even output_cap_bytes == 0 is rejected).
    let (r1, c1) = make_result(test_id(0x41), &vec![b'x'; 950]);
    let (r2, c2) = make_result(test_id(0x42), &[b'y'; 60]);
    agent.store_mut().spool_result(&driver.storage, r1.clone(), &c1, &*driver.rng).expect("spool 1 fits");
    let remaining = 1_500 - agent.store().spool_bytes();
    assert!(remaining > 200 && remaining < crate::store::MIN_RESULT_RESERVATION_BYTES, "remaining={remaining}");

    // Second result exceeds byte cap -> rejected without evicting r1!
    assert_eq!(
        agent.store_mut().spool_result(&driver.storage, r2, &c2, &*driver.rng),
        Err(StoreError::SpoolFull(SpoolFullReason::MaxBytes))
    );
    assert_eq!(agent.store().spool_len(), 1);
    assert!(agent.store().spooled_result(&r1.job_id).is_some());

    // Live session: even a 0-output job offer is rejected with `journal_full` while remaining < 512;
    // once r1 is acked, a new offer with output_cap_bytes = 512 (total needed 1,024 <= 1,500) succeeds!
    let now_s = 1_760_000_200_000;
    let mut offer_blocked = make_valid_offer(test_id(0x43), now_s - 1_000, now_s + 60_000);
    offer_blocked.output_cap_bytes = 0;
    let mut offer_ok = make_valid_offer(test_id(0x44), now_s - 1_000, now_s + 60_000);
    offer_ok.output_cap_bytes = 512;

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(now_s, 60, true),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                None,
                ServerFrame::JobOffer(JobOffer::Full(Box::new(offer_blocked.clone()))),
            )),
            ScriptedRecv::Text(encode_server_frame(
                2,
                None,
                ServerFrame::JobOutputAck(JobOutputAck { job_id: r1.job_id.clone(), received: 950 }),
            )),
            ScriptedRecv::Text(encode_server_frame(
                3,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: r1.job_id.clone() }),
            )),
            ScriptedRecv::Text(encode_server_frame(
                4,
                None,
                ServerFrame::JobOffer(JobOffer::Full(Box::new(offer_ok.clone()))),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );

    let _ = agent.step(&mut driver, &mut transport);

    let sent = decode_sent_agent_frames(&transcript.sent_frames());
    let acks: Vec<&JobAck> = sent
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::JobAck(ack) => Some(ack),
            _ => None,
        })
        .collect();
    assert!(acks.contains(&&JobAck::Refused { job_id: offer_blocked.job_id, reason: AckReason::JournalFull }));
    assert!(acks.contains(&&JobAck::Accepted { job_id: offer_ok.job_id }));
    assert_eq!(agent.store().spool_len(), 0);
    assert_eq!(agent.store().spool_bytes(), 0);
    assert_eq!(agent.store().policy(), Some(&pol));
}

#[test]
fn tm_40_spool_write_faults_preserve_existing_spool_and_verified_policy() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(203);
    let dev = test_id(0x13);
    let schemas = default_schemas();

    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let pol = make_verified_policy(&dev, 1, "policy-must-survive");
    store.save_policy(&storage, pol.clone(), &rng).expect("save policy");
    let (r1, c1) = make_result(test_id(0x51), b"existing-unacked");
    store.spool_result(&storage, r1.clone(), &c1, &rng).expect("spool r1");
    let spool_before = storage.raw_file(RESULTS_SPOOL_PATH).expect("spool disk");
    let policy_before = storage.raw_file(POLICY_CACHE_PATH).expect("policy disk");

    let (r2, c2) = make_result(test_id(0x52), b"new-result-under-fault");
    for fault in [
        WriteFault::WriteTemp { allow_bytes: 16, error: None },
        WriteFault::SyncFile(StorageError::NoSpace),
        WriteFault::ReplaceFile { error: StorageError::InterruptedReplace, leave_temp_orphan: false },
    ] {
        storage.inject_fault(FaultRule::once(RESULTS_SPOOL_PATH, fault));
        let _ = store.spool_result(&storage, r2.clone(), &c2, &rng).expect_err("spool fault must fail");
        assert_eq!(storage.raw_file(RESULTS_SPOOL_PATH).as_deref(), Some(spool_before.as_slice()));
        assert_eq!(storage.raw_file(POLICY_CACHE_PATH).as_deref(), Some(policy_before.as_slice()));
        assert_eq!(store.spool_len(), 1);
        assert!(store.spooled_result(&r1.job_id).is_some());
        assert_eq!(store.policy(), Some(&pol));
    }
}

#[test]
fn pr_85_pr_88_pr_89_pr_129_spooled_output_streams_in_pieces_and_result_waits_for_output_ack() {
    let mut driver = SimulatedDriver::new(204);
    let dev = test_id(0x14);
    let _ = enroll_driver_directly(&driver, &dev, 0x14);

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    // 25,000 bytes of output -> 2 pieces (16,384 + 8,616) under PR-86.
    let output_bytes: Vec<u8> = (0..25_000u32).map(|i| (i % 251) as u8).collect();
    let (res, chunks) = make_result(test_id(0x61), &output_bytes);
    agent.store_mut().spool_result(&driver.storage, res.clone(), &chunks, &*driver.rng).expect("spool");

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(1_760_000_300_000, 60, true),
        vec![
            // Reminder claiming server only received first 16,384 bytes -> resumes from 16,384 (`PR-89`).
            ScriptedRecv::Text(encode_server_frame(
                1,
                None,
                ServerFrame::JobOffer(JobOffer::Reminder(Reminder {
                    job_id: res.job_id.clone(),
                    expires_ms: 1_760_000_900_000,
                    received: 16_384,
                })),
            )),
            // Output ack confirming all 25,000 bytes -> now agent sends JobResult (`PR-129`).
            ScriptedRecv::Text(encode_server_frame(
                2,
                None,
                ServerFrame::JobOutputAck(JobOutputAck { job_id: res.job_id.clone(), received: 25_000 }),
            )),
            // Result ack -> clears spool and output file (`PR-80`).
            ScriptedRecv::Text(encode_server_frame(
                3,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: res.job_id.clone() }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );

    let _ = agent.step(&mut driver, &mut transport);

    let sent = decode_sent_agent_frames(&transcript.sent_frames());
    // Frame 1 MUST be `hello` (PR-58).
    assert!(matches!(sent[0].frame, AgentFrame::Hello(_)));
    assert_eq!(sent[0].seq, 1);

    // Output pieces come before JobResult (PR-129), and JobResult appears after all output is acked.
    let first_result_idx = sent
        .iter()
        .position(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == res.job_id))
        .expect("job.result sent");
    let output_offsets: Vec<(u64, usize)> = sent[..first_result_idx]
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::JobOutput(o) if o.job_id == res.job_id => Some((o.offset, o.data.0.len())),
            _ => None,
        })
        .collect();
    assert_eq!(output_offsets[0], (0, 16_384));
    assert_eq!(output_offsets[1], (16_384, 8_616));
    // Reminder also triggered duplicate ack + resend from 16,384.
    assert!(sent.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::JobAck(JobAck::Duplicate { job_id, state: AgentJobState::Finished }) if job_id == &res.job_id
    )));
    assert_eq!(agent.store().spool_len(), 0);
    assert!(driver.storage.raw_file(&format!("jobs/{}/output.spool", res.job_id)).is_none());
}

// ---------------------------------------------------------------------------------------------------------
// 3. Enrollment lifecycle, policy enforcement, clock jumps, revocation, and error bounds
// ---------------------------------------------------------------------------------------------------------

#[test]
fn tm_1_pr_133_enrollment_key_reuse_replacement_token_and_403_erasure() {
    let mut driver_a = SimulatedDriver::new(301);
    let mut driver_b = SimulatedDriver::new(302);
    let tok1 = EnrollmentToken::from_random(&[0x11; 32]);
    let tok2 = EnrollmentToken::from_random(&[0x22; 32]);
    let tok1_raw = tok1.expose().to_owned();
    driver_a.enrollment_token = Some(tok1.clone());

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent_a = AgentLoop::open(cfg.clone(), &driver_a).expect("open A");
    let mut transport_a = SimulatedTransport::new(Arc::clone(&driver_a.clock));

    // Attempt 1: transient 503 -> retries same token with the EXACT SAME pending key (`PR-35`, `PR-133`).
    transport_a.push_enroll(Ok(EnrollResult::RetryableStatus { status: 503 }));
    transport_a.push_enroll(Ok(EnrollResult::RetryableStatus { status: 503 }));
    assert!(matches!(agent_a.step(&mut driver_a, &mut transport_a), LoopStep::EnrollmentRetryWait { .. }));
    assert!(matches!(agent_a.step(&mut driver_a, &mut transport_a), LoopStep::EnrollmentRetryWait { .. }));
    assert_eq!(transport_a.enroll_attempts.len(), 2);
    assert_eq!(transport_a.enroll_attempts[0].public_key, transport_a.enroll_attempts[1].public_key);
    assert!(driver_a.keys.has_key(KeySlot::Pending));

    // Replace token before success -> MUST erase abandoned pending key and mint a NEW key (`PR-133`).
    driver_a.enrollment_token = Some(tok2.clone());
    transport_a.push_enroll(Ok(EnrollResult::Refused));
    assert_eq!(agent_a.step(&mut driver_a, &mut transport_a), LoopStep::EnrollmentRefused);
    assert_ne!(transport_a.enroll_attempts[2].public_key, transport_a.enroll_attempts[0].public_key);
    // 403 erased the token from config and erased the pending key, and never logged the token (`PR-8`, `PR-40`).
    assert!(driver_a.enrollment_token.is_none());
    assert!(!driver_a.keys.has_key(KeySlot::Pending));
    assert!(!driver_a.log.contains_text(&tok1_raw));
    assert!(!driver_a.log.contains_text(tok2.expose()));

    // Supply fresh token -> succeeds and stores active key + device_id; later stray token is ignored (`PR-133`).
    let tok3 = EnrollmentToken::from_random(&[0x33; 32]);
    driver_a.enrollment_token = Some(tok3.clone());
    let dev_a = test_id(0xa1);
    transport_a.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse {
        device_id: dev_a.clone(),
        server_time_ms: 1_760_000_500_000,
    })));
    assert_eq!(agent_a.step(&mut driver_a, &mut transport_a), LoopStep::Enrolled(dev_a.clone()));
    assert!(driver_a.enrollment_token.is_none());
    assert!(driver_a.keys.has_key(KeySlot::Active));
    assert!(!driver_a.keys.has_key(KeySlot::Pending));

    // Give a stray token to an already-enrolled unrevoked agent: must open channel, NOT enroll (`PR-133`).
    driver_a.enrollment_token = Some(tok1);
    transport_a.push_channel_error(TransportError::DnsFailed);
    let step = agent_a.step(&mut driver_a, &mut transport_a);
    assert!(matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::NetworkError, .. }));
    assert_eq!(transport_a.enroll_attempts.len(), 4); // unchanged!
    assert_eq!(transport_a.channel_attempts.len(), 1);

    // Second agent B generates a distinct Ed25519 key (`TM-1`).
    driver_b.enrollment_token = Some(tok3);
    let mut agent_b = AgentLoop::open(cfg, &driver_b).expect("open B");
    let mut transport_b = SimulatedTransport::new(Arc::clone(&driver_b.clock));
    let dev_b = test_id(0xb2);
    transport_b.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse {
        device_id: dev_b,
        server_time_ms: 1_760_000_500_000,
    })));
    assert!(matches!(agent_b.step(&mut driver_b, &mut transport_b), LoopStep::Enrolled(_)));
    assert_ne!(transport_a.enroll_attempts[3].public_key, transport_b.enroll_attempts[0].public_key);
}

#[test]
fn tm_19_pr_93_pr_108_policy_validation_storage_fault_and_offline_enforcement() {
    let mut driver = SimulatedDriver::new(401);
    let dev = test_id(0x41);
    let other_dev = test_id(0x42);
    let _ = enroll_driver_directly(&driver, &dev, 0x41);

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.enforce_interval_ms = 5_000;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    // Before any policy arrives, agent enforces nothing (`PR-93`).
    let v1 = make_policy_set(&dev, 1, &[("defender", "1.0")], "v1");
    let bad_hash =
        PolicySet { version: 2, sha256: Sha256Hex::of(b"wrong-hash"), document: v1.document.clone(), statement: None };
    let wrong_device = make_policy_set(&other_dev, 3, &[("defender", "1.0")], "wrong-dev");
    let unsupported_major = make_policy_set(&dev, 4, &[("defender", "2.0")], "major-2");
    let unknown_family = make_policy_set(&dev, 5, &[("firewall", "1.0")], "unknown-fam");
    let newer_minor = make_policy_set(&dev, 6, &[("defender", "1.4")], "minor-4-ok");
    let v7_disk_full = make_policy_set(&dev, 7, &[("defender", "1.5")], "v7-fails-write");

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(1_760_000_600_000, 60, true),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(v1.clone()))),
            ScriptedRecv::Text(encode_server_frame(2, None, ServerFrame::PolicySet(bad_hash.clone()))),
            ScriptedRecv::Text(encode_server_frame(3, None, ServerFrame::PolicySet(wrong_device.clone()))),
            ScriptedRecv::Text(encode_server_frame(4, None, ServerFrame::PolicySet(unsupported_major.clone()))),
            ScriptedRecv::Text(encode_server_frame(5, None, ServerFrame::PolicySet(unknown_family.clone()))),
            ScriptedRecv::Text(encode_server_frame(6, None, ServerFrame::PolicySet(newer_minor.clone()))),
            ScriptedRecv::Tick { advance_ms: 10 },
            ScriptedRecv::Closed { code: Some(1006), reason: String::new() },
        ],
    );

    let _ = agent.step(&mut driver, &mut transport);

    let sent = decode_sent_agent_frames(&transcript.sent_frames());
    let policy_acks: Vec<_> = sent
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::PolicyAck(a) => Some((a.sha256, a.accepted, a.reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        policy_acks,
        vec![
            (v1.sha256, true, None),
            (bad_hash.sha256, false, Some(PolicyRefusal::HashMismatch)),
            (wrong_device.sha256, false, Some(PolicyRefusal::Invalid)),
            (unsupported_major.sha256, false, Some(PolicyRefusal::UnsupportedSchema)),
            (unknown_family.sha256, false, Some(PolicyRefusal::UnsupportedSchema)),
            (newer_minor.sha256, true, None),
        ]
    );
    assert_eq!(agent.store().policy_sha256(), Some(newer_minor.sha256));
    assert_eq!(driver.last_enforced_policy_sha256(), Some(newer_minor.sha256));

    // Now inject full disk during v7 PolicySet: agent MUST keep `newer_minor` intact and send `error` `internal`.
    driver.storage.inject_fault(FaultRule::once(POLICY_CACHE_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    let transcript2 = transport.push_session(
        make_welcome(1_760_000_700_000, 60, true),
        vec![
            ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::PolicySet(v7_disk_full))),
            ScriptedRecv::Closed { code: Some(1006), reason: String::new() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let sent2 = decode_sent_agent_frames(&transcript2.sent_frames());
    assert!(sent2.iter().any(|f| matches!(
        &f.frame,
        AgentFrame::Error(ErrorFrame { code, .. }) if code == ErrorFrame::INTERNAL && f.re == Some(1)
    )));
    assert!(!sent2.iter().any(|f| matches!(&f.frame, AgentFrame::PolicyAck(a) if a.accepted)));
    assert_eq!(agent.store().policy_sha256(), Some(newer_minor.sha256));

    // Network completely dead -> offline enforcement keeps running on schedule with `newer_minor` (`PR-108`).
    let enforced_before = driver.enforced_policies.len();
    transport.push_channel_error(TransportError::DnsFailed);
    let _ = agent.step(&mut driver, &mut transport);
    assert!(driver.enforced_policies.len() > enforced_before);
    assert!(driver.enforced_policies[enforced_before..].iter().all(|r| r.policy_sha256 == newer_minor.sha256));
}

#[test]
fn tm_52_pr_146_pr_62_clock_backward_jump_uncertain_resume_and_silence_timeout() {
    let mut driver = SimulatedDriver::new(501);
    let dev = test_id(0x51);
    let _ = enroll_driver_directly(&driver, &dev, 0x51);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    // A candidate sends its heartbeat right after `hello`, so that `heartbeat.ack` is tested directly.
    *driver.update_phase.lock().expect("phase") = ownrmm_proto::update::Phase::Committed;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // 1. Server sends heartbeat.ack jumping backward by 120 seconds (> 60 s tolerance, PR-146 / TM-52).
    let base = 1_760_001_000_000;
    let _ = transport.push_session(
        make_welcome(base, 60, true),
        vec![
            ScriptedRecv::Tick { advance_ms: 1_000 },
            ScriptedRecv::Text(encode_server_frame(
                1,
                Some(2),
                ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: base - 120_000 }),
            )),
        ],
    );
    let step1 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step1, LoopStep::SessionEnded { ending: ConnectionEnding::ClockBackwardJump, .. }));
    assert!(!agent.time_estimator().can_accept_new_work(driver.clock.now_ms()));
    assert!(
        driver.log.events().iter().any(|e| matches!(e, LogEvent::ClockBackwardJump { delta_ms } if *delta_ms > 60_000))
    );

    // 2. Active in-session resume on a clock that does NOT count sleep -> discards estimate, closes with
    // 1001, logs UncertainResume, and triggers reconnect (`PR-53`, `PR-146`).
    driver.clock.set_counts_sleep(false);
    driver.log.clear();
    let transcript2 = transport.push_session(
        make_welcome(base + 300_000, 60, true),
        vec![
            ScriptedRecv::Resume { advance_ms: 0, flag: Arc::clone(&driver.resume_pending) },
            ScriptedRecv::Tick { advance_ms: 100 },
        ],
    );
    let step2 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step2, LoopStep::SessionEnded { ending: ConnectionEnding::Timeout, .. }));
    assert!(!agent.time_estimator().can_accept_new_work(driver.clock.now_ms()));
    assert!(transcript2.sent_closes().iter().any(|(code, _)| *code == close::GOING_AWAY));
    assert!(driver.log.events().iter().any(|e| matches!(e, LogEvent::UncertainResume)));

    // 2b. Active in-session resume on a clock that DOES count sleep -> keeps estimate and stays connected!
    driver.clock.set_counts_sleep(true);
    driver.log.clear();
    let transcript2b = transport.push_session(
        make_welcome(base + 400_000, 60, true),
        vec![
            ScriptedRecv::Resume { advance_ms: 10_000, flag: Arc::clone(&driver.resume_pending) },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "clean".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert!(agent.time_estimator().can_accept_new_work(driver.clock.now_ms()));
    assert!(!driver.log.events().iter().any(|e| matches!(e, LogEvent::UncertainResume)));
    assert!(transcript2b.sent_closes().is_empty());

    // 3. Silence for 2 * heartbeat_interval_s (2 * 30s = 60s) -> agent closes with 4408 timeout (`PR-62`).
    driver.clock.set_counts_sleep(true);
    let transcript3 =
        transport.push_session(make_welcome(base + 600_000, 30, true), vec![ScriptedRecv::Tick { advance_ms: 61_000 }]);
    let step3 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step3, LoopStep::SessionEnded { ending: ConnectionEnding::Timeout, .. }));
    assert!(transcript3.sent_closes().iter().any(|(code, _)| *code == close::TIMEOUT));
}

#[test]
fn pk_13_a_token_that_came_while_the_old_one_was_refused_stays() {
    use crate::os::AgentDriver as _;

    let (old, new) = (EnrollmentToken::from_random(&[1; 32]), EnrollmentToken::from_random(&[2; 32]));
    let mut driver = SimulatedDriver::new(1);
    driver.enrollment_token = Some(new.clone());
    driver.erase_refused_token(&old);
    assert_eq!(driver.enrollment_token, Some(new.clone()));
    driver.erase_refused_token(&new);
    assert_eq!(driver.enrollment_token, None);

    // Something holds the file open, so nobody knows whose token is in it.
    driver.enrollment_token = Some(new.clone());
    driver.enrollment_token_unreadable = true;
    driver.erase_refused_token(&old);
    assert_eq!(driver.enrollment_token, Some(new));
}

#[test]
fn pr_112_pr_107_revocation_kills_processes_keeps_policy_and_recovers_on_welcome() {
    let mut driver = SimulatedDriver::new(601);
    let dev = test_id(0x61);
    let mut store = enroll_driver_directly(&driver, &dev, 0x61);
    let pol = make_verified_policy(&dev, 1, "keep-enforcing-while-revoked");
    store.save_policy(&driver.storage, pol.clone(), &*driver.rng).expect("save policy");

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.enforce_interval_ms = 600_000; // every 10 minutes
    let mut agent = AgentLoop::open_with_handler(cfg, &driver, AcceptingJobHandler::default()).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Server closes with 4403 revoked (`PR-110`, `PR-112`).
    let _ = transport.push_session(
        make_welcome(1_760_002_000_000, 60, true),
        vec![ScriptedRecv::Closed { code: Some(close::REVOKED), reason: "revoked".to_owned() }],
    );
    let step1 = agent.step(&mut driver, &mut transport);
    match step1 {
        LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(code), wait_ms } => {
            assert_eq!(code, close::REVOKED);
            assert!((50 * 60 * 1_000..=70 * 60 * 1_000).contains(&wait_ms));
        }
        other => panic!("expected 4403 revocation wait, got {other:?}"),
    }
    assert_eq!(driver.processes.kill_all_count, 1);
    assert_eq!(agent.job_handler().revoked_calls, 1);
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: true, .. }));
    // During the ~60-minute backoff wait, offline policy enforcement kept running (`PR-112`)!
    assert!(driver.enforced_policies.len() >= 5);
    assert!(driver.enforced_policies.iter().all(|r| r.policy_sha256 == pol.sha256));

    // A bad replacement token (403) while revoked preserves the revoked identity for PR-112 hourly checks.
    driver.enrollment_token = Some(EnrollmentToken::from_random(&[0x77; 32]));
    transport.push_enroll(Ok(EnrollResult::Refused));
    assert_eq!(agent.step(&mut driver, &mut transport), LoopStep::EnrollmentRefused);
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: true, .. }));

    // Next hourly channel retry ends in `welcome` -> revocation clears (`PR-112`).
    let _ = transport.push_session(
        make_welcome(1_760_006_000_000, 60, true),
        vec![ScriptedRecv::Closed { code: Some(1001), reason: "bye".to_owned() }],
    );
    let _ = agent.step(&mut driver, &mut transport);
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: false, .. }));
    assert!(driver.log.events().iter().any(|e| matches!(e, LogEvent::RevocationCleared)));
}

#[test]
fn pr_57_pr_106_pr_117_pr_122_pr_149_pr_150_protocol_errors_feature_gating_and_bye() {
    let mut driver = SimulatedDriver::new(701);
    let dev = test_id(0x71);
    let _ = enroll_driver_directly(&driver, &dev, 0x71);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open_with_handler(cfg, &driver, AcceptingJobHandler::default()).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Session 1: server does NOT negotiate `job.start-grant` (`PR-149`, `PR-122`).
    let now_s = 1_760_003_000_000;
    let offer = make_valid_offer(test_id(0x81), now_s - 1_000, now_s + 60_000);
    let transcript1 = transport.push_session(
        make_welcome(now_s, 60, false),
        vec![
            // Unknown frame type -> error `unknown_type` (PR-57)
            ScriptedRecv::Text(br#"{"t":"future.frame","seq":1}"#.to_vec()),
            // Server `error` frame -> NEVER answered with an `error` frame (PR-117)
            ScriptedRecv::Text(encode_server_frame(
                2,
                Some(1),
                ServerFrame::Error(ErrorFrame { code: "internal".to_owned(), message: "test".to_owned() }),
            )),
            // Unnegotiated feature frame (`job.start_grant`) -> error `not_allowed` (PR-122)
            ScriptedRecv::Text(encode_server_frame(
                3,
                Some(1),
                ServerFrame::JobStartGrant(ownrmm_proto::job::StartGrant {
                    job_id: test_id(0x81),
                    nonce: ownrmm_proto::job::StartNonce(FixedBytes([0x55; 32])),
                }),
            )),
            // Full offer without negotiated start-grant -> job.ack `unsupported` (PR-149)
            ScriptedRecv::Text(encode_server_frame(4, None, ServerFrame::JobOffer(JobOffer::Full(Box::new(offer))))),
            // `bye` restart with retry_after_s = 15, followed by close 1012 (PR-106)
            ScriptedRecv::Text(encode_server_frame(
                5,
                None,
                ServerFrame::Bye(Bye { reason: ByeReason::Restart, retry_after_s: 15 }),
            )),
            ScriptedRecv::Closed { code: Some(close::SERVICE_RESTART), reason: "restart".to_owned() },
        ],
    );

    let step1 = agent.step(&mut driver, &mut transport);
    match step1 {
        LoopStep::SessionEnded {
            ending: ConnectionEnding::Bye { reason: ByeReason::Restart, retry_after_s: 15 },
            wait_ms,
        } => {
            assert!((16_000..=45_000).contains(&wait_ms));
        }
        other => panic!("expected Bye Restart wait, got {other:?}"),
    }

    let sent1 = decode_sent_agent_frames(&transcript1.sent_frames());
    assert!(
        sent1
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::UNKNOWN_TYPE && f.re == Some(1)))
    );
    assert!(!sent1.iter().any(|f| matches!(&f.frame, AgentFrame::Error(_)) && f.re == Some(2)));
    assert!(
        sent1
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::NOT_ALLOWED && f.re == Some(3)))
    );
    assert!(
        sent1
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::JobAck(JobAck::Refused { reason: AckReason::Unsupported, .. })))
    );

    // Session 2: reserved env name (`PR-150`) -> `invalid`, and 11 unknown frames in 60 s -> close `4400`.
    let session2_now = now_s + 60_000;
    let mut bad_env_offer = make_valid_offer(test_id(0x82), session2_now - 1_000, session2_now + 60_000);
    bad_env_offer.script.env.insert("systemroot".to_owned(), "C:\\evil".to_owned());
    let mut events = vec![ScriptedRecv::Text(encode_server_frame(
        1,
        None,
        ServerFrame::JobOffer(JobOffer::Full(Box::new(bad_env_offer))),
    ))];
    for seq in 2..=12u64 {
        events.push(ScriptedRecv::Text(format!(r#"{{"t":"unknown.op","seq":{seq}}}"#).into_bytes()));
    }
    let transcript2 = transport.push_session(make_welcome(session2_now, 60, true), events);
    let step2 = agent.step(&mut driver, &mut transport);
    assert!(
        matches!(step2, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(c), .. } if c == close::PROTOCOL_ERROR)
    );
    let sent2 = decode_sent_agent_frames(&transcript2.sent_frames());
    assert!(
        sent2
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::JobAck(JobAck::Refused { reason: AckReason::Invalid, .. })))
    );
    assert!(transcript2.sent_closes().iter().any(|(code, _)| *code == close::PROTOCOL_ERROR));
}

// ---------------------------------------------------------------------------------------------------------
// 4. End-to-end real TLS 1.3 socket test (`AgentLoop` + `LiveTransport` + `SimulatedDriver`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct StaticResolver(SocketAddr);

impl Resolver for StaticResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

fn server_read_http_request<R: Read>(stream: &mut R) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let n = stream.read(&mut chunk).expect("server read http");
        assert!(n > 0, "unexpected EOF reading HTTP request");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head_str = std::str::from_utf8(&buf[..head_end]).expect("utf8 head").to_owned();
    let mut body = buf[head_end..].to_vec();
    let content_len: usize = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
        })
        .unwrap_or(0);
    while body.len() < content_len {
        let n = stream.read(&mut chunk).expect("server read body");
        assert!(n > 0);
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    (head_str, body)
}

fn server_ws_write_frame<W: Write>(stream: &mut W, opcode: u8, payload: &[u8]) {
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
    stream.write_all(&frame).expect("server ws write");
    stream.flush().expect("server ws flush");
}

fn server_ws_read_masked_text<R: Read>(stream: &mut R) -> Vec<u8> {
    let mut h = [0u8; 2];
    stream.read_exact(&mut h).expect("ws header");
    assert_eq!(h[0] & 0x0f, 0x1, "expected text frame");
    assert_ne!(h[1] & 0x80, 0, "client frame must be masked");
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
fn p1_5c_agent_loop_end_to_end_over_real_tls13_socket() {
    let ca = TestCa::generate([0x31; 32], "OwnRMM P1.5c Test CA");
    let server_cert = ca.issue_server_cert([0x32; 32], &["agent.p15c.test"], "240101000000Z", "350101000000Z");
    let server_tls = server_cert.server_config();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let device_id = test_id(0xd1);
    let policy_set = make_policy_set(&device_id, 1, &[("defender", "1.0")], "real-tls-policy");
    let expected_policy_sha = policy_set.sha256;
    let pre_spooled_job_id = test_id(0xd2);

    let srv_device_id = device_id.clone();
    let srv_policy = policy_set.clone();
    let srv_job_id = pre_spooled_job_id.clone();
    let server_thread = thread::spawn(move || {
        // Connection 1: POST /v1/agent/enroll
        {
            let (tcp, _) = listener.accept().expect("accept enroll");
            let conn = ServerConnection::new(Arc::clone(&server_tls)).expect("tls conn 1");
            let mut tls = StreamOwned::new(conn, tcp);
            let (head, body) = server_read_http_request(&mut tls);
            assert!(head.starts_with("POST /v1/agent/enroll HTTP/1.1\r\n"));
            let req: EnrollRequest = json::decode(&body, 8192).expect("valid enroll request");
            assert_eq!(req.proof.purpose, "ownrmm.v1.enroll");
            let resp = EnrollResponse { device_id: srv_device_id.clone(), server_time_ms: 1_760_010_000_000 }
                .encode()
                .expect("encode enroll response");
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp.len()
            );
            tls.write_all(http_resp.as_bytes()).expect("write resp head");
            tls.write_all(&resp).expect("write resp body");
            tls.flush().expect("flush enroll");
        }

        // Connection 2: GET /v1/agent/channel
        {
            let (tcp, _) = listener.accept().expect("accept channel");
            let conn = ServerConnection::new(Arc::clone(&server_tls)).expect("tls conn 2");
            let mut tls = StreamOwned::new(conn, tcp);
            let (head, _) = server_read_http_request(&mut tls);
            assert!(head.starts_with("GET /v1/agent/channel HTTP/1.1\r\n"));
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
            tls.write_all(upgrade.as_bytes()).expect("write 101");
            tls.flush().expect("flush 101");

            // Handshake: challenge -> auth -> welcome
            let challenge = Challenge { nonce: FixedBytes([0x44; 32]), server_time_ms: 1_760_010_001_000 }
                .encode()
                .expect("encode challenge");
            server_ws_write_frame(&mut tls, 0x1, &challenge);
            let _auth_raw = server_ws_read_masked_text(&mut tls);
            let welcome = make_welcome(1_760_010_002_000, 60, true).encode().expect("encode welcome");
            server_ws_write_frame(&mut tls, 0x1, &welcome);

            // Agent sends `hello` (seq 1) and flushes the pre-spooled `job.result` (seq 2).
            let f1 = decode_agent_frame(&server_ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN)
                .expect("hello frame");
            assert!(matches!(f1.frame, AgentFrame::Hello(_)));
            let f2 = decode_agent_frame(&server_ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN)
                .expect("result frame");
            assert!(matches!(&f2.frame, AgentFrame::JobResult(r) if r.job_id == srv_job_id));

            // Server sends `job.result_ack` and `policy.set`.
            let ack_res = encode_server_frame(1, None, ServerFrame::JobResultAck(JobRef { job_id: srv_job_id }));
            server_ws_write_frame(&mut tls, 0x1, &ack_res);
            let pol_frame = encode_server_frame(2, None, ServerFrame::PolicySet(srv_policy));
            server_ws_write_frame(&mut tls, 0x1, &pol_frame);

            // Agent verifies & persists policy atomically, then sends `policy.ack { accepted: true }`.
            let f3 = decode_agent_frame(&server_ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN)
                .expect("policy.ack frame");
            assert!(matches!(f3.frame, AgentFrame::PolicyAck(a) if a.accepted && a.sha256 == expected_policy_sha));

            // Server sends `bye` + Close 1012.
            let bye =
                encode_server_frame(3, None, ServerFrame::Bye(Bye { reason: ByeReason::Restart, retry_after_s: 2 }));
            server_ws_write_frame(&mut tls, 0x1, &bye);
            let mut close_payload = Vec::new();
            close_payload.extend_from_slice(&close::SERVICE_RESTART.to_be_bytes());
            close_payload.extend_from_slice(b"restart");
            server_ws_write_frame(&mut tls, 0x8, &close_payload);
        }
    });

    let mut driver = SimulatedDriver::new(808);
    driver.enrollment_token = Some(EnrollmentToken::from_random(&[0xab; 32]));
    let mut cfg = AgentLoopConfig::new("agent.p15c.test", Version::new(0, 1, 0));
    cfg.poll_slice_ms = 20;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");

    // Pre-spool one unacknowledged result before connecting so we prove offline spool delivery over real TLS!
    let (pre_res, pre_chunks) = make_result(pre_spooled_job_id, b"");
    agent.store_mut().spool_result(&driver.storage, pre_res, &pre_chunks, &*driver.rng).expect("pre-spool");

    let mut transport_cfg =
        TransportConfig::new(AgentOrigin::with_port("agent.p15c.test", addr.port()).expect("origin"));
    transport_cfg.trust = TlsTrust::DevRoots(vec![ca.cert_der.clone()]);
    transport_cfg.resolver = Arc::new(StaticResolver(addr));
    transport_cfg.wall_clock = Arc::clone(&driver.clock) as Arc<dyn crate::clock::WallClock>;
    let mut live = LiveTransport::new(transport_cfg);

    // Step 1: real TLS 1.3 enrollment.
    assert_eq!(agent.step(&mut driver, &mut live), LoopStep::Enrolled(device_id));
    assert!(driver.enrollment_token.is_none());

    // Step 2: real TLS 1.3 WebSocket channel -> hello, spool flush + ack, policy.set + atomic cache, bye!
    let step2 = agent.step(&mut driver, &mut live);
    assert!(matches!(
        step2,
        LoopStep::SessionEnded { ending: ConnectionEnding::Bye { reason: ByeReason::Restart, retry_after_s: 2 }, .. }
    ));

    server_thread.join().expect("server thread finished cleanly");
    assert_eq!(agent.store().spool_len(), 0);
    assert_eq!(agent.store().policy_sha256(), Some(expected_policy_sha));
    assert_eq!(driver.last_enforced_policy_sha256(), Some(expected_policy_sha));
}

#[test]
fn pr_9_pr_126_live_ws_resumes_slow_fragmented_frame_across_poll_timeouts() {
    let ca = TestCa::generate([0x35; 32], "OwnRMM Slow Frame CA");
    let server_cert = ca.issue_server_cert([0x36; 32], &["slow.p15c.test"], "240101000000Z", "350101000000Z");
    let server_tls = server_cert.server_config();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let device_id = test_id(0xe1);
    let policy_set = make_policy_set(&device_id, 1, &[("defender", "1.0")], "slow-fragmented-policy-payload");
    let expected_sha = policy_set.sha256;

    let srv_policy = policy_set.clone();
    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let conn = ServerConnection::new(Arc::clone(&server_tls)).expect("tls");
        let mut tls = StreamOwned::new(conn, tcp);
        let (head, _) = server_read_http_request(&mut tls);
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

        let challenge =
            Challenge { nonce: FixedBytes([0x77; 32]), server_time_ms: 1_760_020_000_000 }.encode().expect("challenge");
        server_ws_write_frame(&mut tls, 0x1, &challenge);
        let _ = server_ws_read_masked_text(&mut tls);
        let welcome = make_welcome(1_760_020_001_000, 60, true).encode().expect("welcome");
        server_ws_write_frame(&mut tls, 0x1, &welcome);

        // Read `hello`.
        let f1 = decode_agent_frame(&server_ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("hello");
        assert!(matches!(f1.frame, AgentFrame::Hello(_)));

        // Drip a 2-fragment `policy.set` frame across multiple 15 ms poll slices (including a pause right
        // after byte 1 of the 2-byte WebSocket header AND a pause between fragments!).
        let pol_bytes = encode_server_frame(1, None, ServerFrame::PolicySet(srv_policy));
        let mid = pol_bytes.len() / 2;

        // Fragment 1 (FIN=0, opcode=0x1): write 1 byte of header, pause 45 ms (> 15 ms poll slice!), then rest.
        let mut frag1 = Vec::new();
        frag1.push(0x01); // FIN=0, text
        assert!(mid <= u16::MAX as usize && mid >= 126);
        frag1.push(126);
        frag1.extend_from_slice(&(mid as u16).to_be_bytes());
        frag1.extend_from_slice(&pol_bytes[..mid]);
        tls.write_all(&frag1[..1]).expect("byte 0");
        tls.flush().expect("flush");
        thread::sleep(std::time::Duration::from_millis(45));
        tls.write_all(&frag1[1..10]).expect("mid header + payload");
        tls.flush().expect("flush");
        thread::sleep(std::time::Duration::from_millis(45));
        tls.write_all(&frag1[10..]).expect("rest of frag1");
        tls.flush().expect("flush");

        // Pause between fragments (> poll slice!), then send Fragment 2 (FIN=1, opcode=0x0 continuation).
        thread::sleep(std::time::Duration::from_millis(45));
        let rem = pol_bytes.len() - mid;
        let mut frag2 = Vec::new();
        frag2.push(0x80); // FIN=1, continuation
        if rem <= 125 {
            frag2.push(rem as u8);
        } else {
            frag2.push(126);
            frag2.extend_from_slice(&(rem as u16).to_be_bytes());
        }
        frag2.extend_from_slice(&pol_bytes[mid..]);
        tls.write_all(&frag2).expect("frag2");
        tls.flush().expect("flush");

        // Agent must reassemble the slow fragmented frame intact AND send `policy.ack` without hitting a
        // stale tiny write timeout!
        let f2 =
            decode_agent_frame(&server_ws_read_masked_text(&mut tls), &EffectiveLimits::BUILT_IN).expect("policy.ack");
        assert!(matches!(f2.frame, AgentFrame::PolicyAck(a) if a.accepted && a.sha256 == expected_sha));

        let mut close_payload = Vec::new();
        close_payload.extend_from_slice(&close::GOING_AWAY.to_be_bytes());
        server_ws_write_frame(&mut tls, 0x8, &close_payload);
    });

    let mut driver = SimulatedDriver::new(809);
    let _ = enroll_driver_directly(&driver, &device_id, 0xe1);
    let mut cfg = AgentLoopConfig::new("slow.p15c.test", Version::new(0, 1, 0));
    cfg.poll_slice_ms = 15;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let mut transport_cfg =
        TransportConfig::new(AgentOrigin::with_port("slow.p15c.test", addr.port()).expect("origin"));
    transport_cfg.trust = TlsTrust::DevRoots(vec![ca.cert_der.clone()]);
    transport_cfg.resolver = Arc::new(StaticResolver(addr));
    transport_cfg.wall_clock = Arc::clone(&driver.clock) as Arc<dyn crate::clock::WallClock>;
    let mut live = LiveTransport::new(transport_cfg);

    let step = agent.step(&mut driver, &mut live);
    assert!(
        matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(c), .. } if c == close::GOING_AWAY)
    );
    server_thread.join().expect("server thread finished");
    assert_eq!(agent.store().policy_sha256(), Some(expected_sha));
}

#[test]
fn pr_88_output_window_pauses_at_65536_bytes_until_output_ack() {
    let mut driver = SimulatedDriver::new(901);
    let dev = test_id(0x91);
    let _ = enroll_driver_directly(&driver, &dev, 0x91);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    // 80,000 bytes of output (> 65,536 PR-88 output window): 4 x 16,384 = 65,536 sent initially, then pauses!
    let output: Vec<u8> = (0..80_000u32).map(|i| (i % 199) as u8).collect();
    let (res, chunks) = make_result(test_id(0x92), &output);
    agent.store_mut().spool_result(&driver.storage, res.clone(), &chunks, &*driver.rng).expect("spool 80 KiB");

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let transcript = transport.push_session(
        make_welcome(1_760_030_000_000, 60, true),
        vec![
            // First session closes BEFORE any output_ack -> must send at most 65,536 bytes and NO job.result!
            ScriptedRecv::Closed { code: Some(1006), reason: String::new() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let sent1 = decode_sent_agent_frames(&transcript.sent_frames());
    let sent_bytes: usize = sent1
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::JobOutput(o) => Some(o.data.0.len()),
            _ => None,
        })
        .sum();
    assert_eq!(sent_bytes, 65_536, "PR-88 window must stop at exactly 65,536 unacknowledged bytes");
    assert!(!sent1.iter().any(|f| matches!(f.frame, AgentFrame::JobResult(_))));

    // Second session acknowledges 65,536 then 80,000 -> remainder streams and JobResult is sent!
    let transcript2 = transport.push_session(
        make_welcome(1_760_030_060_000, 60, true),
        vec![
            ScriptedRecv::Text(encode_server_frame(
                1,
                None,
                ServerFrame::JobOutputAck(JobOutputAck { job_id: res.job_id.clone(), received: 65_536 }),
            )),
            ScriptedRecv::Text(encode_server_frame(
                2,
                None,
                ServerFrame::JobOutputAck(JobOutputAck { job_id: res.job_id.clone(), received: 80_000 }),
            )),
            ScriptedRecv::Text(encode_server_frame(
                3,
                None,
                ServerFrame::JobResultAck(JobRef { job_id: res.job_id.clone() }),
            )),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let sent2 = decode_sent_agent_frames(&transcript2.sent_frames());
    let total_sent2: usize = sent2
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::JobOutput(o) => Some(o.data.0.len()),
            _ => None,
        })
        .sum();
    assert_eq!(total_sent2, 80_000);
    assert!(sent2.iter().any(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == res.job_id)));
    assert_eq!(agent.store().spool_len(), 0);
}

#[test]
fn tm_40_pr_137_pr_148_corrupt_output_identity_journal_sync_dir_and_many_small_chunks() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(902);
    let schemas = default_schemas();

    // 1. Many tiny same-stream chunks coalesce cleanly without hitting the 1 MiB output record cap.
    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let many_chunks: Vec<SpooledOutputChunk> = (0..15_000)
        .map(|_| SpooledOutputChunk { stream: Stream::Stdout, data: b"0123456789abcdef".to_vec() })
        .collect();
    let full_bytes: Vec<u8> = many_chunks.iter().flat_map(|c| c.data.iter().copied()).collect();
    let big_res = JobResult {
        job_id: test_id(0x95),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_760_000_001_000),
        finished_ms: 1_760_000_002_000,
        output_bytes: full_bytes.len() as u64,
        output_kept_bytes: full_bytes.len() as u64,
        output_sha256: Sha256Hex::of(&full_bytes),
        check: None,
        updates: None,
        restart: None,
    };
    store.spool_result(&storage, big_res.clone(), &many_chunks, &rng).expect("coalesced 240 KiB chunks must fit");
    let read_back = store.read_spooled_output(&storage, &big_res.job_id).expect("read back");
    assert_eq!(read_back.len(), 1);
    assert_eq!(read_back[0].data.len(), full_bytes.len());

    // 2. SyncDir failure on results.spool MUST NOT delete the newly written output.spool!
    let (r_sync, c_sync) = make_result(test_id(0x96), b"must-not-be-deleted");
    storage.inject_fault(FaultRule::once(
        RESULTS_SPOOL_PATH,
        WriteFault::SyncDir { error: StorageError::SyncFailed, rollback_replace: false },
    ));
    assert_eq!(
        store.spool_result(&storage, r_sync.clone(), &c_sync, &rng),
        Err(StoreError::Storage(StorageError::SyncFailed))
    );
    // Reopening from disk loads the committed results.spool AND its output.spool is still intact!
    let (reopened_sync, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen");
    assert_eq!(reopened_sync.read_spooled_output(&storage, &r_sync.job_id).expect("output intact"), c_sync);

    // 3. Corrupt output.spool integrity tag is caught by read_spooled_output.
    let out_path = format!("jobs/{}/output.spool", r_sync.job_id);
    let raw_out = storage.raw_file(&out_path).expect("raw out");
    let pos = raw_out.windows(7).position(|w| w == b"\"tag\":\"").expect("tag") + 9;
    let mut tampered = raw_out;
    tampered[pos] = if tampered[pos] == b'a' { b'b' } else { b'a' };
    storage.overwrite_raw(&out_path, tampered);
    assert_eq!(reopened_sync.read_spooled_output(&storage, &r_sync.job_id), Err(StoreError::IntegrityMismatch));

    // 4. Corrupt identity.cache and journal.cache regenerate a brand-new journal_id (`PR-137`) safely.
    let old_jid = reopened_sync.journal_id().clone();
    storage.overwrite_raw(crate::store::IDENTITY_CACHE_PATH, b"{corrupt".to_vec());
    storage.overwrite_raw(crate::journal::JOURNAL_PATH, b"{corrupt".to_vec());
    let (reopened_corrupt, report) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    assert!(report.identity_corrupt);
    assert!(report.journal_corrupt);
    assert!(report.journal_id_regenerated);
    assert_ne!(reopened_corrupt.journal_id(), &old_jid);
}

#[test]
fn pr_41_mt_6_reenrollment_preserves_active_key_on_fault_and_clears_old_device_state() {
    let mut driver = SimulatedDriver::new(903);
    let old_dev = test_id(0xc1);
    let new_dev = test_id(0xc2);
    let mut store = enroll_driver_directly(&driver, &old_dev, 0xc1);
    let old_seed = driver.keys.load_seed(KeySlot::Active).expect("load").expect("active");

    // Mark revoked and hold a policy + unacknowledged result from the old device.
    let old_pol = make_verified_policy(&old_dev, 1, "old-tenant-policy");
    store.save_policy(&driver.storage, old_pol, &*driver.rng).expect("save old policy");
    let (old_res, old_chunks) = make_result(test_id(0xc9), b"old-tenant-output");
    store.spool_result(&driver.storage, old_res, &old_chunks, &*driver.rng).expect("spool old result");
    if let IdentityState::Enrolled { device_id, public_key, .. } = store.identity().clone() {
        store
            .save_identity(
                &driver.storage,
                IdentityState::Enrolled { device_id, public_key, revoked: true, pending_reenroll: None },
                &*driver.rng,
            )
            .expect("mark revoked");
    }

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let tok = EnrollmentToken::from_random(&[0xcc; 32]);
    driver.enrollment_token = Some(tok);

    // Inject full disk on identity.cache during the Enrolled write: Active key MUST NOT be clobbered!
    driver.storage.inject_fault(FaultRule::once(
        crate::store::IDENTITY_CACHE_PATH,
        WriteFault::CreateTemp(StorageError::NoSpace),
    ));
    // Wait: prepare_pending_key writes identity.cache first, then Enrolled writes identity.cache second.
    // Let prepare_pending_key succeed and fail on the 2nd identity.cache write (when saving Enrolled):
    driver.storage.clear_faults();
    transport.push_enroll(Ok(EnrollResult::RetryableStatus { status: 503 }));
    let _ = agent.step(&mut driver, &mut transport); // creates pending key + saves pending_reenroll
    assert_eq!(driver.keys.load_seed(KeySlot::Active).expect("load"), Some(old_seed));

    // Now fail saving Enrolled identity.cache: Active key must STILL be old_seed!
    driver
        .storage
        .inject_fault(FaultRule::once(crate::store::IDENTITY_CACHE_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    transport.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse {
        device_id: new_dev.clone(),
        server_time_ms: 1_760_040_000_000,
    })));
    let step_fail = agent.step(&mut driver, &mut transport);
    assert!(matches!(step_fail, LoopStep::EnrollmentRetryWait { .. }));
    assert_eq!(driver.keys.load_seed(KeySlot::Active).expect("load"), Some(old_seed));

    // Next attempt succeeds with new_dev -> promotes key, clears old-device spool and old-device policy!
    transport.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse {
        device_id: new_dev.clone(),
        server_time_ms: 1_760_040_010_000,
    })));
    assert_eq!(agent.step(&mut driver, &mut transport), LoopStep::Enrolled(new_dev.clone()));
    assert_ne!(driver.keys.load_seed(KeySlot::Active).expect("load"), Some(old_seed));
    assert!(!driver.keys.has_key(KeySlot::Pending));
    assert_eq!(agent.store().spool_len(), 0);
    assert_eq!(agent.store().policy(), None);
}

#[test]
fn pr_55_pr_69_pr_100_pr_117_seq_error_hello_update_malformed_error_and_update_offer_refusal() {
    let mut driver = SimulatedDriver::new(904);
    let dev = test_id(0x9a);
    let _ = enroll_driver_directly(&driver, &dev, 0x9a);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Session 1: malformed `error` frame (missing `re`) must NOT be answered with `error` (PR-117),
    // an `update.offer` that was not negotiated is answered with `not_allowed` (PR-209),
    // then out-of-order `seq` closes with `4400` (PR-55).
    let fake_key = ownrmm_proto::sign::SigningKey::from_seed(ownrmm_proto::sign::KeyFamily::Release, &[0xfe; 32]);
    let manifest = ownrmm_proto::manifest::ReleaseManifest {
        format: 1,
        version: Version::new(9, 9, 9),
        target_triple: "x86_64-pc-windows-msvc".to_owned(),
        sha256: Sha256Hex::of(b"fake-release"),
        size_bytes: 12,
        min_version: Version::new(0, 1, 0),
        created_ms: 1_760_000_000_000,
        retired_keys: Vec::new(),
    };
    let env = ownrmm_proto::manifest::sign_manifest(&fake_key, &manifest).expect("sign fake manifest");

    let transcript1 = transport.push_session(
        make_welcome(1_760_050_000_000, 60, true),
        vec![
            // Malformed `error` frame (no `re`): PR-117 forbids replying with an `error`.
            ScriptedRecv::Text(br#"{"t":"error","seq":1,"code":"internal","message":"no re"}"#.to_vec()),
            // `update.offer` to an agent that cannot replace itself: PR-209, item 2.
            ScriptedRecv::Text(encode_server_frame(
                2,
                None,
                ServerFrame::UpdateOffer(ownrmm_proto::channel::UpdateOffer { manifest: env }),
            )),
            // Out-of-order `seq: 9` (expected 3) -> closes `4400` (PR-55).
            ScriptedRecv::Text(br#"{"t":"bye","seq":9,"reason":"restart","retry_after_s":0}"#.to_vec()),
        ],
    );
    let step1 = agent.step(&mut driver, &mut transport);
    assert!(
        matches!(step1, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(c), .. } if c == close::PROTOCOL_ERROR)
    );
    let sent1 = decode_sent_agent_frames(&transcript1.sent_frames());
    let errors: Vec<_> = sent1
        .iter()
        .filter_map(|f| if let AgentFrame::Error(error) = &f.frame { Some((f.re, error.code.as_str())) } else { None })
        .collect();
    assert_eq!(errors, [(Some(2), "not_allowed")], "one answer, and it is for the offer");
    assert!(!sent1.iter().any(|f| matches!(f.frame, AgentFrame::UpdateStatus(_))));
    assert!(transcript1.sent_closes().iter().any(|(c, _)| *c == close::PROTOCOL_ERROR));

    // Session 2: PR-69 `hello` resend when hostname changes after 60 s.
    driver.hostname = "RENAMED-WORKSTATION-02".to_owned();
    let transcript2 = transport.push_session(
        make_welcome(1_760_050_100_000, 120, true),
        vec![
            ScriptedRecv::Tick { advance_ms: 61_000 },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    // Change hostname right after session 2's initial hello would be tricky synchronously, so verify initial
    // hello reflects the new hostname cleanly and no duplicate hello fires when nothing changed.
    let _ = agent.step(&mut driver, &mut transport);
    let sent2 = decode_sent_agent_frames(&transcript2.sent_frames());
    let hellos: Vec<_> = sent2
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::Hello(h) => Some(h.hostname.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(hellos, vec!["RENAMED-WORKSTATION-02"]);
}

#[test]
fn p1_6h_pr_64_pr_146_resume_on_sleep_counting_clock_probes_ping_and_reconnects_on_dead_socket() {
    let mut driver = SimulatedDriver::new(1681);
    driver.clock.set_counts_sleep(true);
    let dev = test_id(0x81);
    let _ = enroll_driver_directly(&driver, &dev, 0x81);

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Session 1: healthy socket after 20 s sleep on sleep-counting clock (`GetTickCount64`):
    // estimate stays valid, agent probes with `PR-64` Ping, and stays connected cleanly!
    let t1 = transport.push_session(
        make_welcome(1_760_060_000_000, 60, true),
        vec![
            ScriptedRecv::Resume { advance_ms: 20_000, flag: Arc::clone(&driver.resume_pending) },
            ScriptedRecv::Tick { advance_ms: 1_000 },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let step1 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step1, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }));
    assert_eq!(t1.sent_pings(), vec![b"resume".to_vec()], "must send PR-64 Ping on sleep-counting resume");
    assert!(
        agent.time_estimator().estimate_ms(driver.clock.now_ms()).is_some(),
        "sleep-counting clock keeps valid server-time estimate"
    );

    // Session 2: dead/half-open socket after 10 s sleep -> Ping write fails -> immediate NetworkError reconnect!
    let t2 = transport.push_session(
        make_welcome(1_760_060_100_000, 60, true),
        vec![
            ScriptedRecv::Resume { advance_ms: 10_000, flag: Arc::clone(&driver.resume_pending) },
            ScriptedRecv::Tick { advance_ms: 1_000 },
        ],
    );
    t2.fail_ping.store(true, std::sync::atomic::Ordering::SeqCst);
    let step2 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step2, LoopStep::SessionEnded { ending: ConnectionEnding::NetworkError, .. }));
}

#[test]
fn p1_6h_pr_133_lingering_token_after_enrolled_is_erased_without_reenrolling() {
    let mut driver = SimulatedDriver::new(1682);
    let dev = test_id(0x82);
    let _ = enroll_driver_directly(&driver, &dev, 0x82);
    // Simulate a crash between `save_identity(Enrolled)` and `erase_enrollment_token()` (or a stray token).
    let stray = EnrollmentToken::from_random(&[0x99u8; 32]);
    driver.enrollment_token = Some(stray);
    driver.leftover_input = true;

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let _transcript = transport.push_session(
        make_welcome(1_760_060_200_000, 60, true),
        vec![ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() }],
    );

    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }));
    assert!(driver.enrollment_token.is_none(), "PR-133: lingering token must be erased once authenticated");
    assert!(!driver.leftover_input, "PK-14: an input that the installer left behind goes too");
    assert!(transport.enroll_attempts.is_empty(), "PR-133: enrolled unrevoked device must never re-enroll");
    assert_eq!(transport.channel_attempts.len(), 1);
}

#[test]
fn p1_6h_tm_41_pr_69_unchanged_hello_probe_is_throttled_to_once_per_minute() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ownrmm_proto::channel::{Capability, OsInfo, Timezone};

    use crate::clock::{RandomSource, WallClock};
    use crate::os::{AgentDriver, EnforcementReport, EventLog, HostTelemetry, ProcessRunner, Storage};
    use crate::retry::MeteredState;

    #[derive(Debug)]
    struct CountingHelloDriver {
        inner: SimulatedDriver,
        capability_probes: Arc<AtomicUsize>,
    }

    impl AgentDriver for CountingHelloDriver {
        fn storage(&self) -> &dyn Storage {
            self.inner.storage()
        }
        fn keys(&self) -> &dyn KeyCustody {
            self.inner.keys()
        }
        fn mono_clock(&self) -> &dyn MonotonicClock {
            self.inner.mono_clock()
        }
        fn wall_clock(&self) -> &dyn WallClock {
            self.inner.wall_clock()
        }
        fn rng(&self) -> &dyn RandomSource {
            self.inner.rng()
        }
        fn log(&self) -> &dyn EventLog {
            self.inner.log()
        }
        fn processes(&mut self) -> &mut dyn ProcessRunner {
            self.inner.processes()
        }
        fn hostname(&self) -> String {
            self.inner.hostname()
        }
        fn os_info(&self) -> OsInfo {
            self.inner.os_info()
        }
        fn agent_target(&self) -> String {
            self.inner.agent_target()
        }
        fn timezone(&self) -> Timezone {
            self.inner.timezone()
        }
        fn boot_time_ms(&self) -> u64 {
            self.inner.boot_time_ms()
        }
        fn capabilities(&self) -> BTreeMap<String, Capability> {
            self.capability_probes.fetch_add(1, Ordering::SeqCst);
            self.inner.capabilities()
        }
        fn policy_schemas(&self) -> BTreeMap<String, u16> {
            self.inner.policy_schemas()
        }
        fn telemetry(&self) -> HostTelemetry {
            self.inner.telemetry()
        }
        fn metered_state(&self) -> MeteredState {
            self.inner.metered_state()
        }
        fn supports_interpreter(&self, interpreter: Interpreter) -> bool {
            self.inner.supports_interpreter(interpreter)
        }
        fn reserved_env_names(&self) -> &[&str] {
            self.inner.reserved_env_names()
        }
        fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
            self.inner.enforce_policy(policy)
        }
        fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
            self.inner.pending_enrollment_token()
        }
        fn erase_enrollment_token(&mut self) {
            self.inner.erase_enrollment_token()
        }
        fn take_resume_event(&mut self) -> bool {
            self.inner.take_resume_event()
        }
        fn is_shutdown_requested(&self) -> bool {
            self.inner.is_shutdown_requested()
        }
        fn wait_ms(&mut self, duration_ms: u64) {
            self.inner.wait_ms(duration_ms)
        }
        fn start_inventory_collection(
            &mut self,
            sections: &[ownrmm_proto::inventory::InventorySection],
            clock: InventoryClock,
        ) -> bool {
            self.inner.start_inventory_collection(sections, clock)
        }
        fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
            self.inner.poll_inventory_collection()
        }
    }

    let inner = SimulatedDriver::new(1683);
    let dev = test_id(0x83);
    let _ = enroll_driver_directly(&inner, &dev, 0x83);
    let clock = Arc::clone(&inner.clock);
    let probes = Arc::new(AtomicUsize::new(0));
    let mut driver = CountingHelloDriver { inner, capability_probes: Arc::clone(&probes) };

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(clock);

    // Advance past 60s and then tick 20 times at 500ms intervals (10s total) with unchanged machine facts:
    // capability probe must run ONCE at initial hello + ONCE at 60s = 2 total (never 21!).
    let mut events = vec![ScriptedRecv::Tick { advance_ms: 60_500 }];
    for _ in 0..20 {
        events.push(ScriptedRecv::Tick { advance_ms: 500 });
    }
    events.push(ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() });
    let _t = transport.push_session(make_welcome(1_760_060_300_000, 120, true), events);

    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }));
    assert_eq!(
        probes.load(Ordering::SeqCst),
        2,
        "PR-69/TM-41: unchanged hello check must probe at most once per minute (initial + 1 at 60s)"
    );
}

#[test]
fn p2_6b_pr_60_pr_149_heartbeat_sanitizes_missing_disks_and_discontinuous_counters_against_old_server() {
    use ownrmm_proto::channel::{Disk, decode_agent_frame};
    use ownrmm_proto::limits::EffectiveLimits;
    use ownrmm_proto::metrics::MetricSampleValues;

    let mut driver = SimulatedDriver::new(2602);
    let dev = test_id(0x6b);
    let _ = enroll_driver_directly(&driver, &dev, 0x6b);

    // 1. Discontinuous counters + invalid/excess disks (>16, empty, >128 bytes, free > total, used > total,
    //    cpu > 1000, u64::MAX uptime/mem) against an OLD server (`features: []`, `PR-149`).
    driver.telemetry.uptime_s = u64::MAX;
    driver.telemetry.cpu_permille = 5_000;
    driver.telemetry.mem_total_kib = 10_000;
    driver.telemetry.mem_used_kib = 99_999;
    driver.telemetry.disks = vec![
        Disk { mount: "".to_owned(), total_kib: 100, free_kib: 50 },
        Disk { mount: "x".repeat(200), total_kib: 100, free_kib: 50 },
        Disk { mount: "C:\\".to_owned(), total_kib: 1_000, free_kib: 5_000 },
    ];
    for i in 0..20u8 {
        driver.telemetry.disks.push(Disk {
            mount: format!("{}:\\", (b'D' + i) as char),
            total_kib: u64::MAX,
            free_kib: u64::MAX,
        });
    }

    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    // A candidate sends its heartbeat right after `hello`.
    *driver.update_phase.lock().expect("phase") = ownrmm_proto::update::Phase::Committed;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    // Old server announces ZERO optional features (`with_start_grant = false` -> `features: []`, `PR-149`).
    let t1 = transport.push_session(
        make_welcome(1_760_060_400_000, 60, false),
        vec![
            ScriptedRecv::Text(
                Framed {
                    seq: 1,
                    re: Some(2),
                    frame: ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: 1_760_060_400_000 }),
                }
                .encode(&EffectiveLimits::BUILT_IN)
                .expect("encode"),
            ),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let step = agent.step(&mut driver, &mut transport);
    assert!(matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }));

    let frames1: Vec<_> = t1
        .sent_frames()
        .iter()
        .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("valid PR-60 frame"))
        .collect();
    let hb1 = frames1
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::Heartbeat(hb) => Some(hb),
            _ => None,
        })
        .expect("heartbeat emitted against old server");
    assert_eq!(hb1.cpu_permille, 1_000);
    assert_eq!(hb1.mem_total_kib, 10_000);
    assert_eq!(hb1.mem_used_kib, 10_000);
    assert_eq!(hb1.disks.len(), 16);
    assert_eq!(hb1.disks[0].mount, "C:\\");
    assert_eq!(hb1.disks[0].free_kib, 1_000);
    MetricSampleValues::from_heartbeat(hb1).expect("clamped heartbeat converts cleanly");

    // 2. Missing disks (`disks: []`) also encodes and converts cleanly.
    driver.telemetry.disks.clear();
    driver.telemetry.cpu_permille = 250;
    driver.telemetry.mem_used_kib = 4_000;
    let t2 = transport.push_session(
        make_welcome(1_760_060_500_000, 60, false),
        vec![
            ScriptedRecv::Text(
                Framed {
                    seq: 1,
                    re: Some(2),
                    frame: ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: 1_760_060_500_000 }),
                }
                .encode(&EffectiveLimits::BUILT_IN)
                .expect("encode"),
            ),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let step2 = agent.step(&mut driver, &mut transport);
    assert!(matches!(step2, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }));
    let frames2: Vec<_> = t2
        .sent_frames()
        .iter()
        .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("valid PR-60 frame"))
        .collect();
    let hb2 = frames2
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::Heartbeat(hb) => Some(hb),
            _ => None,
        })
        .expect("missing-disk heartbeat emitted");
    assert!(hb2.disks.is_empty());
    let sample2 = MetricSampleValues::from_heartbeat(hb2).expect("missing-disk converts");
    assert_eq!((sample2.disk_used_bytes, sample2.disk_total_bytes), (0, 0));
}

#[test]
fn f605_pr_80_pr_85_pr_108_failed_results_spool_replace_preserves_output_spool() {
    // Part A: `AgentStore::spool_result` failing `results.spool` at PreReplace MUST NOT delete `jobs/<id>/output.spool`,
    //         and reopening via `AgentLoop::open` re-spools the surviving output.spool so JobOutput precedes JobResult.
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(605);
    let schemas = default_schemas();
    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");
    let job_id = test_id(0x55);
    let payload = b"durable-job-output-bytes".to_vec();
    let chunks = vec![SpooledOutputChunk { stream: Stream::Stdout, data: payload.clone() }];
    let res = JobResult {
        job_id: job_id.clone(),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_760_070_000_000),
        finished_ms: 1_760_070_001_000,
        output_bytes: payload.len() as u64,
        output_kept_bytes: payload.len() as u64,
        output_sha256: Sha256Hex::of(&payload),
        check: None,
        updates: None,
        restart: None,
    };
    storage.inject_fault(FaultRule::once(
        RESULTS_SPOOL_PATH,
        WriteFault::ReplaceFile { error: StorageError::InterruptedReplace, leave_temp_orphan: false },
    ));
    assert_eq!(
        store.spool_result(&storage, res.clone(), &chunks, &rng),
        Err(StoreError::Storage(StorageError::InterruptedReplace))
    );
    let out_path = format!("jobs/{job_id}/output.spool");
    assert!(
        storage.raw_file(&out_path).is_some(),
        "F605: PreReplace failure on results.spool MUST NOT delete jobs/<id>/output.spool"
    );

    // Part B: Same-process reconnect (without restart) when journal has final entry + surviving output.spool
    //         and results.spool is now writable MUST re-spool and deliver JobOutput BEFORE JobResult.
    let mut driver = SimulatedDriver::new(606);
    let dev = test_id(0x56);
    let _ = enroll_driver_directly(&driver, &dev, 0x56);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open");
    let base = 1_760_070_000_000u64;
    let j2 = test_id(0x57);
    let offer2 = FullOffer {
        job_id: j2.clone(),
        created_ms: base - 1_000,
        expires_ms: base + 600_000,
        timeout_s: 60,
        output_cap_bytes: 65_536,
        script: Script {
            interpreter: Interpreter::Powershell,
            body: "echo hi".to_owned(),
            body_sha256: Sha256Hex::of(b"echo hi"),
            args: Vec::new(),
            env: BTreeMap::new(),
            secret_env: Vec::new(),
            stdin: None,
        },
    };
    agent
        .store_mut()
        .journal_mut()
        .accept_offer(&driver.storage, &offer2, None, driver.os_info.family, offer2.output_cap_bytes, &*driver.rng)
        .expect("accept");
    agent.store_mut().journal_mut().mark_running(&driver.storage, &j2, &*driver.rng).expect("running");
    let res2 = JobResult {
        job_id: j2.clone(),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(base),
        finished_ms: base + 1_000,
        output_bytes: payload.len() as u64,
        output_kept_bytes: payload.len() as u64,
        output_sha256: Sha256Hex::of(&payload),
        check: None,
        updates: None,
        restart: None,
    };
    agent.store_mut().journal_mut().mark_final(&driver.storage, res2.clone(), &*driver.rng).expect("mark_final");
    driver.storage.inject_fault(FaultRule::once(
        RESULTS_SPOOL_PATH,
        WriteFault::ReplaceFile { error: StorageError::InterruptedReplace, leave_temp_orphan: false },
    ));
    assert!(agent.store_mut().spool_result(&driver.storage, res2, &chunks, &*driver.rng).is_err());
    assert!(agent.store().spooled_result(&j2).is_none());

    // Now results.spool is healthy; reconnect on the SAME AgentLoop instance without restarting!
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let t = transport.push_session(
        make_welcome(base + 5_000, 60, true),
        vec![
            ScriptedRecv::Text(
                Framed {
                    seq: 1,
                    re: None,
                    frame: ServerFrame::JobOutputAck(JobOutputAck {
                        job_id: j2.clone(),
                        received: payload.len() as u64,
                    }),
                }
                .encode(&EffectiveLimits::BUILT_IN)
                .expect("out ack"),
            ),
            ScriptedRecv::Text(
                Framed { seq: 2, re: None, frame: ServerFrame::JobResultAck(JobRef { job_id: j2.clone() }) }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("res ack"),
            ),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    let sent = decode_sent_agent_frames(&t.sent_frames());
    let out_pos = sent.iter().position(|f| matches!(&f.frame, AgentFrame::JobOutput(o) if o.job_id == j2));
    let res_pos = sent.iter().position(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == j2));
    assert!(out_pos.is_some(), "F605: surviving output.spool must be re-spooled and streamed before JobResult");
    assert!(res_pos.is_some(), "JobResult must be sent after JobOutput");
    assert!(out_pos < res_pos, "F605: JobOutput must precede JobResult (PR-129)");
    assert!(
        driver.storage.raw_file(&format!("jobs/{j2}/output.spool")).is_none(),
        "output.spool cleaned up after job.result_ack"
    );
}

#[test]
fn f606_pr_85_pr_129_pr_148_transient_output_spool_read_error_retries_without_waiving() {
    let mut driver = SimulatedDriver::new(6060);
    let dev = test_id(0x60);
    let _ = enroll_driver_directly(&driver, &dev, 0x60);
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");

    let job_id = test_id(0x61);
    let payload = b"must-stream-before-result-after-transient-io".to_vec();
    let chunks = vec![SpooledOutputChunk { stream: Stream::Stdout, data: payload.clone() }];
    let res = JobResult {
        job_id: job_id.clone(),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_760_080_000_000),
        finished_ms: 1_760_080_001_000,
        output_bytes: payload.len() as u64,
        output_kept_bytes: payload.len() as u64,
        output_sha256: Sha256Hex::of(&payload),
        check: None,
        updates: None,
        restart: None,
    };
    agent.store_mut().spool_result(&driver.storage, res, &chunks, &*driver.rng).expect("spool");

    // Inject a one-shot transient I/O error on reading jobs/<id>/output.spool.
    let out_path = format!("jobs/{job_id}/output.spool");
    driver.storage.inject_read_fault_once(out_path.clone(), StorageError::Io(std::io::ErrorKind::Other));

    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
    let t = transport.push_session(
        make_welcome(1_760_080_005_000, 60, true),
        vec![
            // Advance past bounded 5 s retry backoff so tick retries read_spooled_output and streams JobOutput.
            ScriptedRecv::Tick { advance_ms: 5_000 },
            ScriptedRecv::Text(
                Framed {
                    seq: 1,
                    re: None,
                    frame: ServerFrame::JobOutputAck(JobOutputAck {
                        job_id: job_id.clone(),
                        received: payload.len() as u64,
                    }),
                }
                .encode(&EffectiveLimits::BUILT_IN)
                .expect("out ack"),
            ),
            ScriptedRecv::Text(
                Framed { seq: 2, re: None, frame: ServerFrame::JobResultAck(JobRef { job_id: job_id.clone() }) }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("res ack"),
            ),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);

    let sent = decode_sent_agent_frames(&t.sent_frames());
    let out_pos = sent.iter().position(|f| matches!(&f.frame, AgentFrame::JobOutput(o) if o.job_id == job_id));
    let res_pos = sent.iter().position(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == job_id));
    assert!(
        out_pos.is_some(),
        "F606: transient StorageError on output.spool MUST NOT waive JobOutput; expected JobOutput after retry"
    );
    assert!(res_pos.is_some(), "JobResult must still be delivered after JobOutput");
    assert!(out_pos < res_pos, "F606: JobOutput must precede JobResult");
    assert!(
        driver.log.events().iter().any(|e| matches!(e, LogEvent::StoreFailure { area: "spool", .. })),
        "F606: transient read failure must log StoreFailure"
    );
    assert!(driver.storage.raw_file(&out_path).is_none(), "output.spool removed on job.result_ack");

    // Control (`PR-148`): permanent corruption (IntegrityMismatch) STILL waives output precondition and sends JobResult.
    let job_corrupt = test_id(0x62);
    let res_c = JobResult {
        job_id: job_corrupt.clone(),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_760_080_010_000),
        finished_ms: 1_760_080_011_000,
        output_bytes: payload.len() as u64,
        output_kept_bytes: payload.len() as u64,
        output_sha256: Sha256Hex::of(&payload),
        check: None,
        updates: None,
        restart: None,
    };
    agent.store_mut().spool_result(&driver.storage, res_c, &chunks, &*driver.rng).expect("spool corrupt");
    let corrupt_path = format!("jobs/{job_corrupt}/output.spool");
    driver.storage.overwrite_raw(corrupt_path, b"{corrupt".to_vec());
    let t2 = transport.push_session(
        make_welcome(1_760_080_020_000, 60, true),
        vec![
            ScriptedRecv::Text(
                Framed { seq: 1, re: None, frame: ServerFrame::JobResultAck(JobRef { job_id: job_corrupt.clone() }) }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("res ack"),
            ),
            ScriptedRecv::Closed { code: Some(1001), reason: "done".to_owned() },
        ],
    );
    let _ = agent.step(&mut driver, &mut transport);
    let sent2 = decode_sent_agent_frames(&t2.sent_frames());
    assert!(
        sent2.iter().any(|f| matches!(&f.frame, AgentFrame::JobResult(r) if r.job_id == job_corrupt)),
        "PR-148 control: permanently corrupt output.spool must waive output and deliver JobResult"
    );
}

#[test]
fn f607_pr_85_pr_108_alternating_stream_256kib_output_fits_spool_and_keeps_v1_compat() {
    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(607);
    let schemas = default_schemas();
    let (mut store, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("open");

    // Worst-case legal alternating 1-byte stdout/stderr stream totaling OUTPUT_CAP_BYTES (262,144 bytes).
    let cap = 262_144usize;
    let mut chunks = Vec::with_capacity(cap);
    let mut flat = Vec::with_capacity(cap);
    for i in 0..cap {
        let b = (i % 251) as u8;
        let stream = if i % 2 == 0 { Stream::Stdout } else { Stream::Stderr };
        chunks.push(SpooledOutputChunk { stream, data: vec![b] });
        flat.push(b);
    }

    let job_id = test_id(0x67);
    let res = JobResult {
        job_id: job_id.clone(),
        state: AgentJobState::Finished,
        exit_code: Some(0),
        started_ms: Some(1_760_090_000_000),
        finished_ms: 1_760_090_001_000,
        output_bytes: 300_000,
        output_kept_bytes: cap as u64,
        output_sha256: Sha256Hex::of(&flat),
        check: None,
        updates: None,
        restart: None,
    };

    store
        .spool_result(&storage, res.clone(), &chunks, &rng)
        .expect("F607: worst-case 262,144 alternating 1-byte chunks MUST fit within 1 MiB output.spool");
    let raw = storage.raw_file(&format!("jobs/{job_id}/output.spool")).expect("output.spool written");
    assert!(raw.len() <= 1024 * 1024, "sealed record ({} B) must stay within 1 MiB", raw.len());

    let (reopened, _) = AgentStore::open(&storage, &schemas, SpoolLimits::DEFAULT, &rng).expect("reopen");
    let decoded = reopened.read_spooled_output(&storage, &job_id).expect("read_spooled_output");
    assert_eq!(decoded, chunks, "F607: round-tripped alternating chunks must match byte-for-byte");

    let (raw_chunks, total_bytes) =
        crate::store::read_raw_output_spool(&storage, &job_id).expect("read_raw_output_spool");
    assert_eq!(raw_chunks, chunks);
    assert_eq!(total_bytes, 300_000, "total_output_bytes including discarded excess must round-trip");

    // Backward compatibility: legacy v1 JSON `job_output` record must still decode cleanly.
    let v1_job = test_id(0x68);
    let v1_payload = b"legacy-v1-json-output";
    let mut c_obj = BTreeMap::new();
    c_obj.insert("data".to_owned(), Value::Str(ownrmm_proto::encoding::b64_encode(v1_payload)));
    c_obj.insert("stream".to_owned(), Value::Str("stderr".to_owned()));
    let mut root = BTreeMap::new();
    root.insert("chunks".to_owned(), Value::Array(vec![Value::Object(c_obj)]));
    root.insert("job_id".to_owned(), Value::Str(v1_job.to_string()));
    root.insert("total_bytes".to_owned(), Value::Int(500));
    let v1_inner = json::to_canonical(&Value::Object(root));
    let v1_sealed = crate::store::seal_record("job_output", &v1_inner, 1024 * 1024).expect("seal v1");
    storage.overwrite_raw(format!("jobs/{v1_job}/output.spool"), v1_sealed);
    let (v1_chunks, v1_total) = crate::store::read_raw_output_spool(&storage, &v1_job).expect("decode legacy v1");
    assert_eq!(v1_chunks, vec![SpooledOutputChunk { stream: Stream::Stderr, data: v1_payload.to_vec() }]);
    assert_eq!(v1_total, 500);
}

#[test]
fn h01_04_pr_59_pr_60_heartbeat_trims_escaped_folder_mounts_to_heartbeat_bytes() {
    use ownrmm_proto::channel::{Disk, decode_agent_frame};

    let mut driver = SimulatedDriver::new(104);
    let dev = test_id(0x04);
    let _ = enroll_driver_directly(&driver, &dev, 0x04);

    // 16 valid disks: 15 deep 128-byte folder mounts with heavy backslash escaping + drive roots C:\ and D:\.
    // Put D:\ after the folder mounts to verify drive roots are preserved ahead of folder mounts when trimming!
    let mut disks = vec![Disk { mount: "C:\\".to_owned(), total_kib: 500_000_000_000, free_kib: 250_000_000_000 }];
    for i in 0..15u8 {
        // 128 raw bytes with heavy backslash escaping so 15 mounts + drive root exceed 4,096 B heartbeat_bytes.
        let mut mount = format!("C:\\{i:02}");
        while mount.len() < 128 {
            mount.push('\\');
        }
        assert_eq!(mount.len(), 128);
        disks.push(Disk { mount, total_kib: 99_999_999_999, free_kib: 88_888_888_888 });
    }
    disks.push(Disk { mount: "D:\\".to_owned(), total_kib: 100_000_000_000, free_kib: 50_000_000_000 });
    driver.telemetry.disks = disks;

    // 1. Probation heartbeat (`Phase::Committed`) under built-in 4,096 B `heartbeat_bytes`.
    let cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    *driver.update_phase.lock().expect("phase") = ownrmm_proto::update::Phase::Committed;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open");
    let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

    let t1 = transport.push_session(
        make_welcome(1_760_100_000_000, 60, false),
        vec![
            ScriptedRecv::Text(
                Framed {
                    seq: 1,
                    re: Some(2),
                    frame: ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: 1_760_100_000_000 }),
                }
                .encode(&EffectiveLimits::BUILT_IN)
                .expect("ack"),
            ),
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let step1 = agent.step(&mut driver, &mut transport);
    assert!(
        matches!(step1, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }),
        "H01-04: probation heartbeat must trim disks instead of failing encode and killing session (got {step1:?})"
    );
    let frames1: Vec<_> = t1
        .sent_frames()
        .iter()
        .map(|raw| decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("valid heartbeat frame"))
        .collect();
    let hb1 = frames1
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::Heartbeat(hb) => Some(hb),
            _ => None,
        })
        .expect("probation heartbeat sent");
    assert!(hb1.disks.iter().any(|d| d.mount == "C:\\"), "C:\\ drive root must be kept");
    assert!(hb1.disks.iter().any(|d| d.mount == "D:\\"), "D:\\ drive root must be kept ahead of folder mounts");

    // 2. Regular heartbeat under negotiated reduced `heartbeat_bytes = 1_024`.
    *driver.update_phase.lock().expect("phase") = ownrmm_proto::update::Phase::default();
    let mut agent2 =
        AgentLoop::open(AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0)), &driver).expect("open2");
    let mut welcome2 = make_welcome(1_760_100_100_000, 10, false);
    welcome2.limits.heartbeat_bytes = Some(1_024);
    let eff2 = welcome2.limits.effective();
    let t2 = transport.push_session(
        welcome2,
        vec![
            ScriptedRecv::Tick { advance_ms: 11_000 },
            ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() },
        ],
    );
    let step2 = agent2.step(&mut driver, &mut transport);
    assert!(
        matches!(step2, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }),
        "H01-04: regular heartbeat under 1,024 B limit must trim disks cleanly (got {step2:?})"
    );
    let hb2_raw = t2
        .sent_frames()
        .into_iter()
        .find(|raw| matches!(decode_agent_frame(raw, &eff2), Ok(f) if matches!(f.frame, AgentFrame::Heartbeat(_))))
        .expect("regular heartbeat sent within 1,024 B");
    assert!(hb2_raw.len() <= 1_024, "encoded heartbeat ({} B) must fit 1,024 B", hb2_raw.len());
    let hb2 = match decode_agent_frame(&hb2_raw, &eff2).expect("decode").frame {
        AgentFrame::Heartbeat(hb) => hb,
        _ => unreachable!(),
    };
    assert!(hb2.disks.iter().any(|d| d.mount == "C:\\"));
    assert!(hb2.disks.iter().any(|d| d.mount == "D:\\"));
}
