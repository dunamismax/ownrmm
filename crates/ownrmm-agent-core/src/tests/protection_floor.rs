//! End-to-end `P4.7b` protection floor tests in `ownrmm-agent-core` (`PF-1`–`PF-9`, `PF-14`–`PF-23`,
//! `PF-25`–`PF-27`, `PR-270`–`PR-275`, `SI-56`, `SI-62`, `SI-117`, `UP-9`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ownrmm_policy::{
    DecisionLayer, DefenderCompileInput, DefenderLayer, FoldMode, WindowsUpdateInput, WindowsUpdateLayer,
    compile_defender, compile_windows_update,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{
    AgentFrame, ErrorFrame, Framed, PolicyAck, PolicyRefusal, PolicySet, ServerFrame, Welcome, close,
    decode_agent_frame,
};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, Version};
use ownrmm_proto::intent::protection::in_order;
use ownrmm_proto::intent::{
    ENFORCES_PROTECTION, Exception, KeyEntry, KeyListDraft, PROTECTION_FLOOR_FEATURE, PcAct, PcStatement,
    SIGNED_MODE_FEATURE, StoredTrust, Target, TenantExceptions, TrustAck, TrustExceptions, TrustKeys,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::patch::Classification;
use ownrmm_proto::policy::{
    AsrRuleMode, CloudBlockLevel, CompiledFamily, CompiledPolicyDocument, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0,
    DecisionSource, DefenderPolicyDocument, EnforcementMode, Inclusion, LicenceTerms, MeteredDownloads,
    POLICY_DOCUMENT_FORMAT_V1, PolicyLevel, PolicySource, ProtectionMode, RingApproval, SampleSubmission,
    ScalarOverride, ServerPrimaryAntivirus, SetOverride, Toggle, UpdateDecision, UpdateKey, WINDOWS_UPDATE_FAMILY,
    WINDOWS_UPDATE_SCHEMA_V1_0, WindowsUpdatePolicyDocument,
};
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::sign::{Envelope, KeyFamily, SigningKey};
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};
use ownrmm_proto::update::{KNOWS_FLOOR, KNOWS_MODE, Phase, UPDATE_FEATURE};

use super::journal_and_grant::enroll_driver;
use super::signed_jobs::{ALICE, BOB, DAY, DEVICE, HOUR, MINUTE, TENANT, anchor, operator};
use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::clock::{MonotonicClock, WallClock};
use crate::os::{
    AgentDriver, EnforcementReport, EventLog, HostTelemetry, InventoryClock, InventoryReading, KeyCustody, LocalClock,
    PolicyCacheCustody, ProcessRunner, Storage, StorageError,
};
use crate::sim::{FaultRule, ScriptedRecv, SimulatedDefenderBackend, SimulatedDriver, SimulatedTransport, WriteFault};
use crate::store::{POLICY_CACHE_PATH, VerifiedPolicy, open_record};
use crate::trust::{
    FLOOR_ENGAGED_PATH, LocalTrustAction, LocalTrustOutcome, LocalTrustRequest, TRUST_RECORD_PATH, TrustKeeper,
    TrustRecord, TrustText,
};
use crate::uninstall::LocalUninstallAction;
use crate::update;

const DEVICE_SEED: u8 = 0x33;
const DEFAULT_FEATURES: &[&str] =
    &[SIGNED_MODE_FEATURE, PROTECTION_FLOOR_FEATURE, POLICY_REPORT_FEATURE, UNINSTALL_FEATURE];

fn root(seed: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[seed; 32])
}

fn device_target(device: [u8; 16], hostname: &str) -> Target {
    let key = SigningKey::from_seed(KeyFamily::Device, &[DEVICE_SEED; 32]).public_key();
    Target { device_id: Id::from_bytes(device), device_key: FixedBytes(key.to_bytes()), hostname: hostname.to_owned() }
}

fn make_driver() -> SimulatedDriver {
    let mut driver = SimulatedDriver::new(1);
    enroll_driver(&driver, &Id::from_bytes(DEVICE), DEVICE_SEED);
    driver.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major);
    driver.policy_schemas.insert(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major);
    driver
}

fn key_list(root_seed: u8, serial: u64, signed_ms: u64, life_ms: u64, signers: &[u8]) -> ServerFrame {
    let keys = signers.iter().map(|seed| KeyEntry::for_scripts(&operator(*seed).public_key(), "Alice")).collect();
    let draft =
        KeyListDraft { tenant_id: Id::from_bytes(TENANT), serial, signed_ms, expires_ms: signed_ms + life_ms, keys };
    ServerFrame::TrustKeys(Box::new(TrustKeys { key_list: draft.sign(&root(root_seed)).expect("signs key list") }))
}

fn tenant_exceptions(signer: u8, signed_ms: u64, life_ms: u64, items: Vec<Exception>) -> Envelope {
    let draft = TenantExceptions {
        tenant_id: Id::from_bytes(TENANT),
        signed_ms,
        expires_ms: signed_ms + life_ms,
        exceptions: in_order(items),
    };
    draft.sign(&operator(signer)).expect("signs tenant exceptions")
}

fn pc_exceptions(
    signer: u8,
    device: [u8; 16],
    hostname: &str,
    statement_id: Id,
    signed_ms: u64,
    life_ms: u64,
    items: Vec<Exception>,
) -> Envelope {
    let draft = PcStatement {
        tenant_id: Id::from_bytes(TENANT),
        target: device_target(device, hostname),
        statement_id,
        signed_ms,
        expires_ms: signed_ms + life_ms,
        act: PcAct::Exceptions(in_order(items)),
    };
    draft.sign(&operator(signer)).expect("signs pc exceptions")
}

fn remove_statement(
    signer: u8,
    device: [u8; 16],
    hostname: &str,
    request_id: Id,
    signed_ms: u64,
    life_ms: u64,
) -> Envelope {
    let draft = PcStatement {
        tenant_id: Id::from_bytes(TENANT),
        target: device_target(device, hostname),
        statement_id: request_id,
        signed_ms,
        expires_ms: signed_ms + life_ms,
        act: PcAct::RemoveAgent,
    };
    draft.sign(&operator(signer)).expect("signs remove statement")
}

fn defender_doc(doc: DefenderPolicyDocument) -> CompiledPolicyDocument {
    let mut input = DefenderCompileInput::new(Id::from_bytes(DEVICE));
    input.layers.push(DefenderLayer::tenant(&Id::from_bytes(TENANT), Id::from_bytes([0x71; 16]), 1, doc));
    compile_defender(&input).expect("compiles defender").document
}

fn defender_site_doc(doc: DefenderPolicyDocument) -> CompiledPolicyDocument {
    let mut input = DefenderCompileInput::new(Id::from_bytes(DEVICE));
    input.layers.push(DefenderLayer::site(&Id::from_bytes([0x72; 16]), Id::from_bytes([0x73; 16]), 1, doc));
    compile_defender(&input).expect("compiles defender site").document
}

fn wrap_wu(
    settings: Box<ownrmm_proto::policy::CompiledWindowsUpdateSettings>,
    provenance: Vec<ownrmm_proto::policy::ProvenanceSource>,
) -> CompiledPolicyDocument {
    let mut families = BTreeMap::new();
    families.insert(
        WINDOWS_UPDATE_FAMILY.to_owned(),
        CompiledFamily::WindowsUpdate { schema_version: WINDOWS_UPDATE_SCHEMA_V1_0, settings },
    );
    let sources = provenance
        .into_iter()
        .map(|p| PolicySource { family: WINDOWS_UPDATE_FAMILY.to_owned(), provenance: p })
        .collect();
    CompiledPolicyDocument {
        format_version: POLICY_DOCUMENT_FORMAT_V1,
        device_id: Id::from_bytes(DEVICE),
        sources,
        families,
    }
}

fn wu_doc(ring: DeviceRing, doc: WindowsUpdatePolicyDocument) -> CompiledPolicyDocument {
    let input = WindowsUpdateInput {
        ring,
        layers: vec![WindowsUpdateLayer::tenant(&Id::from_bytes(TENANT), Id::from_bytes([0x81; 16]), 1, doc)],
        decisions: Vec::new(),
    };
    let (settings, sources) =
        compile_windows_update(&Id::from_bytes(DEVICE), &input, FoldMode::EnforceLocks).expect("compiles wu");
    wrap_wu(settings, sources)
}

fn wu_builtin_doc(ring: DeviceRing) -> CompiledPolicyDocument {
    let input = WindowsUpdateInput { ring, layers: Vec::new(), decisions: Vec::new() };
    let (settings, sources) =
        compile_windows_update(&Id::from_bytes(DEVICE), &input, FoldMode::EnforceLocks).expect("compiles wu");
    wrap_wu(settings, sources)
}

fn policy_frame(version: u64, doc: &CompiledPolicyDocument, statement: Option<Envelope>) -> ServerFrame {
    let bytes = doc.encode_canonical().expect("encodes compiled policy");
    let sha256 = Sha256Hex::of(&bytes);
    ServerFrame::PolicySet(PolicySet { version, sha256, document: Bytes(bytes), statement })
}

fn read_stored_trust(storage: &dyn Storage) -> StoredTrust {
    let raw = storage.read_file(TRUST_RECORD_PATH, 3 * 1024 * 1024).expect("trust.cache exists");
    let inner = open_record("trust", &raw, 3 * 1024 * 1024, 2 * 1024 * 1024).expect("valid seal");
    StoredTrust::from_bytes(&inner).expect("valid stored trust")
}

fn read_raw_trust_format(storage: &dyn Storage) -> i64 {
    let raw = storage.read_file(TRUST_RECORD_PATH, 3 * 1024 * 1024).expect("trust.cache exists");
    let inner = open_record("trust", &raw, 3 * 1024 * 1024, 2 * 1024 * 1024).expect("valid seal");
    let Value::Object(map) = json::parse(&inner, 2 * 1024 * 1024).expect("valid json") else {
        panic!("expected json object");
    };
    match map.get("format") {
        Some(Value::Int(n)) => *n,
        other => panic!("unexpected format: {other:?}"),
    }
}

type RefusalLog = Arc<Mutex<Vec<(Vec<String>, u32)>>>;

/// Wrapper recording `AgentDriver::log_policy_refusal` calls without modifying `SimulatedDriver`.
#[derive(Debug)]
struct RefusalSpyDriver {
    inner: SimulatedDriver,
    refusals: RefusalLog,
}

impl RefusalSpyDriver {
    fn new(inner: SimulatedDriver) -> Self {
        Self { inner, refusals: Arc::new(Mutex::new(Vec::new())) }
    }

    fn refusals(&self) -> Vec<(Vec<String>, u32)> {
        self.refusals.lock().expect("lock").clone()
    }
}

impl AgentDriver for RefusalSpyDriver {
    fn storage(&self) -> &dyn Storage {
        self.inner.storage()
    }
    fn keys(&self) -> &dyn KeyCustody {
        self.inner.keys()
    }
    fn policy_cache(&self) -> Option<&dyn PolicyCacheCustody> {
        self.inner.policy_cache()
    }
    fn mono_clock(&self) -> &dyn crate::clock::MonotonicClock {
        self.inner.mono_clock()
    }
    fn clone_mono_clock(&self) -> Option<Box<dyn crate::clock::MonotonicClock>> {
        self.inner.clone_mono_clock()
    }
    fn wall_clock(&self) -> &dyn WallClock {
        self.inner.wall_clock()
    }
    fn rng(&self) -> &dyn crate::clock::RandomSource {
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
    fn own_name(&self) -> Option<String> {
        self.inner.own_name()
    }
    fn trust_text(&self) -> TrustText {
        self.inner.trust_text()
    }
    fn set_trust_text(&self, text: &TrustText) -> Result<(), StorageError> {
        self.inner.set_trust_text(text)
    }
    fn os_info(&self) -> ownrmm_proto::channel::OsInfo {
        self.inner.os_info()
    }
    fn agent_target(&self) -> String {
        self.inner.agent_target()
    }
    fn timezone(&self) -> ownrmm_proto::channel::Timezone {
        self.inner.timezone()
    }
    fn boot_time_ms(&self) -> u64 {
        self.inner.boot_time_ms()
    }
    fn capabilities(&self) -> BTreeMap<String, ownrmm_proto::channel::Capability> {
        self.inner.capabilities()
    }
    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        self.inner.policy_schemas()
    }
    fn telemetry(&self) -> HostTelemetry {
        self.inner.telemetry()
    }
    fn metered_state(&self) -> crate::retry::MeteredState {
        self.inner.metered_state()
    }
    fn supports_interpreter(&self, interpreter: ownrmm_proto::job::Interpreter) -> bool {
        self.inner.supports_interpreter(interpreter)
    }
    fn reserved_env_names(&self) -> &[&str] {
        self.inner.reserved_env_names()
    }
    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
        self.inner.enforce_policy(policy)
    }
    fn log_policy_refusal(&mut self, settings: &[String], count: u32) {
        self.refusals.lock().expect("lock").push((settings.to_vec(), count));
    }
    fn pending_enrollment_token(&self) -> Option<ownrmm_proto::enroll::EnrollmentToken> {
        self.inner.pending_enrollment_token()
    }
    fn erase_enrollment_token(&mut self) {
        self.inner.erase_enrollment_token();
    }
    fn take_resume_event(&mut self) -> bool {
        self.inner.take_resume_event()
    }
    fn is_shutdown_requested(&self) -> bool {
        self.inner.is_shutdown_requested()
    }
    fn wait_ms(&mut self, duration_ms: u64) {
        self.inner.wait_ms(duration_ms);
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
    fn defender_backend(&mut self) -> Option<&mut dyn crate::os::DefenderBackend> {
        self.inner.defender_backend()
    }
    fn local_clock(&self) -> Box<dyn LocalClock> {
        self.inner.local_clock()
    }
    fn update_phase(&self) -> Phase {
        self.inner.update_phase()
    }
    fn take_update_wake(&mut self) -> bool {
        self.inner.take_update_wake()
    }
    fn begin_remote_uninstall(&mut self, request_id: &Id, leave: crate::trust::UninstallLeave) -> LocalUninstallAction {
        self.inner.begin_remote_uninstall(request_id, leave)
    }
}

struct Pc {
    driver: RefusalSpyDriver,
    transport: SimulatedTransport,
    agent: AgentLoop,
    sent: Vec<Framed<AgentFrame>>,
}

impl Pc {
    fn in_mode(with_floor: bool) -> Self {
        let driver = make_driver();
        let a = anchor(1);
        driver.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
        let rec = TrustRecord::joining(a, None, Some(driver.clock.unix_ms()), driver.clock.now_ms());
        let rec = if with_floor { rec } else { rec.without_floor() };
        rec.write(driver.storage(), driver.rng(), driver.clock.now_ms()).expect("writes trust.cache");
        // Advance past the +20 min join mark (`SI-5`, `MARK_AHEAD_MS`) so fresh operator statements are accepted.
        driver.clock.advance_both_ms(21 * MINUTE);
        Self::start(driver)
    }

    fn enrolled_out_of_mode() -> Self {
        Self::start(make_driver())
    }

    fn start(inner: SimulatedDriver) -> Self {
        let transport = SimulatedTransport::new(inner.clock.clone());
        let driver = RefusalSpyDriver::new(inner);
        let config = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
        let agent = AgentLoop::open(config, &driver).expect("opens agent loop");
        Self { driver, transport, agent, sent: Vec::new() }
    }

    fn restarted(self) -> Self {
        Self::start(self.driver.inner)
    }

    fn wall(&self) -> u64 {
        self.driver.inner.clock.unix_ms()
    }

    fn host(&self) -> String {
        self.driver.inner.hostname.clone()
    }

    fn session(&mut self, frames: Vec<ServerFrame>) -> LoopStep {
        self.session_with(DEFAULT_FEATURES, frames)
    }

    fn session_with(&mut self, features: &[&str], frames: Vec<ServerFrame>) -> LoopStep {
        let limits = EffectiveLimits::BUILT_IN;
        let welcome = Welcome {
            session_id: Id::from_bytes([0x44; 16]),
            server_time_ms: self.wall(),
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: features.iter().map(|name| (*name).to_owned()).collect(),
        };
        let mut script = Vec::new();
        for (idx, frame) in frames.into_iter().enumerate() {
            let framed = Framed { seq: (idx as u64) + 1, re: None, frame };
            script.push(ScriptedRecv::Text(framed.encode(&limits).expect("encodes server frame")));
        }
        script.push(ScriptedRecv::Closed { code: Some(close::NORMAL), reason: "done".to_owned() });
        let session = self.transport.push_session(welcome, script);
        let step = self.agent.step(&mut self.driver, &mut self.transport);
        self.sent = session
            .sent_frames()
            .into_iter()
            .map(|raw| decode_agent_frame(&raw, &limits).expect("decodes agent frame"))
            .collect();
        step
    }

    fn policy_acks(&self) -> Vec<PolicyAck> {
        self.sent
            .iter()
            .filter_map(|f| match &f.frame {
                AgentFrame::PolicyAck(ack) => Some(ack.clone()),
                _ => None,
            })
            .collect()
    }

    fn trust_acks(&self) -> Vec<TrustAck> {
        self.sent
            .iter()
            .filter_map(|f| match &f.frame {
                AgentFrame::TrustAck(ack) => Some(ack.clone()),
                _ => None,
            })
            .collect()
    }

    fn errors(&self) -> Vec<ErrorFrame> {
        self.sent
            .iter()
            .filter_map(|f| match &f.frame {
                AgentFrame::Error(err) => Some(err.clone()),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn pr_270_feature_count_fits_hello_cap_of_16() {
    let mut cfg = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0)).with_installs(true);
    cfg.features.push(UPDATE_FEATURE.to_owned());
    assert!(cfg.features.contains(&PROTECTION_FLOOR_FEATURE.to_owned()));
    assert_eq!(cfg.features.len(), 16, "protection-floor.v1 occupies the 16th and final v1 feature slot");
}

#[test]
fn si_56_pf_20_format_1_upgrades_once_outside_probation_and_leave_drops_floor() {
    let inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    // Write a pre-P4.7b format 1 record.
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .without_floor()
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes format 1");
    assert_eq!(read_raw_trust_format(inner.storage()), 1);

    // While on probation, opening does NOT upgrade to format 3 or advertise "protection" (`PF-9`, `PF-22`).
    *inner.update_phase.lock().expect("lock") = Phase::Probation;
    let driver = RefusalSpyDriver::new(inner);
    let cfg = AgentLoopConfig::new("agent.test.invalid", Version::new(0, 1, 0));
    let agent = AgentLoop::open(cfg.clone(), &driver).expect("opens on probation");
    assert!(agent.trust().floor().is_none());
    let report = agent.trust().report();
    assert_eq!(report.anchor.expect("anchor").enforces, ["script"]);
    assert_eq!(read_raw_trust_format(driver.storage()), 1);

    // Exiting probation upgrades to format 3 and advertises ["protection", "script"] (`PF-20`, `PF-22`).
    *driver.inner.update_phase.lock().expect("lock") = Phase::NoUpdate;
    let agent = AgentLoop::open(cfg, &driver).expect("opens outside probation");
    assert!(agent.trust().floor().is_some());
    assert_eq!(read_raw_trust_format(driver.storage()), 3);
    assert_eq!(agent.trust().report().anchor.expect("anchor").enforces, [ENFORCES_PROTECTION, "script"]);

    // Leaving drops protection_floor, exceptions_list, newest_exceptions, and removal_in_progress (section 4).
    let leave_req = LocalTrustRequest {
        request_id: Id::from_bytes([0x01; 16]),
        action: LocalTrustAction::Leave,
        clock_confirmed: true,
    };
    let time = crate::clock::ServerTimeEstimator::new();
    let mut keeper = TrustKeeper::open(&driver, Phase::NoUpdate);
    assert_eq!(keeper.local_with_policy(&leave_req, false, &driver, &time, None), LocalTrustOutcome::Done);
    let stored = read_stored_trust(driver.storage());
    assert!(stored.anchor.is_none());
    assert!(stored.protection_floor.is_none());
    assert!(stored.exceptions_list.is_none());
    assert!(stored.newest_exceptions.is_none());
    assert!(stored.removal_in_progress.is_none());
    assert_eq!(read_raw_trust_format(driver.storage()), 1);
}

#[test]
fn pf_9_pr_271_probation_refuses_trust_exceptions_without_writing_format_3() {
    let inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .without_floor()
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes format 1");
    *inner.update_phase.lock().expect("lock") = Phase::Probation;
    let mut pc = Pc::start(inner);
    let now = pc.wall();
    let ex = tenant_exceptions(
        ALICE,
        now,
        DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "pua_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: None,
        }],
    );
    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: ex })),
    ]);
    // `TrustKeys` is held during probation (`UP-19`), while `TrustExceptions` is immediately refused (`PR-271.3`).
    assert_eq!(
        pc.trust_acks(),
        vec![TrustAck { accepted: false, reason: Some("on_probation".to_owned()), detail: None }]
    );
    assert_eq!(read_raw_trust_format(pc.driver.storage()), 1);
    assert_eq!(pc.agent.trust().report().anchor.expect("anchor").enforces, ["script"]);
}

#[test]
fn pf_20_section_4_join_reports_weaker_than_start_and_started_anew_keeps_floor_clears_removal() {
    let mut pc = Pc::enrolled_out_of_mode();
    let weak_doc = defender_doc(DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        ..DefenderPolicyDocument::default()
    });
    let a = anchor(1);
    let join_req = LocalTrustRequest {
        request_id: Id::from_bytes([0x02; 16]),
        action: LocalTrustAction::Join(a.clone()),
        clock_confirmed: true,
    };
    let time = crate::clock::ServerTimeEstimator::new();
    let mut keeper = TrustKeeper::open(&pc.driver, Phase::NoUpdate);
    assert_eq!(keeper.local_with_policy(&join_req, false, &pc.driver, &time, Some(&weak_doc)), LocalTrustOutcome::Done);
    assert!(
        keeper
            .weaker_than_start()
            .iter()
            .any(|name| name.family == DEFENDER_FAMILY && name.setting == "realtime_protection")
    );
    let old_floor = keeper.floor().cloned().expect("joined floor");

    // Reopen agent loop after joining and advance past the +20 min join mark (`SI-5`, `MARK_AHEAD_MS`).
    pc.driver.inner.clock.advance_both_ms(21 * MINUTE);
    pc = pc.restarted();
    let now = pc.wall();
    let host = pc.host();
    let req_id = Id::from_bytes([0x99; 16]);
    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::AgentUninstall(AgentUninstall {
            request_id: req_id.clone(),
            requested_at_ms: now,
            statement: Some(remove_statement(ALICE, DEVICE, &host, req_id.clone(), now, HOUR)),
        }),
    ]);
    assert_eq!(read_stored_trust(pc.driver.storage()).removal_in_progress, Some(req_id));

    let anew_req = LocalTrustRequest {
        request_id: Id::from_bytes([0x03; 16]),
        action: LocalTrustAction::NewRecord(a),
        clock_confirmed: true,
    };
    let mut keeper2 = TrustKeeper::open(&pc.driver, Phase::NoUpdate);
    assert_eq!(keeper2.local_with_policy(&anew_req, false, &pc.driver, &time, None), LocalTrustOutcome::Done);
    assert_eq!(keeper2.floor(), Some(&old_floor), "started_anew keeps old readable floor");
    assert!(read_stored_trust(pc.driver.storage()).removal_in_progress.is_none());
}

#[test]
fn pf_3_pr_273_every_defender_and_wu_setting_lowered_on_its_own_is_refused() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();

    let defender_cases: Vec<(&str, DefenderPolicyDocument)> = vec![
        (
            "defender.realtime_protection",
            DefenderPolicyDocument {
                realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.behavior_monitoring",
            DefenderPolicyDocument {
                behavior_monitoring: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.ioav_protection",
            DefenderPolicyDocument {
                ioav_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.script_scanning",
            DefenderPolicyDocument {
                script_scanning: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.network_protection",
            DefenderPolicyDocument {
                network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.pua_protection",
            DefenderPolicyDocument {
                pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.cloud_protection",
            DefenderPolicyDocument {
                cloud_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.block_at_first_sight",
            DefenderPolicyDocument {
                block_at_first_sight: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.sample_submission",
            DefenderPolicyDocument {
                sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::Never)),
                ..Default::default()
            },
        ),
        (
            "defender.cloud_block_level",
            DefenderPolicyDocument {
                cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::Default)),
                ..Default::default()
            },
        ),
        (
            "defender.cloud_extended_timeout_s",
            DefenderPolicyDocument {
                cloud_extended_timeout_s: Some(ScalarOverride::unlocked(10)),
                ..Default::default()
            },
        ),
        (
            "defender.exclusion_paths",
            DefenderPolicyDocument {
                exclusion_paths: Some(SetOverride::unlocked(["C:\\Allow"])),
                ..Default::default()
            },
        ),
        (
            "defender.exclusion_extensions",
            DefenderPolicyDocument {
                exclusion_extensions: Some(SetOverride::unlocked([".tmp"])),
                ..Default::default()
            },
        ),
        (
            "defender.exclusion_processes",
            DefenderPolicyDocument {
                exclusion_processes: Some(SetOverride::unlocked(["tool.exe"])),
                ..Default::default()
            },
        ),
        (
            "defender.exclusion_ip_addresses",
            DefenderPolicyDocument {
                exclusion_ip_addresses: Some(SetOverride::unlocked(["10.0.0.1"])),
                ..Default::default()
            },
        ),
        (
            "defender.asr_exclusions",
            DefenderPolicyDocument { asr_exclusions: Some(SetOverride::unlocked(["C:\\Asr"])), ..Default::default() },
        ),
        (
            "defender.enforcement_mode",
            DefenderPolicyDocument {
                enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
                ..Default::default()
            },
        ),
        (
            "defender.expect_tamper_protection",
            DefenderPolicyDocument {
                expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..Default::default()
            },
        ),
        (
            "defender.server_primary_antivirus",
            DefenderPolicyDocument {
                server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
                ..Default::default()
            },
        ),
        (
            "defender.signature_max_age_hours",
            DefenderPolicyDocument {
                signature_max_age_hours: Some(ScalarOverride::unlocked(96)),
                ..Default::default()
            },
        ),
        (
            "defender.drift_interval_minutes",
            DefenderPolicyDocument { drift_interval_minutes: Some(ScalarOverride::unlocked(45)), ..Default::default() },
        ),
        (
            "defender.asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5",
            DefenderPolicyDocument {
                asr_rules: BTreeMap::from([(
                    Id::parse("56a863a9-875e-4185-98a7-b882c64b5ce5").expect("guid"),
                    ScalarOverride::unlocked(AsrRuleMode::Audit),
                )]),
                ..Default::default()
            },
        ),
    ];

    let mut frames = vec![key_list(1, 1, now, 30 * DAY, &[ALICE])];
    for (idx, (_, doc)) in defender_cases.iter().enumerate() {
        frames.push(policy_frame((idx as u64) + 1, &defender_doc(doc.clone()), None));
    }

    let wu_cases: Vec<(&str, CompiledPolicyDocument)> = vec![
        (
            "windows_update.update_plan",
            wu_doc(
                DeviceRing::Standard,
                WindowsUpdatePolicyDocument {
                    enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
                    ..Default::default()
                },
            ),
        ),
        (
            "windows_update.classifications.security_updates",
            wu_doc(
                DeviceRing::Standard,
                WindowsUpdatePolicyDocument {
                    classifications: BTreeMap::from([(
                        Classification::SecurityUpdates,
                        ScalarOverride::unlocked(Inclusion::Exclude),
                    )]),
                    ..Default::default()
                },
            ),
        ),
        (
            "windows_update.own_ring_approval",
            wu_doc(
                DeviceRing::Standard,
                WindowsUpdatePolicyDocument {
                    ring_approval: BTreeMap::from([(
                        DeviceRing::Standard,
                        ScalarOverride::unlocked(RingApproval::Manual),
                    )]),
                    ..Default::default()
                },
            ),
        ),
        (
            "windows_update.own_ring_wait_days",
            wu_doc(
                DeviceRing::Standard,
                WindowsUpdatePolicyDocument {
                    ring_wait_days: BTreeMap::from([(DeviceRing::Standard, ScalarOverride::unlocked(21))]),
                    ..Default::default()
                },
            ),
        ),
        (
            "windows_update.minimum_free_disk_mb",
            wu_doc(
                DeviceRing::Standard,
                WindowsUpdatePolicyDocument {
                    minimum_free_disk_mb: Some(ScalarOverride::unlocked(20_480)),
                    ..Default::default()
                },
            ),
        ),
        ("windows_update.held_updates", {
            let input = WindowsUpdateInput {
                ring: DeviceRing::Standard,
                layers: Vec::new(),
                decisions: vec![DecisionLayer {
                    key: UpdateKey::Kb(5_001_234),
                    source: DecisionSource {
                        level: PolicyLevel::Tenant,
                        target: Some(Id::from_bytes(TENANT).as_str().to_owned()),
                        tag_priority: None,
                        decision_id: Id::from_bytes([0x90; 16]),
                        decision_version: 1,
                    },
                    decision: ScalarOverride::unlocked(UpdateDecision::Hold),
                }],
            };
            let (settings, sources) =
                compile_windows_update(&Id::from_bytes(DEVICE), &input, FoldMode::EnforceLocks).expect("compiles");
            wrap_wu(settings, sources)
        }),
    ];
    let base_ver = defender_cases.len() as u64;
    for (idx, (_, doc)) in wu_cases.iter().enumerate() {
        frames.push(policy_frame(base_ver + (idx as u64) + 1, doc, None));
    }

    pc.session(frames);
    let acks = pc.policy_acks();
    let expected: Vec<&str> =
        defender_cases.iter().map(|(name, _)| *name).chain(wu_cases.iter().map(|(name, _)| *name)).collect();
    assert_eq!(acks.len(), expected.len());
    for (ack, name) in acks.iter().zip(expected.iter()) {
        assert!(!ack.accepted, "expected refusal for {name}");
        assert_eq!(ack.reason, Some(PolicyRefusal::BelowFloor), "wrong reason for {name}");
        assert_eq!(ack.weakened_settings, vec![(*name).to_owned()], "unexpected names for {name}");
        assert_eq!(ack.weakened_count, Some(1), "unexpected count for {name}");
    }
    assert_eq!(pc.driver.refusals().len(), expected.len(), "PF-3 logged every refusal to OS hook");
    assert!(pc.agent.store().policy().is_none(), "no weak policy persisted");

    // `metered_downloads` (pause < allow) and `licence_terms` (needs_attention < accept) are stronger at the higher
    // value: raising succeeds, and lowering back is then refused (`PF-2`, `PF-3`, `PF-10`).
    let raised_wu = wu_doc(
        DeviceRing::Standard,
        WindowsUpdatePolicyDocument {
            metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Allow)),
            licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
            ..Default::default()
        },
    );
    let lower_metered = wu_doc(
        DeviceRing::Standard,
        WindowsUpdatePolicyDocument {
            metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Pause)),
            licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
            ..Default::default()
        },
    );
    let lower_licence = wu_doc(
        DeviceRing::Standard,
        WindowsUpdatePolicyDocument {
            metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Allow)),
            licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::NeedsAttention)),
            ..Default::default()
        },
    );
    let next_ver = base_ver + (wu_cases.len() as u64) + 1;
    pc.session(vec![
        policy_frame(next_ver, &raised_wu, None),
        policy_frame(next_ver + 1, &lower_metered, None),
        policy_frame(next_ver + 2, &lower_licence, None),
    ]);
    let acks2 = pc.policy_acks();
    assert!(acks2[0].accepted);
    assert_eq!(acks2[1].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks2[1].weakened_settings, vec!["windows_update.metered_downloads"]);
    assert_eq!(acks2[2].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks2[2].weakened_settings, vec!["windows_update.licence_terms"]);
}

#[test]
fn pf_2_pf_4_pf_11_raise_cascade_drop_and_ring_move() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();
    let raised = defender_site_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        ..Default::default()
    });
    let dropped = defender_doc(DefenderPolicyDocument::default());
    let critical_ok = wu_builtin_doc(DeviceRing::Critical);
    let defender_only_raise = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        ..Default::default()
    });

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        policy_frame(1, &raised, None),
        policy_frame(2, &dropped, None),
        policy_frame(3, &critical_ok, None),
        policy_frame(4, &defender_only_raise, None),
    ]);
    let acks = pc.policy_acks();
    assert_eq!(acks.len(), 4);
    assert!(acks[0].accepted);
    assert_eq!(acks[1].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks[1].weakened_settings, vec!["defender.pua_protection"]);
    assert!(acks[2].accepted);
    assert!(acks[3].accepted);
}

#[test]
fn pf_13_pf_14_pf_18_exceptions_and_statement_checks() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();
    let host = pc.host();
    let weak_pua = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        ..Default::default()
    });
    let ex_item = Exception {
        family: DEFENDER_FAMILY.to_owned(),
        setting: "pua_protection".to_owned(),
        value: Value::Str("off".to_owned()),
        until_ms: None,
    };

    let expired_stmt =
        pc_exceptions(ALICE, DEVICE, &host, Id::from_bytes([0x10; 16]), now - 2 * HOUR, HOUR, vec![ex_item.clone()]);
    let foreign_stmt =
        pc_exceptions(ALICE, [0x99; 16], &host, Id::from_bytes([0x11; 16]), now, HOUR, vec![ex_item.clone()]);
    let good_stmt = pc_exceptions(ALICE, DEVICE, &host, Id::from_bytes([0x12; 16]), now, HOUR, vec![ex_item.clone()]);
    let older_than_mark = tenant_exceptions(ALICE, now - 25 * MINUTE, 30 * DAY, vec![ex_item.clone()]);
    let stale_list = tenant_exceptions(ALICE, now - 26 * MINUTE, 30 * DAY, vec![ex_item.clone()]);

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        policy_frame(1, &weak_pua, Some(expired_stmt)),
        policy_frame(2, &weak_pua, Some(foreign_stmt)),
        policy_frame(3, &weak_pua, Some(good_stmt.clone())),
        policy_frame(4, &weak_pua, Some(good_stmt)),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: older_than_mark })),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: stale_list })),
    ]);
    let acks = pc.policy_acks();
    assert_eq!(acks.len(), 4);
    assert_eq!(acks[0].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks[0].check.as_deref(), Some("expired"));
    assert_eq!(acks[0].weakened_count, Some(0));
    assert_eq!(acks[1].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks[1].check.as_deref(), Some("wrong_device"));
    assert!(acks[2].accepted);
    assert_eq!(acks[3].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks[3].check.as_deref(), Some("already_used"));

    assert_eq!(
        pc.trust_acks(),
        vec![
            TrustAck { accepted: true, reason: None, detail: None },
            TrustAck { accepted: true, reason: None, detail: None },
            TrustAck { accepted: false, reason: Some("stale_serial".to_owned()), detail: None },
        ]
    );

    // `PF-13.3`: Removing Alice's signing key stops further lowering using stored tenant list!
    pc.driver.inner.clock.advance_both_ms(MINUTE);
    let now2 = pc.wall();
    let weak_network = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        ..Default::default()
    });
    let tenant_both = tenant_exceptions(
        ALICE,
        now2,
        30 * DAY,
        vec![
            ex_item,
            Exception {
                family: DEFENDER_FAMILY.to_owned(),
                setting: "network_protection".to_owned(),
                value: Value::Str("off".to_owned()),
                until_ms: None,
            },
        ],
    );
    pc.session(vec![
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: tenant_both })),
        key_list(1, 2, now2, 30 * DAY, &[BOB]),
        policy_frame(5, &weak_network, None),
    ]);
    let acks2 = pc.policy_acks();
    assert_eq!(acks2[0].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks2[0].weakened_settings, vec!["defender.network_protection"]);
}

#[test]
fn pf_26_trust_exceptions_rejudges_held_policy_without_pc_statement() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();
    let weak_pua = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        ..Default::default()
    });
    let timed_1 = tenant_exceptions(
        ALICE,
        now,
        30 * DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "pua_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: Some(now + HOUR),
        }],
    );
    let timed_2 = tenant_exceptions(
        ALICE,
        now + MINUTE,
        30 * DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "pua_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: Some(now + 4 * HOUR),
        }],
    );
    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: timed_1 })),
        policy_frame(1, &weak_pua, None),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: timed_2 })),
    ]);
    assert!(pc.policy_acks()[0].accepted);
    assert_eq!(pc.trust_acks().iter().filter(|a| a.accepted).count(), 3);

    pc.driver.inner.clock.advance_both_ms(2 * HOUR);
    let (floor, clocks) = pc.agent.trust().floor_and_clocks(&pc.driver, pc.agent.time_estimator()).expect("floor");
    let (_, raised) =
        floor.apply_to_defender(pc.agent.store().policy().expect("policy").defender_policy().expect("def").1, &clocks);
    assert!(raised.is_empty(), "PF-26 renewed the timed exception on held policy");
}

#[test]
fn pf_7_pr_272_trust_write_before_policy_cache_and_rollback_on_failure() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();
    let host = pc.host();
    let weak_pua = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        ..Default::default()
    });
    let stmt = pc_exceptions(
        ALICE,
        DEVICE,
        &host,
        Id::from_bytes([0x21; 16]),
        now,
        HOUR,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "pua_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: None,
        }],
    );
    pc.session(vec![key_list(1, 1, now, 30 * DAY, &[ALICE])]);
    pc.driver
        .inner
        .storage
        .inject_fault(FaultRule::once(TRUST_RECORD_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    pc.session(vec![policy_frame(1, &weak_pua, Some(stmt.clone()))]);
    let acks = pc.policy_acks();
    assert_eq!(acks[0].reason, Some(PolicyRefusal::BelowFloor));
    assert_eq!(acks[0].check.as_deref(), Some("not_stored"));
    assert_eq!(acks[0].weakened_count, Some(0));
    assert!(pc.agent.store().policy().is_none());

    pc.driver
        .inner
        .storage
        .inject_fault(FaultRule::once(POLICY_CACHE_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    pc.session(vec![policy_frame(1, &weak_pua, Some(stmt))]);
    assert_eq!(pc.errors().len(), 1);
    assert!(pc.agent.store().policy().is_none(), "policy.cache write failed");
    pc.session(vec![policy_frame(1, &weak_pua, None)]);
    assert!(pc.policy_acks()[0].accepted);
    assert!(pc.agent.store().policy().is_some());
}

#[test]
fn pr_270_item_4_non_negotiated_server_degrades_below_floor_to_invalid() {
    let mut pc = Pc::in_mode(true);
    let weak = defender_doc(DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        ..Default::default()
    });
    pc.session_with(&[SIGNED_MODE_FEATURE, POLICY_REPORT_FEATURE], vec![policy_frame(1, &weak, None)]);
    let acks = pc.policy_acks();
    assert_eq!(acks.len(), 1);
    assert!(!acks[0].accepted);
    assert_eq!(acks[0].reason, Some(PolicyRefusal::Invalid));
    assert!(acks[0].weakened_settings.is_empty());
    assert_eq!(acks[0].weakened_count, None);
    assert_eq!(acks[0].check, None);
    assert_eq!(acks[0].detail, None);
    assert_eq!(pc.driver.refusals().len(), 1, "still logged refusal locally");
}

#[test]
fn pf_3_fresh_enrollment_refusal_holds_defender_to_floor() {
    let mut inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes trust.cache");
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    inner = inner.with_defender_backend(backend);

    let mut pc = Pc::start(inner);
    let weak = defender_doc(DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        ..Default::default()
    });
    pc.session(vec![policy_frame(1, &weak, None)]);
    assert_eq!(pc.policy_acks()[0].reason, Some(PolicyRefusal::BelowFloor));
    assert!(pc.agent.store().policy().is_none());

    pc.agent.tick_policy_offline(&mut pc.driver);
    assert!(pc.agent.enforced_count() >= 1);
    let snap = pc.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(snap.preferences.expect("prefs").disable_realtime_monitoring, Some(false));
}

#[test]
fn pf_23_pr_274_signed_removal_refuses_unsigned_bad_id_expired_and_resumes_on_restart() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();
    let host = pc.host();
    let req_ok = Id::from_bytes([0x51; 16]);
    let req_wrong = Id::from_bytes([0x52; 16]);
    let req_expired = Id::from_bytes([0x53; 16]);

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::AgentUninstall(AgentUninstall {
            request_id: Id::from_bytes([0x50; 16]),
            requested_at_ms: now,
            statement: None,
        }),
        ServerFrame::AgentUninstall(AgentUninstall {
            request_id: req_wrong,
            requested_at_ms: now,
            statement: Some(remove_statement(ALICE, DEVICE, &host, Id::from_bytes([0x59; 16]), now, HOUR)),
        }),
        ServerFrame::AgentUninstall(AgentUninstall {
            request_id: req_expired.clone(),
            requested_at_ms: now,
            statement: Some(remove_statement(ALICE, DEVICE, &host, req_expired, now - 2 * HOUR, HOUR)),
        }),
    ]);
    assert_eq!(pc.errors().len(), 3);
    assert!(pc.errors().iter().all(|e| e.code == ErrorFrame::NOT_ALLOWED));
    assert!(
        !pc.sent.iter().any(|f| matches!(f.frame, AgentFrame::AgentUninstallReport(_))),
        "PR-274: never emit agent.uninstall_report for refused removal"
    );
    assert!(pc.driver.inner.remote_uninstall_requests().is_empty());

    // Valid signed removal writes removal_in_progress atomically, sends report, and preserves state on MissingReceipt.
    let good_stmt = remove_statement(ALICE, DEVICE, &host, req_ok.clone(), now, HOUR);
    let step = pc.session(vec![ServerFrame::AgentUninstall(AgentUninstall {
        request_id: req_ok.clone(),
        requested_at_ms: now,
        statement: Some(good_stmt),
    })]);
    assert!(matches!(step, LoopStep::SessionEnded { .. }));
    assert!(pc.sent.iter().any(|f| matches!(f.frame, AgentFrame::AgentUninstallReport(_))));
    assert_eq!(read_stored_trust(pc.driver.storage()).removal_in_progress, Some(req_ok.clone()));

    let mut restarted = pc.restarted();
    restarted.driver.inner.remote_uninstall_action = LocalUninstallAction::Initiated;
    let resume_step = restarted.agent.step(&mut restarted.driver, &mut restarted.transport);
    assert!(matches!(resume_step, LoopStep::Uninstalled { request_id, .. } if request_id == req_ok));
    assert_eq!(restarted.driver.inner.remote_uninstall_requests(), vec![req_ok]);
}

#[test]
fn pf_5_pr_275_timed_exception_expiry_raises_defender_and_wu_reports() {
    let mut pc = Pc::in_mode(true);
    pc.driver.inner = pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let now = pc.wall();
    let weak_def = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        ..Default::default()
    });
    let ex_def = Exception {
        family: DEFENDER_FAMILY.to_owned(),
        setting: "pua_protection".to_owned(),
        value: Value::Str("off".to_owned()),
        until_ms: Some(now + HOUR),
    };
    let ex_wu = Exception {
        family: WINDOWS_UPDATE_FAMILY.to_owned(),
        setting: "own_ring_wait_days".to_owned(),
        value: Value::Int(21),
        until_ms: Some(now + HOUR),
    };
    let weak_wu = wu_doc(
        DeviceRing::Standard,
        WindowsUpdatePolicyDocument {
            ring_wait_days: BTreeMap::from([(DeviceRing::Standard, ScalarOverride::unlocked(21))]),
            ..Default::default()
        },
    );

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions {
            exceptions_list: tenant_exceptions(ALICE, now, 30 * DAY, vec![ex_def, ex_wu]),
        })),
        policy_frame(1, &weak_def, None),
        policy_frame(2, &weak_wu, None),
    ]);
    assert!(pc.policy_acks().iter().all(|a| a.accepted));

    pc.driver.inner.clock.advance_both_ms(2 * HOUR);
    let (floor, clocks) = pc.agent.trust().floor_and_clocks(&pc.driver, pc.agent.time_estimator()).expect("floor");

    let def_settings = weak_def
        .families
        .get(DEFENDER_FAMILY)
        .and_then(|f| match f {
            CompiledFamily::Defender { settings, .. } => Some(settings),
            CompiledFamily::WindowsUpdate { .. } => None,
        })
        .expect("defender settings");
    let (raised_def, def_names) = floor.apply_to_defender(def_settings, &clocks);
    assert_eq!(raised_def.pua_protection.value.as_known(), Some(&ProtectionMode::Audit));
    assert_eq!(def_names.len(), 1);
    assert_eq!(def_names[0].setting, "pua_protection");

    let wu_settings = weak_wu
        .families
        .get(WINDOWS_UPDATE_FAMILY)
        .and_then(|f| match f {
            CompiledFamily::WindowsUpdate { settings, .. } => Some(settings),
            CompiledFamily::Defender { .. } => None,
        })
        .expect("wu settings");
    let (raised_wu, wu_names) = floor.apply_to_windows_update(wu_settings, "standard", &clocks);
    assert_eq!(raised_wu.ring_wait_days.get("standard").and_then(|s| s.value.as_known()), Some(&14));
    assert_eq!(wu_names.len(), 1);
    assert_eq!(wu_names[0].setting, "own_ring_wait_days");

    // End-to-end `PR-275`: Defender enforcement emits `PolicyReport` with `raised_settings`.
    let mut def_pc = Pc::in_mode(true);
    def_pc.driver.inner = def_pc.driver.inner.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let def_now = def_pc.wall();
    let ex_def2 = Exception {
        family: DEFENDER_FAMILY.to_owned(),
        setting: "pua_protection".to_owned(),
        value: Value::Str("off".to_owned()),
        until_ms: Some(def_now + HOUR),
    };
    def_pc.session(vec![
        key_list(1, 1, def_now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions {
            exceptions_list: tenant_exceptions(ALICE, def_now, 30 * DAY, vec![ex_def2]),
        })),
        policy_frame(1, &weak_def, None),
    ]);
    assert!(def_pc.policy_acks()[0].accepted);
    def_pc.driver.inner.clock.advance_both_ms(2 * HOUR);
    def_pc.agent.tick_policy_offline(&mut def_pc.driver);
    let queued = def_pc.agent.store().policy_store().queued_reports().last().expect("queued PolicyReport after expiry");
    assert_eq!(queued.raised_settings, vec!["defender.pua_protection"]);
    assert_eq!(
        queued.settings.get("pua_protection").and_then(|s| s.desired.as_ref()),
        Some(&Value::Str("audit".to_owned())),
        "PR-275: reported desired reflects raised floor value"
    );
}

#[test]
fn up_9_pf_9_self_check_knows_floor_and_needs_floor() {
    assert!(update::knows().contains(&KNOWS_MODE.to_owned()));
    assert!(update::knows().contains(&KNOWS_FLOOR.to_owned()));

    let driver = make_driver();
    assert!(!update::needs(&driver).floor);

    TrustRecord::joining(anchor(1), None, Some(driver.clock.unix_ms()), driver.clock.now_ms())
        .without_floor()
        .write(driver.storage(), driver.rng(), driver.clock.now_ms())
        .expect("writes format 1");
    let n1 = update::needs(&driver);
    assert!(n1.mode && !n1.floor);

    TrustRecord::joining(anchor(1), None, Some(driver.clock.unix_ms()), driver.clock.now_ms())
        .write(driver.storage(), driver.rng(), driver.clock.now_ms())
        .expect("writes format 3");
    let n3 = update::needs(&driver);
    assert!(n3.mode && n3.floor);

    driver.storage.overwrite_raw(TRUST_RECORD_PATH, b"corrupt".to_vec());
    let nc = update::needs(&driver);
    assert!(nc.mode && nc.floor);
}

#[test]
fn pf_3_pr_93_fresh_enrollment_without_policy_makes_zero_defender_writes() {
    // 0. Brand-new UNENROLLED PC in signed-script mode (exact live Windows `P6.4o` path: `step()` runs
    // `maybe_enforce_policy(driver, false)` and `wait_offline_enforcing` before `/v1/agent/enroll`):
    // must make ZERO Defender reads or writes (`PF-3` sentence 2, `PR-93`).
    {
        let mut unenrolled = SimulatedDriver::new(1);
        unenrolled.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major);
        unenrolled.policy_schemas.insert(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major);
        let a = anchor(1);
        unenrolled.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
        TrustRecord::joining(a, None, None, unenrolled.clock.now_ms())
            .write(unenrolled.storage(), unenrolled.rng(), unenrolled.clock.now_ms())
            .expect("writes trust.cache");
        let mut backend = SimulatedDefenderBackend::default_win11();
        if let Ok(prefs) = &mut backend.snapshot.preferences {
            prefs.disable_realtime_monitoring = Some(true);
            prefs.enable_network_protection = Some(0);
        }
        let status_reads = backend.status_read_count.clone();
        let pref_reads = backend.preference_read_count.clone();
        unenrolled = unenrolled.with_defender_backend(backend);

        let mut pc_unenrolled = Pc::start(unenrolled);
        assert!(matches!(pc_unenrolled.agent.store().identity(), crate::store::IdentityState::Unenrolled));
        let step = pc_unenrolled.agent.step(&mut pc_unenrolled.driver, &mut pc_unenrolled.transport);
        assert_eq!(step, LoopStep::WaitingForToken);
        pc_unenrolled.agent.wait_offline(&mut pc_unenrolled.driver, 2_000);
        assert_eq!(pc_unenrolled.agent.enforced_count(), 0, "PR-93/PF-3: unenrolled PC must not enforce");
        let b = pc_unenrolled.driver.inner.defender_backend.as_ref().expect("backend");
        assert!(b.recorded_writes.is_empty(), "unenrolled PC must make 0 writes: {:?}", b.recorded_writes);
        assert!(b.recorded_asr_writes.is_empty());
        assert!(b.recorded_exclusion_writes.is_empty());
        assert_eq!(status_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(pref_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(b.snapshot.preferences.as_ref().expect("prefs").disable_realtime_monitoring, Some(true));
    }

    // 1. Fresh signed-script enrollment (`TrustRecord::joining(a, None, ...)`) with NO `policy.cache`
    // and NO `policy.set` ever sent: must make ZERO Defender reads or writes after enrollment when server
    // withholds `policy.set`, after receiving `trust.keys` + `trust.exceptions` ahead of `policy.set`, and
    // across a service restart (`PF-3` sentence 2, `PR-93`).
    let mut inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes trust.cache");
    inner.clock.advance_both_ms(21 * MINUTE);

    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
        prefs.enable_network_protection = Some(0);
    }
    let status_reads = backend.status_read_count.clone();
    let pref_reads = backend.preference_read_count.clone();
    inner = inner.with_defender_backend(backend);

    let mut pc = Pc::start(inner);
    assert!(pc.agent.store().policy().is_none());

    // Offline tick before any policy arrives.
    pc.agent.tick_policy_offline(&mut pc.driver);
    assert_eq!(pc.agent.enforced_count(), 0, "PR-93/PF-3: fresh PC sent nothing must not enforce");

    // Empty session (server withholds `policy.set`) and session delivering only `trust.keys` + `trust.exceptions`.
    let now = pc.wall();
    let observe_ex = tenant_exceptions(
        ALICE,
        now,
        30 * DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "enforcement_mode".to_owned(),
            value: Value::Str("observe".to_owned()),
            until_ms: None,
        }],
    );
    pc.session(vec![]);
    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: observe_ex })),
    ]);
    pc.agent.tick_policy_offline(&mut pc.driver);
    assert_eq!(pc.agent.enforced_count(), 0, "PR-93/PF-3: trust.keys/trust.exceptions alone must not enforce");

    // Service restart while still holding no policy.
    let mut restarted = pc.restarted();
    restarted.agent.tick_policy_offline(&mut restarted.driver);
    assert_eq!(restarted.agent.enforced_count(), 0, "PR-93/PF-3: restart with no policy sent must not enforce");

    let backend_ref = restarted.driver.inner.defender_backend.as_ref().expect("backend");
    assert!(backend_ref.recorded_writes.is_empty(), "expected 0 scalar writes, got {:?}", backend_ref.recorded_writes);
    assert!(backend_ref.recorded_asr_writes.is_empty(), "expected 0 ASR writes");
    assert!(backend_ref.recorded_exclusion_writes.is_empty(), "expected 0 exclusion writes");
    assert_eq!(status_reads.load(std::sync::atomic::Ordering::SeqCst), 0, "expected 0 status reads");
    assert_eq!(pref_reads.load(std::sync::atomic::Ordering::SeqCst), 0, "expected 0 preference reads");
    assert_eq!(
        backend_ref.snapshot.preferences.as_ref().expect("prefs").disable_realtime_monitoring,
        Some(true),
        "Defender preferences must remain untouched"
    );
}

#[test]
fn df_64_pf_3_accepted_signed_observe_policy_makes_zero_writes_across_restart_and_lost_cache() {
    let mut inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes trust.cache");
    inner.clock.advance_both_ms(21 * MINUTE);

    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
        prefs.enable_network_protection = Some(0);
    }
    inner = inner.with_defender_backend(backend);

    let mut pc = Pc::start(inner);
    let now = pc.wall();
    let observe_doc = defender_doc(DefenderPolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
        ..Default::default()
    });
    let observe_ex = tenant_exceptions(
        ALICE,
        now,
        30 * DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "enforcement_mode".to_owned(),
            value: Value::Str("observe".to_owned()),
            until_ms: None,
        }],
    );

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: observe_ex })),
        policy_frame(1, &observe_doc, None),
    ]);
    assert!(pc.policy_acks()[0].accepted, "signed observe policy must be accepted");

    // Steady-state cycle with signed observe policy: zero writes.
    pc.agent.tick_policy_offline(&mut pc.driver);
    {
        let b = pc.driver.inner.defender_backend.as_ref().expect("backend");
        assert!(
            b.recorded_writes.is_empty(),
            "observe steady-state must make 0 scalar writes: {:?}",
            b.recorded_writes
        );
        assert!(b.recorded_asr_writes.is_empty(), "observe steady-state must make 0 ASR writes");
        assert!(b.recorded_exclusion_writes.is_empty(), "observe steady-state must make 0 exclusion writes");
    }

    // Corrupt `policy.cache` and restart: `Question::FloorOnly` runs with `floor.enforcement_mode == Observe`,
    // so it MUST make ZERO Defender writes (`DF-64`, `P6.4o`).
    pc.driver.inner.storage.overwrite_raw(POLICY_CACHE_PATH, b"{corrupt".to_vec());
    let mut restarted = pc.restarted();
    assert!(restarted.agent.trust().is_floor_engaged(), "floor must stay engaged after restart");
    restarted.agent.tick_policy_offline(&mut restarted.driver);
    restarted.agent.tick_policy_offline(&mut restarted.driver);
    assert!(restarted.agent.enforced_count() >= 1, "FloorOnly must actually execute (non-vacuous zero-write proof)");
    {
        let b = restarted.driver.inner.defender_backend.as_ref().expect("backend");
        assert!(
            b.recorded_writes.is_empty(),
            "observe FloorOnly (corrupt) must make 0 writes: {:?}",
            b.recorded_writes
        );
        assert!(b.recorded_asr_writes.is_empty(), "observe FloorOnly (corrupt) must make 0 ASR writes");
        assert!(b.recorded_exclusion_writes.is_empty(), "observe FloorOnly (corrupt) must make 0 exclusion writes");
    }

    // Restart again after corrupt cache was erased (no `policy.cache` at all) with withheld `policy.set`: still 0 writes.
    let mut restarted2 = restarted.restarted();
    assert!(restarted2.agent.trust().is_floor_engaged(), "floor must stay engaged after corrupt cache erasure");
    restarted2.session(vec![]);
    restarted2.agent.tick_policy_offline(&mut restarted2.driver);
    assert!(restarted2.agent.enforced_count() >= 1, "FloorOnly must execute on missing-cache restart");
    let b2 = restarted2.driver.inner.defender_backend.as_ref().expect("backend");
    assert!(
        b2.recorded_writes.is_empty(),
        "observe FloorOnly (missing cache) must make 0 writes: {:?}",
        b2.recorded_writes
    );
    assert!(b2.recorded_asr_writes.is_empty());
    assert!(b2.recorded_exclusion_writes.is_empty());
    assert_eq!(
        b2.snapshot.preferences.as_ref().expect("prefs").disable_realtime_monitoring,
        Some(true),
        "DF-64: Defender must remain completely untouched under observe floor"
    );

    // Sub-case (`PF-16`): a TIMED `observe` exception enforces again via `FloorOnly` once `until_ms` expires.
    let mut timed_inner = make_driver();
    let a = anchor(1);
    timed_inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(timed_inner.clock.unix_ms()), timed_inner.clock.now_ms())
        .write(timed_inner.storage(), timed_inner.rng(), timed_inner.clock.now_ms())
        .expect("writes trust.cache");
    timed_inner.clock.advance_both_ms(21 * MINUTE);
    let mut timed_backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut timed_backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    timed_inner = timed_inner.with_defender_backend(timed_backend);
    let mut timed_pc = Pc::start(timed_inner);
    let t_now = timed_pc.wall();
    let timed_observe_ex = tenant_exceptions(
        ALICE,
        t_now,
        30 * DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "enforcement_mode".to_owned(),
            value: Value::Str("observe".to_owned()),
            until_ms: Some(t_now + HOUR),
        }],
    );
    timed_pc.session(vec![
        key_list(1, 1, t_now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: timed_observe_ex })),
        policy_frame(1, &observe_doc, None),
    ]);
    assert!(timed_pc.policy_acks()[0].accepted);
    // Delete policy.cache while timed observe exception is still active: zero writes.
    let _ = timed_pc.driver.inner.storage.remove_file(POLICY_CACHE_PATH);
    let mut timed_restarted = timed_pc.restarted();
    timed_restarted.agent.tick_policy_offline(&mut timed_restarted.driver);
    assert!(
        timed_restarted.driver.inner.defender_backend.as_ref().expect("backend").recorded_writes.is_empty(),
        "active timed observe exception must keep 0 writes under FloorOnly"
    );
    // Advance clock past `until_ms` and past the drift interval: floor reverts to `enforce` (`PF-16`).
    timed_restarted.driver.inner.clock.advance_both_ms(2 * HOUR);
    timed_restarted.agent.tick_policy_offline(&mut timed_restarted.driver);
    let snap = timed_restarted.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(
        snap.preferences.expect("prefs").disable_realtime_monitoring,
        Some(false),
        "PF-16: expired timed observe exception must resume FloorOnly enforcement"
    );
}

#[test]
fn pf_3_tm_19_tm_60_floor_only_enforces_on_refusal_corrupt_cache_accepted_policy_reset_and_restart() {
    // 1. Fresh enrollment refuses weak `policy.set` -> durably engages floor in `floor_engaged.cache`,
    // enforces `Floor::start()` immediately, AND persists across service restart even when hostile server
    // withholds `policy.set` (`PF-3`, `TM-19`, `TM-60`, `SR-028`).
    let mut inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a.clone(), None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes trust.cache");
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    inner = inner.with_defender_backend(backend);

    let mut pc = Pc::start(inner);
    assert!(pc.agent.store().policy().is_none());
    assert!(!pc.agent.trust().is_floor_engaged());
    pc.agent.tick_policy_offline(&mut pc.driver);
    assert_eq!(pc.agent.enforced_count(), 0, "PR-93/PF-3: zero writes before any policy is sent");

    // Hostile server sends unsigned `observe` policy -> refused -> floor engages durably.
    let unsigned_observe = defender_doc(DefenderPolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
        ..Default::default()
    });
    pc.session(vec![policy_frame(1, &unsigned_observe, None)]);
    assert_eq!(pc.policy_acks()[0].reason, Some(PolicyRefusal::BelowFloor));
    assert!(pc.agent.trust().is_floor_engaged(), "PF-3: refusal must engage floor");
    assert!(
        pc.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some(),
        "PF-3: refusal must persist floor_engaged marker durably"
    );
    pc.agent.tick_policy_offline(&mut pc.driver);
    assert!(pc.agent.enforced_count() >= 1, "PF-3: refusal must enforce Floor::start()");
    let snap = pc.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(snap.preferences.expect("prefs").disable_realtime_monitoring, Some(false));

    // Service restart with Defender drifted back and hostile server withholding `policy.set`: must keep enforcing.
    let mut restarted = pc.restarted();
    let mut backend_restarted = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend_restarted.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    restarted.driver.inner = restarted.driver.inner.with_defender_backend(backend_restarted);
    assert!(restarted.agent.trust().is_floor_engaged(), "PF-3: floor_engaged must persist across restart");
    restarted.session(vec![]);
    restarted.agent.tick_policy_offline(&mut restarted.driver);
    assert!(restarted.agent.enforced_count() >= 1, "PF-3: floor-only must persist across restart with withheld policy");
    let snap_restarted = restarted.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(snap_restarted.preferences.expect("prefs").disable_realtime_monitoring, Some(false));

    // 2. Corrupt `policy.cache` on startup (`protection-floor.md §4` row 4, `DF-55`) even on a fresh
    // `trust.cache` with no `floor_engaged.cache`: must spool corrupt report, durably engage floor,
    // enforce Defender floor, AND continue enforcing across a subsequent restart after corrupt cache erasure.
    let mut inner2 = make_driver();
    inner2.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a.clone(), None, Some(inner2.clock.unix_ms()), inner2.clock.now_ms())
        .write(inner2.storage(), inner2.rng(), inner2.clock.now_ms())
        .expect("writes trust.cache");
    inner2.storage.overwrite_raw(POLICY_CACHE_PATH, b"{corrupt".to_vec());
    let mut backend2 = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend2.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    inner2 = inner2.with_defender_backend(backend2);

    let mut pc2 = Pc::start(inner2);
    assert!(pc2.agent.store().policy().is_none());
    assert!(pc2.agent.trust().is_floor_engaged(), "DF-55/PF-3: corrupt policy.cache must engage floor");
    assert!(pc2.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some());
    pc2.agent.tick_policy_offline(&mut pc2.driver);
    pc2.agent.tick_policy_offline(&mut pc2.driver);
    assert!(
        pc2.agent.store().policy_store().queued_reports().iter().any(|r| r.policy_sha256.is_none()),
        "DF-55: corrupt policy.cache must spool empty-policy report"
    );
    assert!(pc2.driver.inner.storage.raw_file(POLICY_CACHE_PATH).is_none(), "corrupt policy.cache erased");
    assert!(pc2.agent.enforced_count() >= 1, "PF-3: corrupt policy.cache must fall back to floor-only enforcement");
    let snap2 = pc2.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(snap2.preferences.expect("prefs").disable_realtime_monitoring, Some(false));

    // Subsequent restart after corrupt cache was already erased: floor must remain engaged and enforce.
    let mut pc2_after = pc2.restarted();
    let mut backend2_after = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend2_after.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    pc2_after.driver.inner = pc2_after.driver.inner.with_defender_backend(backend2_after);
    pc2_after.agent.tick_policy_offline(&mut pc2_after.driver);
    assert!(pc2_after.agent.enforced_count() >= 1, "PF-3: floor must stay engaged after corrupt cache erasure");
    let snap2_after = pc2_after.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(snap2_after.preferences.expect("prefs").disable_realtime_monitoring, Some(false));

    // 3. Accepted `enforce` policy (exact built-in `Floor::start()`) -> deleted `policy.cache` AND
    // `local_reset_identity` (`§4` row 8, `SR-028`) -> floor stays engaged and enforces with withheld `policy.set`.
    let mut inner3 = make_driver();
    inner3.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner3.clock.unix_ms()), inner3.clock.now_ms())
        .write(inner3.storage(), inner3.rng(), inner3.clock.now_ms())
        .expect("writes trust.cache");
    inner3 = inner3.with_defender_backend(SimulatedDefenderBackend::default_win11());
    let mut pc3 = Pc::start(inner3);
    let builtin_enforce = defender_doc(DefenderPolicyDocument::default());
    pc3.session(vec![policy_frame(1, &builtin_enforce, None)]);
    assert!(pc3.policy_acks()[0].accepted);
    assert!(pc3.agent.trust().is_floor_engaged());
    assert!(pc3.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some());

    // 3a. Deleted `policy.cache` + restart with withheld `policy.set`: Defender floor still enforces.
    let _ = pc3.driver.inner.storage.remove_file(POLICY_CACHE_PATH);
    let mut pc3_deleted = pc3.restarted();
    let mut backend3a = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend3a.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    pc3_deleted.driver.inner = pc3_deleted.driver.inner.with_defender_backend(backend3a);
    pc3_deleted.session(vec![]);
    pc3_deleted.agent.tick_policy_offline(&mut pc3_deleted.driver);
    assert!(pc3_deleted.agent.enforced_count() >= 1);
    assert_eq!(
        pc3_deleted
            .driver
            .defender_backend()
            .expect("backend")
            .observe_defender()
            .preferences
            .expect("prefs")
            .disable_realtime_monitoring,
        Some(false)
    );

    // 3b. `local_reset_identity` wipes identity + policy cache while preserving trust + floor_engaged (`§4` row 8).
    pc3_deleted.agent.local_reset_identity(&mut pc3_deleted.driver).expect("local_reset_identity");
    assert!(pc3_deleted.agent.store().policy().is_none());
    assert!(pc3_deleted.agent.trust().is_floor_engaged());
    let mut pc3_reset = pc3_deleted.restarted();
    let mut backend3b = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend3b.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    pc3_reset.driver.inner = pc3_reset.driver.inner.with_defender_backend(backend3b);
    pc3_reset.agent.tick_policy_offline(&mut pc3_reset.driver);
    assert!(pc3_reset.agent.enforced_count() >= 1, "§4 row 8: local_reset_identity keeps floor engaged");
    assert_eq!(
        pc3_reset
            .driver
            .defender_backend()
            .expect("backend")
            .observe_defender()
            .preferences
            .expect("prefs")
            .disable_realtime_monitoring,
        Some(false)
    );
}

#[test]
fn si_56_pf_3_format_3_compat_leave_resets_floor_engaged_and_corrupt_marker_fails_closed() {
    use ownrmm_policy::floor::{Floor, Values};
    use ownrmm_proto::intent::Ledger;

    // 1. Existing format-3 `trust.cache` (written by pre-fix agent, no `floor_engaged.cache`) with `Floor::start`:
    // deserializes cleanly with `floor_engaged == false`, format remains 3, `update::needs` stays `(true, true)`.
    let inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    let start_stored = StoredTrust {
        anchor: Some(a.clone()),
        key_list: None,
        change_serial: 0,
        floor_ms: 0,
        ledger: Ledger::default(),
        protection_floor: Some(Floor::start(crate::trust::FLOOR_FAMILIES).to_stored()),
        exceptions_list: None,
        newest_exceptions: None,
        removal_in_progress: None,
    };
    let sealed =
        crate::store::seal_record("trust", &start_stored.to_bytes().expect("encode"), 3 * 1024 * 1024).expect("seal");
    inner.storage.overwrite_raw(TRUST_RECORD_PATH, sealed);
    assert_eq!(read_raw_trust_format(inner.storage()), 3);
    assert!(inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none());
    let rec = TrustRecord::read(inner.storage(), 0).expect("read").expect("some");
    assert!(!rec.floor_engaged(), "pre-fix format-3 Floor::start without marker must start un-engaged");
    let needs = update::needs(&inner);
    assert!(needs.mode && needs.floor);

    // 2. Existing format-3 `trust.cache` with a RAISED floor (`pua_protection = block`, no `floor_engaged.cache`):
    // proves a policy was accepted earlier, so deserializes with `floor_engaged == true`.
    let raised_doc = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        ..Default::default()
    });
    let (raised_floor, _) = Floor::joined(crate::trust::FLOOR_FAMILIES, &Values::of(&raised_doc));
    let raised_stored = StoredTrust { protection_floor: Some(raised_floor.to_stored()), ..start_stored.clone() };
    let sealed_raised =
        crate::store::seal_record("trust", &raised_stored.to_bytes().expect("encode"), 3 * 1024 * 1024).expect("seal");
    inner.storage.overwrite_raw(TRUST_RECORD_PATH, sealed_raised);
    let rec_raised = TrustRecord::read(inner.storage(), 0).expect("read").expect("some");
    assert!(rec_raised.floor_engaged(), "raised format-3 floor without sidecar must treat floor as engaged");

    // 3. Corrupt `floor_engaged.cache` on disk with `Floor::start` fails closed (`floor_engaged == true`).
    let sealed_start =
        crate::store::seal_record("trust", &start_stored.to_bytes().expect("encode"), 3 * 1024 * 1024).expect("seal");
    inner.storage.overwrite_raw(TRUST_RECORD_PATH, sealed_start);
    inner.storage.overwrite_raw(FLOOR_ENGAGED_PATH, b"corrupt-marker".to_vec());
    let rec_corrupt = TrustRecord::read(inner.storage(), 0).expect("read").expect("some");
    assert!(rec_corrupt.floor_engaged(), "corrupt floor_engaged.cache must fail closed to engaged");

    // 4. `TrustRecord::left` / local leave drops floor and removes `floor_engaged.cache`; re-joining with no
    // policy starts un-engaged (`floor_engaged == false`), while joining with a held policy engages it.
    let time = crate::clock::ServerTimeEstimator::new();
    let driver = RefusalSpyDriver::new(inner);
    let mut keeper = TrustKeeper::open(&driver, Phase::NoUpdate);
    assert!(keeper.is_floor_engaged());
    let leave_req = LocalTrustRequest {
        request_id: Id::from_bytes([0x77; 16]),
        action: LocalTrustAction::Leave,
        clock_confirmed: true,
    };
    assert_eq!(keeper.local_with_policy(&leave_req, false, &driver, &time, None), LocalTrustOutcome::Done);
    assert!(!keeper.is_floor_engaged());
    assert!(driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none(), "leave must remove floor_engaged.cache");

    // Re-join with NO held policy -> un-engaged.
    let join_req = LocalTrustRequest {
        request_id: Id::from_bytes([0x78; 16]),
        action: LocalTrustAction::Join(a.clone()),
        clock_confirmed: true,
    };
    assert_eq!(keeper.local_with_policy(&join_req, false, &driver, &time, None), LocalTrustOutcome::Done);
    assert!(!keeper.is_floor_engaged(), "re-join without held policy must start un-engaged");
    assert!(driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none());

    // Leave again and join WITH a held policy -> engaged durably.
    assert_eq!(keeper.local_with_policy(&leave_req, false, &driver, &time, None), LocalTrustOutcome::Done);
    let builtin_doc = defender_doc(DefenderPolicyDocument::default());
    assert_eq!(keeper.local_with_policy(&join_req, false, &driver, &time, Some(&builtin_doc)), LocalTrustOutcome::Done);
    assert!(keeper.is_floor_engaged(), "join with held policy must engage floor");
    assert!(driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some());
    assert_eq!(read_raw_trust_format(driver.storage()), 3);

    // `started_anew_with_policy` preserves `old.floor_engaged`.
    let anew_req = LocalTrustRequest {
        request_id: Id::from_bytes([0x79; 16]),
        action: LocalTrustAction::NewRecord(a),
        clock_confirmed: true,
    };
    assert_eq!(keeper.local_with_policy(&anew_req, false, &driver, &time, None), LocalTrustOutcome::Done);
    assert!(keeper.is_floor_engaged(), "new-record must preserve prior floor_engaged");
    assert!(driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some());
}

#[test]
fn df_64_si_57_trust_write_failure_on_signed_observe_never_engages_enforce_floor() {
    let mut inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes trust.cache");
    inner.clock.advance_both_ms(21 * MINUTE);

    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
        prefs.enable_network_protection = Some(0);
    }
    inner = inner.with_defender_backend(backend);

    let mut pc = Pc::start(inner);
    let now = pc.wall();
    let observe_doc = defender_doc(DefenderPolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
        ..Default::default()
    });
    let observe_ex = tenant_exceptions(
        ALICE,
        now,
        30 * DAY,
        vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "enforcement_mode".to_owned(),
            value: Value::Str("observe".to_owned()),
            until_ms: None,
        }],
    );
    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: observe_ex })),
    ]);

    // Inject transient write failure on `trust.cache` while accepting the valid signed `observe` policy:
    // must NOT write `floor_engaged.cache`, must NOT engage `Floor::start()` (`enforce`), and must make 0 writes.
    pc.driver
        .inner
        .storage
        .inject_fault(FaultRule::once(TRUST_RECORD_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    pc.session(vec![policy_frame(1, &observe_doc, None)]);
    assert_eq!(pc.policy_acks()[0].check.as_deref(), Some("not_stored"));
    assert!(!pc.agent.trust().is_floor_engaged(), "DF-64/SI-57: NotStored on valid observe must not engage enforce");
    assert!(pc.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none(), "must not strand floor_engaged.cache");

    pc.agent.tick_policy_offline(&mut pc.driver);
    let restarted = pc.restarted();
    assert!(!restarted.agent.trust().is_floor_engaged(), "restarted PC must not engage enforce after NotStored");
    let b = restarted.driver.inner.defender_backend.as_ref().expect("backend");
    assert!(b.recorded_writes.is_empty(), "must make 0 writes after NotStored on observe: {:?}", b.recorded_writes);
    assert_eq!(b.snapshot.preferences.as_ref().expect("prefs").disable_realtime_monitoring, Some(true));
}

#[test]
fn pf_17_pf_3_floor_only_preserves_signed_defender_lowerings_and_exclusions() {
    let mut inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes trust.cache");
    inner.clock.advance_both_ms(21 * MINUTE);

    let asr_rule1_guid = "56a863a9-875e-4185-98a7-b882c64b5ce5";
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(false);
        prefs.pua_protection = Some(0); // off
        prefs.exclusion_paths = Some(vec!["C:\\ClinicApp".to_owned()]);
        prefs.asr_rule_ids = Some(vec![asr_rule1_guid.to_owned()]);
        prefs.asr_rule_actions = Some(vec![2]); // audit
    }
    inner = inner.with_defender_backend(backend);

    let mut pc = Pc::start(inner);
    let now = pc.wall();
    let clinic_doc = defender_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        asr_rules: BTreeMap::from([(
            Id::parse(asr_rule1_guid).expect("guid"),
            ScalarOverride::unlocked(AsrRuleMode::Audit),
        )]),
        exclusion_paths: Some(SetOverride::unlocked(["C:\\ClinicApp"])),
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        ..Default::default()
    });
    let clinic_ex = tenant_exceptions(
        ALICE,
        now,
        30 * DAY,
        vec![
            Exception {
                family: DEFENDER_FAMILY.to_owned(),
                setting: "pua_protection".to_owned(),
                value: Value::Str("off".to_owned()),
                until_ms: None,
            },
            Exception {
                family: DEFENDER_FAMILY.to_owned(),
                setting: format!("asr_rules.{asr_rule1_guid}"),
                value: Value::Str("audit".to_owned()),
                until_ms: None,
            },
            Exception {
                family: DEFENDER_FAMILY.to_owned(),
                setting: "exclusion_paths".to_owned(),
                value: Value::Str("C:\\ClinicApp".to_owned()),
                until_ms: None,
            },
        ],
    );

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: clinic_ex })),
        policy_frame(1, &clinic_doc, None),
    ]);
    assert!(pc.policy_acks()[0].accepted);
    pc.agent.tick_policy_offline(&mut pc.driver);

    // Delete `policy.cache` and drift `realtime_protection` off, then restart under `FloorOnly`:
    // `realtime_protection` must be repaired back ON, while signed `pua_protection = off`, `asr_rule1 = audit`,
    // and `C:\ClinicApp` exclusion MUST be preserved (`PF-17`, `§4` row 4).
    let _ = pc.driver.inner.storage.remove_file(POLICY_CACHE_PATH);
    let mut restarted = pc.restarted();
    if let Ok(prefs) = &mut restarted.driver.inner.defender_backend.as_mut().expect("backend").snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    restarted.agent.tick_policy_offline(&mut restarted.driver);
    assert!(restarted.agent.enforced_count() >= 1);

    let prefs = restarted.driver.defender_backend().expect("backend").observe_defender().preferences.expect("prefs");
    assert_eq!(prefs.disable_realtime_monitoring, Some(false), "drifted realtime protection must be repaired");
    assert_eq!(prefs.pua_protection, Some(0), "PF-17: signed pua_protection = off must stay off under FloorOnly");
    let asr1_action =
        prefs.asr_rule_ids.as_deref().zip(prefs.asr_rule_actions.as_deref()).and_then(|(ids, actions)| {
            ids.iter().position(|id| id.eq_ignore_ascii_case(asr_rule1_guid)).and_then(|i| actions.get(i).copied())
        });
    assert_eq!(asr1_action, Some(2), "PF-17: signed ASR rule audit must stay audit under FloorOnly");
    assert_eq!(
        prefs.exclusion_paths.as_deref(),
        Some(&["C:\\ClinicApp".to_owned()][..]),
        "PF-17: signed clinic exclusion must NOT be removed under FloorOnly"
    );
}

#[test]
fn up_19_pf_9_probation_never_writes_floor_engaged_sidecar_and_engages_after_exit() {
    // 1. Existing format-3 PC with `policy.cache` starting in `Phase::Probation`: `TrustKeeper::tick` and
    // `engage_floor` must NOT write `floor_engaged.cache` during probation (`UP-19`), and must write it once
    // probation exits.
    let inner = make_driver();
    let a = anchor(1);
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a.clone(), None, Some(inner.clock.unix_ms()), inner.clock.now_ms())
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes format 3 trust.cache");
    // Seed a valid cached policy so startup engages in memory during probation.
    let builtin = defender_doc(DefenderPolicyDocument::default());
    let builtin_bytes = builtin.encode_canonical().expect("encode");
    let verified = crate::store::validate_policy_set(
        &PolicySet {
            version: 1,
            sha256: Sha256Hex::of(&builtin_bytes),
            document: Bytes(builtin_bytes),
            statement: None,
        },
        Some(&Id::from_bytes(DEVICE)),
        &inner.policy_schemas(),
        ownrmm_proto::limits::POLICY_BYTES,
    )
    .expect("valid policy");
    let mut store = crate::store::AgentStore::open(
        inner.storage(),
        &inner.policy_schemas(),
        crate::store::SpoolLimits::DEFAULT,
        inner.rng(),
    )
    .expect("store")
    .0;
    store.save_policy(inner.storage(), verified, inner.rng()).expect("save policy");
    *inner.update_phase.lock().expect("phase") = Phase::Probation;

    let mut pc = Pc::start(inner);
    assert!(pc.agent.trust().is_floor_engaged(), "in-memory floor_engaged active during probation");
    assert!(pc.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none(), "UP-19: no sidecar write on probation");
    // Advance past hourly `TrustKeeper::tick`: still must NOT write `floor_engaged.cache` during probation.
    pc.driver.inner.clock.advance_both_ms(2 * HOUR);
    pc.agent.wait_offline(&mut pc.driver, 100);
    assert!(
        pc.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none(),
        "UP-19: TrustKeeper::tick must not write floor_engaged.cache during probation"
    );
    // Exiting probation persists the deferred `floor_engaged.cache` sidecar.
    *pc.driver.inner.update_phase.lock().expect("phase") = Phase::NoUpdate;
    pc.driver.inner.update_wake = true;
    pc.agent.wait_offline(&mut pc.driver, 100);
    assert!(
        pc.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some(),
        "deferred floor_engaged.cache must persist once probation ends"
    );

    // 2. Format 1/2 PC with corrupt `policy.cache` starting in `Phase::Probation`: `CorruptCache` erases the
    // corrupt file during probation, and once probation exits the PC must STILL upgrade to format 3 and engage
    // the floor durably (`PF-3`, `PF-9`, `DF-55`).
    let mut inner2 = make_driver();
    inner2.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    TrustRecord::joining(a, None, Some(inner2.clock.unix_ms()), inner2.clock.now_ms())
        .without_floor()
        .write(inner2.storage(), inner2.rng(), inner2.clock.now_ms())
        .expect("writes format 1 trust.cache");
    inner2.storage.overwrite_raw(POLICY_CACHE_PATH, b"{corrupt".to_vec());
    let mut backend2 = SimulatedDefenderBackend::default_win11();
    if let Ok(prefs) = &mut backend2.snapshot.preferences {
        prefs.disable_realtime_monitoring = Some(true);
    }
    inner2 = inner2.with_defender_backend(backend2);
    *inner2.update_phase.lock().expect("phase") = Phase::Probation;

    let mut pc2 = Pc::start(inner2);
    assert_eq!(read_raw_trust_format(pc2.driver.storage()), 1, "format 1 preserved on probation");
    assert!(pc2.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none());
    // Settle corrupt cache during probation: erases corrupt `policy.cache` while still on probation.
    pc2.agent.tick_policy_offline(&mut pc2.driver);
    assert!(pc2.driver.inner.storage.raw_file(POLICY_CACHE_PATH).is_none(), "corrupt policy.cache erased");
    assert!(pc2.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_none(), "still no sidecar during probation");

    // Exit probation: next offline wait ticks updates -> upgrades to format 3 AND persists floor_engaged!
    *pc2.driver.inner.update_phase.lock().expect("phase") = Phase::NoUpdate;
    pc2.driver.inner.update_wake = true;
    pc2.agent.wait_offline(&mut pc2.driver, 100);
    assert_eq!(read_raw_trust_format(pc2.driver.storage()), 3, "upgraded to format 3 after probation");
    assert!(pc2.agent.trust().is_floor_engaged(), "pending corrupt-cache engagement must complete after probation");
    assert!(pc2.driver.inner.storage.raw_file(FLOOR_ENGAGED_PATH).is_some(), "sidecar persisted after probation");
    pc2.agent.tick_policy_offline(&mut pc2.driver);
    let snap2 = pc2.driver.defender_backend().expect("backend").observe_defender();
    assert_eq!(snap2.preferences.expect("prefs").disable_realtime_monitoring, Some(false));
}

#[test]
fn up_19_si_56_pf_9_signed_removal_refused_on_probation_without_format_3_write() {
    let inner = make_driver();
    let a = anchor(1);
    let now = inner.clock.unix_ms();
    inner.set_trust_text(&TrustText::Line(a.to_string())).expect("trust text");
    // Seed a pre-P4.7b format-1 trust.cache with a valid key list so format upgrade to 3 is observable.
    let keys = vec![KeyEntry::for_scripts(&operator(ALICE).public_key(), "Alice")];
    TrustRecord::joining(a, None, Some(now), inner.clock.now_ms())
        .without_floor()
        .write(inner.storage(), inner.rng(), inner.clock.now_ms())
        .expect("writes format 1 trust.cache");
    // Advance past the +20 min join mark (`SI-5`, `MARK_AHEAD_MS`) so fresh operator statements are accepted.
    inner.clock.advance_both_ms(21 * MINUTE);
    let now = inner.clock.unix_ms();
    let list_env =
        KeyListDraft { tenant_id: Id::from_bytes(TENANT), serial: 1, signed_ms: now, expires_ms: now + 30 * DAY, keys }
            .sign(&root(1))
            .expect("signs key list");
    let mut estimator = crate::clock::ServerTimeEstimator::new();
    estimator.on_welcome(now, inner.clock.now_ms(), true).expect("server time");
    {
        let mut setup = TrustKeeper::open(&inner, Phase::NoUpdate);
        setup.take_keys(list_env, &inner, &estimator).expect("accepts key list in format 1");
    }

    // Verify trust.cache is format 1 before probation test.
    let raw_before = inner.storage.raw_file(TRUST_RECORD_PATH).expect("trust.cache bytes");
    assert_eq!(read_raw_trust_format(inner.storage()), 1, "precondition: format 1 trust.cache");

    // 1. Direct `TrustKeeper::consume_signed_removal` in `Phase::Probation` must refuse with `OnProbation`
    // and never rewrite `trust.cache` to format 3 (`SI-56` item 2, `UP-19`, `PF-9`).
    let req_id = Id::from_bytes([0x61; 16]);
    let host = inner.hostname();
    let dev_id = Id::from_bytes(DEVICE);
    let dev_key = SigningKey::from_seed(KeyFamily::Device, &[DEVICE_SEED; 32]).public_key();
    let stmt = remove_statement(ALICE, DEVICE, &host, req_id.clone(), now, HOUR);
    let mut keeper = TrustKeeper::open(&inner, Phase::Probation);
    let own = crate::trust::OwnIdentity { device_id: &dev_id, device_key: &dev_key, hostname: Some(&host) };
    let err = keeper
        .consume_signed_removal(&req_id, Some(&stmt), own, &inner, &estimator)
        .expect_err("UP-19/SI-56: consume_signed_removal must refuse on probation");
    assert_eq!(err.reason(), "on_probation");
    let raw_after_direct = inner.storage.raw_file(TRUST_RECORD_PATH).expect("trust.cache bytes");
    assert_eq!(raw_after_direct, raw_before, "trust.cache must not be modified on probation");

    // 2. End-to-end `AgentLoop` in `Phase::Probation` receiving `ServerFrame::AgentUninstall`:
    // must refuse with `not_allowed` (`on_probation`), leave `trust.cache` in format 1 without
    // `removal_in_progress`, and never uninstall upon restart during probation.
    *inner.update_phase.lock().expect("phase") = Phase::Probation;
    let mut pc = Pc::start(inner);
    pc.session(vec![ServerFrame::AgentUninstall(AgentUninstall {
        request_id: req_id.clone(),
        requested_at_ms: now,
        statement: Some(stmt),
    })]);
    assert!(
        pc.errors().iter().any(|e| e.code == ErrorFrame::NOT_ALLOWED && e.message == "on_probation"),
        "UP-19/PF-9: expected not_allowed/on_probation error, got {:?}",
        pc.errors()
    );
    assert!(
        !pc.sent.iter().any(|f| matches!(f.frame, AgentFrame::AgentUninstallReport(_))),
        "never emit agent.uninstall_report on probation"
    );
    let stored = read_stored_trust(pc.driver.storage());
    assert_eq!(stored.removal_in_progress, None, "must not persist removal_in_progress during probation");
    assert_eq!(read_raw_trust_format(pc.driver.storage()), 1, "trust.cache must stay format 1 on probation");

    // Restarting still in `Phase::Probation` must not trigger `begin_remote_uninstall`.
    let mut restarted = pc.restarted();
    restarted.driver.inner.remote_uninstall_action = LocalUninstallAction::Initiated;
    let step = restarted.session(vec![]);
    assert!(!matches!(step, LoopStep::Uninstalled { .. }), "must not uninstall during probation restart");
    assert!(restarted.driver.inner.remote_uninstall_requests().is_empty());
}

#[test]
fn pf_4_pf_5_pf_16_sr_003_agent_loop_refuses_schema_1_1_unknown_ring_with_expired_manual_exception() {
    use ownrmm_proto::policy::{PolicyValue, SchemaVersion, UnknownPolicyValue};

    let mut pc = Pc::in_mode(true);
    let now = pc.wall();
    // Sign an exception that is live when signed, then advance clock past its expiry before the crafted 1.1 policy.
    let timed_manual = Exception {
        family: WINDOWS_UPDATE_FAMILY.to_owned(),
        setting: "own_ring_approval".to_owned(),
        value: Value::Str("manual".to_owned()),
        until_ms: Some(now + HOUR),
    };

    // Build a schema_version "1.1" windows_update policy carrying an unknown `ring` value ("frozen").
    let mut raw_doc = wu_doc(DeviceRing::Standard, WindowsUpdatePolicyDocument::default());
    if let Some(CompiledFamily::WindowsUpdate { schema_version, settings }) =
        raw_doc.families.get_mut(WINDOWS_UPDATE_FAMILY)
    {
        *schema_version = SchemaVersion { major: 1, minor: 1 };
        settings.ring = PolicyValue::Unknown(UnknownPolicyValue::Other(Value::Str("frozen".to_owned())));
    }
    let crafted_bytes = raw_doc.encode_canonical().expect("encode crafted 1.1 doc");
    let crafted_sha = Sha256Hex::of(&crafted_bytes);
    let mut supported = BTreeMap::new();
    supported.insert(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major);
    supported.insert(DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major);
    let _parsed = CompiledPolicyDocument::decode_canonical_bytes(
        &crafted_bytes,
        &crafted_sha,
        &Id::from_bytes(DEVICE),
        &supported,
    )
    .expect("valid 1.1 doc");

    pc.session(vec![
        key_list(1, 1, now, 30 * DAY, &[ALICE]),
        ServerFrame::TrustExceptions(Box::new(TrustExceptions {
            exceptions_list: tenant_exceptions(ALICE, now, 30 * DAY, vec![timed_manual]),
        })),
    ]);
    // Advance clock past `until_ms` so the exception is now expired.
    pc.driver.inner.clock.advance_both_ms(2 * HOUR);
    pc.session(vec![ServerFrame::PolicySet(PolicySet {
        version: 1,
        sha256: crafted_sha,
        document: Bytes(crafted_bytes),
        statement: None,
    })]);

    let acks = pc.policy_acks();
    assert_eq!(acks.len(), 1);
    assert!(!acks[0].accepted, "SR-003/PF-4: unknown 1.1 ring must be refused even with expired manual exception");
    assert_eq!(acks[0].reason, Some(PolicyRefusal::BelowFloor));
    assert!(pc.agent.store().policy().is_none());
}

#[test]
fn tm_10_protocol_16_agent_loop_rate_limits_inbound_server_frames_with_4429() {
    use crate::retry::ConnectionEnding;
    use ownrmm_proto::job::JobRef;

    let mut pc = Pc::in_mode(false);
    // Flood 200 valid server frames within the same millisecond (exceeds protocol.md §16 burst of 128).
    let frames: Vec<ServerFrame> = (0..200)
        .map(|i| {
            ServerFrame::JobCancel(JobRef {
                job_id: Id::from_bytes([0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i as u8]),
            })
        })
        .collect();
    let step = pc.session(frames);
    assert!(
        matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(close::RATE_LIMITED), .. }),
        "TM-10/protocol.md §16: agent must close 4429 when server exceeds 128 burst / 50/s, got {step:?}"
    );
}
