//! Comprehensive cross-platform tests for `P2.3 · Third-party antivirus and the Defender handover`
//! (`TM-19`–`TM-21`, `PR-92`–`PR-96`, `MT-96`, `DF-45`–`DF-50`, `DF-53`, `DF-55`, `DF-60`).
//!
//! Covers every `P2.3` requirement:
//! 1. Worst-jitter handover timing across all valid drift intervals (`15`, `30`, `60` minutes) with no WSC
//!    notification: even when a third-party AV is removed 1 ms after a cycle reads inactive Defender and the
//!    RNG selects worst-case jitter (`0` and `u64::MAX`), the next cycle runs strictly within `<= 1` drift
//!    interval (`DF-47`, `DF-50`) and applies the entire cached Defender policy across Families 1–3.
//! 2. Immediate WSC provider-change notification wakeup (`DF-47`, `DF-50`), both during steady-state waits
//!    and during `DF-49`'s 5-minute startup grace right after reboot.
//! 3. Disconnected third-party AV removal + OS reboot transition: clears prior `DF-41` post-write suppressions,
//!    `DF-53` flapping suppressions, and `DF-59` removal suppressions so EVERY setting is rechecked and applied
//!    while preserving `DF-63` agent-added exclusion records, and keeps all spooled evidence across disconnects
//!    and restarts until uploaded in ascending sequence order.
//! 4. Protection failure stops rollout (`DF-46`, `DF-49`, `DF-60`): when Defender fails to become active after
//!    third-party AV removal (`DisableAntiSpyware = 1`, `WinDefend` stopped, passive mode with stale `off` /
//!    `expired` / `snoozed` AV, or Windows Server `undeclared`/`third_party`), the agent makes zero writes,
//!    reports `defender_off` / triggers `DF-49`, keeps failure evidence spooled, and `evaluate_handover_cohort`
//!    halts rollout until every device proves active compliance (also proving Windows Server `third_party` ->
//!    `defender` handover clears prior stale suppressions and rechecks every setting).

use crate::os::{InventoryClock, InventoryReading};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ownrmm_policy::{
    ComplianceState, DefenderCompileInput, DefenderLayer, DefenderRunningMode, DeviceProfile, PolicyOwner,
    compile_defender,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, PolicySet, Timezone, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::inventory::{InventorySection, InventoryTimeSource};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY,
    DefenderPolicyDocument, ProtectionMode, ProvenanceSource, ScalarOverride, ServerPrimaryAntivirus, SetOverride,
    Toggle,
};
use ownrmm_proto::policy_report::{AntivirusRegistrationState, PolicyReport, RegisteredAntivirus};
use ownrmm_proto::sign::{KeyFamily, SigningKey};

use crate::agent::{AgentLoop, AgentLoopConfig};
use crate::clock::{MonotonicClock, RandomError, RandomSource, WallClock};
use crate::defender::{
    AntivirusOwnership, AntivirusUnprotectedReason, DefenderBackend, DefenderEnforcementState,
    DefenderObservationContext, DefenderObservationSnapshot, HandoverBlockReason, HandoverCohortGate,
    HandoverDeviceVerdict, enforce_defender_all, evaluate_handover_cohort, evaluate_handover_device,
};
use crate::os::{
    AgentDriver, EnforcementReport, EventLog, HostTelemetry, KeyCustody, KeySlot, PolicyCacheCustody, ProcessRunner,
    Storage,
};
use crate::policy_engine::{DEFAULT_STARTUP_GRACE_MS, compute_next_cycle_deadline_mono_ms};
use crate::retry::MeteredState;
use crate::sim::{SimulatedClock, SimulatedDefenderBackend, SimulatedDriver};
use crate::store::{AgentStore, IdentityState, SpoolLimits, VerifiedPolicy, validate_policy_set};

const RULE_4_ADOBE_CHILD: &str = "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c";
const RULE_13_PSEXEC_WMI: &str = "d1e49aac-8f56-4280-b9ba-993a6d77406c";

#[derive(Debug)]
struct FixedU64Random(u64);

impl RandomSource for FixedU64Random {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), RandomError> {
        let bytes = self.0.to_le_bytes();
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = bytes[idx % bytes.len()];
        }
        Ok(())
    }
}

/// Deterministic RNG that always returns `0` for 8-byte jitter draws (`compute_next_cycle_deadline_mono_ms`
/// worst-case delay = exact `1.0 * drift_interval_ms` for inactive Defender, never `+10%`) while still
/// producing unique 16-byte report IDs and unique atomic-write temp suffixes.
#[derive(Debug)]
struct WorstJitterRandom {
    counter: AtomicU64,
}

impl WorstJitterRandom {
    const fn new() -> Self {
        Self { counter: AtomicU64::new(1) }
    }
}

impl RandomSource for WorstJitterRandom {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), RandomError> {
        if out.len() == 8 {
            out.fill(0);
            return Ok(());
        }
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let bytes = n.to_le_bytes();
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = bytes[idx % bytes.len()];
        }
        Ok(())
    }
}

/// Thin wrapper around [`SimulatedDriver`] injecting [`WorstJitterRandom`] into `AgentLoop` cycles.
#[derive(Debug)]
struct WorstJitterDriver {
    inner: SimulatedDriver,
    rng: WorstJitterRandom,
}

impl WorstJitterDriver {
    fn new(inner: SimulatedDriver) -> Self {
        Self { inner, rng: WorstJitterRandom::new() }
    }
}

impl AgentDriver for WorstJitterDriver {
    fn storage(&self) -> &dyn Storage {
        self.inner.storage()
    }
    fn keys(&self) -> &dyn KeyCustody {
        self.inner.keys()
    }
    fn policy_cache(&self) -> Option<&dyn PolicyCacheCustody> {
        self.inner.policy_cache()
    }
    fn mono_clock(&self) -> &dyn MonotonicClock {
        self.inner.mono_clock()
    }
    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        self.inner.clone_mono_clock()
    }
    fn wall_clock(&self) -> &dyn WallClock {
        self.inner.wall_clock()
    }
    fn rng(&self) -> &dyn RandomSource {
        &self.rng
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
    fn take_wsc_change_event(&mut self) -> bool {
        self.inner.take_wsc_change_event()
    }
    fn is_shutdown_requested(&self) -> bool {
        self.inner.is_shutdown_requested()
    }
    fn wait_ms(&mut self, duration_ms: u64) {
        self.inner.wait_ms(duration_ms)
    }
    fn start_inventory_collection(&mut self, sections: &[InventorySection], clock: InventoryClock) -> bool {
        self.inner.start_inventory_collection(sections, clock)
    }
    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
        self.inner.poll_inventory_collection()
    }
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        self.inner.observe_defender()
    }
    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        self.inner.defender_backend()
    }
}

fn sample_id(suffix: u8) -> Id {
    Id::parse(&format!("23002300-2222-4333-8444-5555555555{suffix:02x}")).expect("valid UUID")
}

fn win11_os_and_caps() -> (OsInfo, BTreeMap<String, Capability>) {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 11 Pro".to_owned(),
        version: "26H2".to_owned(),
        build: "26300.10253".to_owned(),
        edition: "Professional".to_owned(),
        arch: Arch::X86_64,
    };
    let mut caps = BTreeMap::new();
    caps.insert("defender_modern".to_owned(), Capability { available: true, value: None, detail: None });
    caps.insert("security_center2".to_owned(), Capability { available: true, value: None, detail: None });
    (os, caps)
}

fn server_2019_os_and_caps() -> (OsInfo, BTreeMap<String, Capability>) {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows Server 2019 Standard".to_owned(),
        version: "1809".to_owned(),
        build: "17763.9625".to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    };
    let mut caps = BTreeMap::new();
    caps.insert("defender_modern".to_owned(), Capability { available: true, value: None, detail: None });
    caps.insert("security_center2".to_owned(), Capability { available: false, value: None, detail: None });
    (os, caps)
}

fn compile_policy(device_id: Id, doc: DefenderPolicyDocument) -> (CompiledDefenderSettings, Sha256Hex, PolicySet) {
    let compiled = compile_defender(&DefenderCompileInput {
        device_id,
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers: vec![DefenderLayer {
            source: ProvenanceSource::tenant(&sample_id(0xa0), sample_id(0xa1), 1),
            document: doc,
        }],
    })
    .expect("compile Defender policy");
    let CompiledFamily::Defender { settings, .. } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender family")
    else {
        panic!("the defender family")
    };
    ((**settings).clone(), compiled.sha256, compiled.to_policy_set(1))
}

fn seed_enrolled_agent(
    driver: &dyn AgentDriver,
    device_id: &Id,
    policy_set: &PolicySet,
    startup_grace_ms: u64,
) -> AgentLoop {
    let seed = [0x23u8; 32];
    driver.keys().store_seed(KeySlot::Active, &seed).expect("store active seed");
    let pk = SigningKey::from_seed(KeyFamily::Device, &seed).public_key().to_bytes();
    let schemas = driver.policy_schemas();
    let (mut store, _) =
        AgentStore::open(driver.storage(), &schemas, SpoolLimits::DEFAULT, driver.rng()).expect("open store");
    store
        .save_identity(
            driver.storage(),
            IdentityState::Enrolled {
                device_id: device_id.clone(),
                public_key: pk,
                revoked: false,
                pending_reenroll: None,
            },
            driver.rng(),
        )
        .expect("save identity");
    let verified = validate_policy_set(policy_set, Some(device_id), &schemas, 262_144).expect("validate policy");
    store.save_policy(driver.storage(), verified, driver.rng()).expect("save cached policy");

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = startup_grace_ms;
    AgentLoop::open(cfg, driver).expect("open AgentLoop")
}

fn assert_pr173_roundtrip(report: &PolicyReport) {
    report.validate().expect("PR-173 report validates");
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("PR-173 encodes");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("PR-173 decodes");
    assert_eq!(decoded, framed);
}

fn total_writes(driver: &SimulatedDriver) -> usize {
    let b = driver.defender_backend.as_ref().expect("backend");
    b.recorded_writes.len() + b.recorded_asr_writes.len() + b.recorded_exclusion_writes.len()
}

fn make_drifted_passive_backend() -> SimulatedDefenderBackend {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.security_center_available = Some(true);
    backend.snapshot.registered_antivirus = vec![
        RegisteredAntivirus {
            name: "Datto Endpoint Security".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        },
        RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::Off,
            signatures_up_to_date: Some(true),
        },
    ];
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
        st.am_running_mode = Some("Passive Mode".to_owned());
        st.am_service_enabled = Some(true);
        st.realtime_protection_enabled = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.disable_realtime_monitoring = Some(true);
        prefs.disable_behavior_monitoring = Some(true);
        prefs.enable_network_protection = Some(0);
        prefs.pua_protection = Some(0);
        prefs.cloud_block_level = Some(0);
        prefs.cloud_extended_timeout_s = Some(5);
        prefs.asr_rule_ids = Some(vec![RULE_4_ADOBE_CHILD.to_owned()]);
        prefs.asr_rule_actions = Some(vec![0]);
        prefs.exclusion_paths = Some(vec![r"C:\UnlistedLeak".to_owned()]);
    }
    backend
}

// ---------------------------------------------------------------------------------------------------------
// Test 1: Worst-jitter handover timing across all drift intervals (15, 30, 60 min) without WSC event
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3_df_45_df_47_df_50_worst_jitter_handover_within_one_drift_interval_all_intervals() {
    let rule4 = Id::parse(RULE_4_ADOBE_CHILD).expect("rule 4 GUID");
    let rule13 = Id::parse(RULE_13_PSEXEC_WMI).expect("rule 13 GUID");

    for (idx, &minutes) in [15u64, 30u64, 60u64].iter().enumerate() {
        let interval_ms = minutes * 60 * 1_000;
        let device_id = sample_id(0x10 + idx as u8);
        let mut asr_rules = BTreeMap::new();
        asr_rules.insert(rule4.clone(), ScalarOverride::unlocked(AsrRuleMode::Block));
        asr_rules.insert(rule13.clone(), ScalarOverride::unlocked(AsrRuleMode::Audit));

        let (settings, sha, ps) = compile_policy(
            device_id.clone(),
            DefenderPolicyDocument {
                drift_interval_minutes: Some(ScalarOverride::unlocked(minutes)),
                network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
                pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
                cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::HighPlus)),
                cloud_extended_timeout_s: Some(ScalarOverride::unlocked(42)),
                asr_rules,
                exclusion_paths: Some(SetOverride::unlocked(BTreeSet::from([r"C:\ApprovedApp".to_owned()]))),
                ..Default::default()
            },
        );

        // Verify pure handover deadline clamp across all extreme RNG values (`0`, `1`, `jitter`, `u64::MAX`).
        for raw_rng in [0u64, 1, interval_ms / 10, u64::MAX] {
            let d = compute_next_cycle_deadline_mono_ms(50_000, 53_500, interval_ms, false, &FixedU64Random(raw_rng));
            assert!(
                d <= 50_000 + interval_ms,
                "DF-47 worst jitter violated for {minutes}m (rng={raw_rng}): deadline {d} > {}",
                50_000 + interval_ms
            );
        }

        let (os, caps) = win11_os_and_caps();
        let profile = DeviceProfile::from_hello(&os, &caps);
        let mut inner = SimulatedDriver::new(100 + idx as u64).with_defender_backend(make_drifted_passive_backend());
        inner.os_info = os;
        inner.capabilities = caps;
        inner.clock = Arc::new(SimulatedClock::new(100_000, 1_760_000_000_000, true));
        let mut driver = WorstJitterDriver::new(inner);

        let mut agent = seed_enrolled_agent(&driver, &device_id, &ps, DEFAULT_STARTUP_GRACE_MS);

        // Cycle 1 at t = 100_000 ms: third-party AV is `on` (exits startup grace immediately), Defender is Passive.
        let cycle1_read_mono = driver.inner.clock.now_ms();
        agent.tick_policy_offline(&mut driver);
        assert_eq!(agent.enforced_count(), 1);
        assert_eq!(total_writes(&driver.inner), 0, "DF-46: zero writes while third-party AV is active");
        assert_eq!(agent.policy_engine().last_antivirus_ownership(), Some(AntivirusOwnership::OtherAntivirusActive));

        let rep1 = agent.store().policy_store().last_report().expect("rep1").clone();
        assert_pr173_roundtrip(&rep1);
        assert_eq!(rep1.defender.as_ref().expect("obs").running_mode, DefenderRunningMode::Passive);
        assert_eq!(rep1.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
        assert_eq!(rep1.settings["realtime_protection"].owner, Some(PolicyOwner::OtherAntivirus));

        // 1 millisecond AFTER Cycle 1 read Defender's status, third-party AV is removed and Defender becomes Active
        // (with NO WSC change notification delivered — worst-case timing).
        let transition_mono = cycle1_read_mono + 1;
        driver.inner.clock.advance_both_ms(1);
        {
            let backend = driver.inner.defender_backend.as_mut().expect("backend");
            backend.snapshot.registered_antivirus = vec![RegisteredAntivirus {
                name: "Microsoft Defender Antivirus".to_owned(),
                state: AntivirusRegistrationState::On,
                signatures_up_to_date: Some(true),
            }];
            let st = backend.status_mut().expect("status");
            st.am_running_mode = Some("Normal".to_owned());
            st.am_service_enabled = Some(true);
            st.realtime_protection_enabled = Some(true);
        }

        // Advance to 1 ms before the scheduled deadline -> still has NOT polled early.
        let deadline = agent.policy_engine().next_cycle_mono_ms().expect("scheduled deadline");
        assert_eq!(
            deadline,
            cycle1_read_mono + interval_ms,
            "WorstJitterDriver must exercise exact 0%-jitter upper bound = status_read + interval"
        );
        driver.inner.clock.advance_both_ms(deadline.saturating_sub(driver.inner.clock.now_ms()).saturating_sub(1));
        agent.tick_policy_offline(&mut driver);
        assert_eq!(agent.enforced_count(), 1, "must wait until scheduled monotonic deadline");

        // Advance 1 ms to exact deadline -> handover cycle runs strictly within 1 drift interval!
        driver.inner.clock.advance_both_ms(1);
        let applied_mono = driver.inner.clock.now_ms();
        let elapsed_since_active_ms = applied_mono - transition_mono;
        assert!(
            elapsed_since_active_ms <= interval_ms,
            "P2.3/DF-47: handover took {elapsed_since_active_ms} ms > 1 drift interval ({interval_ms} ms)"
        );
        agent.tick_policy_offline(&mut driver);
        assert_eq!(agent.enforced_count(), 2);
        assert!(total_writes(&driver.inner) > 0, "DF-47: handover must apply cached Defender policy");
        assert_eq!(agent.policy_engine().last_antivirus_ownership(), Some(AntivirusOwnership::DefenderActive));

        let rep2 = agent.store().policy_store().last_report().expect("rep2").clone();
        assert_pr173_roundtrip(&rep2);
        assert_eq!(rep2.sequence, 2);
        assert_eq!(rep2.defender.as_ref().expect("obs").running_mode, DefenderRunningMode::Active);
        assert_eq!(rep2.settings["realtime_protection"].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings["behavior_monitoring"].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings["network_protection"].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings["pua_protection"].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings["cloud_block_level"].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings[&format!("asr_rules.{RULE_4_ADOBE_CHILD}")].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings[&format!("asr_rules.{RULE_13_PSEXEC_WMI}")].state, ComplianceState::Repaired);
        assert_eq!(rep2.settings["exclusion_paths"].state, ComplianceState::Repaired);

        assert_eq!(
            evaluate_handover_device(Some(&rep2), sha, &profile, &settings),
            HandoverDeviceVerdict::ActiveAndCompliant
        );
    }
}

// ---------------------------------------------------------------------------------------------------------
// Test 2: Immediate WSC provider-change notification wakeup (idle wait + during DF-49 startup grace)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3_df_47_df_50_wsc_notification_triggers_immediate_handover_including_during_startup_grace() {
    let device_id = sample_id(0x20);
    let (_settings, _sha, ps) = compile_policy(
        device_id.clone(),
        DefenderPolicyDocument {
            drift_interval_minutes: Some(ScalarOverride::unlocked(60)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(39)),
            ..Default::default()
        },
    );

    // Case A: WSC event wakes an agent waiting inside DF-49's 5-minute startup grace immediately (not 10s later!).
    let mut backend = make_drifted_passive_backend();
    backend.snapshot.registered_antivirus.clear();
    if let Some(st) = backend.status_mut() {
        st.am_running_mode = Some("Not running".to_owned());
        st.am_service_enabled = Some(false);
    }
    let (os, caps) = win11_os_and_caps();
    let mut driver = SimulatedDriver::new(201).with_defender_backend(backend);
    driver.os_info = os;
    driver.capabilities = caps;
    driver.clock = Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true));

    let mut agent = seed_enrolled_agent(&driver, &device_id, &ps, DEFAULT_STARTUP_GRACE_MS);

    // First tick at t=10_000: enters startup grace, polls once, schedules next poll at t=20_000.
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.enforced_count(), 0, "still in DF-49 startup grace");

    // 2 seconds later (t=12_000, 8s BEFORE the next 10s poll!), Defender finishes starting and WSC fires!
    driver.clock.advance_both_ms(2_000);
    {
        let b = driver.defender_backend.as_mut().expect("backend");
        b.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        let st = b.status_mut().expect("status");
        st.am_running_mode = Some("Normal".to_owned());
        st.am_service_enabled = Some(true);
        st.realtime_protection_enabled = Some(true);
    }
    driver.trigger_wsc_change();
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        agent.enforced_count(),
        1,
        "DF-47: WSC change event must wake startup grace probe immediately and apply policy"
    );
    assert_eq!(
        driver
            .defender_backend
            .as_ref()
            .expect("backend")
            .snapshot
            .preferences
            .as_ref()
            .expect("prefs")
            .cloud_extended_timeout_s,
        Some(39)
    );

    // Case B: While waiting on a 60-minute drift interval with third-party AV active, AV is removed and WSC fires
    // 5 seconds later -> immediate handover cycle (zero wait for the remaining 59m55s!).
    {
        let b = driver.defender_backend.as_mut().expect("backend");
        b.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Datto Endpoint Security".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        let st = b.status_mut().expect("status");
        st.am_running_mode = Some("Passive Mode".to_owned());
        b.prefs_mut().expect("prefs").cloud_extended_timeout_s = Some(7);
    }
    driver.trigger_wsc_change();
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.enforced_count(), 2);
    assert_eq!(agent.policy_engine().last_antivirus_ownership(), Some(AntivirusOwnership::OtherAntivirusActive));

    driver.clock.advance_both_ms(5_000);
    {
        let b = driver.defender_backend.as_mut().expect("backend");
        b.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        b.status_mut().expect("status").am_running_mode = Some("Normal".to_owned());
    }
    driver.trigger_wsc_change();
    agent.tick_policy_offline(&mut driver);
    assert_eq!(agent.enforced_count(), 3, "DF-47: WSC event must trigger immediate handover");
    assert_eq!(agent.policy_engine().last_antivirus_ownership(), Some(AntivirusOwnership::DefenderActive));
    assert_eq!(
        driver
            .defender_backend
            .as_ref()
            .expect("backend")
            .snapshot
            .preferences
            .as_ref()
            .expect("prefs")
            .cloud_extended_timeout_s,
        Some(39)
    );
}

// ---------------------------------------------------------------------------------------------------------
// Test 3: Disconnected AV removal + OS reboot clears ALL suppressions (DF-41/DF-53/DF-59), preserves DF-63,
//         rechecks every setting, and retains spooled evidence across restarts until upload
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3_df_47_df_55_disconnected_av_removal_and_reboot_rechecks_every_setting_and_spools_until_upload() {
    let device_id = sample_id(0x30);
    let rule4 = Id::parse(RULE_4_ADOBE_CHILD).expect("rule 4 GUID");
    let mut asr_rules = BTreeMap::new();
    asr_rules.insert(rule4, ScalarOverride::unlocked(AsrRuleMode::Block));

    let (settings, sha, ps) = compile_policy(
        device_id.clone(),
        DefenderPolicyDocument {
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(44)),
            asr_rules,
            exclusion_paths: Some(SetOverride::unlocked(BTreeSet::from([r"C:\OwnRmmApproved".to_owned()]))),
            remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        },
    );

    let (os, caps) = win11_os_and_caps();
    let profile = DeviceProfile::from_hello(&os, &caps);

    // Phase 0: Establish ALL suppression types in persisted DF-55 state before third-party AV takes over:
    // - `network_protection`: DF-41 MDM post-write suppression
    // - `cloud_extended_timeout_s`: DF-53 flapping suppression (3 repairs in 7 days, < 24h ago)
    // - `exclusion_paths` (`C:\StubbornUnlisted`): DF-59 suppressed removal
    // - `exclusion_paths` (`C:\OwnRmmApproved`): DF-63 agent-added exclusion (MUST survive handover!)
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.security_center_available = Some(true);
    backend.snapshot.registered_antivirus = vec![RegisteredAntivirus {
        name: "Microsoft Defender Antivirus".to_owned(),
        state: AntivirusRegistrationState::On,
        signatures_up_to_date: Some(true),
    }];
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
        st.am_running_mode = Some("Normal".to_owned());
    }
    backend.silent_ignore_settings.insert("network_protection".to_owned());
    backend.snapshot.registry.mdm_policy_manager_settings.insert("network_protection".to_owned());
    backend.silent_ignore_settings.insert("exclusion_processes".to_owned());
    if let Some(prefs) = backend.prefs_mut() {
        prefs.enable_network_protection = Some(0);
        prefs.pua_protection = Some(0);
        prefs.cloud_extended_timeout_s = Some(10);
        prefs.exclusion_processes = Some(vec![r"C:\StubbornUnlisted\proc.exe".to_owned()]);
    }

    let mut inner = SimulatedDriver::new(301).with_defender_backend(backend);
    inner.os_info = os;
    inner.capabilities = caps;
    inner.clock = Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true));
    let mut driver = WorstJitterDriver::new(inner);

    let mut agent = seed_enrolled_agent(&driver, &device_id, &ps, DEFAULT_STARTUP_GRACE_MS);

    for cycle in 0..3 {
        if cycle > 0 {
            driver.inner.defender_backend.as_mut().expect("b").prefs_mut().expect("p").cloud_extended_timeout_s =
                Some(10);
            driver.inner.clock.advance_both_ms(20 * 60 * 1_000);
        }
        agent.tick_policy_offline(&mut driver);
    }
    driver.inner.defender_backend.as_mut().expect("b").prefs_mut().expect("p").cloud_extended_timeout_s = Some(10);
    driver.inner.clock.advance_both_ms(20 * 60 * 1_000);
    let writes_before_flap = total_writes(&driver.inner);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(total_writes(&driver.inner), writes_before_flap, "all three suppressed items must issue zero writes");
    {
        let ds = agent.store().policy_store().defender_state();
        assert!(ds.suppressed.contains_key("network_protection"), "DF-41 suppression recorded");
        assert!(ds.suppressed_removals.contains_key("exclusion_processes"), "DF-59 suppression recorded");
        assert_eq!(
            ds.recent_repair_count(
                "cloud_extended_timeout_s",
                i64::try_from(driver.inner.clock.unix_ms()).unwrap_or(0)
            ),
            3,
            "DF-53 flapping history recorded"
        );
        assert!(
            !ds.agent_added_exclusions.paths.is_empty(),
            "DF-63 agent-added exclusion must be recorded before AV install"
        );
    }

    // Phase 1: Third-party AV is installed; Defender enters Passive Mode while disconnected.
    driver.inner.clock.advance_both_ms(20 * 60 * 1_000);
    {
        let b = driver.inner.defender_backend.as_mut().expect("backend");
        b.snapshot.registered_antivirus = vec![
            RegisteredAntivirus {
                name: "Datto Endpoint Security".to_owned(),
                state: AntivirusRegistrationState::On,
                signatures_up_to_date: Some(true),
            },
            RegisteredAntivirus {
                name: "Microsoft Defender Antivirus".to_owned(),
                state: AntivirusRegistrationState::Off,
                signatures_up_to_date: Some(true),
            },
        ];
        b.status_mut().expect("status").am_running_mode = Some("Passive Mode".to_owned());
        b.prefs_mut().expect("prefs").asr_rule_ids = Some(vec![RULE_4_ADOBE_CHILD.to_owned()]);
        b.prefs_mut().expect("prefs").asr_rule_actions = Some(vec![0]);
    }
    let writes_before_passive = total_writes(&driver.inner);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(total_writes(&driver.inner), writes_before_passive, "DF-46: zero writes while third-party AV is active");
    assert_eq!(agent.store().policy_store().defender_state().last_running_mode, Some(DefenderRunningMode::Passive));
    let seq_while_third_party = agent.store().policy_store().last_report().expect("passive report").sequence;

    // Phase 2: Disconnected from server -> third-party AV is uninstalled AND the machine REBOOTS!
    drop(agent);
    driver.inner.boot_time_ms += 600_000;
    let post_boot_wall = driver.inner.clock.unix_ms() + 120_000;
    driver.inner.clock = Arc::new(SimulatedClock::new(5_000, post_boot_wall, true));
    {
        let b = driver.inner.defender_backend.as_mut().expect("backend");
        b.silent_ignore_settings.clear();
        b.snapshot.registry.mdm_policy_manager_settings.clear();
        b.snapshot.registered_antivirus.clear();
        let st = b.status_mut().expect("status");
        st.am_running_mode = Some("Not running".to_owned());
        st.am_service_enabled = Some(false);
    }

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = DEFAULT_STARTUP_GRACE_MS;
    let mut post_reboot_agent = AgentLoop::open(cfg.clone(), &driver).expect("reopen after reboot");
    assert_eq!(post_reboot_agent.store().policy_sha256(), Some(sha), "cached policy survives reboot");
    assert_eq!(
        post_reboot_agent.store().policy_store().defender_state().last_running_mode,
        Some(DefenderRunningMode::Passive),
        "DF-55: pre-reboot Passive mode persists across reboot so handover is detected"
    );

    // At t = 5s post-boot: Defender still starting -> startup grace holds off (0 writes, 0 false DF-49 alert).
    post_reboot_agent.tick_policy_offline(&mut driver);
    assert_eq!(post_reboot_agent.enforced_count(), 0);
    assert!(!post_reboot_agent.policy_engine().df49_no_antivirus_alert());

    // At t = 35s post-boot (still within 5-min startup grace): Defender finishes starting -> Active!
    driver.inner.clock.advance_both_ms(30_000);
    {
        let b = driver.inner.defender_backend.as_mut().expect("backend");
        b.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        let st = b.status_mut().expect("status");
        st.am_running_mode = Some("Normal".to_owned());
        st.am_service_enabled = Some(true);
        st.realtime_protection_enabled = Some(true);
    }
    post_reboot_agent.tick_policy_offline(&mut driver);
    assert_eq!(post_reboot_agent.enforced_count(), 1, "post-reboot handover cycle runs as soon as Defender is Active");

    let handover_report = post_reboot_agent.store().policy_store().last_report().expect("handover report").clone();
    assert_pr173_roundtrip(&handover_report);
    assert_eq!(handover_report.sequence, seq_while_third_party + 1);
    assert_eq!(handover_report.defender.as_ref().expect("obs").running_mode, DefenderRunningMode::Active);

    // EVERY previously suppressed setting MUST have been rechecked and repaired on handover:
    assert_eq!(
        handover_report.settings["network_protection"].state,
        ComplianceState::Repaired,
        "DF-47: prior DF-41 MDM suppression cleared and repaired on handover"
    );
    assert_eq!(
        handover_report.settings["cloud_extended_timeout_s"].state,
        ComplianceState::Repaired,
        "DF-47: prior DF-53 flapping suppression cleared and repaired on handover"
    );
    assert_eq!(
        handover_report.settings[&format!("asr_rules.{RULE_4_ADOBE_CHILD}")].state,
        ComplianceState::Repaired,
        "DF-47: ASR rule drifted while passive repaired on handover"
    );
    assert_eq!(
        handover_report.settings["exclusion_processes"].state,
        ComplianceState::Repaired,
        "DF-47: prior DF-59 suppressed unlisted exclusion removal rechecked and removed on handover"
    );
    let final_prefs = driver.inner.defender_backend.as_ref().expect("b").snapshot.preferences.as_ref().expect("p");
    let final_paths = final_prefs.exclusion_paths.as_ref().expect("paths");
    assert!(final_paths.iter().any(|p| p.eq_ignore_ascii_case(r"C:\OwnRmmApproved")));
    assert!(
        final_prefs
            .exclusion_processes
            .as_ref()
            .is_none_or(|procs| !procs.iter().any(|p| p.eq_ignore_ascii_case(r"C:\StubbornUnlisted\proc.exe"))),
        "DF-47/DF-59: previously suppressed unlisted process exclusion must be removed on handover"
    );
    assert!(
        !post_reboot_agent.store().policy_store().defender_state().agent_added_exclusions.paths.is_empty(),
        "DF-63: agent-added exclusion record must survive handover"
    );
    assert_eq!(
        evaluate_handover_device(Some(&handover_report), sha, &profile, &settings),
        HandoverDeviceVerdict::ActiveAndCompliant
    );

    // Phase 3: Still disconnected across ANOTHER agent restart -> spooled handover evidence MUST survive intact
    // in ascending sequence order until uploaded!
    let spooled_before_restart: Vec<(u64, Id)> = post_reboot_agent
        .store()
        .policy_store()
        .queued_reports()
        .iter()
        .map(|r| (r.sequence, r.report_id.clone()))
        .collect();
    assert!(spooled_before_restart.len() >= 2, "pre-removal and handover evidence must both be spooled");
    assert!(
        spooled_before_restart.windows(2).all(|w| w[0].0 < w[1].0),
        "spooled evidence must stay in strict ascending sequence order"
    );

    drop(post_reboot_agent);
    let reopened = AgentLoop::open(cfg, &driver).expect("reopen while still offline");
    let spooled_after_restart: Vec<(u64, Id)> =
        reopened.store().policy_store().queued_reports().iter().map(|r| (r.sequence, r.report_id.clone())).collect();
    assert_eq!(
        spooled_after_restart, spooled_before_restart,
        "DF-55: all spooled handover evidence must survive restarts until uploaded"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Test 4: Protection fails to become active -> zero writes, DF-49 alert, Server matrix, and rollout stops
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3_df_46_df_49_df_60_protection_fails_to_become_active_stops_rollout_and_preserves_evidence() {
    let dev_ok = sample_id(0x41);
    let dev_gpo_off = sample_id(0x42);
    let dev_stale_passive = sample_id(0x43);
    let dev_server = sample_id(0x44);
    let dev_missing = sample_id(0x45);

    let (client_settings, client_sha, client_ps) = compile_policy(
        dev_gpo_off.clone(),
        DefenderPolicyDocument {
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(45)),
            ..Default::default()
        },
    );
    let (win_os, win_caps) = win11_os_and_caps();
    let win_profile = DeviceProfile::from_hello(&win_os, &win_caps);

    // 4A. Client where third-party AV is removed + rebooted, but `DisableAntiSpyware = 1` keeps Defender OFF:
    let mut backend_off = make_drifted_passive_backend();
    backend_off.snapshot.registered_antivirus.clear();
    backend_off.snapshot.registry.disable_antispyware_gpo = Some(Some(1));
    if let Some(st) = backend_off.status_mut() {
        st.am_running_mode = Some("Not running".to_owned());
        st.am_service_enabled = Some(false);
        st.realtime_protection_enabled = Some(false);
    }
    let mut inner_off = SimulatedDriver::new(401).with_defender_backend(backend_off);
    inner_off.os_info = win_os.clone();
    inner_off.capabilities = win_caps.clone();
    inner_off.clock = Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true));
    let mut driver_off = WorstJitterDriver::new(inner_off);

    let mut agent_off = seed_enrolled_agent(&driver_off, &dev_gpo_off, &client_ps, DEFAULT_STARTUP_GRACE_MS);

    agent_off.tick_policy_offline(&mut driver_off);
    assert_eq!(agent_off.enforced_count(), 1);
    assert_eq!(total_writes(&driver_off.inner), 0, "DF-46: zero writes when Defender fails to activate");
    assert_eq!(
        agent_off.policy_engine().last_antivirus_ownership(),
        Some(AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv))
    );
    assert_eq!(agent_off.policy_engine().df49_consecutive_unprotected_cycles(), 1);
    assert!(!agent_off.policy_engine().df49_no_antivirus_alert());

    // Advance one drift interval (worst jitter = exact 15 min) -> Cycle 2 still off -> DF-49 fires!
    let next_due = agent_off.policy_engine().next_cycle_mono_ms().expect("next due");
    assert_eq!(next_due, 10_000 + 15 * 60 * 1_000);
    driver_off.inner.clock.advance_both_ms(next_due - driver_off.inner.clock.now_ms());
    agent_off.tick_policy_offline(&mut driver_off);
    assert_eq!(total_writes(&driver_off.inner), 0);
    assert_eq!(agent_off.policy_engine().df49_consecutive_unprotected_cycles(), 2);
    assert!(agent_off.policy_engine().df49_no_antivirus_alert(), "DF-49: two consecutive off cycles must fire");

    let rep_off = agent_off.store().policy_store().last_report().expect("rep_off").clone();
    assert_pr173_roundtrip(&rep_off);
    assert_eq!(rep_off.defender.as_ref().expect("obs").running_mode, DefenderRunningMode::Off);
    assert_eq!(rep_off.defender.as_ref().expect("obs").disable_antispyware_gpo, Some(true));
    assert_eq!(rep_off.settings["realtime_protection"].state, ComplianceState::DefenderOff);
    assert_eq!(agent_off.store().policy_store().queued_len(), 2, "both failure reports stay spooled");

    let verdict_off = evaluate_handover_device(Some(&rep_off), client_sha, &win_profile, &client_settings);
    assert!(
        matches!(
            &verdict_off,
            HandoverDeviceVerdict::Halted(reasons)
                if reasons.iter().any(|r| matches!(
                    r,
                    HandoverBlockReason::DefenderNotActive {
                        running_mode: DefenderRunningMode::Off,
                        disable_antispyware_gpo: Some(true),
                        df49_unprotected: true,
                    }
                ))
        ),
        "protection failing to become active must halt device handover, got {verdict_off:?}"
    );

    // 4B. Client with stale `expired` third-party AV leftover + Defender stuck in `Passive Mode`:
    let (stale_settings, stale_sha, stale_ps) = compile_policy(
        dev_stale_passive.clone(),
        DefenderPolicyDocument { drift_interval_minutes: Some(ScalarOverride::unlocked(15)), ..Default::default() },
    );
    let mut backend_stale = make_drifted_passive_backend();
    backend_stale.snapshot.registered_antivirus = vec![
        RegisteredAntivirus {
            name: "Removed Vendor AV".to_owned(),
            state: AntivirusRegistrationState::Expired,
            signatures_up_to_date: Some(false),
        },
        RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::Off,
            signatures_up_to_date: Some(true),
        },
    ];
    let mut inner_stale = SimulatedDriver::new(402).with_defender_backend(backend_stale);
    inner_stale.os_info = win_os.clone();
    inner_stale.capabilities = win_caps.clone();
    inner_stale.clock = Arc::new(SimulatedClock::new(10_000, 1_760_000_000_000, true));
    let mut driver_stale = WorstJitterDriver::new(inner_stale);

    let mut agent_stale = seed_enrolled_agent(&driver_stale, &dev_stale_passive, &stale_ps, DEFAULT_STARTUP_GRACE_MS);
    agent_stale.tick_policy_offline(&mut driver_stale);
    assert_eq!(agent_stale.enforced_count(), 0);
    driver_stale.inner.clock.advance_both_ms(DEFAULT_STARTUP_GRACE_MS);
    agent_stale.tick_policy_offline(&mut driver_stale);
    assert_eq!(total_writes(&driver_stale.inner), 0);
    assert_eq!(agent_stale.policy_engine().df49_consecutive_unprotected_cycles(), 1);
    let next_due_stale = agent_stale.policy_engine().next_cycle_mono_ms().expect("next due");
    driver_stale.inner.clock.advance_both_ms(next_due_stale - driver_stale.inner.clock.now_ms());
    agent_stale.tick_policy_offline(&mut driver_stale);
    assert!(agent_stale.policy_engine().df49_no_antivirus_alert());
    let rep_stale = agent_stale.store().policy_store().last_report().expect("rep_stale").clone();
    assert_eq!(rep_stale.settings["realtime_protection"].state, ComplianceState::DefenderOff);
    assert!(
        !evaluate_handover_device(Some(&rep_stale), stale_sha, &win_profile, &stale_settings).is_active_and_compliant()
    );

    // 4C. Windows Server handover (`DF-60`): `undeclared` and `third_party` halt rollout with 0 writes;
    //     transitioning `third_party` -> `defender` clears prior stale suppressions and activates cleanly!
    let (srv_os, srv_caps) = server_2019_os_and_caps();
    let srv_profile = DeviceProfile::from_hello(&srv_os, &srv_caps);
    let (srv_undec, srv_undec_sha, _) = compile_policy(
        dev_server.clone(),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Undeclared)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(40)),
            ..Default::default()
        },
    );
    let (srv_tp, srv_tp_sha, _) = compile_policy(
        dev_server.clone(),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(40)),
            ..Default::default()
        },
    );
    let (srv_def, srv_def_sha, _) = compile_policy(
        dev_server.clone(),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(40)),
            ..Default::default()
        },
    );

    let mut srv_backend = SimulatedDefenderBackend::default_win11();
    srv_backend.snapshot.security_center_available = Some(false);
    srv_backend.snapshot.registered_antivirus.clear();
    if let Some(st) = srv_backend.status_mut() {
        st.is_tamper_protected = Some(false);
        st.am_running_mode = Some("Normal".to_owned());
    }
    if let Some(prefs) = srv_backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(8);
    }
    let mut srv_state = DefenderEnforcementState::default();
    let now_utc = 1_760_000_000_000i64;
    for i in 0..3 {
        srv_state.record_repair("cloud_extended_timeout_s", now_utc - (3 - i) * 60_000);
    }

    let ctx = |seq: u64| {
        DefenderObservationContext::read_only(
            sample_id(0x80 + seq as u8),
            seq,
            now_utc + (seq as i64) * 60_000,
            InventoryTimeSource::ServerEstimate,
            20_000_000,
        )
    };
    let sv = ownrmm_proto::policy::DEFENDER_SCHEMA_V1_0;

    let out_undec =
        enforce_defender_all(&mut srv_backend, &srv_undec, srv_undec_sha, sv, &srv_profile, &ctx(1), &mut srv_state)
            .expect("server undeclared");
    assert_eq!(out_undec.writes_attempted, 0);
    assert!(
        !evaluate_handover_device(Some(&out_undec.evaluation.report), srv_undec_sha, &srv_profile, &srv_undec)
            .is_active_and_compliant()
    );

    let out_tp = enforce_defender_all(&mut srv_backend, &srv_tp, srv_tp_sha, sv, &srv_profile, &ctx(2), &mut srv_state)
        .expect("server third_party");
    assert_eq!(out_tp.writes_attempted, 0);
    assert!(
        !evaluate_handover_device(Some(&out_tp.evaluation.report), srv_tp_sha, &srv_profile, &srv_tp)
            .is_active_and_compliant()
    );

    let out_def =
        enforce_defender_all(&mut srv_backend, &srv_def, srv_def_sha, sv, &srv_profile, &ctx(3), &mut srv_state)
            .expect("server defender");
    assert!(out_def.writes_attempted > 0);
    assert_eq!(out_def.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
    assert_eq!(
        evaluate_handover_device(Some(&out_def.evaluation.report), srv_def_sha, &srv_profile, &srv_def),
        HandoverDeviceVerdict::ActiveAndCompliant,
        "DF-19 built-in server_opt_in on network_protection must not falsely block a healthy server handover"
    );

    // 4D. Multi-device cohort gate: one healthy device + one failed/missing device -> rollout STOPS!
    let mut healthy_backend = SimulatedDefenderBackend::default_win11();
    healthy_backend.snapshot.security_center_available = Some(true);
    healthy_backend.snapshot.registered_antivirus = vec![RegisteredAntivirus {
        name: "Microsoft Defender Antivirus".to_owned(),
        state: AntivirusRegistrationState::On,
        signatures_up_to_date: Some(true),
    }];
    if let Some(st) = healthy_backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    let mut healthy_state = DefenderEnforcementState::default();
    let out_ok = enforce_defender_all(
        &mut healthy_backend,
        &client_settings,
        client_sha,
        sv,
        &win_profile,
        &ctx(4),
        &mut healthy_state,
    )
    .expect("healthy device");
    let rep_ok = out_ok.evaluation.report;

    let gate_stop = evaluate_handover_cohort(
        &[
            (dev_ok.clone(), Some(&rep_ok), &win_profile, &client_settings),
            (dev_gpo_off.clone(), Some(&rep_off), &win_profile, &client_settings),
            (dev_missing.clone(), None, &win_profile, &client_settings),
        ],
        client_sha,
    );
    match gate_stop {
        HandoverCohortGate::Stop { halted_devices } => {
            assert!(!halted_devices.contains_key(&dev_ok));
            assert!(halted_devices.contains_key(&dev_gpo_off));
            assert_eq!(halted_devices.get(&dev_missing), Some(&vec![HandoverBlockReason::MissingReport]));
        }
        HandoverCohortGate::Proceed => panic!("rollout MUST STOP when any device fails to activate Defender"),
    }

    let gate_proceed = evaluate_handover_cohort(&[(dev_ok, Some(&rep_ok), &win_profile, &client_settings)], client_sha);
    assert_eq!(gate_proceed, HandoverCohortGate::Proceed);
}
