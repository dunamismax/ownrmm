//! Cross-platform unit tests for `P2.2c` Family 1 Microsoft Defender enforcement engine (`DF-18`,
//! `DF-19`, `DF-38` to `DF-41`, `DF-46`, `DF-47`, `DF-51` to `DF-56`, `DF-60`, `DF-61`, `PR-173`).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use ownrmm_policy::{
    ComplianceState, DefenderCompileInput, DefenderLayer, DefenderRunningMode, DeviceProfile, PolicyOwner,
    SIGNATURE_ALERT_GRACE_MS, compile_defender,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY,
    DEFENDER_SCHEMA_V1_0, DefenderPolicyDocument, ProtectionMode, ProvenanceSource, SampleSubmission, ScalarOverride,
    ServerPrimaryAntivirus, Toggle,
};
use ownrmm_proto::policy_report::{AntivirusRegistrationState, PolicyReport, RegisteredAntivirus, dependency_code};

use crate::defender::{
    DefenderEnforcementState, DefenderObservationContext, DefenderScalarWrite, DefenderWriteError, FLAPPING_WINDOW_MS,
    UNKNOWN_RETRY_INTERVAL_MS, compile_local_defender_policy, enforce_defender_family1, parse_cim_datetime_utc_ms,
};
use crate::sim::{SimulatedDefenderBackend, SimulatedWriteAction, default_simulated_defender_snapshot};

fn sample_id(suffix: u8) -> Id {
    Id::parse(&format!("22222222-3333-4444-8555-6666666666{suffix:02x}")).expect("valid UUID")
}

fn win11_profile() -> DeviceProfile {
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
    DeviceProfile::from_hello(&os, &caps)
}

fn server_2019_profile() -> DeviceProfile {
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
    DeviceProfile::from_hello(&os, &caps)
}

struct CompiledTestPolicy {
    settings: CompiledDefenderSettings,
    sha256: Sha256Hex,
}

fn compile_policy(doc: Option<DefenderPolicyDocument>) -> CompiledTestPolicy {
    let mut layers = Vec::new();
    if let Some(document) = doc {
        layers.push(DefenderLayer { source: ProvenanceSource::tenant(&sample_id(0x01), sample_id(0x02), 1), document });
    }
    let compiled = compile_defender(&DefenderCompileInput {
        device_id: sample_id(0x03),
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers,
    })
    .expect("compile Defender policy");
    let CompiledFamily::Defender { settings, .. } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender family")
    else {
        panic!("the defender family")
    };
    CompiledTestPolicy { settings: (**settings).clone(), sha256: compiled.sha256 }
}

fn make_ctx(seq: u64, now_utc_ms: i64) -> DefenderObservationContext {
    DefenderObservationContext::read_only(
        sample_id(u8::try_from(seq & 0xff).unwrap_or(1)),
        seq,
        now_utc_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    )
}

fn assert_wire_valid(report: &PolicyReport) {
    report.validate().expect("PR-173 report validates");
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("frame encodes");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("frame decodes");
    assert_eq!(decoded, framed);
}

fn base_time_ms() -> i64 {
    parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("base time")
}

#[test]
fn p2_2c_df_38_df_54_all_family1_settings_modes_and_idempotent_zero_writes() {
    // Prove every Family 1 setting and every supported mode repairs via write + read-back, then re-running
    // an identical cycle performs zero writes (`DF-54`).
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // Pass 1: drive every Family 1 setting to its weakest / alternate mode.
    let doc_weak = DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        behavior_monitoring: Some(ScalarOverride::unlocked(Toggle::Off)),
        ioav_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        script_scanning: Some(ScalarOverride::unlocked(Toggle::Off)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        cloud_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        block_at_first_sight: Some(ScalarOverride::unlocked(Toggle::Off)),
        sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::Never)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::Default)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(0)),
        ..DefenderPolicyDocument::default()
    };
    let pol_weak = compile_policy(Some(doc_weak));
    let out1 = enforce_defender_family1(
        &mut backend,
        &pol_weak.settings,
        pol_weak.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("pass 1");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 11);
    assert_eq!(out1.settings_repaired.len(), 11);
    assert!(out1.settings_failed_readback.is_empty());
    assert!(out1.write_errors.is_empty());
    // Every repaired setting reports its pre-repair actual value (`DF-53`).
    assert_eq!(out1.evaluation.report.settings["realtime_protection"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings["realtime_protection"].actual, Some(Value::Str("on".to_owned())));
    assert_eq!(out1.evaluation.report.settings["cloud_extended_timeout_s"].actual, Some(Value::Int(50)));

    // Pass 2 (same policy immediately): ZERO writes (`DF-54`) and all 11 settings `compliant`.
    let writes_before = backend.recorded_writes.len();
    let out2 = enforce_defender_family1(
        &mut backend,
        &pol_weak.settings,
        pol_weak.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("pass 2");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 0, "DF-54: compliant machine must see zero writes");
    assert_eq!(backend.recorded_writes.len(), writes_before);
    assert_eq!(out2.evaluation.report.settings["realtime_protection"].state, ComplianceState::Compliant);
    assert_eq!(out2.evaluation.report.settings["cloud_block_level"].state, ComplianceState::Compliant);

    // Pass 3: test intermediate modes (`Audit`, `Prompt`, `HighPlus`, `25`).
    let doc_mid = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
        sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::Prompt)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::HighPlus)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(25)),
        ..DefenderPolicyDocument::default()
    };
    let pol_mid = compile_policy(Some(doc_mid));
    let out3 = enforce_defender_family1(
        &mut backend,
        &pol_mid.settings,
        pol_mid.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("pass 3");
    assert_wire_valid(&out3.evaluation.report);
    assert_eq!(out3.writes_attempted, 11);
    assert_eq!(out3.settings_repaired.len(), 11);
    let prefs3 = backend.snapshot.preferences.as_ref().expect("prefs");
    assert_eq!(prefs3.enable_network_protection, Some(2));
    assert_eq!(prefs3.pua_protection, Some(2));
    assert_eq!(prefs3.submit_samples_consent, Some(0));
    assert_eq!(prefs3.cloud_block_level, Some(4));
    assert_eq!(prefs3.cloud_extended_timeout_s, Some(25));

    // Pass 4: test strongest modes (`Block`, `All`, `ZeroTolerance`, `50`).
    let doc_strong = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::All)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::ZeroTolerance)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
        ..DefenderPolicyDocument::default()
    };
    let pol_strong = compile_policy(Some(doc_strong));
    let out4 = enforce_defender_family1(
        &mut backend,
        &pol_strong.settings,
        pol_strong.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, now + 180_000),
        &mut state,
    )
    .expect("pass 4");
    assert_wire_valid(&out4.evaluation.report);
    assert_eq!(out4.writes_attempted, 5);
    let prefs4 = backend.snapshot.preferences.as_ref().expect("prefs");
    assert_eq!(prefs4.enable_network_protection, Some(1));
    assert_eq!(prefs4.pua_protection, Some(1));
    assert_eq!(prefs4.submit_samples_consent, Some(3));
    assert_eq!(prefs4.cloud_block_level, Some(6));
    assert_eq!(prefs4.cloud_extended_timeout_s, Some(50));
}

#[test]
fn p2_2c_df_18_unmet_dependencies_reported_alongside_enforced_settings() {
    // Apply network_protection=block, cloud_block_level=high, cloud_extended_timeout_s=50 while
    // cloud_protection=off, block_at_first_sight=off, sample_submission=never, behavior_monitoring=off:
    // agent applies what policy asked for AND reports every unmet dependency (`DF-18`).
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    let doc = DefenderPolicyDocument {
        behavior_monitoring: Some(ScalarOverride::unlocked(Toggle::Off)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        cloud_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        block_at_first_sight: Some(ScalarOverride::unlocked(Toggle::Off)),
        sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::Never)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::High)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
        ..DefenderPolicyDocument::default()
    };
    let pol = compile_policy(Some(doc));
    let mut state = DefenderEnforcementState::default();
    let out = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &make_ctx(1, base_time_ms()),
        &mut state,
    )
    .expect("enforce with unmet deps");
    assert_wire_valid(&out.evaluation.report);

    let np = &out.evaluation.report.settings["network_protection"];
    assert_eq!(np.state, ComplianceState::Repaired);
    assert!(np.unmet_dependencies.contains(&dependency_code::BEHAVIOR_MONITORING_OFF.to_owned()));
    assert!(np.unmet_dependencies.contains(&dependency_code::CLOUD_PROTECTION_OFF.to_owned()));

    let cbl = &out.evaluation.report.settings["cloud_block_level"];
    assert_eq!(cbl.state, ComplianceState::Compliant);
    assert_eq!(cbl.unmet_dependencies, vec![dependency_code::CLOUD_PROTECTION_OFF.to_owned()]);

    let cto = &out.evaluation.report.settings["cloud_extended_timeout_s"];
    assert_eq!(cto.state, ComplianceState::Compliant);
    assert!(cto.unmet_dependencies.contains(&dependency_code::CLOUD_PROTECTION_OFF.to_owned()));
    assert!(cto.unmet_dependencies.contains(&dependency_code::BLOCK_AT_FIRST_SIGHT_OFF.to_owned()));
    assert!(cto.unmet_dependencies.contains(&dependency_code::SAMPLE_SUBMISSION_NEVER.to_owned()));
}

#[test]
fn p2_2c_df_61_stricter_local_state_under_builtin_floor_sees_zero_writes() {
    // Local machine is strictly stronger than built-in defaults (`block` > `audit`, `zero_tolerance` > `high`,
    // `all` > `safe`): built-in policy MUST make zero writes and report `compliant` with the stronger values.
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = backend.prefs_mut() {
        prefs.enable_network_protection = Some(1); // Block > builtin Audit
        prefs.pua_protection = Some(1); // Block > builtin Audit
        prefs.cloud_block_level = Some(6); // ZeroTolerance > builtin High
        prefs.submit_samples_consent = Some(3); // All > builtin Safe
    }
    let builtin_pol = compile_policy(None);
    let mut state = DefenderEnforcementState::default();
    let out = enforce_defender_family1(
        &mut backend,
        &builtin_pol.settings,
        builtin_pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &make_ctx(1, base_time_ms()),
        &mut state,
    )
    .expect("enforce builtin floor");
    assert_wire_valid(&out.evaluation.report);
    assert_eq!(out.writes_attempted, 0, "DF-61: stricter local state under builtin floor must see zero writes");
    assert_eq!(out.evaluation.report.settings["network_protection"].state, ComplianceState::Compliant);
    assert_eq!(out.evaluation.report.settings["network_protection"].actual, Some(Value::Str("block".to_owned())));
    assert_eq!(out.evaluation.report.settings["pua_protection"].actual, Some(Value::Str("block".to_owned())));
    assert_eq!(
        out.evaluation.report.settings["cloud_block_level"].actual,
        Some(Value::Str("zero_tolerance".to_owned()))
    );

    // Explicit tenant override setting `pua_protection = audit` MUST lower `block` -> `audit` (`DF-61`).
    let tenant_pol = compile_policy(Some(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
        ..DefenderPolicyDocument::default()
    }));
    let out2 = enforce_defender_family1(
        &mut backend,
        &tenant_pol.settings,
        tenant_pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &make_ctx(2, base_time_ms() + 60_000),
        &mut state,
    )
    .expect("tenant override exact");
    assert_eq!(out2.writes_attempted, 1);
    assert_eq!(backend.recorded_writes, vec![DefenderScalarWrite::PuaProtection(ProtectionMode::Audit)]);
    assert_eq!(out2.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out2.evaluation.report.settings["pua_protection"].actual, Some(Value::Str("block".to_owned())));
}

#[test]
fn p2_2c_df_19_df_60_windows_server_undeclared_zero_writes_and_defender_opt_in() {
    let mut snap = default_simulated_defender_snapshot();
    snap.security_center_available = Some(false);
    snap.registered_antivirus.clear();
    if let Ok(ref mut st) = snap.status {
        st.is_tamper_protected = Some(false);
    }
    if let Ok(ref mut prefs) = snap.preferences {
        prefs.enable_network_protection = Some(0);
        prefs.allow_network_protection_on_win_server = Some(false);
        prefs.pua_protection = Some(0);
        prefs.cloud_block_level = Some(0);
    }
    let mut backend = SimulatedDefenderBackend::new(snap);
    let profile = server_2019_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // 1. Built-in `server_primary_antivirus = undeclared` -> ZERO writes (`DF-60`).
    let undeclared = compile_policy(None);
    let out_undecl = enforce_defender_family1(
        &mut backend,
        &undeclared.settings,
        undeclared.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("server undeclared");
    assert_wire_valid(&out_undecl.evaluation.report);
    assert_eq!(out_undecl.writes_attempted, 0, "DF-60: zero writes on Server when undeclared");
    assert!(backend.recorded_writes.is_empty());
    assert_eq!(out_undecl.evaluation.report.settings["pua_protection"].state, ComplianceState::NotEnforced);
    assert_eq!(
        out_undecl.evaluation.report.settings["pua_protection"].reason.as_deref(),
        Some("server_antivirus_undeclared")
    );

    // 2. Declared `third_party` -> ZERO writes (`DF-60`, `DF-46`).
    let third_party = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
        ..DefenderPolicyDocument::default()
    }));
    let out_3p = enforce_defender_family1(
        &mut backend,
        &third_party.settings,
        third_party.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("server third_party");
    assert_eq!(out_3p.writes_attempted, 0);
    assert_eq!(out_3p.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out_3p.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::OtherAntivirus));

    // 3. Declared `defender`, built-in `network_protection` -> repairs `pua_protection` and `cloud_block_level`,
    //    leaves `network_protection` `not_enforced(server_opt_in)` with zero network writes (`DF-19`).
    let server_def = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        ..DefenderPolicyDocument::default()
    }));
    let out_def = enforce_defender_family1(
        &mut backend,
        &server_def.settings,
        server_def.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("server defender builtin");
    assert_wire_valid(&out_def.evaluation.report);
    assert_eq!(out_def.writes_attempted, 2);
    assert_eq!(out_def.evaluation.report.settings["network_protection"].state, ComplianceState::NotEnforced);
    assert_eq!(out_def.evaluation.report.settings["network_protection"].reason.as_deref(), Some("server_opt_in"));
    assert_eq!(
        backend.snapshot.preferences.as_ref().expect("prefs").allow_network_protection_on_win_server,
        Some(false)
    );

    // 4. Tenant explicitly sets `network_protection = audit` -> writes BOTH `EnableNetworkProtection = 2` AND
    //    `AllowNetworkProtectionOnWinServer = true` and verifies both on read-back (`DF-19`, `DF-38`).
    let server_np = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
        ..DefenderPolicyDocument::default()
    }));
    let out_np = enforce_defender_family1(
        &mut backend,
        &server_np.settings,
        server_np.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, now + 180_000),
        &mut state,
    )
    .expect("server defender explicit np");
    assert_wire_valid(&out_np.evaluation.report);
    assert_eq!(out_np.writes_attempted, 1);
    assert_eq!(
        backend.recorded_writes.last(),
        Some(&DefenderScalarWrite::NetworkProtection {
            mode: Some(ProtectionMode::Audit),
            allow_on_win_server: Some(true),
        })
    );
    assert_eq!(out_np.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired);
    assert_eq!(
        backend.snapshot.preferences.as_ref().expect("prefs").allow_network_protection_on_win_server,
        Some(true)
    );

    // 5. If `AllowNetworkProtectionOnWinServer` later flips back to `false` while `EnableNetworkProtection` stays
    //    `2`, agent writes ONLY `AllowNetworkProtectionOnWinServer = true` (`DF-19`, `DF-54`).
    backend.prefs_mut().expect("prefs").allow_network_protection_on_win_server = Some(false);
    let out_allow_only = enforce_defender_family1(
        &mut backend,
        &server_np.settings,
        server_np.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(5, now + 240_000),
        &mut state,
    )
    .expect("server allow-only repair");
    assert_eq!(out_allow_only.writes_attempted, 1);
    assert_eq!(
        backend.recorded_writes.last(),
        Some(&DefenderScalarWrite::NetworkProtection { mode: None, allow_on_win_server: Some(true) })
    );
    assert_eq!(out_allow_only.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired);
}

#[test]
fn p2_2c_df_39_df_40_gpo_and_controlled_configuration_pre_write_suppression() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = backend.prefs_mut() {
        prefs.pua_protection = Some(0);
        prefs.cloud_extended_timeout_s = Some(10);
        prefs.enable_network_protection = Some(0);
    }
    backend.snapshot.registry.gpo_pua_protection = true;
    backend.snapshot.registry.gpo_cloud_extended_timeout_s = true;

    let pol = compile_policy(None);
    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // Cycle 1: GPO owns `pua_protection` and `cloud_extended_timeout_s` (0 writes for them); `network_protection`
    // has no GPO owner so it IS written and repaired.
    let out1 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("gpo cycle 1");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 1);
    assert_eq!(
        backend.recorded_writes,
        vec![DefenderScalarWrite::NetworkProtection { mode: Some(ProtectionMode::Audit), allow_on_win_server: None }]
    );
    assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out1.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::GroupPolicy));
    assert_eq!(out1.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out1.evaluation.report.settings["cloud_extended_timeout_s"].owner, Some(PolicyOwner::GroupPolicy));

    // Cycle 2: remove GPO keys -> agent writes both immediately and repairs them (`DF-41`).
    backend.snapshot.registry.gpo_pua_protection = false;
    backend.snapshot.registry.gpo_cloud_extended_timeout_s = false;
    let out2 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("gpo removed cycle 2");
    assert_eq!(out2.writes_attempted, 2);
    assert_eq!(out2.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out2.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);

    // ControlledConfigurationState = Enforced -> zero writes on any drift (`DF-39` check 2).
    backend.status_mut().expect("status").controlled_configuration_state = Some("Enforced".to_owned());
    backend.prefs_mut().expect("prefs").pua_protection = Some(0);
    let out3 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("controlled config");
    assert_eq!(out3.writes_attempted, 0);
    assert_eq!(out3.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out3.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::ControlledConfiguration));
}

#[test]
fn p2_2c_df_38_df_39_df_41_df_55_tamper_protection_apparent_success_and_no_retry_loop() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.tamper_blocks_tp_settings = true;
    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // Policy asks to weaken `realtime_protection` and `behavior_monitoring` (`TP = yes`).
    let doc = DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        behavior_monitoring: Some(ScalarOverride::unlocked(Toggle::Off)),
        ..DefenderPolicyDocument::default()
    };
    let pol = compile_policy(Some(doc.clone()));

    // Cycle 1: WMI returns `S_OK`, read-back fails -> re-reads `IsTamperProtected` -> classified as
    // `managed_elsewhere(tamper_protection)`, NEVER `drift` (`DF-38`, `DF-39`, `DF-56`).
    let out1 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("tp cycle 1");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 2);
    assert!(backend.status_read_count.load(Ordering::SeqCst) >= 2, "DF-39 check 4 must re-read IsTamperProtected");
    assert_eq!(out1.settings_failed_readback.len(), 2);
    for key in ["realtime_protection", "behavior_monitoring"] {
        assert_eq!(out1.evaluation.report.settings[key].state, ComplianceState::ManagedElsewhere);
        assert_eq!(out1.evaluation.report.settings[key].owner, Some(PolicyOwner::TamperProtection));
        assert_eq!(out1.evaluation.report.settings[key].actual, Some(Value::Str("on".to_owned())));
        assert_eq!(out1.evaluation.report.settings[key].desired, Some(Value::Str("off".to_owned())));
    }

    // Persist and reload `DefenderEnforcementState` to prove `DF-41` suppression survives a restart (`DF-55`).
    let persisted = state.to_canonical_bytes().expect("serialize enforcement state");
    let mut reloaded_state = DefenderEnforcementState::from_bytes(&persisted).expect("deserialize enforcement state");
    assert_eq!(reloaded_state, state);

    // Cycle 2 (after restart, unchanged TP/policy/platform): ZERO writes (`DF-41`), still `managed_elsewhere`.
    let out2 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 3_600_000),
        &mut reloaded_state,
    )
    .expect("tp cycle 2");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 0, "DF-41: must not retry TP-blocked setting in a loop");
    assert_eq!(out2.settings_suppressed_no_write, vec!["realtime_protection", "behavior_monitoring"]);
    assert_eq!(out2.evaluation.report.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out2.evaluation.report.settings["realtime_protection"].owner, Some(PolicyOwner::TamperProtection));

    // Cycle 3: unrelated policy setting changes (`cloud_extended_timeout_s = 20`) -> writes ONLY that setting,
    // TP-suppressed settings stay at zero retries (`DF-41`, `P2.2`).
    let mut doc_other = doc.clone();
    doc_other.cloud_extended_timeout_s = Some(ScalarOverride::unlocked(20));
    let pol_other = compile_policy(Some(doc_other));
    let out3 = enforce_defender_family1(
        &mut backend,
        &pol_other.settings,
        pol_other.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 7_200_000),
        &mut reloaded_state,
    )
    .expect("tp cycle 3 unrelated policy change");
    assert_eq!(out3.writes_attempted, 1);
    assert_eq!(backend.recorded_writes.last(), Some(&DefenderScalarWrite::CloudExtendedTimeoutS(20)));
    assert_eq!(out3.settings_suppressed_no_write, vec!["realtime_protection", "behavior_monitoring"]);

    // Cycle 4: Defender platform version changes -> `DF-41` lifts TP suppression and retries once.
    backend.status_mut().expect("status").product_version = Some("4.18.26120.1".to_owned());
    let out4 = enforce_defender_family1(
        &mut backend,
        &pol_other.settings,
        pol_other.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, now + 10_800_000),
        &mut reloaded_state,
    )
    .expect("tp cycle 4 platform change");
    assert_eq!(out4.writes_attempted, 2, "DF-41: platform version change lifts TP suppression for one retry");

    // Cycle 5: Tamper Protection turns OFF -> `DF-41` lifts suppression, writes hold (`repaired`).
    backend.status_mut().expect("status").is_tamper_protected = Some(false);
    let out5 = enforce_defender_family1(
        &mut backend,
        &pol_other.settings,
        pol_other.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(5, now + 14_400_000),
        &mut reloaded_state,
    )
    .expect("tp cycle 5 tp disabled");
    assert_eq!(out5.writes_attempted, 2);
    assert_eq!(out5.settings_repaired, vec!["realtime_protection", "behavior_monitoring"]);
    assert_eq!(out5.evaluation.report.settings["realtime_protection"].state, ComplianceState::Repaired);
}

#[test]
fn p2_2c_df_39_df_41_mdm_and_unknown_post_write_owners_and_24h_retry_cap() {
    let profile = win11_profile();
    let now = base_time_ms();

    // Part A: MDM via `ManagedDefenderProductType = 6` (Intune).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.registry.managed_defender_product_type = Some(6);
        backend.silent_ignore_settings.insert("network_protection".to_owned());
        backend.prefs_mut().expect("prefs").enable_network_protection = Some(0);
        let pol = compile_policy(None);
        let mut state = DefenderEnforcementState::default();

        let out1 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("mdm product type cycle 1");
        assert_eq!(out1.writes_attempted, 1);
        assert_eq!(out1.evaluation.report.settings["network_protection"].state, ComplianceState::ManagedElsewhere);
        assert_eq!(out1.evaluation.report.settings["network_protection"].owner, Some(PolicyOwner::Mdm));

        // Still `6` -> zero writes.
        let out2 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now + UNKNOWN_RETRY_INTERVAL_MS * 2),
            &mut state,
        )
        .expect("mdm product type cycle 2");
        assert_eq!(out2.writes_attempted, 0);

        // MDM removed (`ManagedDefenderProductType = 0`) -> retries and repairs (`DF-41`).
        backend.snapshot.registry.managed_defender_product_type = Some(0);
        backend.silent_ignore_settings.remove("network_protection");
        let out3 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(3, now + UNKNOWN_RETRY_INTERVAL_MS * 2 + 60_000),
            &mut state,
        )
        .expect("mdm removed cycle 3");
        assert_eq!(out3.writes_attempted, 1);
        assert_eq!(out3.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired);
    }

    // Part B: MDM via `Policy Manager` registry value (even with `ManagedDefenderProductType = 0`, `DF-39` check 5).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.registry.mdm_policy_manager_settings.insert("network_protection".to_owned());
        backend.silent_ignore_settings.insert("network_protection".to_owned());
        backend.prefs_mut().expect("prefs").enable_network_protection = Some(0);
        let pol = compile_policy(None);
        let mut state = DefenderEnforcementState::default();

        let out1 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("policy manager mdm cycle 1");
        assert_eq!(out1.evaluation.report.settings["network_protection"].owner, Some(PolicyOwner::Mdm));

        let out2 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now + 3_600_000),
            &mut state,
        )
        .expect("policy manager mdm cycle 2");
        assert_eq!(out2.writes_attempted, 0);
    }

    // Part C: `unknown` owner — Win11 `SmartAppControl = Eval` clamps `PUAProtection = 0` back to `2` (`TP = no`,
    // `ManagedDefenderProductType = 0`): classified `unknown` and retried at most once per 24 h (`DF-41`).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.clamp_pua_off_to_audit = true;
        let pol = compile_policy(Some(DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
            ..DefenderPolicyDocument::default()
        }));
        let mut state = DefenderEnforcementState::default();

        let out1 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("sac clamp cycle 1");
        assert_eq!(out1.writes_attempted, 1);
        assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
        assert_eq!(out1.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::Unknown));
        assert_eq!(out1.evaluation.report.settings["pua_protection"].actual, Some(Value::Str("audit".to_owned())));

        // 23h 59m 59s later -> still suppressed (0 writes).
        let out2 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now + UNKNOWN_RETRY_INTERVAL_MS - 1_000),
            &mut state,
        )
        .expect("sac clamp cycle 2 before 24h");
        assert_eq!(out2.writes_attempted, 0);
        assert_eq!(out2.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::Unknown));

        // Exactly 24h later -> retried once.
        let out3 = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(3, now + UNKNOWN_RETRY_INTERVAL_MS),
            &mut state,
        )
        .expect("sac clamp cycle 3 at 24h");
        assert_eq!(out3.writes_attempted, 1);
        assert_eq!(out3.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::Unknown));
    }
}

#[test]
fn p2_2c_df_53_three_repairs_in_seven_days_transitions_to_flapping_unknown_with_24h_cap() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    let pol = compile_policy(None);
    let profile = win11_profile();
    let t0 = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // Repairs 1, 2, and 3 within 7 days each write, hold, and report `repaired`.
    for i in 0..3i64 {
        backend.prefs_mut().expect("prefs").pua_protection = Some(0);
        let ts = t0 + i * 3_600_000;
        let out = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx((i + 1) as u64, ts),
            &mut state,
        )
        .expect("flapping repair");
        assert_eq!(out.writes_attempted, 1);
        assert_eq!(out.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    }
    assert_eq!(state.recent_repair_count("pua_protection", t0 + 2 * 3_600_000), 3);

    // 4th drift 30 minutes later: `DF-53` suppresses writes and reports `managed_elsewhere(unknown)`.
    let t3 = t0 + 2 * 3_600_000;
    backend.prefs_mut().expect("prefs").pua_protection = Some(0);
    let out4 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, t3 + 1_800_000),
        &mut state,
    )
    .expect("flapping suppressed");
    assert_wire_valid(&out4.evaluation.report);
    assert_eq!(out4.writes_attempted, 0, "DF-53: flapping setting must not be written inside 24 h");
    assert_eq!(out4.settings_suppressed_no_write, vec!["pua_protection"]);
    assert_eq!(out4.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out4.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::Unknown));

    // 24 hours after repair #3: allowed ONE daily retry (`DF-53`).
    let out5 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(5, t3 + UNKNOWN_RETRY_INTERVAL_MS),
        &mut state,
    )
    .expect("flapping 24h retry");
    assert_eq!(out5.writes_attempted, 1, "DF-53: once per 24 h retry allowed");
    assert_eq!(out5.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);

    // 30 minutes after the 24h retry, drifted again -> suppressed again (0 writes).
    backend.prefs_mut().expect("prefs").pua_protection = Some(0);
    let out6 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(6, t3 + UNKNOWN_RETRY_INTERVAL_MS + 1_800_000),
        &mut state,
    )
    .expect("flapping re-suppressed");
    assert_eq!(out6.writes_attempted, 0);
    assert_eq!(out6.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out6.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::Unknown));

    // More than 7 days later: sliding window prunes old repairs and normal immediate repair resumes.
    let after_7d = t3 + UNKNOWN_RETRY_INTERVAL_MS + FLAPPING_WINDOW_MS + 60_000;
    let out7 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(7, after_7d),
        &mut state,
    )
    .expect("post 7-day window");
    assert_eq!(out7.writes_attempted, 1);
    assert_eq!(out7.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(state.recent_repair_count("pua_protection", after_7d), 1);
}

#[test]
fn p2_2c_df_51_df_46_df_47_two_consecutive_failures_abort_and_handover() {
    let profile = win11_profile();
    let now = base_time_ms();
    let pol = compile_policy(None);

    // Part A: 5 settings drifted; 2 consecutive write timeouts where Defender stops -> aborts immediately after
    // 2 calls (not 5) under section 8 (`DF-51`).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        if let Some(prefs) = backend.prefs_mut() {
            prefs.disable_realtime_monitoring = Some(true);
            prefs.disable_behavior_monitoring = Some(true);
            prefs.disable_ioav_protection = Some(true);
            prefs.disable_script_scanning = Some(true);
            prefs.pua_protection = Some(0);
        }
        backend.write_actions.push_back(SimulatedWriteAction::Fail(DefenderWriteError::TimedOut));
        backend.write_actions.push_back(SimulatedWriteAction::FailAndStopDefender(DefenderWriteError::TimedOut));
        let mut state = DefenderEnforcementState::default();

        let out = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("abort on 2 consecutive failures");
        assert_wire_valid(&out.evaluation.report);
        assert!(out.aborted_defender_inactive, "DF-51 must abort when Defender is no longer active");
        assert_eq!(out.writes_attempted, 2, "DF-51 must stop after 2 consecutive failures, not cost 30s * 5");
        assert_eq!(out.evaluation.report.settings["pua_protection"].state, ComplianceState::DefenderOff);
        assert_eq!(state.last_running_mode, Some(DefenderRunningMode::Off));

        // Handover (`DF-47`): Defender returns to Active -> applies cached policy immediately.
        if let Some(st) = backend.status_mut() {
            st.am_service_enabled = Some(true);
            st.antivirus_enabled = Some(true);
            st.am_running_mode = Some("Normal".to_owned());
            st.realtime_protection_enabled = Some(true);
        }
        let mut fresh_prefs = default_simulated_defender_snapshot().preferences.expect("default prefs");
        fresh_prefs.pua_protection = Some(0);
        backend.snapshot.preferences = Ok(fresh_prefs);
        let out_handover = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now + 60_000),
            &mut state,
        )
        .expect("handover cycle");
        assert!(!out_handover.aborted_defender_inactive);
        assert_eq!(out_handover.writes_attempted, 1);
        assert_eq!(out_handover.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    }

    // Part B: 2 consecutive write failures while Defender STAYS active -> re-reads status, does NOT abort,
    // repairs remaining settings (`DF-10`, `DF-51`), and failed settings stay `drift` (`DF-56`).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        if let Some(prefs) = backend.prefs_mut() {
            prefs.disable_realtime_monitoring = Some(true);
            prefs.disable_behavior_monitoring = Some(true);
            prefs.pua_protection = Some(0);
        }
        backend.write_actions.push_back(SimulatedWriteAction::Fail(DefenderWriteError::TimedOut));
        backend.write_actions.push_back(SimulatedWriteAction::Fail(DefenderWriteError::Failed("transient".to_owned())));
        backend.write_actions.push_back(SimulatedWriteAction::Apply);
        let mut state = DefenderEnforcementState::default();

        let out = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("continue when still active");
        assert!(!out.aborted_defender_inactive);
        assert_eq!(out.writes_attempted, 3);
        assert_eq!(backend.status_read_count.load(Ordering::SeqCst), 1);
        assert_eq!(out.evaluation.report.settings["realtime_protection"].state, ComplianceState::Drift);
        assert_eq!(out.evaluation.report.settings["behavior_monitoring"].state, ComplianceState::Drift);
        assert_eq!(out.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    }

    // Part C: Defender inactive with third-party AV on -> zero writes, `managed_elsewhere(other_antivirus)` (`DF-46`).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        if let Some(st) = backend.status_mut() {
            st.am_running_mode = Some("Passive Mode".to_owned());
        }
        backend.snapshot.registered_antivirus.push(RegisteredAntivirus {
            name: "ThirdParty AV".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        });
        backend.prefs_mut().expect("prefs").pua_protection = Some(0);
        let mut state = DefenderEnforcementState::default();

        let out = enforce_defender_family1(
            &mut backend,
            &pol.settings,
            pol.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("passive other av");
        assert_eq!(out.writes_attempted, 0);
        assert_eq!(out.evaluation.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
        assert_eq!(out.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::OtherAntivirus));
    }

    // Part D: `compile_local_defender_policy` parses valid PR-170 JSON overrides and rejects malformed JSON.
    let compiled = compile_local_defender_policy(Some(br#"{"server_primary_antivirus":{"value":"defender"}}"#))
        .expect("valid local override JSON");
    assert_eq!(
        compiled.settings.server_primary_antivirus.value,
        ownrmm_proto::policy::PolicyValue::Known(ServerPrimaryAntivirus::Defender)
    );
    assert!(compile_local_defender_policy(Some(br#"{"unknown_key":{"value":1}}"#)).is_err());
}

#[test]
fn h02_05_df_10_df_38_df_56_scalar_post_write_readback_failure_reports_error_not_drift() {
    let profile = win11_profile();
    let now = base_time_ms();
    let pol = compile_policy(None);

    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = backend.prefs_mut() {
        prefs.pua_protection = Some(0); // drifted: write succeeds, post-write read-back fails
        prefs.cloud_extended_timeout_s = Some(10); // drifted: genuine write failure -> stays Drift
    }
    // First scalar write (pua_protection) succeeds, then its post-write read-back fails;
    // second scalar write (cloud_extended_timeout_s) fails outright -> stays Drift.
    backend.write_actions.push_back(SimulatedWriteAction::Apply);
    backend
        .write_actions
        .push_back(SimulatedWriteAction::Fail(DefenderWriteError::Failed("wmi write failed".to_owned())));
    backend.push_pref_read_override(Err("transient WMI preference read failure".to_owned()));

    let mut state = DefenderEnforcementState::default();
    let out1 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("cycle 1");
    assert_wire_valid(&out1.evaluation.report);

    let pua = &out1.evaluation.report.settings["pua_protection"];
    assert_eq!(pua.state, ComplianceState::Error, "H02-05: failed post-write read-back must report Error, not Drift");
    assert_eq!(pua.reason.as_deref(), Some("readback_failed"));
    assert_eq!(pua.owner, None);
    assert_eq!(pua.actual, None);
    assert!(
        !state.suppressed.contains_key("pua_protection"),
        "H02-05: failed read-back must NOT install managed_elsewhere suppression"
    );

    let timeout = &out1.evaluation.report.settings["cloud_extended_timeout_s"];
    assert_eq!(timeout.state, ComplianceState::Drift, "H02-05: genuine failed write must remain Drift");

    // Next cycle with healthy read-back: pua_protection already applied -> Compliant immediately!
    let out2 = enforce_defender_family1(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("cycle 2");
    assert_eq!(out2.evaluation.report.settings["pua_protection"].state, ComplianceState::Compliant);
    assert_eq!(out2.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
}
