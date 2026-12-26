//! Cross-platform unified integration tests for `P2.2 · Defender on Windows 10, 11 and Server`
//! (`DF-1` to `DF-63`, `PR-92` to `PR-96`, `PR-173`, `MT-59`, `MT-96`, `TM-19` to `TM-21`, `TM-52`, `Q-28`, `Q-105`).
//!
//! Exercises [`DefenderEnforcementScope::All`] via [`enforce_defender_all`] — combining Family 1 scalars,
//! Family 2 ASR rules, and Family 3 global + per-rule exclusions in one unified `DF-51` cycle across
//! canonical `DF-55` state restarts and policy updates on Windows 10, Windows 11, and Windows Server 2019
//! profiles.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, ComplianceState,
    DefenderCompileInput, DefenderLayer, DefenderRunningMode, DeviceProfile, PolicyOwner, SIGNATURE_ALERT_GRACE_MS,
    WMI_PARAM_ASR_RULE_EXCLUSIONS, WMI_PARAM_ASR_RULE_EXCLUSIONS_ID, compile_defender,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION,
    DEFENDER_FAMILY, DefenderPolicyDocument, ExclusionKind, ProtectionMode, ProvenanceSource, ScalarOverride,
    SchemaVersion, ServerPrimaryAntivirus, SetOverride, Toggle,
};
use ownrmm_proto::policy_report::PolicyReport;

use crate::defender::{
    DefenderEnforcementState, DefenderExclusionWrite, DefenderObservationContext, DefenderScalarWrite,
    UNKNOWN_RETRY_INTERVAL_MS, enforce_defender_all,
};
use crate::sim::SimulatedDefenderBackend;

const NOW_MS: i64 = 1_766_200_000_000;
const DAY_MS: i64 = UNKNOWN_RETRY_INTERVAL_MS;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn rule_id(one_based_num: usize) -> Id {
    Id::parse(ASR_RULES[one_based_num - 1].guid).expect("catalog ASR rule GUID")
}

fn win10_22h2_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 10 Pro".to_owned(),
        version: "22H2".to_owned(),
        build: "19045.6456".to_owned(),
        arch: Arch::X86_64,
        edition: "Professional".to_owned(),
    };
    let caps = BTreeMap::from([
        ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
        ("security_center2".to_owned(), Capability { available: true, value: None, detail: None }),
    ]);
    DeviceProfile::from_hello(&os, &caps)
}

fn win11_26h2_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 11 Pro".to_owned(),
        version: "26H2".to_owned(),
        build: "26300.10253".to_owned(),
        arch: Arch::X86_64,
        edition: "Professional".to_owned(),
    };
    let caps = BTreeMap::from([
        ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
        ("security_center2".to_owned(), Capability { available: true, value: None, detail: None }),
    ]);
    DeviceProfile::from_hello(&os, &caps)
}

fn server_2019_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows Server 2019 Standard".to_owned(),
        version: "1809".to_owned(),
        build: "17763.9625".to_owned(),
        arch: Arch::X86_64,
        edition: "ServerStandard".to_owned(),
    };
    let caps = BTreeMap::from([
        ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
        ("security_center2".to_owned(), Capability { available: false, value: None, detail: None }),
    ]);
    DeviceProfile::from_hello(&os, &caps)
}

fn full_wmi_parameters() -> BTreeSet<String> {
    [
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "EnableNetworkProtection",
        "AllowNetworkProtectionOnWinServer",
        "PUAProtection",
        "MAPSReporting",
        "DisableBlockAtFirstSeen",
        "SubmitSamplesConsent",
        "CloudBlockLevel",
        "CloudExtendedTimeout",
        "AttackSurfaceReductionRules_Ids",
        "AttackSurfaceReductionRules_Actions",
        "AttackSurfaceReductionOnlyExclusions",
        "ExclusionPath",
        "ExclusionExtension",
        "ExclusionProcess",
        "ExclusionIpAddress",
        WMI_PARAM_ASR_RULE_EXCLUSIONS_ID,
        WMI_PARAM_ASR_RULE_EXCLUSIONS,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn legacy_wmi_parameters_without_per_rule() -> BTreeSet<String> {
    let mut set = full_wmi_parameters();
    set.remove(WMI_PARAM_ASR_RULE_EXCLUSIONS_ID);
    set.remove(WMI_PARAM_ASR_RULE_EXCLUSIONS);
    set
}

fn compile_policy(doc: Option<DefenderPolicyDocument>) -> (CompiledDefenderSettings, Sha256Hex, SchemaVersion) {
    let mut layers = Vec::new();
    if let Some(document) = doc {
        layers.push(DefenderLayer { source: ProvenanceSource::tenant(&id(0x10), id(0x20), 1), document });
    }
    let compiled = compile_defender(&DefenderCompileInput {
        device_id: id(0x01),
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers,
    })
    .expect("compile Defender policy");
    let CompiledFamily::Defender { schema_version, settings } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender family")
    else {
        panic!("the defender family")
    };
    ((**settings).clone(), compiled.sha256, *schema_version)
}

fn ctx_at(seq: u64, now_utc_ms: i64) -> DefenderObservationContext {
    DefenderObservationContext::read_only(
        id(u8::try_from(seq & 0xff).unwrap_or(1)),
        seq,
        now_utc_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    )
}

fn assert_wire_valid(report: &PolicyReport) {
    report.validate().expect("PR-173 report validates");
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("policy.report frame encodes");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("policy.report frame decodes");
    assert_eq!(decoded, framed);
}

fn restart_state(state: &DefenderEnforcementState) -> DefenderEnforcementState {
    let bytes = state.to_canonical_bytes().expect("encode DF-55 DefenderEnforcementState");
    let restored = DefenderEnforcementState::from_bytes(&bytes).expect("decode DF-55 DefenderEnforcementState");
    assert_eq!(&restored, state, "DF-55 canonical state round-trip must be lossless");
    restored
}

#[test]
fn p2_2_df_1_to_df_63_unified_all_scope_across_win10_win11_and_server2019() {
    let r1 = rule_id(1);
    let r3 = Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("rule 3");
    let r13 = rule_id(13);
    let r17 = Id::parse(ASR_RULE_WEBSHELL_SERVER).expect("rule 17");
    let r18 = Id::parse(ASR_RULE_OFFICE_MACRO_WIN32).expect("rule 18");

    // 1. Windows Server 2019 (`17763`): DF-60 `undeclared` -> 0 writes, `third_party` -> 0 writes,
    //    `defender` -> enforces Family 1 (incl. `AllowNetworkProtectionOnWinServer`), Family 2 (16 applicable +
    //    Server-only Rule 17, keeping Rule 3 [17763] and Rule 18 [client-only] `not_applicable`), and Family 3
    //    (all 5 global sets + per-rule ASR exclusion) in ONE unified `All` cycle.
    let mut srv = SimulatedDefenderBackend::default_win11();
    srv.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    srv.snapshot.security_center_available = Some(false);
    srv.snapshot.registered_antivirus.clear();
    if let Some(st) = srv.status_mut() {
        st.is_tamper_protected = Some(false);
        st.tamper_protection_source = None;
    }
    if let Some(p) = srv.prefs_mut() {
        p.enable_network_protection = Some(0);
        p.allow_network_protection_on_win_server = Some(false);
        p.pua_protection = Some(0);
        p.cloud_block_level = Some(0);
        p.asr_rule_ids = None;
        p.asr_rule_actions = None;
    }

    let srv_profile = server_2019_profile();
    let mut srv_state = DefenderEnforcementState::default();

    // Built-in (`undeclared`): zero writes across all three families (`DF-60`).
    let (builtin_settings, builtin_sha, builtin_sv) = compile_policy(None);
    let out_undec = enforce_defender_all(
        &mut srv,
        &builtin_settings,
        builtin_sha,
        builtin_sv,
        &srv_profile,
        &ctx_at(1, NOW_MS),
        &mut srv_state,
    )
    .expect("Server undeclared");
    assert_wire_valid(&out_undec.evaluation.report);
    assert_eq!(out_undec.writes_attempted, 0, "DF-60: zero writes when Server primary AV is undeclared");
    assert_eq!(out_undec.evaluation.report.settings["realtime_protection"].state, ComplianceState::NotEnforced);
    assert_eq!(
        out_undec.evaluation.report.settings["realtime_protection"].reason.as_deref(),
        Some("server_antivirus_undeclared")
    );
    assert_eq!(out_undec.evaluation.report.settings[&format!("asr_rules.{r3}")].state, ComplianceState::NotApplicable);
    assert_eq!(out_undec.evaluation.report.settings[&format!("asr_rules.{r18}")].state, ComplianceState::NotApplicable);
    assert_eq!(out_undec.evaluation.report.settings["exclusion_paths"].state, ComplianceState::NotEnforced);

    // Explicit `third_party`: zero writes, `managed_elsewhere(other_antivirus)` (`DF-60`).
    let (tp_settings, tp_sha, tp_sv) = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
        ..Default::default()
    }));
    let out_tp = enforce_defender_all(
        &mut srv,
        &tp_settings,
        tp_sha,
        tp_sv,
        &srv_profile,
        &ctx_at(2, NOW_MS + 60_000),
        &mut srv_state,
    )
    .expect("Server third_party");
    assert_wire_valid(&out_tp.evaluation.report);
    assert_eq!(out_tp.writes_attempted, 0);
    assert_eq!(out_tp.evaluation.report.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out_tp.evaluation.report.settings["realtime_protection"].owner, Some(PolicyOwner::OtherAntivirus));

    // Explicit `defender`: full unified `All` enforcement across Families 1, 2, and 3!
    let srv_doc = DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::HighPlus)),
        asr_rules: BTreeMap::from([
            (r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Warn)),
            (r17.clone(), ScalarOverride::unlocked(AsrRuleMode::Audit)),
        ]),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\SrvPath\"])),
        exclusion_extensions: Some(SetOverride::unlocked([".srvlog"])),
        exclusion_processes: Some(SetOverride::unlocked([r"C:\OwnRMM\srv.exe"])),
        exclusion_ip_addresses: Some(SetOverride::unlocked(["198.51.100.10"])),
        asr_exclusions: Some(SetOverride::unlocked([r"C:\OwnRMM\srv_asr.exe"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\srv_r13.exe"]))]),
        ..Default::default()
    };
    let (srv_settings, srv_sha, srv_sv) = compile_policy(Some(srv_doc));
    let out_srv = enforce_defender_all(
        &mut srv,
        &srv_settings,
        srv_sha,
        srv_sv,
        &srv_profile,
        &ctx_at(3, NOW_MS + 120_000),
        &mut srv_state,
    )
    .expect("Server defender unified All");
    assert_wire_valid(&out_srv.evaluation.report);
    assert!(out_srv.write_errors.is_empty());
    assert!(out_srv.settings_failed_readback.is_empty());
    // Family 1 verified (including Server `AllowNetworkProtectionOnWinServer = true`).
    assert_eq!(out_srv.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired);
    assert_eq!(srv.snapshot.preferences.as_ref().expect("prefs").allow_network_protection_on_win_server, Some(true));
    assert_eq!(out_srv.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out_srv.evaluation.report.settings["cloud_block_level"].state, ComplianceState::Repaired);
    // Family 2 verified (17 Server-applicable rules including Rule 17 repaired; Rule 3 & Rule 18 N/A).
    assert_eq!(out_srv.evaluation.report.settings[&format!("asr_rules.{r1}")].state, ComplianceState::Repaired);
    assert_eq!(out_srv.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(out_srv.evaluation.report.settings[&format!("asr_rules.{r17}")].state, ComplianceState::Repaired);
    assert_eq!(out_srv.evaluation.report.settings[&format!("asr_rules.{r3}")].state, ComplianceState::NotApplicable);
    assert_eq!(out_srv.evaluation.report.settings[&format!("asr_rules.{r18}")].state, ComplianceState::NotApplicable);
    // Family 3 verified (all 5 global sets + per-rule ASR exclusion).
    for key in
        ["exclusion_paths", "exclusion_extensions", "exclusion_processes", "exclusion_ip_addresses", "asr_exclusions"]
    {
        assert_eq!(out_srv.evaluation.report.settings[key].state, ComplianceState::Repaired, "{key}");
    }
    assert_eq!(
        out_srv.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::Repaired
    );

    // Restart + re-run on Server -> `DF-54` zero-write idempotence across all three families.
    let mut srv_restarted = restart_state(&srv_state);
    let out_srv2 = enforce_defender_all(
        &mut srv,
        &srv_settings,
        srv_sha,
        srv_sv,
        &srv_profile,
        &ctx_at(4, NOW_MS + 180_000),
        &mut srv_restarted,
    )
    .expect("Server re-run");
    assert_wire_valid(&out_srv2.evaluation.report);
    assert_eq!(out_srv2.writes_attempted, 0, "DF-54: Server unified re-run must execute zero writes");

    // 2. Windows 10 Pro `22H2` and Windows 11 Pro `26H2`: full unified `All` enforcement + restart idempotence.
    for (label, profile) in [("win10", win10_22h2_profile()), ("win11", win11_26h2_profile())] {
        let mut client = SimulatedDefenderBackend::default_win11();
        client.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
        if let Some(p) = client.prefs_mut() {
            p.enable_network_protection = Some(0);
            p.pua_protection = Some(2);
            p.cloud_block_level = Some(0);
            p.asr_rule_ids = None;
            p.asr_rule_actions = None;
        }
        let doc = DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::High)),
            asr_rules: BTreeMap::from([(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Block))]),
            exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\Client\"])),
            asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\client_r13.exe"]))]),
            ..Default::default()
        };
        let (settings, sha, sv) = compile_policy(Some(doc));
        let mut state = DefenderEnforcementState::default();
        let out1 = enforce_defender_all(&mut client, &settings, sha, sv, &profile, &ctx_at(10, NOW_MS), &mut state)
            .expect(label);
        assert_wire_valid(&out1.evaluation.report);
        assert!(out1.write_errors.is_empty(), "{label}");
        assert!(out1.settings_failed_readback.is_empty(), "{label}");
        assert_eq!(out1.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired, "{label}");
        assert_eq!(
            out1.evaluation.report.settings[&format!("asr_rules.{r3}")].state,
            ComplianceState::Repaired,
            "{label}"
        );
        assert_eq!(
            out1.evaluation.report.settings[&format!("asr_rules.{r18}")].state,
            ComplianceState::Repaired,
            "{label}"
        );
        assert_eq!(
            out1.evaluation.report.settings[&format!("asr_rules.{r17}")].state,
            ComplianceState::NotApplicable,
            "{label}: Rule 17 is Server-only"
        );
        assert_eq!(out1.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired, "{label}");
        assert_eq!(
            out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
            ComplianceState::Repaired,
            "{label}"
        );

        let mut restarted = restart_state(&state);
        let out2 = enforce_defender_all(
            &mut client,
            &settings,
            sha,
            sv,
            &profile,
            &ctx_at(11, NOW_MS + 60_000),
            &mut restarted,
        )
        .expect(label);
        assert_wire_valid(&out2.evaluation.report);
        assert_eq!(out2.writes_attempted, 0, "{label}: DF-54 zero writes after restart");
    }

    // 3. Legacy Defender platform lacking `AttackSurfaceReductionRules_RuleSpecificExclusions*` (`Q-105`):
    //    `asr_rule_exclusions.*` stays `not_applicable(no_local_interface)` while Families 1, 2, and global 3 enforce.
    let mut legacy = SimulatedDefenderBackend::default_win11();
    legacy.snapshot.available_wmi_parameters = Some(legacy_wmi_parameters_without_per_rule());
    if let Some(p) = legacy.prefs_mut() {
        p.pua_protection = Some(0);
    }
    let (leg_settings, leg_sha, leg_sv) = compile_policy(Some(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\Legacy\"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\legacy_r13.exe"]))]),
        ..Default::default()
    }));
    let mut leg_state = DefenderEnforcementState::default();
    let out_leg = enforce_defender_all(
        &mut legacy,
        &leg_settings,
        leg_sha,
        leg_sv,
        &win10_22h2_profile(),
        &ctx_at(20, NOW_MS),
        &mut leg_state,
    )
    .expect("legacy platform");
    assert_wire_valid(&out_leg.evaluation.report);
    assert_eq!(out_leg.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out_leg.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired);
    assert_eq!(
        out_leg.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out_leg.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].reason.as_deref(),
        Some("no_local_interface")
    );
}

#[test]
fn p2_2_df_41_tamper_protection_suppression_survives_restart_and_policy_changes_and_reevaluates_on_triggers() {
    let r13 = rule_id(13);
    let profile = win11_26h2_profile();

    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    backend.tamper_blocks_tp_settings = true;
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(true);
        st.tamper_protection_source = Some("Signatures".to_owned());
        st.product_version = Some("4.18.26110.10".to_owned());
    }
    if let Some(p) = backend.prefs_mut() {
        p.pua_protection = Some(2);
        p.cloud_block_level = Some(2); // high
        p.cloud_extended_timeout_s = Some(50);
    }

    // Cycle 1: unified `All` policy wants `realtime_protection = off` (TP-blocked), `cloud_block_level = high_plus`
    // (TP-blocked in simulated MDE/TP), `pua_protection = block` (writable), ASR Rule 13 = block (writable),
    // global `exclusion_paths` (writable), and per-rule ASR exclusion on Rule 13 (writable).
    let base_doc = DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::HighPlus)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        asr_rules: BTreeMap::from([(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Block))]),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\TpTest\"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\tp_r13.exe"]))]),
        ..Default::default()
    };
    let (s1, sha1, sv1) = compile_policy(Some(base_doc.clone()));
    let mut state = DefenderEnforcementState::default();

    let out1 =
        enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(1, NOW_MS), &mut state).expect("cycle 1");
    assert_wire_valid(&out1.evaluation.report);
    assert!(out1.write_errors.is_empty());
    // Both TP-protected settings tried once, failed read-back, and recorded `managed_elsewhere(tamper_protection)`.
    assert!(out1.settings_failed_readback.contains(&("realtime_protection".to_owned(), PolicyOwner::TamperProtection)));
    assert!(out1.settings_failed_readback.contains(&("cloud_block_level".to_owned(), PolicyOwner::TamperProtection)));
    assert_eq!(out1.evaluation.report.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out1.evaluation.report.settings["realtime_protection"].owner, Some(PolicyOwner::TamperProtection));
    assert_eq!(out1.evaluation.report.settings["cloud_block_level"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out1.evaluation.report.settings["cloud_block_level"].owner, Some(PolicyOwner::TamperProtection));
    // Non-TP scalar, ASR rule, global exclusion, and per-rule exclusion ALL repaired cleanly in the same cycle!
    assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state, ComplianceState::Repaired);

    // Cycle 2: immediate re-run with identical policy -> 0 writes (`DF-41`, `DF-54`).
    let out2 = enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(2, NOW_MS + 60_000), &mut state)
        .expect("cycle 2");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 0, "DF-41: immediate re-run must perform zero writes");
    assert!(out2.settings_suppressed_no_write.contains(&"realtime_protection".to_owned()));
    assert!(out2.settings_suppressed_no_write.contains(&"cloud_block_level".to_owned()));
    assert_eq!(out2.evaluation.report.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out2.evaluation.report.settings["realtime_protection"].owner, Some(PolicyOwner::TamperProtection));

    // Cycle 3: REAL state persistence restart (`DF-55` canonical bytes round-trip) -> 0 writes!
    let mut state = restart_state(&state);
    let out3 = enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(3, NOW_MS + 120_000), &mut state)
        .expect("cycle 3 post-restart");
    assert_wire_valid(&out3.evaluation.report);
    assert_eq!(out3.writes_attempted, 0, "DF-41: suppression must hold across restart");
    assert!(out3.settings_suppressed_no_write.contains(&"realtime_protection".to_owned()));
    assert!(out3.settings_suppressed_no_write.contains(&"cloud_block_level".to_owned()));

    // Cycle 4: restart + UNRELATED policy change (`drift_interval_minutes` & `signature_max_age_hours` change ->
    // new `policy_sha256`), zero writes!
    let mut state = restart_state(&state);
    let mut unrelated_doc = base_doc.clone();
    unrelated_doc.drift_interval_minutes = Some(ScalarOverride::unlocked(15));
    unrelated_doc.signature_max_age_hours = Some(ScalarOverride::unlocked(24));
    let (s_unrel, sha_unrel, sv_unrel) = compile_policy(Some(unrelated_doc.clone()));
    assert_ne!(sha_unrel, sha1, "unrelated policy change must produce a distinct policy_sha256");
    let out4 = enforce_defender_all(
        &mut backend,
        &s_unrel,
        sha_unrel,
        sv_unrel,
        &profile,
        &ctx_at(4, NOW_MS + 180_000),
        &mut state,
    )
    .expect("cycle 4 unrelated policy change");
    assert_wire_valid(&out4.evaluation.report);
    assert_eq!(out4.writes_attempted, 0, "DF-41: unrelated policy change must trigger zero writes");
    assert!(out4.settings_suppressed_no_write.contains(&"realtime_protection".to_owned()));
    assert!(out4.settings_suppressed_no_write.contains(&"cloud_block_level".to_owned()));

    // Cycle 5: restart + policy change on OTHER settings across all 3 families (`pua_protection`,
    // `cloud_extended_timeout_s`, ASR Rule 13, global exclusion, per-rule exclusion). ONLY those other settings
    // are written; ZERO writes touch `realtime_protection` or `cloud_block_level`!
    let mut state = restart_state(&state);
    backend.recorded_writes.clear();
    let mut other_doc = unrelated_doc;
    other_doc.pua_protection = Some(ScalarOverride::unlocked(ProtectionMode::Audit));
    other_doc.cloud_extended_timeout_s = Some(ScalarOverride::unlocked(25));
    other_doc.asr_rules.insert(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Warn));
    other_doc.exclusion_paths = Some(SetOverride::unlocked([r"C:\OwnRMM\TpTest\", r"C:\OwnRMM\TpSecond\"]));
    other_doc
        .asr_rule_exclusions
        .insert(r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\tp_r13.exe", r"C:\OwnRMM\tp_r13_second.exe"]));
    let (s_other, sha_other, sv_other) = compile_policy(Some(other_doc.clone()));
    let out5 = enforce_defender_all(
        &mut backend,
        &s_other,
        sha_other,
        sv_other,
        &profile,
        &ctx_at(5, NOW_MS + 240_000),
        &mut state,
    )
    .expect("cycle 5 other-settings policy change");
    assert_wire_valid(&out5.evaluation.report);
    assert!(
        !backend
            .recorded_writes
            .iter()
            .any(|w| matches!(w, DefenderScalarWrite::RealtimeProtection(_) | DefenderScalarWrite::CloudBlockLevel(_))),
        "DF-41: policy changes on other settings must NEVER re-write suppressed TP settings"
    );
    assert!(out5.settings_suppressed_no_write.contains(&"realtime_protection".to_owned()));
    assert!(out5.settings_suppressed_no_write.contains(&"cloud_block_level".to_owned()));
    assert_eq!(out5.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out5.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
    assert_eq!(out5.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(out5.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired);
    assert_eq!(out5.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state, ComplianceState::Repaired);

    // Cycle 6: restart + suppressed setting's OWN policy value changes (`cloud_block_level`: `high_plus` ->
    // `zero_tolerance`, while `realtime_protection` stays `off`). `DF-41` MUST re-attempt `cloud_block_level`
    // once and MUST keep `realtime_protection` suppressed with zero writes!
    let mut state = restart_state(&state);
    backend.recorded_writes.clear();
    let mut own_change_doc = other_doc;
    own_change_doc.cloud_block_level = Some(ScalarOverride::unlocked(CloudBlockLevel::ZeroTolerance));
    let (s_own, sha_own, sv_own) = compile_policy(Some(own_change_doc.clone()));
    let out6 =
        enforce_defender_all(&mut backend, &s_own, sha_own, sv_own, &profile, &ctx_at(6, NOW_MS + 300_000), &mut state)
            .expect("cycle 6 own policy value changed");
    assert_wire_valid(&out6.evaluation.report);
    assert_eq!(out6.writes_attempted, 1, "DF-41: only cloud_block_level should re-attempt");
    assert_eq!(backend.recorded_writes, vec![DefenderScalarWrite::CloudBlockLevel(CloudBlockLevel::ZeroTolerance)]);
    assert!(out6.settings_suppressed_no_write.contains(&"realtime_protection".to_owned()));
    assert_eq!(out6.settings_failed_readback, vec![("cloud_block_level".to_owned(), PolicyOwner::TamperProtection)]);

    // Next cycle with `zero_tolerance` unchanged -> 0 writes again.
    let mut state = restart_state(&state);
    let out6b =
        enforce_defender_all(&mut backend, &s_own, sha_own, sv_own, &profile, &ctx_at(7, NOW_MS + 360_000), &mut state)
            .expect("cycle 6b suppressed again");
    assert_eq!(out6b.writes_attempted, 0);

    // Cycle 7: `realtime_protection` policy returns to `on` (already `on` on machine) -> compliant with 0 writes
    // and suppression entry removed; then Defender platform version upgrades (`4.18.26110.10` -> `4.18.26120.1`)
    // -> `DF-41` re-attempts `cloud_block_level` once!
    let mut state = restart_state(&state);
    let mut rtp_on_doc = own_change_doc;
    rtp_on_doc.realtime_protection = Some(ScalarOverride::unlocked(Toggle::On));
    let (s_rtp_on, sha_rtp_on, sv_rtp_on) = compile_policy(Some(rtp_on_doc));
    if let Some(st) = backend.status_mut() {
        st.product_version = Some("4.18.26120.1".to_owned());
    }
    backend.recorded_writes.clear();
    let out7 = enforce_defender_all(
        &mut backend,
        &s_rtp_on,
        sha_rtp_on,
        sv_rtp_on,
        &profile,
        &ctx_at(8, NOW_MS + 420_000),
        &mut state,
    )
    .expect("cycle 7 platform version change");
    assert_wire_valid(&out7.evaluation.report);
    assert_eq!(out7.evaluation.report.settings["realtime_protection"].state, ComplianceState::Compliant);
    assert!(!state.suppressed.contains_key("realtime_protection"));
    assert_eq!(out7.writes_attempted, 1, "DF-41: platform version change re-attempts TP-suppressed setting once");
    assert_eq!(backend.recorded_writes, vec![DefenderScalarWrite::CloudBlockLevel(CloudBlockLevel::ZeroTolerance)]);

    // Cycle 8: `IsTamperProtected` flips `true` -> `false` + restart -> `DF-41` clears suppression, writes
    // `cloud_block_level = zero_tolerance`, holds on read-back -> `repaired`, followed by 0-write steady state!
    let mut state = restart_state(&state);
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    backend.recorded_writes.clear();
    let out8 = enforce_defender_all(
        &mut backend,
        &s_rtp_on,
        sha_rtp_on,
        sv_rtp_on,
        &profile,
        &ctx_at(9, NOW_MS + 480_000),
        &mut state,
    )
    .expect("cycle 8 TP turned off");
    assert_wire_valid(&out8.evaluation.report);
    assert_eq!(out8.writes_attempted, 1);
    assert_eq!(out8.evaluation.report.settings["cloud_block_level"].state, ComplianceState::Repaired);
    assert!(!state.suppressed.contains_key("cloud_block_level"));

    let mut state = restart_state(&state);
    let out9 = enforce_defender_all(
        &mut backend,
        &s_rtp_on,
        sha_rtp_on,
        sv_rtp_on,
        &profile,
        &ctx_at(10, NOW_MS + 540_000),
        &mut state,
    )
    .expect("cycle 9 steady state");
    assert_eq!(out9.writes_attempted, 0);
}

#[test]
fn p2_2_df_40_df_41_df_59_conflicting_gpo_across_all_three_families_restart_policy_change_and_recovery() {
    let r4 = rule_id(4);
    let r13 = rule_id(13);
    let profile = win10_22h2_profile();

    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    // Seed conflicting GPO across all three families simultaneously:
    // - Family 1: `network_protection` (GPO holds 0=off), `cloud_extended_timeout_s` (GPO holds 15)
    // - Family 2: ASR Rule 13 (GPO holds 2=audit while policy wants block)
    // - Family 3: global `exclusion_paths` has GPO entry `C:\GpoHeld\App\` (`DF-59`) and per-rule ASR Rule 4
    //   is owned by GPO (`ASR\ASROnlyPerRuleExclusions` holding `C:\GpoRule4\a.exe`).
    if let Some(p) = backend.prefs_mut() {
        p.enable_network_protection = Some(0);
        p.cloud_extended_timeout_s = Some(15);
        p.pua_protection = Some(0);
        p.asr_rule_ids = Some(vec![r13.as_str().to_owned()]);
        p.asr_rule_actions = Some(vec![2]);
        p.exclusion_paths = Some(vec![r"C:\GpoHeld\App\".to_owned()]);
        p.asr_rule_exclusion_ids = Some(vec![r4.as_str().to_owned()]);
        p.asr_rule_exclusions = Some(vec![r"C:\GpoRule4\a.exe".to_owned()]);
    }
    backend.snapshot.registry.gpo_network_protection = true;
    backend.snapshot.registry.gpo_cloud_extended_timeout_s = true;
    backend.snapshot.registry.gpo_asr_rules_toggle = Some(1);
    backend.snapshot.registry.gpo_asr_rule_guids = vec![r13.as_str().to_owned()];
    backend.snapshot.registry.gpo_exclusion_paths_toggle = Some(1);
    backend.snapshot.registry.gpo_exclusion_paths = vec![r"C:\GpoHeld\App\".to_owned()];
    backend.snapshot.registry.gpo_asr_rule_exclusions_toggle = Some(1);
    backend.snapshot.registry.gpo_asr_rule_exclusions.insert(r4.as_str().to_owned(), r"C:\GpoRule4\a.exe".to_owned());

    let doc1 = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        asr_rules: BTreeMap::from([
            (r4.clone(), ScalarOverride::unlocked(AsrRuleMode::Block)),
            (r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Block)),
        ]),
        exclusion_extensions: Some(SetOverride::unlocked([".ownext"])),
        asr_rule_exclusions: BTreeMap::from([
            (r4.clone(), SetOverride::unlocked([r"C:\OwnRMM\r4_wanted.exe"])),
            (r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\r13_wanted.exe"])),
        ]),
        ..Default::default()
    };
    let (s1, sha1, sv1) = compile_policy(Some(doc1.clone()));
    let mut state = DefenderEnforcementState::default();

    // Cycle 1: ZERO writes to GPO-owned scalar/ASR/per-rule settings or GPO exclusion; siblings enforce cleanly!
    let out1 = enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(1, NOW_MS), &mut state)
        .expect("cycle 1 under GPO");
    assert_wire_valid(&out1.evaluation.report);
    assert!(out1.write_errors.is_empty());
    assert!(out1.settings_failed_readback.is_empty());
    // GPO-owned settings received ZERO writes and report `managed_elsewhere(group_policy)`.
    assert!(
        !backend.recorded_writes.iter().any(|w| matches!(
            w,
            DefenderScalarWrite::NetworkProtection { .. } | DefenderScalarWrite::CloudExtendedTimeoutS(_)
        )),
        "DF-40: GPO scalars must receive zero writes"
    );
    assert!(
        !backend.recorded_asr_writes.iter().flatten().any(|w| w.rule_id == r13),
        "DF-40: GPO ASR Rule 13 must receive zero writes"
    );
    assert!(
        !backend.recorded_exclusion_writes.iter().any(|w| match w {
            DefenderExclusionWrite::RemoveGlobal { kind: ExclusionKind::Path, .. } => true,
            DefenderExclusionWrite::AddAsrRule { rule_id, .. } => rule_id == &r4,
            _ => false,
        }),
        "DF-40/DF-59: GPO global exclusion and GPO per-rule exclusion must receive zero writes"
    );
    for gpo_key in [
        "network_protection".to_owned(),
        "cloud_extended_timeout_s".to_owned(),
        format!("asr_rules.{r13}"),
        format!("asr_rule_exclusions.{r4}"),
    ] {
        assert_eq!(out1.evaluation.report.settings[&gpo_key].state, ComplianceState::ManagedElsewhere, "{gpo_key}");
        assert_eq!(out1.evaluation.report.settings[&gpo_key].owner, Some(PolicyOwner::GroupPolicy), "{gpo_key}");
    }
    // `DF-59`: GPO global exclusion stays intact and is attributed to `group_policy` in `unlisted_exclusions`.
    let unlisted_paths =
        &out1.evaluation.report.defender.as_ref().expect("defender obs").unlisted_exclusions[&ExclusionKind::Path];
    assert_eq!(unlisted_paths.entries.len(), 1);
    assert_eq!(unlisted_paths.entries[0].value, r"C:\GpoHeld\App\");
    assert_eq!(unlisted_paths.entries[0].owner, Some(PolicyOwner::GroupPolicy));

    // Non-GPO siblings across all 3 families repaired cleanly!
    assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rules.{r4}")].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings["exclusion_extensions"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state, ComplianceState::Repaired);

    // Cycle 2: restart + same policy -> ZERO writes across the board!
    let mut state = restart_state(&state);
    let out2 = enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(2, NOW_MS + 60_000), &mut state)
        .expect("cycle 2 post-restart under GPO");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 0, "DF-40: zero writes after restart while GPO still holds");

    // Cycle 3: restart + policy change altering GPO-owned scalar desired value (still conflicting with GPO)
    // AND an unrelated setting -> ZERO writes!
    let mut state = restart_state(&state);
    let mut doc2 = doc1;
    doc2.network_protection = Some(ScalarOverride::unlocked(ProtectionMode::Audit));
    doc2.drift_interval_minutes = Some(ScalarOverride::unlocked(20));
    let (s2, sha2, sv2) = compile_policy(Some(doc2));
    let out3 = enforce_defender_all(&mut backend, &s2, sha2, sv2, &profile, &ctx_at(3, NOW_MS + 120_000), &mut state)
        .expect("cycle 3 policy change under GPO");
    assert_wire_valid(&out3.evaluation.report);
    assert_eq!(out3.writes_attempted, 0, "DF-40: zero writes after policy change while GPO still holds");

    // Cycle 4: GPO removed + restart -> immediate clean recovery across all 3 families!
    let mut state = restart_state(&state);
    backend.snapshot.registry.gpo_network_protection = false;
    backend.snapshot.registry.gpo_cloud_extended_timeout_s = false;
    backend.snapshot.registry.gpo_asr_rules_toggle = None;
    backend.snapshot.registry.gpo_asr_rule_guids.clear();
    backend.snapshot.registry.gpo_exclusion_paths_toggle = None;
    backend.snapshot.registry.gpo_exclusion_paths.clear();
    backend.snapshot.registry.gpo_asr_rule_exclusions_toggle = None;
    backend.snapshot.registry.gpo_asr_rule_exclusions.clear();

    let out4 = enforce_defender_all(&mut backend, &s2, sha2, sv2, &profile, &ctx_at(4, NOW_MS + 180_000), &mut state)
        .expect("cycle 4 GPO removed recovery");
    assert_wire_valid(&out4.evaluation.report);
    assert!(out4.write_errors.is_empty());
    assert!(out4.settings_failed_readback.is_empty());
    assert_eq!(out4.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired);
    assert_eq!(out4.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
    assert_eq!(out4.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(out4.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired);
    assert_eq!(out4.evaluation.report.settings[&format!("asr_rule_exclusions.{r4}")].state, ComplianceState::Repaired);
    assert!(
        backend.snapshot.preferences.as_ref().expect("prefs").exclusion_paths.as_deref().unwrap_or(&[]).is_empty(),
        "former GPO global exclusion removed once GPO released and remove_unlisted=on"
    );

    // Cycle 5: restart + steady state -> 0 writes!
    let mut state = restart_state(&state);
    let out5 = enforce_defender_all(&mut backend, &s2, sha2, sv2, &profile, &ctx_at(5, NOW_MS + 240_000), &mut state)
        .expect("cycle 5 steady state");
    assert_eq!(out5.writes_attempted, 0);
}

#[test]
fn p2_2_df_63_unified_ownrmm_exclusion_removal_preserves_independent_global_and_per_rule_exclusions() {
    let r4 = rule_id(4);
    let r13 = rule_id(13);
    let r16 = rule_id(16);
    let profile = win11_26h2_profile();

    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    // Seed independently added local exclusions across ALL 5 global sets (including a leading-dot sibling
    // `keepdot` alongside OwnRMM's `.keepdot` to exercise `P2.2a` Item 7 collateral restoration) AND
    // independently added per-rule ASR exclusions (both on Rule 13 alongside OwnRMM AND on Rule 16 alone).
    if let Some(p) = backend.prefs_mut() {
        p.pua_protection = Some(2);
        p.exclusion_paths = Some(vec![r"C:\Indep\KeepPath\".to_owned()]);
        p.exclusion_extensions = Some(vec![".indepext".to_owned(), "keepdot".to_owned()]);
        p.exclusion_processes = Some(vec![r"C:\Indep\keep.exe".to_owned()]);
        p.exclusion_ip_addresses = Some(vec!["192.0.2.55".to_owned()]);
        p.asr_exclusions = Some(vec![r"C:\Indep\keep_asr.exe".to_owned()]);
        p.asr_rule_exclusion_ids = Some(vec![r13.as_str().to_owned(), r16.as_str().to_owned()]);
        p.asr_rule_exclusions = Some(vec![r"C:\Indep\keep_r13.exe".to_owned(), r"C:\Indep\keep_r16.exe".to_owned()]);
    }

    // Cycle 1: unified `All` policy (`remove_unlisted_exclusions = off`) adds scalars, ASR rules, all 5 global
    // exclusion sets (including `.keepdot` which collides under Defender's leading-dot-insensitive `Remove`),
    // and per-rule ASR exclusions on Rule 13 and Rule 4.
    let doc_v1 = DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        asr_rules: BTreeMap::from([(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Block))]),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\DropPath\"])),
        exclusion_extensions: Some(SetOverride::unlocked([".ownrmmext", ".keepdot"])),
        exclusion_processes: Some(SetOverride::unlocked([r"C:\OwnRMM\drop.exe"])),
        exclusion_ip_addresses: Some(SetOverride::unlocked(["2001:0DB8:0000::1"])),
        asr_exclusions: Some(SetOverride::unlocked([r"C:\OwnRMM\drop_asr.exe"])),
        asr_rule_exclusions: BTreeMap::from([
            (r4.clone(), SetOverride::unlocked([r"C:\OwnRMM\drop_r4.exe"])),
            (r13.clone(), SetOverride::unlocked([r"C:\OwnRMM\drop_r13.exe"])),
        ]),
        ..Default::default()
    };
    let (s1, sha1, sv1) = compile_policy(Some(doc_v1));
    let mut state = DefenderEnforcementState::default();

    let out1 = enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(1, NOW_MS), &mut state)
        .expect("cycle 1 add all");
    assert_wire_valid(&out1.evaluation.report);
    assert!(out1.write_errors.is_empty());
    assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(state.agent_added_exclusions.paths.len(), 1);
    assert_eq!(state.agent_added_exclusions.extensions.len(), 2);
    assert_eq!(state.agent_added_exclusions.processes.len(), 1);
    assert_eq!(state.agent_added_exclusions.ip_addresses.len(), 1);
    assert_eq!(state.agent_added_exclusions.asr_paths.len(), 1);
    assert_eq!(state.agent_added_asr_rule_exclusions.get(&r4).map(Vec::len), Some(1));
    assert_eq!(state.agent_added_asr_rule_exclusions.get(&r13).map(Vec::len), Some(1));
    assert!(!state.agent_added_asr_rule_exclusions.contains_key(&r16));

    // Restart + Cycle 2 (same policy): zero writes (`DF-54`).
    let mut state = restart_state(&state);
    let out2 = enforce_defender_all(&mut backend, &s1, sha1, sv1, &profile, &ctx_at(2, NOW_MS + 60_000), &mut state)
        .expect("cycle 2 steady");
    assert_eq!(out2.writes_attempted, 0);

    // Restart + Cycle 3: policy drops ALL OwnRMM global + per-rule exclusions while simultaneously updating
    // `pua_protection` (`audit`) and ASR Rule 13 (`warn`).
    // `DF-63`: OwnRMM removes ONLY its own tracked global + per-rule entries and preserves EVERY independent
    // global and per-rule exclusion (including `keepdot` via collateral restoration)!
    let mut state = restart_state(&state);
    let doc_v2 = DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
        asr_rules: BTreeMap::from([(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Warn))]),
        ..Default::default()
    };
    let (s2, sha2, sv2) = compile_policy(Some(doc_v2));
    let out3 = enforce_defender_all(&mut backend, &s2, sha2, sv2, &profile, &ctx_at(3, NOW_MS + 120_000), &mut state)
        .expect("cycle 3 DF-63 removal");
    assert_wire_valid(&out3.evaluation.report);
    assert!(out3.write_errors.is_empty());
    assert!(out3.settings_failed_readback.is_empty());

    // All 5 global sets + both per-rule sets + scalar + ASR rule reported `repaired`.
    for key in [
        "pua_protection".to_owned(),
        format!("asr_rules.{r13}"),
        "exclusion_paths".to_owned(),
        "exclusion_extensions".to_owned(),
        "exclusion_processes".to_owned(),
        "exclusion_ip_addresses".to_owned(),
        "asr_exclusions".to_owned(),
        format!("asr_rule_exclusions.{r4}"),
        format!("asr_rule_exclusions.{r13}"),
    ] {
        assert_eq!(out3.evaluation.report.settings[&key].state, ComplianceState::Repaired, "{key}");
    }

    // All OwnRMM tracking records cleared cleanly (and restored independent `keepdot` was NOT tracked!).
    assert!(state.agent_added_exclusions.paths.is_empty());
    assert!(state.agent_added_exclusions.extensions.is_empty());
    assert!(state.agent_added_exclusions.processes.is_empty());
    assert!(state.agent_added_exclusions.ip_addresses.is_empty());
    assert!(state.agent_added_exclusions.asr_paths.is_empty());
    assert!(state.agent_added_asr_rule_exclusions.is_empty());

    // EVERY independent global exclusion AND EVERY independent per-rule exclusion survived 100% intact!
    let prefs = backend.snapshot.preferences.as_ref().expect("prefs");
    assert_eq!(prefs.exclusion_paths.as_deref(), Some(&[r"C:\Indep\KeepPath\".to_owned()][..]));
    assert_eq!(prefs.exclusion_extensions.as_deref(), Some(&[".indepext".to_owned(), "keepdot".to_owned()][..]));
    assert_eq!(prefs.exclusion_processes.as_deref(), Some(&[r"C:\Indep\keep.exe".to_owned()][..]));
    assert_eq!(prefs.exclusion_ip_addresses.as_deref(), Some(&["192.0.2.55".to_owned()][..]));
    assert_eq!(prefs.asr_exclusions.as_deref(), Some(&[r"C:\Indep\keep_asr.exe".to_owned()][..]));
    assert_eq!(prefs.asr_rule_exclusion_ids.as_deref(), Some(&[r13.as_str().to_owned(), r16.as_str().to_owned()][..]));
    assert_eq!(
        prefs.asr_rule_exclusions.as_deref(),
        Some(&[r"C:\Indep\keep_r13.exe".to_owned(), r"C:\Indep\keep_r16.exe".to_owned()][..])
    );

    // Restart + Cycle 4: zero writes (`DF-54`) and independent exclusions remain intact & reported unlisted.
    let mut state = restart_state(&state);
    let out4 = enforce_defender_all(&mut backend, &s2, sha2, sv2, &profile, &ctx_at(4, NOW_MS + 180_000), &mut state)
        .expect("cycle 4 post-removal steady");
    assert_wire_valid(&out4.evaluation.report);
    assert_eq!(out4.writes_attempted, 0);
    let unlisted = &out4.evaluation.report.defender.as_ref().expect("defender obs").unlisted_exclusions;
    assert_eq!(unlisted[&ExclusionKind::Path].total_count, 1);
    assert_eq!(unlisted[&ExclusionKind::Extension].total_count, 2);
    assert_eq!(unlisted[&ExclusionKind::Process].total_count, 1);
    assert_eq!(unlisted[&ExclusionKind::IpAddress].total_count, 1);
    // DF-62: the global list still has one independent entry. Its bucket also covers both surviving rules.
    assert_eq!(out4.evaluation.diff.expect("diff").asr_exclusions.unlisted.len(), 1);
    let asr = &unlisted[&ExclusionKind::AsrPath];
    assert_eq!(asr.total_count, 3);
    assert_eq!(asr.entries.len(), 3);
    assert_eq!(
        asr.entries.iter().map(|entry| entry.value.clone()).collect::<BTreeSet<_>>(),
        BTreeSet::from([
            r"C:\Indep\keep_asr.exe".to_owned(),
            format!(r"[rule {r13}] C:\Indep\keep_r13.exe"),
            format!(r"[rule {r16}] C:\Indep\keep_r16.exe"),
        ])
    );
}

#[test]
fn p2_2_df_41_df_47_df_53_mdm_unknown_flapping_and_handover_across_all_families() {
    let r13 = rule_id(13);
    let profile = win11_26h2_profile();

    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    // Simulate Win11 `SmartAppControl = Eval` clamping `pua_protection = off` back to `audit` (`unknown`),
    // plus MDM `Policy Manager` silently holding `network_protection` at `off`.
    backend.clamp_pua_off_to_audit = true;
    backend.silent_ignore_settings.insert("network_protection".to_owned());
    backend.snapshot.registry.mdm_policy_manager_settings.insert("network_protection".to_owned());
    if let Some(p) = backend.prefs_mut() {
        p.enable_network_protection = Some(0);
        p.pua_protection = Some(2);
        p.cloud_extended_timeout_s = Some(10);
    }

    let doc = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(40)),
        asr_rules: BTreeMap::from([(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Block))]),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\Handover\"])),
        ..Default::default()
    };
    let (settings, sha, sv) = compile_policy(Some(doc));
    let mut state = DefenderEnforcementState::default();

    // Cycle 1: `network_protection` -> `managed_elsewhere(mdm)`, `pua_protection` -> `managed_elsewhere(unknown)`,
    // while `cloud_extended_timeout_s`, ASR rules, and exclusions repair cleanly.
    let out1 = enforce_defender_all(&mut backend, &settings, sha, sv, &profile, &ctx_at(1, NOW_MS), &mut state)
        .expect("cycle 1");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.evaluation.report.settings["network_protection"].owner, Some(PolicyOwner::Mdm));
    assert_eq!(out1.evaluation.report.settings["pua_protection"].owner, Some(PolicyOwner::Unknown));

    // Restart + 12 hours later: both MDM and `unknown` (< 24 h) stay suppressed with 0 writes!
    let mut state = restart_state(&state);
    let out2 =
        enforce_defender_all(&mut backend, &settings, sha, sv, &profile, &ctx_at(2, NOW_MS + DAY_MS / 2), &mut state)
            .expect("cycle 2 12h later");
    assert_eq!(out2.writes_attempted, 0);
    assert!(out2.settings_suppressed_no_write.contains(&"network_protection".to_owned()));
    assert!(out2.settings_suppressed_no_write.contains(&"pua_protection".to_owned()));

    // Restart + 24 hours later: `unknown` (`pua_protection`) retries once (`DF-41`), MDM stays suppressed!
    let mut state = restart_state(&state);
    backend.recorded_writes.clear();
    let out3 =
        enforce_defender_all(&mut backend, &settings, sha, sv, &profile, &ctx_at(3, NOW_MS + DAY_MS), &mut state)
            .expect("cycle 3 24h later");
    assert_eq!(out3.writes_attempted, 1);
    assert_eq!(backend.recorded_writes, vec![DefenderScalarWrite::PuaProtection(ProtectionMode::Off)]);
    assert!(out3.settings_suppressed_no_write.contains(&"network_protection".to_owned()));

    // `DF-53` flapping: simulate external drift reverting `cloud_extended_timeout_s` back to `10` twice more
    // (total 3 repairs in 7 days), then a 4th drift within 24 h -> suppressed as `managed_elsewhere(unknown)`!
    for step in 0..2 {
        if let Some(p) = backend.prefs_mut() {
            p.cloud_extended_timeout_s = Some(10);
        }
        let ts = NOW_MS + DAY_MS + (step + 1) * 60_000;
        let out =
            enforce_defender_all(&mut backend, &settings, sha, sv, &profile, &ctx_at(10 + step as u64, ts), &mut state)
                .expect("flapping repair");
        assert_eq!(out.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
    }
    assert_eq!(state.recent_repair_count("cloud_extended_timeout_s", NOW_MS + DAY_MS + 180_000), 3);
    if let Some(p) = backend.prefs_mut() {
        p.cloud_extended_timeout_s = Some(10);
    }
    let mut state = restart_state(&state);
    let out_flap = enforce_defender_all(
        &mut backend,
        &settings,
        sha,
        sv,
        &profile,
        &ctx_at(15, NOW_MS + DAY_MS + 240_000),
        &mut state,
    )
    .expect("DF-53 flapping suppressed");
    assert_eq!(out_flap.writes_attempted, 0, "DF-53: 3-in-7d flapping suppresses within 24h across restart");
    assert_eq!(
        out_flap.evaluation.report.settings["cloud_extended_timeout_s"].state,
        ComplianceState::ManagedElsewhere
    );
    assert_eq!(out_flap.evaluation.report.settings["cloud_extended_timeout_s"].owner, Some(PolicyOwner::Unknown));

    // `DF-47` handover: Defender transitions `Active` -> `Passive` (0 writes), then back to `Active` with MDM
    // and Smart App Control clamp removed -> prior post-write suppressions clear and all drifted settings repair!
    if let Some(st) = backend.status_mut() {
        st.am_running_mode = Some("Passive Mode".to_owned());
    }
    let out_passive = enforce_defender_all(
        &mut backend,
        &settings,
        sha,
        sv,
        &profile,
        &ctx_at(16, NOW_MS + DAY_MS + 300_000),
        &mut state,
    )
    .expect("passive cycle");
    assert_eq!(out_passive.writes_attempted, 0);
    assert_eq!(state.last_running_mode, Some(DefenderRunningMode::Passive));

    // Handover back to Active (MDM removed, clamp disabled).
    let mut state = restart_state(&state);
    if let Some(st) = backend.status_mut() {
        st.am_running_mode = Some("Normal".to_owned());
    }
    backend.silent_ignore_settings.remove("network_protection");
    backend.snapshot.registry.mdm_policy_manager_settings.remove("network_protection");
    backend.clamp_pua_off_to_audit = false;
    let out_handover = enforce_defender_all(
        &mut backend,
        &settings,
        sha,
        sv,
        &profile,
        &ctx_at(17, NOW_MS + DAY_MS + 360_000),
        &mut state,
    )
    .expect("DF-47 handover to Active");
    assert_wire_valid(&out_handover.evaluation.report);
    assert_eq!(out_handover.evaluation.report.settings["network_protection"].state, ComplianceState::Repaired);
    assert_eq!(out_handover.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(
        out_handover.evaluation.report.settings["cloud_extended_timeout_s"].state,
        ComplianceState::Repaired,
        "DF-47/P2.3: handover must clear DF-53 flapping suppressions so every setting is rechecked and repaired"
    );
    assert!(state.suppressed.is_empty());
}
