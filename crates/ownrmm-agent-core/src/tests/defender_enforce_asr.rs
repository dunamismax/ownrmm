//! Cross-platform unit tests for `P2.2c` Family 2 Microsoft Defender Attack Surface Reduction (ASR) rules
//! enforcement engine (`DF-20` to `DF-27`, `DF-38` to `DF-41`, `DF-51` to `DF-56`, `DF-60`, `DF-61`, `PR-173`).

use std::collections::BTreeMap;

use ownrmm_policy::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, ComplianceState,
    DefenderCompileInput, DefenderLayer, DeviceProfile, PolicyOwner, SIGNATURE_ALERT_GRACE_MS, compile_defender,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY,
    DEFENDER_SCHEMA_V1_0, DefenderPolicyDocument, ProvenanceSource, ScalarOverride, ServerPrimaryAntivirus,
};
use ownrmm_proto::policy_report::{PolicyReport, dependency_code};

use crate::defender::{
    DefenderAsrRuleWrite, DefenderEnforcementScope, DefenderEnforcementState, DefenderObservationContext,
    DefenderWriteError, FLAPPING_WINDOW_MS, UNKNOWN_RETRY_INTERVAL_MS, WritableAsrRuleMode,
    compile_local_defender_policy, enforce_defender_cycle, enforce_defender_family2, parse_cim_datetime_utc_ms,
    parse_policy_manager_asr_keys,
};
use crate::sim::{SimulatedDefenderBackend, SimulatedWriteAction};

/// Rule 1: Block abuse of exploited vulnerable signed drivers (`builtin = block`, supports warn).
const RULE_1_DRIVERS: &str = "56a863a9-875e-4185-98a7-b882c64b5ce5";
/// Rule 2: Block credential stealing from LSASS (`builtin = block`, does NOT support warn).
const RULE_2_LSASS: &str = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
/// Rule 4: Block Adobe Reader from creating child processes (`builtin = audit`, supports warn).
const RULE_4_ADOBE: &str = "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c";
/// Rule 5: Block all Office applications from creating child processes (`builtin = audit`, supports warn).
const RULE_5_OFFICE_CHILD: &str = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
/// Rule 7: Prevalence/age/trusted list (`builtin = audit`, requires cloud).
const RULE_7_PREVALENCE_CLOUD: &str = "01443614-cd74-433a-b99e-2ecdc07bfc25";
/// Rule 8: Obfuscated scripts (`builtin = audit`, requires cloud).
const RULE_8_OBFUSCATED_CLOUD: &str = "5beb7efe-fd9a-4556-801d-275e5ffc04cc";
/// Rule 11: Office code injection (`builtin = audit`, does NOT support warn).
const RULE_11_OFFICE_INJECT: &str = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84";
/// Rule 13: PSExec/WMI process creation (`builtin = audit`, supports warn).
const RULE_13_PSEXEC_WMI: &str = "d1e49aac-8f56-4280-b9ba-993a6d77406c";
/// Rule 14: Safe mode reboot (`builtin = audit`, supports warn).
const RULE_14_SAFE_MODE: &str = "33ddedf1-c6e0-47cb-833e-de6133960387";
/// Rule 19: Ransomware protection (`builtin = audit`, requires cloud).
const RULE_19_RANSOMWARE_CLOUD: &str = "c1db55ab-c21a-4637-bb3f-a12568109d35";

fn sample_id(suffix: u8) -> Id {
    Id::parse(&format!("33333333-4444-4555-8666-7777777777{suffix:02x}")).expect("valid UUID")
}

fn rule_id(guid: &str) -> Id {
    Id::parse(guid).expect("static canonical ASR GUID")
}

fn asr_key(guid: &str) -> String {
    format!("asr_rules.{guid}")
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

fn win10_1809_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 10 Enterprise LTSC 2019".to_owned(),
        version: "1809".to_owned(),
        build: "17763.6532".to_owned(),
        edition: "EnterpriseS".to_owned(),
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

fn asr_map_from_prefs(backend: &SimulatedDefenderBackend) -> BTreeMap<String, u64> {
    let prefs = backend.snapshot.preferences.as_ref().expect("prefs");
    let ids = prefs.asr_rule_ids.as_deref().unwrap_or(&[]);
    let actions = prefs.asr_rule_actions.as_deref().unwrap_or(&[]);
    assert_eq!(ids.len(), actions.len(), "parallel ASR arrays must stay aligned");
    ids.iter().zip(actions.iter()).map(|(id, &act)| (id.clone(), act)).collect()
}

fn set_asr_in_backend(backend: &mut SimulatedDefenderBackend, guid: &str, action: u64) {
    let prefs = backend.prefs_mut().expect("prefs");
    let ids = prefs.asr_rule_ids.get_or_insert_with(Vec::new);
    let actions = prefs.asr_rule_actions.get_or_insert_with(Vec::new);
    if let Some(idx) = ids.iter().position(|g| g.eq_ignore_ascii_case(guid)) {
        actions[idx] = action;
    } else {
        ids.push(guid.to_owned());
        actions.push(action);
    }
}

#[test]
fn p2_2c_df_21_df_23_df_25_df_54_all_asr_modes_unmanaged_and_idempotent_zero_writes() {
    // 1. Fresh Windows 11 machine with zero ASR rules configured (`None`, `None`):
    //    built-in baseline enforces all 18 client-applicable rules in 1 batched `Add` call (`Rule 17` is
    //    `server_only` and never written).
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = backend.prefs_mut() {
        prefs.asr_rule_ids = None;
        prefs.asr_rule_actions = None;
    }
    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    let builtin = compile_policy(None);
    let out1 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("fresh builtin ASR pass");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 1, "all 18 drifted ASR rules written in one batched Add");
    assert_eq!(out1.settings_repaired.len(), 18);
    assert!(out1.settings_failed_readback.is_empty());
    assert!(out1.write_errors.is_empty());
    assert_eq!(backend.recorded_asr_writes.len(), 1);
    assert_eq!(backend.recorded_asr_writes[0].len(), 18);

    // Every written rule stayed matched 1-to-1 with its built-in mode (`block`=1 for rules 1-3, `audit`=2 for rest).
    let stored = asr_map_from_prefs(&backend);
    assert_eq!(stored.len(), 18);
    assert!(!stored.contains_key(ASR_RULE_WEBSHELL_SERVER), "DF-24: Rule 17 must never be written on Win11");
    for rule in ASR_RULES {
        let key = asr_key(rule.guid);
        if rule.guid == ASR_RULE_WEBSHELL_SERVER {
            assert_eq!(out1.evaluation.report.settings[&key].state, ComplianceState::NotApplicable);
            assert_eq!(out1.evaluation.report.settings[&key].reason.as_deref(), Some("server_only"));
        } else {
            let expected_code = match rule.builtin_mode {
                AsrRuleMode::Block => 1,
                AsrRuleMode::Audit => 2,
                other => panic!("unexpected client builtin mode {other:?}"),
            };
            assert_eq!(stored.get(rule.guid), Some(&expected_code), "rule {}", rule.guid);
            assert_eq!(out1.evaluation.report.settings[&key].state, ComplianceState::Repaired);
            assert_eq!(
                out1.evaluation.report.settings[&key].actual,
                Some(Value::Str("not_configured".to_owned())),
                "DF-53: pre-repair actual must preserve not_configured"
            );
        }
    }

    // 2. Re-running identical built-in policy performs ZERO writes (`DF-54`).
    let out2 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("idempotent ASR pass");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 0, "DF-54: compliant ASR rules must see zero writes");
    assert_eq!(backend.recorded_asr_writes.len(), 1);
    assert_eq!(out2.evaluation.report.settings[&asr_key(RULE_1_DRIVERS)].state, ComplianceState::Compliant);

    // 3. Exercise every supported mode (`off`/0, `audit`/2, `warn`/6, `block`/1) AND `unmanaged` (zero writes!).
    let mut overrides = BTreeMap::new();
    overrides.insert(rule_id(RULE_1_DRIVERS), ScalarOverride::unlocked(AsrRuleMode::Off));
    overrides.insert(rule_id(RULE_4_ADOBE), ScalarOverride::unlocked(AsrRuleMode::Warn));
    overrides.insert(rule_id(RULE_5_OFFICE_CHILD), ScalarOverride::unlocked(AsrRuleMode::Block));
    overrides.insert(rule_id(RULE_13_PSEXEC_WMI), ScalarOverride::unlocked(AsrRuleMode::Unmanaged));
    overrides.insert(rule_id(RULE_14_SAFE_MODE), ScalarOverride::unlocked(AsrRuleMode::Off));
    let pol_modes = compile_policy(Some(DefenderPolicyDocument { asr_rules: overrides, ..Default::default() }));

    let out3 = enforce_defender_family2(
        &mut backend,
        &pol_modes.settings,
        pol_modes.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("all modes pass");
    assert_wire_valid(&out3.evaluation.report);
    assert_eq!(out3.writes_attempted, 1);
    assert_eq!(out3.settings_repaired.len(), 4);
    let batch3 = backend.recorded_asr_writes.last().expect("batch 3");
    assert_eq!(batch3.len(), 4, "unmanaged rule must NOT be included in Add batch");
    assert!(!batch3.iter().any(|w| w.rule_id.as_str() == RULE_13_PSEXEC_WMI), "DF-21: unmanaged never writes");

    let stored3 = asr_map_from_prefs(&backend);
    assert_eq!(stored3[RULE_1_DRIVERS], 0, "off -> 0");
    assert_eq!(stored3[RULE_4_ADOBE], 6, "warn -> 6");
    assert_eq!(stored3[RULE_5_OFFICE_CHILD], 1, "block -> 1");
    assert_eq!(stored3[RULE_13_PSEXEC_WMI], 2, "unmanaged left untouched at prior audit(2)");
    assert_eq!(stored3[RULE_14_SAFE_MODE], 0, "off -> 0");
    assert_eq!(out3.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Compliant);
    assert_eq!(
        out3.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].actual,
        Some(Value::Str("audit".to_owned()))
    );

    // 4. Transition `off` -> `audit` (proves `2` write) and verify `5` (NotConfigured) reads as `not_configured`
    //    and counts as `off` (zero writes when policy desires `off`).
    set_asr_in_backend(&mut backend, RULE_14_SAFE_MODE, 5);
    let mut overrides2 = BTreeMap::new();
    overrides2.insert(rule_id(RULE_1_DRIVERS), ScalarOverride::unlocked(AsrRuleMode::Audit));
    overrides2.insert(rule_id(RULE_14_SAFE_MODE), ScalarOverride::unlocked(AsrRuleMode::Off));
    let pol_modes2 = compile_policy(Some(DefenderPolicyDocument { asr_rules: overrides2, ..Default::default() }));

    let out4 = enforce_defender_family2(
        &mut backend,
        &pol_modes2.settings,
        pol_modes2.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, now + 180_000),
        &mut state,
    )
    .expect("audit and code-5 pass");
    assert_wire_valid(&out4.evaluation.report);
    assert_eq!(out4.writes_attempted, 1);
    let batch4 = backend.recorded_asr_writes.last().expect("batch 4");
    assert_eq!(
        batch4,
        &vec![DefenderAsrRuleWrite { rule_id: rule_id(RULE_1_DRIVERS), mode: WritableAsrRuleMode::Audit }],
        "code 5 counts as off -> zero writes for RULE_14, only RULE_1 written to audit"
    );
    assert_eq!(out4.evaluation.report.settings[&asr_key(RULE_14_SAFE_MODE)].state, ComplianceState::Compliant);
    assert_eq!(
        out4.evaluation.report.settings[&asr_key(RULE_14_SAFE_MODE)].actual,
        Some(Value::Str("not_configured".to_owned()))
    );

    // 5. `DF-23`: Rules 2 and 11 do not support `warn` — local policy compiler refuses `warn` on both.
    for no_warn_guid in [RULE_2_LSASS, RULE_11_OFFICE_INJECT] {
        let bad_json = format!(r#"{{"asr_rules":{{"{no_warn_guid}":{{"value":"warn","locked":false}}}}}}"#);
        let err = compile_local_defender_policy(Some(bad_json.as_bytes()))
            .expect_err("DF-23: warn on unsupported rule must be rejected");
        assert!(err.contains("invalid Defender policy JSON"), "unexpected error: {err}");
    }
}

#[test]
fn p2_2c_df_25_df_26_parallel_list_correspondence_sibling_preservation_and_misaligned_detection() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    let unknown_future_guid = "11111111-2222-4333-8444-555555555555";
    // Pre-seed: Rule 4 at `block` (1, stricter than builtin audit), Rule 13 in UPPERCASE at `off` (0),
    // Rule 14 at `off` (0), and an unknown future rule GUID at `block` (1) (`DF-26`).
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 1);
    if let Some(prefs) = backend.prefs_mut() {
        let ids = prefs.asr_rule_ids.as_mut().expect("ids");
        let actions = prefs.asr_rule_actions.as_mut().expect("actions");
        let idx13 = ids.iter().position(|g| g.eq_ignore_ascii_case(RULE_13_PSEXEC_WMI)).expect("rule 13");
        ids[idx13] = RULE_13_PSEXEC_WMI.to_ascii_uppercase();
        actions[idx13] = 0;
        let idx14 = ids.iter().position(|g| g.eq_ignore_ascii_case(RULE_14_SAFE_MODE)).expect("rule 14");
        actions[idx14] = 0;
        ids.push(unknown_future_guid.to_owned());
        actions.push(1);
    }

    // Policy overrides Rule 13 -> `warn`, Rule 14 -> `block`, Rule 5 -> `off`, leaves Rule 4 at built-in `audit`
    // (stricter local `block` preserved per `DF-61`).
    let mut overrides = BTreeMap::new();
    overrides.insert(rule_id(RULE_5_OFFICE_CHILD), ScalarOverride::unlocked(AsrRuleMode::Off));
    overrides.insert(rule_id(RULE_13_PSEXEC_WMI), ScalarOverride::unlocked(AsrRuleMode::Warn));
    overrides.insert(rule_id(RULE_14_SAFE_MODE), ScalarOverride::unlocked(AsrRuleMode::Block));
    let pol = compile_policy(Some(DefenderPolicyDocument { asr_rules: overrides, ..Default::default() }));

    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    let out1 = enforce_defender_family2(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("partial multi-rule ASR update");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 1);
    // Deterministic canonical GUID order: 33ddedf1 (Rule 14) < d1e49aac (Rule 13) < d4f940ab (Rule 5).
    assert_eq!(
        backend.recorded_asr_writes[0],
        vec![
            DefenderAsrRuleWrite { rule_id: rule_id(RULE_14_SAFE_MODE), mode: WritableAsrRuleMode::Block },
            DefenderAsrRuleWrite { rule_id: rule_id(RULE_13_PSEXEC_WMI), mode: WritableAsrRuleMode::Warn },
            DefenderAsrRuleWrite { rule_id: rule_id(RULE_5_OFFICE_CHILD), mode: WritableAsrRuleMode::Off },
        ]
    );
    let stored = asr_map_from_prefs(&backend);
    assert_eq!(stored[RULE_4_ADOBE], 1, "sibling stricter Rule 4 preserved untouched");
    assert_eq!(stored[RULE_14_SAFE_MODE], 1, "Rule 14 -> Block");
    assert_eq!(stored[RULE_13_PSEXEC_WMI], 6, "Rule 13 normalized lowercase -> Warn");
    assert_eq!(stored[RULE_5_OFFICE_CHILD], 0, "Rule 5 -> Off");
    assert_eq!(stored[unknown_future_guid], 1, "DF-26: unknown future machine rule preserved untouched");
    // Ensure uppercase Rule 13 was updated in place without creating duplicates.
    let raw_ids = backend.snapshot.preferences.as_ref().expect("prefs").asr_rule_ids.as_ref().expect("ids");
    assert_eq!(
        raw_ids.iter().filter(|g| g.eq_ignore_ascii_case(RULE_13_PSEXEC_WMI)).count(),
        1,
        "DF-25: updating existing uppercase GUID must not duplicate entries"
    );
    let defender_obs = out1.evaluation.report.defender.as_ref().expect("defender obs");
    assert_eq!(defender_obs.unmanaged_asr_rules.get(&rule_id(unknown_future_guid)).map(String::as_str), Some("block"));

    // Inject misaligned parallel arrays on post-write read-back -> MUST fail closed (`write_errors` + `Error`
    // state, NEVER `Repaired` and NEVER falsely `ManagedElsewhere`).
    set_asr_in_backend(&mut backend, RULE_14_SAFE_MODE, 0);
    let mut corrupted_prefs = backend.snapshot.preferences.as_ref().expect("prefs").clone();
    corrupted_prefs.asr_rule_actions.as_mut().expect("actions").pop();
    backend.push_pref_read_override(Ok(corrupted_prefs));

    let out_misaligned = enforce_defender_family2(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("misaligned read-back fails closed");
    assert_wire_valid(&out_misaligned.evaluation.report);
    assert!(out_misaligned.settings_repaired.is_empty(), "misaligned read-back must never report repaired");
    assert!(
        out_misaligned.settings_failed_readback.is_empty(),
        "misaligned read-back is an error, not managed_elsewhere"
    );
    assert_eq!(out_misaligned.write_errors.len(), 1);
    assert!(out_misaligned.write_errors[0].1.contains("asr_parallel_list_mismatch"));
    assert_eq!(out_misaligned.evaluation.report.settings[&asr_key(RULE_14_SAFE_MODE)].state, ComplianceState::Error);
    assert_eq!(
        out_misaligned.evaluation.report.settings[&asr_key(RULE_14_SAFE_MODE)].reason.as_deref(),
        Some("read_error")
    );

    // Inject conflicting duplicate GUID on read-back -> MUST fail closed (`asr_duplicate_conflicting_guid`).
    set_asr_in_backend(&mut backend, RULE_14_SAFE_MODE, 0);
    let mut dup_prefs = backend.snapshot.preferences.as_ref().expect("prefs").clone();
    dup_prefs.asr_rule_ids.as_mut().expect("ids").push(RULE_14_SAFE_MODE.to_owned());
    dup_prefs.asr_rule_actions.as_mut().expect("actions").push(1); // conflicts with 0
    backend.push_pref_read_override(Ok(dup_prefs));

    let out_dup = enforce_defender_family2(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("duplicate conflicting GUID fails closed");
    assert_wire_valid(&out_dup.evaluation.report);
    assert!(out_dup.settings_repaired.is_empty());
    assert_eq!(out_dup.write_errors.len(), 1);
    assert!(out_dup.write_errors[0].1.contains("asr_duplicate_conflicting_guid"));
    assert_eq!(out_dup.evaluation.report.settings[&asr_key(RULE_14_SAFE_MODE)].state, ComplianceState::Error);
}

#[test]
fn p2_2c_df_23_df_27_asr_unmet_dependencies_cloud_realtime_and_warn_versions() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        // Older Defender platform (< 4.18.2008.9) and engine (< 1.1.17400.5) for `DF-23` warn dependency check.
        st.product_version = Some("4.18.1807.18075".to_owned());
        st.engine_version = Some("1.1.15000.2".to_owned());
    }
    if let Some(prefs) = backend.prefs_mut() {
        // Real-time protection off and cloud protection off while Defender remains Active.
        prefs.disable_realtime_monitoring = Some(true);
        prefs.maps_reporting = Some(0);
    }
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
    set_asr_in_backend(&mut backend, RULE_7_PREVALENCE_CLOUD, 0);
    set_asr_in_backend(&mut backend, RULE_8_OBFUSCATED_CLOUD, 0);
    set_asr_in_backend(&mut backend, RULE_19_RANSOMWARE_CLOUD, 0);

    let mut overrides = BTreeMap::new();
    overrides.insert(rule_id(RULE_4_ADOBE), ScalarOverride::unlocked(AsrRuleMode::Warn));
    overrides.insert(rule_id(RULE_7_PREVALENCE_CLOUD), ScalarOverride::unlocked(AsrRuleMode::Block));
    overrides.insert(rule_id(RULE_8_OBFUSCATED_CLOUD), ScalarOverride::unlocked(AsrRuleMode::Audit));
    overrides.insert(rule_id(RULE_19_RANSOMWARE_CLOUD), ScalarOverride::unlocked(AsrRuleMode::Warn));
    let pol = compile_policy(Some(DefenderPolicyDocument { asr_rules: overrides, ..Default::default() }));

    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    let out = enforce_defender_family2(
        &mut backend,
        &pol.settings,
        pol.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("unmet dependencies pass");
    assert_wire_valid(&out.evaluation.report);
    assert_eq!(out.writes_attempted, 1, "agent still writes rules even when dependencies are unmet");
    assert_eq!(out.settings_repaired.len(), 4);

    // Rule 4 (`warn`, non-cloud): Repaired + realtime_protection_off + warn_requires_platform + warn_requires_engine.
    let r4 = &out.evaluation.report.settings[&asr_key(RULE_4_ADOBE)];
    assert_eq!(r4.state, ComplianceState::Repaired);
    assert!(r4.unmet_dependencies.contains(&dependency_code::REALTIME_PROTECTION_OFF.to_owned()));
    assert!(r4.unmet_dependencies.contains(&dependency_code::WARN_REQUIRES_PLATFORM.to_owned()));
    assert!(r4.unmet_dependencies.contains(&dependency_code::WARN_REQUIRES_ENGINE.to_owned()));
    assert!(!r4.unmet_dependencies.contains(&dependency_code::CLOUD_PROTECTION_OFF.to_owned()));

    // Rules 7 & 8 (cloud-required, non-warn): Repaired + realtime_protection_off + cloud_protection_off.
    for cloud_guid in [RULE_7_PREVALENCE_CLOUD, RULE_8_OBFUSCATED_CLOUD] {
        let rep = &out.evaluation.report.settings[&asr_key(cloud_guid)];
        assert_eq!(rep.state, ComplianceState::Repaired);
        assert!(rep.unmet_dependencies.contains(&dependency_code::CLOUD_PROTECTION_OFF.to_owned()));
        assert!(rep.unmet_dependencies.contains(&dependency_code::REALTIME_PROTECTION_OFF.to_owned()));
        assert!(!rep.unmet_dependencies.contains(&dependency_code::WARN_REQUIRES_PLATFORM.to_owned()));
    }

    // Rule 19 (cloud-required AND `warn`): Repaired + all four unmet dependency codes.
    let r19 = &out.evaluation.report.settings[&asr_key(RULE_19_RANSOMWARE_CLOUD)];
    assert_eq!(r19.state, ComplianceState::Repaired);
    assert!(r19.unmet_dependencies.contains(&dependency_code::REALTIME_PROTECTION_OFF.to_owned()));
    assert!(r19.unmet_dependencies.contains(&dependency_code::CLOUD_PROTECTION_OFF.to_owned()));
    assert!(r19.unmet_dependencies.contains(&dependency_code::WARN_REQUIRES_PLATFORM.to_owned()));
    assert!(r19.unmet_dependencies.contains(&dependency_code::WARN_REQUIRES_ENGINE.to_owned()));
}

#[test]
fn p2_2c_df_61_stricter_local_asr_preserved_under_builtin_and_lowered_on_explicit_override() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    // Machine already has Rule 4 = `block` (1) and Rule 5 = `warn` (6), both stricter than built-in `audit` (2).
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 1);
    set_asr_in_backend(&mut backend, RULE_5_OFFICE_CHILD, 6);

    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // 1. Built-in floor -> ZERO writes, both Compliant with their stricter actual values (`DF-61`, `DF-54`).
    let builtin = compile_policy(None);
    let out1 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("stricter floor pass");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 0);
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Compliant);
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].actual, Some(Value::Str("block".to_owned())));
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_5_OFFICE_CHILD)].state, ComplianceState::Compliant);
    assert_eq!(
        out1.evaluation.report.settings[&asr_key(RULE_5_OFFICE_CHILD)].actual,
        Some(Value::Str("warn".to_owned()))
    );

    // 2. Explicit tenant policy sets Rule 4 = `audit` and Rule 5 = `off` -> held exact (`DF-61`).
    let mut overrides = BTreeMap::new();
    overrides.insert(rule_id(RULE_4_ADOBE), ScalarOverride::unlocked(AsrRuleMode::Audit));
    overrides.insert(rule_id(RULE_5_OFFICE_CHILD), ScalarOverride::unlocked(AsrRuleMode::Off));
    let explicit = compile_policy(Some(DefenderPolicyDocument { asr_rules: overrides, ..Default::default() }));

    let out2 = enforce_defender_family2(
        &mut backend,
        &explicit.settings,
        explicit.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("explicit lower pass");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 1);
    assert_eq!(out2.settings_repaired.len(), 2);
    let stored = asr_map_from_prefs(&backend);
    assert_eq!(stored[RULE_4_ADOBE], 2);
    assert_eq!(stored[RULE_5_OFFICE_CHILD], 0);
    assert_eq!(out2.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Repaired);
    assert_eq!(out2.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].actual, Some(Value::Str("block".to_owned())));
}

#[test]
fn p2_2c_df_22_configmgr_rule3_builtin_block_not_enforced_while_siblings_enforce() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.registry.managed_defender_product_type = Some(7); // Configuration Manager
    // Both Rule 3 (WMI persistence) and Rule 4 (Adobe) drifted to `off`.
    set_asr_in_backend(&mut backend, ASR_RULE_WMI_PERSISTENCE, 0);
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);

    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // 1. Built-in policy: Rule 3 MUST NOT be written (`not_enforced(configuration_manager)`), while Rule 4 IS written.
    let builtin = compile_policy(None);
    let out1 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("configmgr builtin pass");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 1);
    assert_eq!(
        backend.recorded_asr_writes[0],
        vec![DefenderAsrRuleWrite { rule_id: rule_id(RULE_4_ADOBE), mode: WritableAsrRuleMode::Audit }]
    );
    let r3 = &out1.evaluation.report.settings[&asr_key(ASR_RULE_WMI_PERSISTENCE)];
    assert_eq!(r3.state, ComplianceState::NotEnforced);
    assert_eq!(r3.reason.as_deref(), Some("configuration_manager"));
    assert_eq!(asr_map_from_prefs(&backend)[ASR_RULE_WMI_PERSISTENCE], 0);

    // 2. Explicit tenant override sets Rule 3 = `audit` -> enforced cleanly under ConfigMgr.
    let mut overrides = BTreeMap::new();
    overrides.insert(rule_id(ASR_RULE_WMI_PERSISTENCE), ScalarOverride::unlocked(AsrRuleMode::Audit));
    let explicit = compile_policy(Some(DefenderPolicyDocument { asr_rules: overrides, ..Default::default() }));

    let out2 = enforce_defender_family2(
        &mut backend,
        &explicit.settings,
        explicit.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("configmgr explicit pass");
    assert_wire_valid(&out2.evaluation.report);
    assert_eq!(out2.writes_attempted, 1);
    assert_eq!(asr_map_from_prefs(&backend)[ASR_RULE_WMI_PERSISTENCE], 2);
    assert_eq!(out2.evaluation.report.settings[&asr_key(ASR_RULE_WMI_PERSISTENCE)].state, ComplianceState::Repaired);
}

#[test]
fn p2_2c_df_24_df_60_server_2019_undeclared_zero_writes_and_rule3_rule17_rule18_applicability() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.security_center_available = Some(false);
    backend.snapshot.registered_antivirus.clear();
    if let Some(prefs) = backend.prefs_mut() {
        prefs.asr_rule_ids = None;
        prefs.asr_rule_actions = None;
    }

    let server_profile = server_2019_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // 1. Server 2019 with built-in `server_primary_antivirus = undeclared` -> ZERO writes (`DF-60`).
    let builtin = compile_policy(None);
    let out_undec = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &server_profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("server undeclared");
    assert_wire_valid(&out_undec.evaluation.report);
    assert_eq!(out_undec.writes_attempted, 0, "DF-60: zero writes on Server undeclared");
    assert!(backend.recorded_asr_writes.is_empty());
    assert_eq!(out_undec.evaluation.report.settings[&asr_key(RULE_1_DRIVERS)].state, ComplianceState::NotEnforced);
    assert_eq!(
        out_undec.evaluation.report.settings[&asr_key(RULE_1_DRIVERS)].reason.as_deref(),
        Some("server_antivirus_undeclared")
    );
    assert_eq!(
        out_undec.evaluation.report.settings[&asr_key(ASR_RULE_WMI_PERSISTENCE)].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out_undec.evaluation.report.settings[&asr_key(ASR_RULE_WMI_PERSISTENCE)].reason.as_deref(),
        Some("unsupported_os_version")
    );
    assert_eq!(
        out_undec.evaluation.report.settings[&asr_key(ASR_RULE_OFFICE_MACRO_WIN32)].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out_undec.evaluation.report.settings[&asr_key(ASR_RULE_OFFICE_MACRO_WIN32)].reason.as_deref(),
        Some("client_only")
    );

    // 2. Server 2019 with `server_primary_antivirus = third_party` -> ZERO writes (`managed_elsewhere(other_antivirus)`).
    let third_party = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
        ..Default::default()
    }));
    let out_3p = enforce_defender_family2(
        &mut backend,
        &third_party.settings,
        third_party.sha256,
        DEFENDER_SCHEMA_V1_0,
        &server_profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("server third_party");
    assert_eq!(out_3p.writes_attempted, 0);
    assert_eq!(out_3p.evaluation.report.settings[&asr_key(RULE_1_DRIVERS)].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out_3p.evaluation.report.settings[&asr_key(RULE_1_DRIVERS)].owner, Some(PolicyOwner::OtherAntivirus));

    // 3. Server 2019 with `server_primary_antivirus = defender` -> writes ONLY the 16 applicable managed rules!
    //    Rule 3 (`build 17763 < 18362`), Rule 18 (`client_only`), and Rule 17 (`builtin unmanaged`) are NEVER written.
    let srv_def = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        ..Default::default()
    }));
    let out_srv = enforce_defender_family2(
        &mut backend,
        &srv_def.settings,
        srv_def.sha256,
        DEFENDER_SCHEMA_V1_0,
        &server_profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("server defender");
    assert_wire_valid(&out_srv.evaluation.report);
    assert_eq!(out_srv.writes_attempted, 1);
    assert_eq!(out_srv.settings_repaired.len(), 16);
    let stored = asr_map_from_prefs(&backend);
    assert_eq!(stored.len(), 16);
    assert!(!stored.contains_key(ASR_RULE_WMI_PERSISTENCE), "DF-24: Rule 3 MUST NOT be written on Server 2019 (17763)");
    assert!(!stored.contains_key(ASR_RULE_OFFICE_MACRO_WIN32), "DF-24: Rule 18 MUST NOT be written on Server");
    assert!(!stored.contains_key(ASR_RULE_WEBSHELL_SERVER), "DF-21: Rule 17 builtin unmanaged must not be written");
    assert_eq!(
        out_srv.evaluation.report.settings[&asr_key(ASR_RULE_WEBSHELL_SERVER)].state,
        ComplianceState::Compliant
    );

    // 4. Explicit tenant override enables Rule 17 (Webshell) = `audit` on Server 2019 -> written on Server!
    let mut srv_overrides = BTreeMap::new();
    srv_overrides.insert(rule_id(ASR_RULE_WEBSHELL_SERVER), ScalarOverride::unlocked(AsrRuleMode::Audit));
    let srv_r17 = compile_policy(Some(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        asr_rules: srv_overrides,
        ..Default::default()
    }));
    let out_r17 = enforce_defender_family2(
        &mut backend,
        &srv_r17.settings,
        srv_r17.sha256,
        DEFENDER_SCHEMA_V1_0,
        &server_profile,
        &make_ctx(4, now + 180_000),
        &mut state,
    )
    .expect("server rule 17 explicit");
    assert_eq!(out_r17.writes_attempted, 1);
    assert_eq!(asr_map_from_prefs(&backend).get(ASR_RULE_WEBSHELL_SERVER), Some(&2));

    // 5. Windows 10 1809 client (`build 17763`): Rule 3 (`unsupported_os_version`) and Rule 17 (`server_only`)
    //    are NOT written, while Rule 18 (`client_only`) IS written.
    let mut client_1809 = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = client_1809.prefs_mut() {
        prefs.asr_rule_ids = None;
        prefs.asr_rule_actions = None;
    }
    let mut state_1809 = DefenderEnforcementState::default();
    let out_1809 = enforce_defender_family2(
        &mut client_1809,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &win10_1809_profile(),
        &make_ctx(5, now),
        &mut state_1809,
    )
    .expect("win10 1809");
    assert_eq!(out_1809.writes_attempted, 1);
    assert_eq!(out_1809.settings_repaired.len(), 17);
    let stored_1809 = asr_map_from_prefs(&client_1809);
    assert!(!stored_1809.contains_key(ASR_RULE_WMI_PERSISTENCE));
    assert!(!stored_1809.contains_key(ASR_RULE_WEBSHELL_SERVER));
    assert_eq!(stored_1809.get(ASR_RULE_OFFICE_MACRO_WIN32), Some(&2));
}

#[test]
fn p2_2c_df_40_per_rule_gpo_asr_suppression_leaves_sibling_rules_enforceable_and_recovers() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    // Both Rule 4 and Rule 13 drifted to `off` (0).
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
    set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
    // GPO owns ONLY Rule 13 (uppercase GUID in registry to verify canonical normalization).
    backend.snapshot.registry.gpo_asr_rules_toggle = Some(1);
    backend.snapshot.registry.gpo_asr_rule_guids = vec![RULE_13_PSEXEC_WMI.to_ascii_uppercase()];

    let builtin = compile_policy(None);
    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // Cycle 1: Rule 13 is suppressed with zero writes (`managed_elsewhere(group_policy)`), while Rule 4 IS repaired.
    let out1 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("per-rule GPO cycle 1");
    assert_wire_valid(&out1.evaluation.report);
    assert_eq!(out1.writes_attempted, 1);
    assert_eq!(
        backend.recorded_asr_writes[0],
        vec![DefenderAsrRuleWrite { rule_id: rule_id(RULE_4_ADOBE), mode: WritableAsrRuleMode::Audit }]
    );
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].owner, Some(PolicyOwner::GroupPolicy));
    assert_eq!(asr_map_from_prefs(&backend)[RULE_13_PSEXEC_WMI], 0, "GPO-owned rule was not written");

    // Cycle 2: repeat with GPO still in place -> ZERO writes.
    let out2 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("per-rule GPO cycle 2");
    assert_eq!(out2.writes_attempted, 0);
    assert_eq!(out2.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::ManagedElsewhere);

    // Cycle 3: GPO toggle explicitly set to `0` (disabled) -> GPO no longer owns Rule 13 -> written & repaired.
    backend.snapshot.registry.gpo_asr_rules_toggle = Some(0);
    let out3 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(3, now + 120_000),
        &mut state,
    )
    .expect("GPO disabled recovery");
    assert_eq!(out3.writes_attempted, 1);
    assert_eq!(out3.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Repaired);
    assert_eq!(asr_map_from_prefs(&backend)[RULE_13_PSEXEC_WMI], 2);

    // Cycle 4: GPO re-asserted then removed -> clean suppression and recovery on key removal.
    set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
    backend.snapshot.registry.gpo_asr_rules_toggle = Some(1);
    let out4 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, now + 180_000),
        &mut state,
    )
    .expect("GPO re-asserted");
    assert_eq!(out4.writes_attempted, 0);

    backend.snapshot.registry.gpo_asr_rules_toggle = None;
    backend.snapshot.registry.gpo_asr_rule_guids.clear();
    let out5 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(5, now + 240_000),
        &mut state,
    )
    .expect("GPO removed recovery");
    assert_eq!(out5.writes_attempted, 1);
    assert_eq!(out5.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Repaired);
}

#[test]
fn p2_2c_df_38_df_39_df_41_df_55_asr_apparent_success_mdm_and_unknown_suppression() {
    let profile = win11_profile();
    let builtin = compile_policy(None);
    let now = base_time_ms();

    // Part A: Partial batch where Rule 4 holds and Rule 13 is silently ignored by MDM (`Policy Manager\ASRRules`).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
        set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
        backend.silent_ignore_settings.insert(asr_key(RULE_13_PSEXEC_WMI));
        for key in parse_policy_manager_asr_keys(&format!("{}=0", RULE_13_PSEXEC_WMI.to_ascii_uppercase())) {
            backend.snapshot.registry.mdm_policy_manager_settings.insert(key);
        }
        let mut state = DefenderEnforcementState::default();

        // Cycle 1: 1 batched Add; Rule 4 -> Repaired, Rule 13 -> ManagedElsewhere(mdm) (never `drift`).
        let out1 = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("mdm cycle 1");
        assert_wire_valid(&out1.evaluation.report);
        assert_eq!(out1.writes_attempted, 1);
        assert_eq!(out1.settings_repaired, vec![asr_key(RULE_4_ADOBE)]);
        assert_eq!(out1.settings_failed_readback, vec![(asr_key(RULE_13_PSEXEC_WMI), PolicyOwner::Mdm)]);
        assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Repaired);
        assert_eq!(
            out1.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state,
            ComplianceState::ManagedElsewhere
        );
        assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].owner, Some(PolicyOwner::Mdm));

        // Serialize and reload state (`DF-55`) -> suppression survives restart with zero retries (`DF-41`).
        let bytes = state.to_canonical_bytes().expect("encode state");
        let mut reloaded = DefenderEnforcementState::from_bytes(&bytes).expect("decode state");
        assert_eq!(reloaded, state);

        let out2 = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now + 3_600_000),
            &mut reloaded,
        )
        .expect("mdm cycle 2 post-restart");
        assert_eq!(out2.writes_attempted, 0, "DF-41: MDM-owned ASR rule must not retry in a loop");
        assert_eq!(out2.settings_suppressed_no_write, vec![asr_key(RULE_13_PSEXEC_WMI)]);
        assert_eq!(out2.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].owner, Some(PolicyOwner::Mdm));

        // MDM Policy Manager entry removed and write now holds -> suppression lifts and Rule 13 repairs.
        backend.snapshot.registry.mdm_policy_manager_settings.clear();
        backend.silent_ignore_settings.clear();
        let out3 = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(3, now + 7_200_000),
            &mut reloaded,
        )
        .expect("mdm removed recovery");
        assert_eq!(out3.writes_attempted, 1);
        assert_eq!(out3.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Repaired);
    }

    // Part B: Unknown owner (no MDM, no GPO; silent `S_OK` refusal) -> retried at most once per 24 h (`DF-41`).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
        backend.silent_ignore_settings.insert(asr_key(RULE_13_PSEXEC_WMI));
        let mut state = DefenderEnforcementState::default();

        let out1 = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("unknown cycle 1");
        assert_eq!(out1.writes_attempted, 1);
        assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].owner, Some(PolicyOwner::Unknown));

        // 23h 59m 59s later -> still suppressed (0 writes).
        let out2 = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now + UNKNOWN_RETRY_INTERVAL_MS - 1_000),
            &mut state,
        )
        .expect("unknown before 24h");
        assert_eq!(out2.writes_attempted, 0);
        assert_eq!(out2.settings_suppressed_no_write, vec![asr_key(RULE_13_PSEXEC_WMI)]);

        // Exactly 24h later -> retried once (`DF-41`).
        let out3 = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(3, now + UNKNOWN_RETRY_INTERVAL_MS),
            &mut state,
        )
        .expect("unknown at 24h");
        assert_eq!(out3.writes_attempted, 1);
        assert_eq!(out3.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].owner, Some(PolicyOwner::Unknown));
    }
}

#[test]
fn p2_2c_df_53_asr_flapping_three_repairs_in_seven_days_per_rule_and_24h_cap() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    let builtin = compile_policy(None);
    let profile = win11_profile();
    let t0 = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    // Repairs 1, 2, 3 on Rule 13 within 7 days.
    for i in 0..3i64 {
        set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
        let ts = t0 + i * 3_600_000;
        let out = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx((i + 1) as u64, ts),
            &mut state,
        )
        .expect("asr flap repair");
        assert_eq!(out.writes_attempted, 1);
        assert_eq!(out.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Repaired);
    }
    let t3 = t0 + 2 * 3_600_000;
    assert_eq!(state.recent_repair_count(&asr_key(RULE_13_PSEXEC_WMI), t3), 3);

    // 4th drift on Rule 13 AND concurrent drift on Rule 4 (30 min later):
    // Rule 13 is flapping-suppressed (`managed_elsewhere(unknown)`, zero writes), while Rule 4 IS repaired!
    set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
    let out4 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(4, t3 + 1_800_000),
        &mut state,
    )
    .expect("flapping suppressed cycle");
    assert_wire_valid(&out4.evaluation.report);
    assert_eq!(out4.writes_attempted, 1);
    assert_eq!(
        backend.recorded_asr_writes.last().expect("batch"),
        &vec![DefenderAsrRuleWrite { rule_id: rule_id(RULE_4_ADOBE), mode: WritableAsrRuleMode::Audit }]
    );
    assert_eq!(out4.settings_suppressed_no_write, vec![asr_key(RULE_13_PSEXEC_WMI)]);
    assert_eq!(out4.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out4.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].owner, Some(PolicyOwner::Unknown));
    assert_eq!(out4.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Repaired);

    // 24 hours later: Rule 13 gets ONE daily retry (`DF-53`).
    let out5 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(5, t3 + UNKNOWN_RETRY_INTERVAL_MS),
        &mut state,
    )
    .expect("flapping 24h retry");
    assert_eq!(out5.writes_attempted, 1);
    assert_eq!(out5.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Repaired);

    // Past 7 days: old repair history expires cleanly.
    let t_later = t3 + UNKNOWN_RETRY_INTERVAL_MS + FLAPPING_WINDOW_MS + 60_000;
    set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
    let out6 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(6, t_later),
        &mut state,
    )
    .expect("post-7d repair");
    assert_eq!(out6.writes_attempted, 1);
    assert_eq!(state.recent_repair_count(&asr_key(RULE_13_PSEXEC_WMI), t_later), 1);
}

#[test]
fn p2_2c_df_10_df_51_asr_batch_failure_isolation_and_two_failure_mid_cycle_abort() {
    let builtin = compile_policy(None);
    let profile = win11_profile();
    let now = base_time_ms();

    // Case 1 (`DF-10`): batch fails once -> fallback isolates rules so healthy Rule 4 still repairs while
    // failing Rule 13 reports in `write_errors` without blocking Rule 4.
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
        set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
        // Sorted GUID order: RULE_4 (`7674ba52`) < RULE_13 (`d1e49aac`).
        backend
            .asr_write_actions
            .push_back(SimulatedWriteAction::Fail(DefenderWriteError::Failed("batch rejected".to_owned())));
        backend.asr_write_actions.push_back(SimulatedWriteAction::Apply); // Rule 4 succeeds
        backend.asr_write_actions.push_back(SimulatedWriteAction::Fail(DefenderWriteError::TimedOut)); // Rule 13 fails

        let mut state = DefenderEnforcementState::default();
        let out = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(1, now),
            &mut state,
        )
        .expect("isolated failure pass");
        assert_wire_valid(&out.evaluation.report);
        assert!(!out.aborted_defender_inactive);
        assert_eq!(out.writes_attempted, 3);
        assert_eq!(out.settings_repaired, vec![asr_key(RULE_4_ADOBE)]);
        assert_eq!(out.write_errors.len(), 1);
        assert_eq!(out.write_errors[0].0, asr_key(RULE_13_PSEXEC_WMI));
        assert_eq!(out.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Repaired);
        assert_eq!(out.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Drift);
    }

    // Case 2 (`DF-51`): Defender stops mid-cycle -> 2 consecutive failures trigger status re-read and abort
    // under section 8 without trying the remaining drifted rules.
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
        set_asr_in_backend(&mut backend, RULE_5_OFFICE_CHILD, 0);
        set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);
        set_asr_in_backend(&mut backend, RULE_14_SAFE_MODE, 0);
        backend
            .asr_write_actions
            .push_back(SimulatedWriteAction::FailAndStopDefender(DefenderWriteError::Failed("0x800106ba".to_owned())));
        backend.asr_write_actions.push_back(SimulatedWriteAction::Fail(DefenderWriteError::TimedOut));

        let mut state = DefenderEnforcementState::default();
        let out = enforce_defender_family2(
            &mut backend,
            &builtin.settings,
            builtin.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &make_ctx(2, now),
            &mut state,
        )
        .expect("mid-cycle stop abort");
        assert_wire_valid(&out.evaluation.report);
        assert!(out.aborted_defender_inactive, "DF-51: must abort after 2 failures reveal Defender stopped");
        assert_eq!(out.writes_attempted, 2, "must stop after 2nd failure instead of trying all 4 rules");
        assert_eq!(out.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::DefenderOff);
    }
}

#[test]
fn p2_2c_df_51_unified_families_1_and_2_cycle_enforces_both_without_interference() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(prefs) = backend.prefs_mut() {
        prefs.pua_protection = Some(0);
        prefs.cloud_extended_timeout_s = Some(10);
    }
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
    set_asr_in_backend(&mut backend, RULE_13_PSEXEC_WMI, 0);

    let builtin = compile_policy(None);
    let profile = win11_profile();
    let now = base_time_ms();
    let mut state = DefenderEnforcementState::default();

    let out1 = enforce_defender_cycle(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
        DefenderEnforcementScope::Families1And2,
    )
    .expect("unified cycle 1");
    assert_wire_valid(&out1.evaluation.report);
    // 2 scalar writes + 1 batched ASR Add = 3 writes total.
    assert_eq!(out1.writes_attempted, 3);
    assert_eq!(out1.settings_repaired.len(), 4);
    assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&asr_key(RULE_13_PSEXEC_WMI)].state, ComplianceState::Repaired);

    // Immediate second pass -> 0 writes across both families (`DF-54`).
    let out2 = enforce_defender_cycle(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
        DefenderEnforcementScope::Families1And2,
    )
    .expect("unified cycle 2");
    assert_eq!(out2.writes_attempted, 0);
    assert!(out2.settings_repaired.is_empty());
}

#[test]
fn h02_05_df_10_df_38_df_56_asr_post_write_readback_failure_reports_error_not_drift() {
    let profile = win11_profile();
    let now = base_time_ms();
    let builtin = compile_policy(None);

    let mut backend = SimulatedDefenderBackend::default_win11();
    set_asr_in_backend(&mut backend, RULE_4_ADOBE, 0);
    // Batch write succeeds, then post-write preference read-back fails.
    backend.push_pref_read_override(Err("transient WMI readback failure".to_owned()));

    let mut state = DefenderEnforcementState::default();
    let out1 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(1, now),
        &mut state,
    )
    .expect("asr cycle 1");
    assert_wire_valid(&out1.evaluation.report);

    let r4 = &out1.evaluation.report.settings[&asr_key(RULE_4_ADOBE)];
    assert_eq!(r4.state, ComplianceState::Error, "H02-05: ASR failed post-write read-back must report Error");
    assert_eq!(r4.reason.as_deref(), Some("readback_failed"));
    assert_eq!(r4.owner, None);
    assert_eq!(r4.actual, None);
    assert!(!state.suppressed.contains_key(&asr_key(RULE_4_ADOBE)));

    // Next cycle recovers to Compliant with 0 writes.
    let out2 = enforce_defender_family2(
        &mut backend,
        &builtin.settings,
        builtin.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &make_ctx(2, now + 60_000),
        &mut state,
    )
    .expect("asr cycle 2");
    assert_eq!(out2.writes_attempted, 0);
    assert_eq!(out2.evaluation.report.settings[&asr_key(RULE_4_ADOBE)].state, ComplianceState::Compliant);
}
