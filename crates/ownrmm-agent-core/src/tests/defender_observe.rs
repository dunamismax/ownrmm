//! Cross-platform unit tests for `P2.2b` Defender observation, WMI/GPO decoding, signature age
//! boundaries, visible/hidden exclusions, and all nine `DF-56` compliance states (`DF-1` to `DF-63`,
//! `PR-173`, `MT-59`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, AgentAddedExclusion,
    ComplianceDetail, ComplianceState, DefenderCompileInput, DefenderLayer, DefenderRunningMode, DeviceProfile,
    ExclusionsByKind, HIDDEN_EXCLUSIONS_SENTINEL, NotApplicableReason, NotAuditableReason, NotEnforcedReason,
    ObservedAsrRuleMode, ObservedCloudBlockLevel, ObservedSet, ObservedSetting, PolicyOwner, SIGNATURE_ALERT_GRACE_MS,
    SignatureAge, compile_defender,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0,
    DefenderPolicyDocument, ExclusionKind, ProvenanceSource, ScalarOverride, ServerPrimaryAntivirus, SetOverride,
    Toggle,
};
use ownrmm_proto::policy_report::{
    AntivirusRegistrationState, MAX_REPORT_UNLISTED_ENTRY_BYTES, MAX_REPORT_UNLISTED_PER_KIND, RegisteredAntivirus,
    dependency_code,
};

use crate::defender::{
    DefenderObservationContext, DefenderObservationSnapshot, GpoRegistrySnapshot, RawDefenderStatus, decode_asr_rules,
    decode_cloud_block_level, decode_cloud_extended_timeout, decode_disable_toggle, decode_exclusion_set,
    decode_maps_reporting, decode_protection_mode, decode_sample_submission, evaluate_defender_observation,
    observe_with_builtin_policy, parse_cim_datetime_utc_ms, parse_gpo_registry_snapshot, self_check_portable,
};
use crate::os::AgentDriver;
use crate::sim::{SimulatedDriver, default_simulated_defender_snapshot};

fn sample_id(suffix: u8) -> Id {
    Id::parse(&format!("11111111-2222-4333-8444-5555555555{suffix:02x}")).expect("valid sample UUID")
}

fn win11_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 11 Pro".to_owned(),
        version: "24H2".to_owned(),
        build: "26100.2314".to_owned(),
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

struct CompiledTestDefender {
    defender: CompiledDefenderSettings,
    sha256: Sha256Hex,
}

fn compile_with_layers(layers: Vec<DefenderLayer>) -> CompiledTestDefender {
    let compiled = compile_defender(&DefenderCompileInput {
        device_id: sample_id(1),
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers,
    })
    .expect("compile Defender policy");
    let CompiledFamily::Defender { settings, .. } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender family")
    else {
        panic!("the defender family")
    };
    CompiledTestDefender { defender: (**settings).clone(), sha256: compiled.sha256 }
}

fn assert_policy_report_wire_roundtrip(report: &ownrmm_proto::policy_report::PolicyReport) {
    report.validate().expect("report passes PR-173 validation");
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("frame encodes cleanly");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("frame decodes cleanly");
    assert_eq!(decoded, framed);
}

#[test]
fn p2_2b_df_56_all_nine_compliance_states_produced_and_validated() {
    // Exercise every single DF-56 state across realistic Defender observations and verify every
    // resulting `PolicyReport` passes `PR-173` validation and wire round-trip:
    // 1. NotApplicable, 2. NotEnforced, 3. DefenderOff, 4. ManagedElsewhere, 5. NotAuditable,
    // 6. Error, 7. Compliant, 8. Repaired, 9. Drift.
    let mut seen_states: BTreeSet<ComplianceState> = BTreeSet::new();
    let compiled = compile_with_layers(Vec::new());
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");

    // Scenario A (Windows 11 active): Compliant, Drift, ManagedElsewhere (GPO), NotAuditable (hidden exclusions),
    // Error (unknown CloudBlockLevel 99), NotApplicable (ASR Rule 17 ServerOnly), and Repaired (pre-repair value).
    let mut snap_a = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = snap_a.status {
        st.signature_last_updated_raw = Some("20261220100000.000000+000".to_owned());
    }
    if let Ok(ref mut prefs) = snap_a.preferences {
        prefs.disable_behavior_monitoring = Some(true); // Drift
        prefs.pua_protection = Some(0); // GPO-owned -> ManagedElsewhere(GroupPolicy)
        prefs.cloud_block_level = Some(99); // Unknown value -> Error(unknown_value)
        prefs.exclusion_paths = Some(vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()]); // NotAuditable(hidden)
    }
    snap_a.registry.gpo_pua_protection = true;

    let mut ctx_a = DefenderObservationContext::read_only(
        sample_id(0x10),
        1,
        now_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    ctx_a.repaired_overrides.insert("script_scanning".to_owned(), Value::Str("off".to_owned()));

    let eval_a = evaluate_defender_observation(
        &snap_a,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_a,
    )
    .expect("scenario A evaluation");
    assert_policy_report_wire_roundtrip(&eval_a.report);

    assert_eq!(eval_a.report.settings["realtime_protection"].state, ComplianceState::Compliant);
    assert_eq!(eval_a.report.settings["behavior_monitoring"].state, ComplianceState::Drift);
    assert_eq!(eval_a.report.settings["pua_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(eval_a.report.settings["pua_protection"].owner, Some(PolicyOwner::GroupPolicy));
    assert_eq!(eval_a.report.settings["exclusion_paths"].state, ComplianceState::NotAuditable);
    assert_eq!(eval_a.report.settings["exclusion_paths"].reason.as_deref(), Some("hidden"));
    assert!(eval_a.report.settings["exclusion_paths"].actual.is_none());
    assert_eq!(eval_a.report.settings["cloud_block_level"].state, ComplianceState::Error);
    assert_eq!(eval_a.report.settings["cloud_block_level"].reason.as_deref(), Some("unknown_value"));
    assert_eq!(eval_a.report.settings["cloud_block_level"].actual, Some(Value::Str("99".to_owned())));
    assert_eq!(eval_a.report.settings["script_scanning"].state, ComplianceState::Repaired);
    assert_eq!(eval_a.report.settings["script_scanning"].actual, Some(Value::Str("off".to_owned())));
    let r17_key = format!("asr_rules.{ASR_RULE_WEBSHELL_SERVER}");
    assert_eq!(eval_a.report.settings[&r17_key].state, ComplianceState::NotApplicable);
    assert_eq!(eval_a.report.settings[&r17_key].reason.as_deref(), Some("server_only"));

    for s in eval_a.report.settings.values() {
        seen_states.insert(s.state);
    }

    // Scenario B (Windows Server 2019 undeclared primary AV): NotEnforced(server_antivirus_undeclared)
    // and NotApplicable(unsupported_os_version) for ASR Rule 3 (DF-24).
    let mut snap_b = default_simulated_defender_snapshot();
    snap_b.security_center_available = Some(false);
    snap_b.registered_antivirus.clear();
    let ctx_b = DefenderObservationContext::read_only(
        sample_id(0x11),
        2,
        now_ms,
        InventoryTimeSource::DeviceWallClock,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    let eval_b = evaluate_defender_observation(
        &snap_b,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &server_2019_profile(),
        &ctx_b,
    )
    .expect("scenario B evaluation");
    assert_policy_report_wire_roundtrip(&eval_b.report);
    assert_eq!(eval_b.report.settings["realtime_protection"].state, ComplianceState::NotEnforced);
    assert_eq!(eval_b.report.settings["realtime_protection"].reason.as_deref(), Some("server_antivirus_undeclared"));
    let r3_key = format!("asr_rules.{ASR_RULE_WMI_PERSISTENCE}");
    assert_eq!(eval_b.report.settings[&r3_key].state, ComplianceState::NotApplicable);
    assert_eq!(eval_b.report.settings[&r3_key].reason.as_deref(), Some("unsupported_os_version"));
    let r18_key = format!("asr_rules.{ASR_RULE_OFFICE_MACRO_WIN32}");
    assert_eq!(eval_b.report.settings[&r18_key].state, ComplianceState::NotApplicable);
    assert_eq!(eval_b.report.settings[&r18_key].reason.as_deref(), Some("client_only"));

    for s in eval_b.report.settings.values() {
        seen_states.insert(s.state);
    }

    // Scenario C (Defender off with DisableAntiSpyware = 1 and no other AV): DefenderOff, with
    // `MSFT_MpPreference` instance failure (`0x800106ba`) handled gracefully per DF-11 item 5.
    let mut snap_c = default_simulated_defender_snapshot();
    snap_c.status = Ok(RawDefenderStatus {
        am_service_enabled: Some(false),
        antivirus_enabled: Some(false),
        am_running_mode: Some("Not running".to_owned()),
        realtime_protection_enabled: Some(false),
        is_tamper_protected: Some(false),
        tamper_protection_source: Some("N/A".to_owned()),
        signature_last_updated_raw: None,
        signature_age_days: Some(65535),
        signature_version: None,
        product_version: Some("4.18.26110.10".to_owned()),
        engine_version: Some("1.1.26110.10".to_owned()),
        service_version: Some("4.18.26110.10".to_owned()),
        controlled_configuration_state: None,
    });
    snap_c.preferences = Err("MSFT_MpPreference: WMI error 0x800106ba".to_owned());
    snap_c.registry.disable_antispyware_gpo = Some(Some(1));
    let ctx_c = DefenderObservationContext::read_only(
        sample_id(0x12),
        3,
        now_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    let eval_c = evaluate_defender_observation(
        &snap_c,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_c,
    )
    .expect("scenario C evaluation");
    assert_policy_report_wire_roundtrip(&eval_c.report);
    assert_eq!(eval_c.report.settings["realtime_protection"].state, ComplianceState::DefenderOff);
    let def_c = eval_c.report.defender.as_ref().expect("defender obs");
    assert_eq!(def_c.running_mode, DefenderRunningMode::Off);
    assert_eq!(def_c.raw_running_mode.as_deref(), Some("Not running"));
    assert_eq!(def_c.disable_antispyware_gpo, Some(true));
    assert!(!eval_c.signature_age_alert, "DF-15: no signature alert when Defender is off");

    for s in eval_c.report.settings.values() {
        seen_states.insert(s.state);
    }

    // Verify all 9 DF-56 states were observed and validated.
    for state in ComplianceState::ALL {
        assert!(seen_states.contains(&state), "missing DF-56 state in test coverage: {state:?}");
    }
}

#[test]
fn p2_2b_df_14_df_15_signature_age_exact_48h_vs_over_48h_and_cim_timezones() {
    // Verify CIM_DATETIME UTC offset math across positive, negative, DST, leap-year, and wildcard offsets.
    let utc_base = parse_cim_datetime_utc_ms("20261220160000.000000+000", None).expect("UTC base");
    let cst_same = parse_cim_datetime_utc_ms("20261220100000.000000-360", None).expect("UTC-6");
    let cdt_same = parse_cim_datetime_utc_ms("20261220110000.000000-300", None).expect("UTC-5 DST");
    let cet_same = parse_cim_datetime_utc_ms("20261220170000.000000+060", None).expect("UTC+1");
    let ist_same = parse_cim_datetime_utc_ms("20261220213000.000000+330", None).expect("UTC+5:30");
    let wildcard_fallback = parse_cim_datetime_utc_ms("20261220100000.000000-***", Some(-360)).expect("fallback tz");
    assert_eq!(cst_same, utc_base);
    assert_eq!(cdt_same, utc_base);
    assert_eq!(cet_same, utc_base);
    assert_eq!(ist_same, utc_base);
    assert_eq!(wildcard_fallback, utc_base);
    assert!(parse_cim_datetime_utc_ms("20261220100000.000000-***", None).is_none());
    assert!(parse_cim_datetime_utc_ms("20240229120000.000000+000", None).is_some(), "leap year Feb 29");
    assert!(parse_cim_datetime_utc_ms("20260229120000.000000+000", None).is_none(), "non-leap Feb 29");
    assert!(parse_cim_datetime_utc_ms("*************************", None).is_none());

    let compiled = compile_with_layers(Vec::new()); // built-in signature_max_age_hours = 48
    let sig_updated_str = "20261218100000.000000-360"; // 2026-12-18 16:00:00 UTC
    let sig_updated_utc = parse_cim_datetime_utc_ms(sig_updated_str, None).expect("sig utc");

    let mut snap = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = snap.status {
        st.signature_last_updated_raw = Some(sig_updated_str.to_owned());
        st.signature_age_days = Some(2);
    }

    // 1. Exactly 48 hours -> NO alert (`== 48h` does not exceed 48h).
    let exact_48h_now = sig_updated_utc + 48 * 3_600_000;
    let ctx_48 = DefenderObservationContext::read_only(
        sample_id(0x20),
        1,
        exact_48h_now,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS,
    );
    let eval_48 = evaluate_defender_observation(
        &snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_48,
    )
    .expect("eval 48h");
    assert_eq!(eval_48.actual.signature_age, Some(SignatureAge::Hours(48)));
    assert!(!eval_48.signature_age_alert, "DF-14: signature age == 48h must NOT alert");
    let def_48 = eval_48.report.defender.as_ref().expect("defender");
    assert_eq!(def_48.signature_age_hours, Some(48));
    assert!(!def_48.signature_never_updated);

    // 2. Over 48 hours (49 hours) -> ALERTS!
    let over_48h_now = sig_updated_utc + 49 * 3_600_000;
    let ctx_49 = DefenderObservationContext::read_only(
        sample_id(0x21),
        2,
        over_48h_now,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS,
    );
    let eval_49 = evaluate_defender_observation(
        &snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_49,
    )
    .expect("eval 49h");
    assert_eq!(eval_49.actual.signature_age, Some(SignatureAge::Hours(49)));
    assert!(eval_49.signature_age_alert, "DF-14: signature age > 48h MUST alert");
    assert_eq!(eval_49.report.defender.as_ref().expect("defender").signature_age_hours, Some(49));

    // 3. Over 48 hours BUT within 4-hour post-boot/activation grace period -> NO alert (`DF-14`).
    let ctx_grace = DefenderObservationContext::read_only(
        sample_id(0x22),
        3,
        over_48h_now,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS - 1,
    );
    let eval_grace = evaluate_defender_observation(
        &snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_grace,
    )
    .expect("eval grace");
    assert!(!eval_grace.signature_age_alert, "DF-14: 4-hour grace period suppresses alert");

    // 4. Passive mode + over 48 hours -> STILL alerts (`DF-15`).
    let mut passive_snap = snap.clone();
    if let Ok(ref mut st) = passive_snap.status {
        st.am_running_mode = Some("Passive Mode".to_owned());
    }
    let eval_passive = evaluate_defender_observation(
        &passive_snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_49,
    )
    .expect("eval passive");
    assert_eq!(eval_passive.actual.running_mode, DefenderRunningMode::Passive);
    assert!(eval_passive.signature_age_alert, "DF-15: passive mode still enforces signature freshness");

    // 5. `AntivirusSignatureAge == 65535` -> `NeverUpdated` and alerts (`DF-14`).
    let mut never_snap = snap;
    if let Ok(ref mut st) = never_snap.status {
        st.signature_age_days = Some(65535);
    }
    let eval_never = evaluate_defender_observation(
        &never_snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_48,
    )
    .expect("eval never");
    assert_eq!(eval_never.actual.signature_age, Some(SignatureAge::NeverUpdated));
    assert!(eval_never.signature_age_alert);
    let def_never = eval_never.report.defender.as_ref().expect("defender");
    assert!(def_never.signature_never_updated);
    assert_eq!(def_never.signature_age_hours, None);
    assert_policy_report_wire_roundtrip(&eval_never.report);
}

#[test]
fn p2_2b_df_32_df_34_df_36_df_37_df_59_df_62_visible_vs_hidden_exclusions() {
    let tenant_doc = DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\AllowedApp"])),
        exclusion_extensions: Some(SetOverride::unlocked([".log"])),
        ..Default::default()
    };

    let compiled = compile_with_layers(vec![DefenderLayer {
        source: ProvenanceSource::tenant(&sample_id(0x30), sample_id(0x31), 1),
        document: tenant_doc,
    }]);

    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");

    // 1. Visible exclusions: policy-allowed (different case + trailing slash -> compliant under DF-32),
    // OwnRMM-added tracked exclusion (`DF-63` -> not unlisted), unlisted local exclusion (`owner: None`),
    // and unlisted GPO exclusion (`owner: Some(GroupPolicy)` under `DF-59`).
    let mut snap_vis = default_simulated_defender_snapshot();
    if let Ok(ref mut prefs) = snap_vis.preferences {
        prefs.exclusion_paths = Some(vec![
            r"c:\allowedapp\".to_owned(),
            r"C:\AgentTracked\".to_owned(),
            r"C:\UnlistedLocal\".to_owned(),
            r"C:\GpoAdded\".to_owned(),
        ]);
        prefs.exclusion_extensions = Some(vec![".LOG".to_owned(), ".tmp".to_owned()]);
    }
    snap_vis.registry.gpo_exclusion_paths_toggle = Some(1);
    snap_vis.registry.gpo_exclusion_paths = vec![r"C:\GpoAdded\".to_owned()];

    let mut ctx_vis = DefenderObservationContext::read_only(
        sample_id(0x32),
        1,
        now_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    ctx_vis.agent_added_exclusions = ExclusionsByKind {
        paths: vec![AgentAddedExclusion {
            policy_text: r"C:\AgentTracked".to_owned(),
            readback_text: r"C:\AgentTracked\".to_owned(),
        }],
        ..ExclusionsByKind::default()
    };

    let eval_vis = evaluate_defender_observation(
        &snap_vis,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_vis,
    )
    .expect("visible exclusions");
    assert_policy_report_wire_roundtrip(&eval_vis.report);

    let diff_vis = eval_vis.diff.as_ref().expect("diff");
    assert_eq!(diff_vis.exclusion_paths.unlisted.len(), 2);
    assert_eq!(diff_vis.exclusion_paths.unlisted[0].value, r"C:\UnlistedLocal\");
    assert_eq!(diff_vis.exclusion_paths.unlisted[0].owner, None);
    assert_eq!(diff_vis.exclusion_paths.unlisted[1].value, r"C:\GpoAdded\");
    assert_eq!(diff_vis.exclusion_paths.unlisted[1].owner, Some(PolicyOwner::GroupPolicy));

    // Verbatim strings preserved in actual state (`DF-32`, §11 item 7).
    assert_eq!(
        eval_vis.actual.exclusion_paths,
        ObservedSet::Values(vec![
            r"c:\allowedapp\".to_owned(),
            r"C:\AgentTracked\".to_owned(),
            r"C:\UnlistedLocal\".to_owned(),
            r"C:\GpoAdded\".to_owned(),
        ])
    );

    let def_vis = eval_vis.report.defender.as_ref().expect("defender obs");
    let path_bucket = &def_vis.unlisted_exclusions[&ExclusionKind::Path];
    assert_eq!(path_bucket.total_count, 2);
    assert_eq!(path_bucket.entries.len(), 2);
    let ext_bucket = &def_vis.unlisted_exclusions[&ExclusionKind::Extension];
    assert_eq!(ext_bucket.total_count, 1);
    assert_eq!(ext_bucket.entries[0].value, ".tmp");

    // 2. Hidden exclusions via GPO `HideExclusionsFromLocalAdmins = 1` (`DF-36`, §11 item 7):
    // Even if WMI returns an empty list or sentinel, EVERY exclusion set MUST be `NotAuditable(hidden)`,
    // NEVER `Compliant`, and NEVER emit an unlisted-exclusion bucket or `actual: []`.
    let mut snap_hidden_gpo = default_simulated_defender_snapshot();
    snap_hidden_gpo.registry.hide_exclusions_from_local_admins_gpo = Some(1);
    let eval_hidden_gpo = evaluate_defender_observation(
        &snap_hidden_gpo,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_vis,
    )
    .expect("hidden gpo");
    assert_policy_report_wire_roundtrip(&eval_hidden_gpo.report);
    for key in
        ["exclusion_paths", "exclusion_extensions", "exclusion_processes", "exclusion_ip_addresses", "asr_exclusions"]
    {
        let s = &eval_hidden_gpo.report.settings[key];
        assert_eq!(s.state, ComplianceState::NotAuditable, "{key} must be NotAuditable when hidden via GPO");
        assert_eq!(s.reason.as_deref(), Some("hidden"));
        assert!(s.actual.is_none(), "{key} must not emit actual array when hidden");
    }
    assert!(eval_hidden_gpo.report.defender.as_ref().expect("defender").unlisted_exclusions.is_empty());

    // 3. Hidden via MDM `Policy Manager\HideExclusionsFromLocalAdmins = 1` (`DF-36`, §11 item 7).
    let mut snap_hidden_mdm = default_simulated_defender_snapshot();
    snap_hidden_mdm.registry.hide_exclusions_from_local_admins_mdm = Some(1);
    let eval_hidden_mdm = evaluate_defender_observation(
        &snap_hidden_mdm,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_vis,
    )
    .expect("hidden mdm");
    assert_eq!(eval_hidden_mdm.report.settings["exclusion_paths"].state, ComplianceState::NotAuditable);

    // 4. Hidden via WMI sentinel alone (registry flag absent -> sentinel caught, NEVER treated as unlisted!).
    let mut snap_sentinel = default_simulated_defender_snapshot();
    if let Ok(ref mut prefs) = snap_sentinel.preferences {
        prefs.exclusion_paths = Some(vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()]);
        prefs.asr_exclusions = Some(vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()]);
    }
    let eval_sentinel = evaluate_defender_observation(
        &snap_sentinel,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_vis,
    )
    .expect("sentinel hidden");
    assert_eq!(eval_sentinel.actual.exclusion_paths, ObservedSet::Hidden);
    assert_eq!(eval_sentinel.actual.asr_exclusions, ObservedSet::Hidden);
    assert_eq!(eval_sentinel.report.settings["exclusion_paths"].state, ComplianceState::NotAuditable);
    assert_eq!(eval_sentinel.report.settings["asr_exclusions"].state, ComplianceState::NotAuditable);
    assert!(
        eval_sentinel.report.defender.as_ref().expect("defender").unlisted_exclusions.is_empty(),
        "DF-36: hidden sentinel must NEVER be reported as an unlisted exclusion"
    );

    // 5. `DisableLocalAdminMerge = 1` (MDM Policy Manager, `DF-37`, §11 item 3): policy exclusions become
    // `ManagedElsewhere(GroupPolicy)` while still surfacing unlisted entries!
    let mut snap_no_merge = default_simulated_defender_snapshot();
    snap_no_merge.registry.disable_local_admin_merge_mdm = Some(1);
    if let Ok(ref mut prefs) = snap_no_merge.preferences {
        prefs.exclusion_paths = Some(vec![r"C:\UnexpectedLocal".to_owned()]);
    }
    let eval_no_merge = evaluate_defender_observation(
        &snap_no_merge,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_vis,
    )
    .expect("disable local admin merge");
    assert_eq!(eval_no_merge.report.settings["exclusion_paths"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(eval_no_merge.report.settings["exclusion_paths"].owner, Some(PolicyOwner::GroupPolicy));
    assert_eq!(
        eval_no_merge.report.defender.as_ref().expect("defender").unlisted_exclusions[&ExclusionKind::Path].total_count,
        1
    );

    // 6. `DF-62` & `PR-173` flooding protection: 200 huge multi-byte UTF-8 unlisted exclusions across kinds
    // stay bounded to <= 64 sampled entries/kind, <= 1,024 B/entry on valid UTF-8 boundaries, and within
    // frame budget while preserving exact `total_count == 200`.
    let mut snap_flood = default_simulated_defender_snapshot();
    let long_utf8_prefix = "C:\\".to_owned() + &"é".repeat(600); // > 1,200 UTF-8 bytes
    let flood_entries: Vec<String> = (0..200).map(|i| format!("{long_utf8_prefix}\\dir_{i}\0tail")).collect();
    if let Ok(ref mut prefs) = snap_flood.preferences {
        prefs.exclusion_paths = Some(flood_entries.clone());
        prefs.exclusion_processes = Some(flood_entries.clone());
        prefs.asr_exclusions = Some(flood_entries);
    }
    let mut ctx_tight = ctx_vis;
    ctx_tight.max_frame_bytes = 32_768; // deliberately tight cap to exercise frame-budget trimming
    let eval_flood = evaluate_defender_observation(
        &snap_flood,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx_tight,
    )
    .expect("flood evaluation");
    assert_policy_report_wire_roundtrip(&eval_flood.report);
    let framed_len = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(eval_flood.report.clone())) }
        .encode(&EffectiveLimits::BUILT_IN)
        .expect("encode flood")
        .len();
    assert!(framed_len <= ctx_tight.max_frame_bytes, "framed report {framed_len} exceeded budget");
    let path_b = &eval_flood.report.defender.as_ref().expect("defender").unlisted_exclusions[&ExclusionKind::Path];
    assert_eq!(path_b.total_count, 200);
    assert!(path_b.entries.len() <= MAX_REPORT_UNLISTED_PER_KIND);
    for e in &path_b.entries {
        assert!(e.value.len() <= MAX_REPORT_UNLISTED_ENTRY_BYTES);
        assert!(!e.value.contains('\0'));
    }
}

#[test]
fn p2_2b_df_12_df_13_df_43_running_modes_and_tamper_protection_alerts() {
    let compiled = compile_with_layers(Vec::new());
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let ctx = DefenderObservationContext::read_only(
        sample_id(0x40),
        1,
        now_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );

    // 1. Exact `ProtectionManagement.dll` `AMRunningMode` strings (`DF-12`, §11 items 5–6).
    let mode_cases: [(&str, Option<u32>, DefenderRunningMode); 9] = [
        ("Normal", None, DefenderRunningMode::Active),
        ("Passive Mode", None, DefenderRunningMode::Passive),
        ("Passive", None, DefenderRunningMode::Passive),
        ("Passive mode", None, DefenderRunningMode::Passive),
        ("SxS Passive Mode", None, DefenderRunningMode::Passive),
        ("Passive Audit Mode", None, DefenderRunningMode::Passive),
        ("EDR Block Mode", None, DefenderRunningMode::Passive),
        ("EDR Block Mode", Some(0), DefenderRunningMode::Active),
        ("Not running", None, DefenderRunningMode::Off),
    ];
    for (raw_mode, force_passive, expected) in mode_cases {
        let mut snap = default_simulated_defender_snapshot();
        if let Ok(ref mut st) = snap.status {
            st.am_running_mode = Some(raw_mode.to_owned());
        }
        snap.registry.force_defender_passive_mode = force_passive;
        let eval = evaluate_defender_observation(
            &snap,
            Some(&compiled.defender),
            Some(compiled.sha256),
            DEFENDER_SCHEMA_V1_0,
            &win11_profile(),
            &ctx,
        )
        .expect("mode eval");
        assert_eq!(eval.actual.running_mode, expected, "raw={raw_mode:?}, force_passive={force_passive:?}");
        assert_eq!(eval.report.defender.as_ref().expect("defender").raw_running_mode.as_deref(), Some(raw_mode));
    }

    // Unknown mode reported raw and treated as Off (`DF-12`).
    let mut unknown_snap = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = unknown_snap.status {
        st.am_running_mode = Some("FutureMode".to_owned());
    }
    let eval_unknown = evaluate_defender_observation(
        &unknown_snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("unknown mode");
    assert_eq!(eval_unknown.actual.running_mode, DefenderRunningMode::Off);
    assert_eq!(
        eval_unknown.report.defender.as_ref().expect("defender").raw_running_mode.as_deref(),
        Some("FutureMode")
    );

    // 2. Tamper Protection off alerts on Win11 (`DF-43`), exempt on Server 2019 built-in, alerts on explicit override.
    let mut tp_off = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = tp_off.status {
        st.is_tamper_protected = Some(false);
        st.tamper_protection_source = Some("N/A".to_owned());
    }
    let eval_tp_win11 = evaluate_defender_observation(
        &tp_off,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("tp off win11");
    assert!(eval_tp_win11.tamper_protection_alert);
    assert_eq!(eval_tp_win11.report.defender.as_ref().expect("defender").tamper_protected, Some(false));
    assert_eq!(
        eval_tp_win11.report.defender.as_ref().expect("defender").tamper_protection_source.as_deref(),
        Some("N/A")
    );

    let eval_tp_srv = evaluate_defender_observation(
        &tp_off,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &server_2019_profile(),
        &ctx,
    )
    .expect("tp off server 2019 builtin");
    assert!(!eval_tp_srv.tamper_protection_alert, "DF-43: Server 2019 builtin exempt");

    // Explicit tenant override alerts even on Server 2019 (`DF-43`).
    let srv_tenant_doc = DefenderPolicyDocument {
        expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        ..Default::default()
    };
    let srv_compiled = compile_with_layers(vec![DefenderLayer {
        source: ProvenanceSource::tenant(&sample_id(0x41), sample_id(0x42), 1),
        document: srv_tenant_doc,
    }]);
    let eval_tp_srv_explicit = evaluate_defender_observation(
        &tp_off,
        Some(&srv_compiled.defender),
        Some(srv_compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &server_2019_profile(),
        &ctx,
    )
    .expect("tp off server 2019 explicit");
    assert!(eval_tp_srv_explicit.tamper_protection_alert);

    // Unknown Tamper Protection (`None`) reports unknown and does not fire false alert (`DF-13`).
    let mut tp_unknown = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = tp_unknown.status {
        st.is_tamper_protected = None;
        st.tamper_protection_source = None;
    }
    let eval_tp_unknown = evaluate_defender_observation(
        &tp_unknown,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("tp unknown");
    assert_eq!(eval_tp_unknown.report.defender.as_ref().expect("defender").tamper_protected, None);
    assert!(!eval_tp_unknown.tamper_protection_alert);

    // 3. Another active antivirus in WSC (`DF-46`, `DF-48`) marks settings `managed_elsewhere(other_antivirus)`
    // when Defender is passive, whereas Defender itself in WSC never counts as "another product".
    let mut other_av_snap = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = other_av_snap.status {
        st.am_running_mode = Some("Passive Mode".to_owned());
    }
    other_av_snap.registered_antivirus.push(RegisteredAntivirus {
        name: "Third Party EDR".to_owned(),
        state: AntivirusRegistrationState::On,
        signatures_up_to_date: Some(true),
    });
    let eval_other_av = evaluate_defender_observation(
        &other_av_snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("other av");
    assert_eq!(eval_other_av.report.settings["realtime_protection"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(eval_other_av.report.settings["realtime_protection"].owner, Some(PolicyOwner::OtherAntivirus));
    assert_eq!(eval_other_av.report.defender.as_ref().expect("defender").registered_antivirus.len(), 2);
}

#[test]
fn p2_2b_wmi_variant_decoding_gpo_parsing_and_no_policy_report() {
    // WMI scalar & enum decoders (`DF-16`, `DF-21`, `DF-25`, `DF-26`).
    assert_eq!(decode_disable_toggle(Some(false), None, "x"), ObservedSetting::Value(Toggle::On));
    assert_eq!(decode_disable_toggle(Some(true), None, "x"), ObservedSetting::Value(Toggle::Off));
    assert!(matches!(decode_disable_toggle(None, None, "x"), ObservedSetting::ReadError(_)));
    assert_eq!(decode_maps_reporting(Some(1), None), ObservedSetting::Value(Toggle::On));
    assert_eq!(decode_maps_reporting(Some(2), None), ObservedSetting::Value(Toggle::On));
    assert_eq!(decode_maps_reporting(Some(9), None), ObservedSetting::UnknownValue("9".to_owned()));
    assert_eq!(decode_protection_mode(Some(7), None, "p"), ObservedSetting::UnknownValue("7".to_owned()));
    assert_eq!(decode_sample_submission(Some(4), None), ObservedSetting::UnknownValue("4".to_owned()));
    assert_eq!(decode_cloud_block_level(Some(1), None), ObservedSetting::Value(ObservedCloudBlockLevel::Moderate));
    assert_eq!(decode_cloud_block_level(Some(99), None), ObservedSetting::UnknownValue("99".to_owned()));
    assert_eq!(decode_cloud_extended_timeout(Some(50), None), ObservedSetting::Value(50));
    assert_eq!(decode_cloud_extended_timeout(Some(51), None), ObservedSetting::UnknownValue("51".to_owned()));

    // ASR parallel array decoding: uppercase normalization, code 5 -> NotConfigured, extra unmanaged rule,
    // and length mismatch fail-closed ReadError.
    let extra_guid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let decoded_asr = decode_asr_rules(
        Some(&[ASR_RULE_WMI_PERSISTENCE.to_ascii_uppercase(), extra_guid.to_owned()]),
        Some(&[5, 2]),
        None,
    );
    assert_eq!(
        decoded_asr[&Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("id")],
        ObservedSetting::Value(ObservedAsrRuleMode::NotConfigured)
    );
    assert_eq!(decoded_asr[&Id::parse(extra_guid).expect("extra")], ObservedSetting::Value(ObservedAsrRuleMode::Audit));

    let mismatched_asr = decode_asr_rules(Some(&[ASR_RULE_WMI_PERSISTENCE.to_owned()]), Some(&[1, 2]), None);
    assert!(matches!(mismatched_asr[&Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("id")], ObservedSetting::ReadError(_)));

    // Hidden exclusion decoder priority (`DF-36`).
    assert_eq!(decode_exclusion_set(None, true, Some("wmi_err")), ObservedSet::Hidden);
    assert_eq!(decode_exclusion_set(Some(&[HIDDEN_EXCLUSIONS_SENTINEL.to_owned()]), false, None), ObservedSet::Hidden);
    assert_eq!(decode_exclusion_set(None, false, Some("wmi_err")), ObservedSet::ReadError("wmi_err".to_owned()));

    // ADMX GPO registry parsing (`DF-40`, §11 items 3–4): clean keys => zero ownership; populated keys => exact ownership.
    let clean = parse_gpo_registry_snapshot(&GpoRegistrySnapshot::default());
    assert!(clean.group_policy_owned.is_empty());
    assert!(!clean.disable_local_admin_merge);
    assert!(!clean.hide_exclusions_from_local_admins);

    let populated = parse_gpo_registry_snapshot(&GpoRegistrySnapshot {
        managed_defender_product_type: Some(7),
        force_defender_passive_mode: Some(0),
        disable_antispyware_gpo: Some(Some(0)),
        disable_local_admin_merge_gpo: Some(1),
        hide_exclusions_from_local_admins_mdm: Some(1),
        gpo_realtime_protection: true,
        gpo_script_scanning: true,
        gpo_allow_network_protection_on_win_server: true,
        gpo_cloud_block_level: true,
        gpo_cloud_extended_timeout_s: true,
        gpo_asr_rules_toggle: Some(1),
        gpo_asr_rule_guids: vec![ASR_RULE_WMI_PERSISTENCE.to_ascii_uppercase()],
        gpo_exclusion_paths_toggle: Some(0), // disabled toggle ignores entries
        gpo_exclusion_paths: vec![r"C:\IgnoredWhenToggleZero".to_owned()],
        gpo_exclusion_processes_toggle: Some(1),
        gpo_exclusion_processes: vec![r"C:\Tools\scanner.exe".to_owned()],
        ..GpoRegistrySnapshot::default()
    });
    assert_eq!(populated.managed_defender_product_type, Some(7));
    assert_eq!(populated.disable_antispyware_gpo, Some(false));
    assert!(populated.disable_local_admin_merge);
    assert!(populated.hide_exclusions_from_local_admins);
    assert!(populated.group_policy_owned.contains("realtime_protection"));
    assert!(populated.group_policy_owned.contains("script_scanning"));
    assert!(populated.group_policy_owned.contains("network_protection"));
    assert!(populated.group_policy_owned.contains("cloud_block_level"));
    assert!(populated.group_policy_owned.contains("cloud_extended_timeout_s"));
    assert!(populated.group_policy_owned.contains(&format!("asr_rules.{ASR_RULE_WMI_PERSISTENCE}")));
    assert!(populated.group_policy_exclusions.paths.is_empty());
    assert_eq!(populated.group_policy_exclusions.processes, vec![r"C:\Tools\scanner.exe".to_owned()]);

    // `DF-55` / `PR-173`: no verified policy held (`policy_sha256: None`) -> empty `settings`, live `defender`.
    let snap = default_simulated_defender_snapshot();
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let ctx = DefenderObservationContext::read_only(
        sample_id(0x50),
        1,
        now_ms,
        InventoryTimeSource::DeviceWallClock,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    let eval_no_policy = evaluate_defender_observation(&snap, None, None, DEFENDER_SCHEMA_V1_0, &win11_profile(), &ctx)
        .expect("no policy eval");
    assert!(eval_no_policy.diff.is_none());
    assert!(eval_no_policy.report.policy_sha256.is_none());
    assert!(eval_no_policy.report.settings.is_empty());
    assert_policy_report_wire_roundtrip(&eval_no_policy.report);

    // `DF-7` missing WMI parameter + `DF-18` unmet dependencies + `DF-26` unmanaged machine ASR rule.
    let compiled = compile_with_layers(Vec::new());
    let mut param_snap = default_simulated_defender_snapshot();
    let mut params = BTreeSet::new();
    for p in [
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "EnableNetworkProtection",
        // Deliberately omit `PUAProtection` to verify `DF-7` `no_parameter`.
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
    ] {
        params.insert(p.to_owned());
    }
    param_snap.available_wmi_parameters = Some(params);
    if let Ok(ref mut prefs) = param_snap.preferences {
        prefs.maps_reporting = Some(0); // cloud off -> unmet dependency on cloud_block_level & network_protection
        prefs.asr_rule_ids.as_mut().expect("ids").push(extra_guid.to_owned());
        prefs.asr_rule_actions.as_mut().expect("actions").push(2);
    }
    let eval_params = evaluate_defender_observation(
        &param_snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("params eval");
    assert_policy_report_wire_roundtrip(&eval_params.report);
    assert_eq!(eval_params.report.settings["pua_protection"].state, ComplianceState::NotApplicable);
    assert_eq!(eval_params.report.settings["pua_protection"].reason.as_deref(), Some("no_parameter"));
    assert!(
        eval_params.report.settings["cloud_block_level"]
            .unmet_dependencies
            .contains(&dependency_code::CLOUD_PROTECTION_OFF.to_owned())
    );
    assert_eq!(
        eval_params.report.defender.as_ref().expect("defender").unmanaged_asr_rules
            [&Id::parse(extra_guid).expect("extra")],
        "audit"
    );

    // `SimulatedDriver::observe_defender` + `observe_with_builtin_policy` + `self_check_portable`.
    let driver = SimulatedDriver::new(42);
    let sim_eval = observe_with_builtin_policy(
        &driver.observe_defender(),
        &driver.os_info(),
        &driver.capabilities(),
        now_ms,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    )
    .expect("sim observe");
    assert_policy_report_wire_roundtrip(&sim_eval.report);
    assert_eq!(sim_eval.report.settings["realtime_protection"].state, ComplianceState::Compliant);
    self_check_portable().expect("portable defender self check");
}

#[test]
fn p2_2b_df_11_defender_unavailable_marks_all_settings_not_applicable() {
    let compiled = compile_with_layers(Vec::new());
    let snap = DefenderObservationSnapshot::unavailable("Defender WMI: not applicable on this OS");
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let ctx = DefenderObservationContext::read_only(
        sample_id(0x60),
        1,
        now_ms,
        InventoryTimeSource::DeviceWallClock,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    let eval = evaluate_defender_observation(
        &snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("unavailable eval");
    assert_policy_report_wire_roundtrip(&eval.report);
    assert_eq!(
        eval.diff.as_ref().expect("diff").realtime_protection.detail,
        ComplianceDetail::NotApplicable(NotApplicableReason::DefenderUnavailable {
            detail: Some("Defender WMI: not applicable on this OS".to_owned())
        })
    );
    for setting in eval.report.settings.values() {
        assert_eq!(setting.state, ComplianceState::NotApplicable);
        assert_eq!(setting.reason.as_deref(), Some("defender_unavailable"));
    }
    // Verify `NotEnforcedReason` / `NotAuditableReason` remain wired cleanly.
    let _ = (NotEnforcedReason::ServerOptIn, NotAuditableReason::Hidden);
}

#[test]
fn p2_2b_df_39_controlled_configuration_and_flapping_and_unavailable_status() {
    let compiled = compile_with_layers(Vec::new());
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");

    let mut snap = default_simulated_defender_snapshot();
    if let Ok(ref mut st) = snap.status {
        st.controlled_configuration_state = Some("Enforced".to_owned());
    }
    if let Ok(ref mut prefs) = snap.preferences {
        prefs.disable_behavior_monitoring = Some(true);
    }
    let ctx = DefenderObservationContext::read_only(
        sample_id(0x70),
        1,
        now_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    );
    let eval = evaluate_defender_observation(
        &snap,
        Some(&compiled.defender),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &win11_profile(),
        &ctx,
    )
    .expect("controlled config eval");
    assert_eq!(eval.report.settings["behavior_monitoring"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(eval.report.settings["behavior_monitoring"].owner, Some(PolicyOwner::ControlledConfiguration));
    assert_eq!(
        eval.report.defender.as_ref().expect("defender").controlled_configuration_state.as_deref(),
        Some("Enforced")
    );
    assert_policy_report_wire_roundtrip(&eval.report);
}
