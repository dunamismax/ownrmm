//! Applicability and capability-invariance tests (`P2.1` criterion 2, `MT-59`, `MT-61`, `PR-67`, `PR-68`,
//! `PR-93`, `PR-96`, `PR-171`, `DF-2`, `DF-7`, `DF-11`, `DF-24`, `DF-29`, `DF-48`, `DF-60`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeMap;

use ownrmm_policy::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, Applicability,
    CAP_DEFENDER_MODERN, CAP_SECURITY_CENTER2, ComplianceDetail, ComplianceState, DefenderActualState,
    DefenderCompileInput, DefenderLayer, DeviceProfile, NotApplicableReason, WindowsRole, compile_defender,
    diff_defender, evaluate_defender_applicability,
};
use ownrmm_proto::channel::{Capability, OsInfo};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument, DEFENDER_FAMILY,
    DefenderPolicyDocument, PolicyValue, ProtectionMode, ScalarOverride, SetOverride, UnknownPolicyValue,
};

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn rule_id(guid: &str) -> Id {
    Id::parse(guid).expect("canonical ASR GUID")
}

fn defender_settings(doc: &CompiledPolicyDocument) -> &CompiledDefenderSettings {
    match doc.families.get(DEFENDER_FAMILY).expect("defender family") {
        CompiledFamily::Defender { settings, .. } => settings,
        CompiledFamily::WindowsUpdate { .. } => panic!("the defender family"),
    }
}

fn win11_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows 11 Pro".to_owned(),
        version: "10.0".to_owned(),
        build: "26100.2314".to_owned(),
        edition: "Professional".to_owned(),
        arch: Arch::X86_64,
    }
}

fn win10_1809_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows 10 Enterprise".to_owned(),
        version: "10.0".to_owned(),
        build: "17763".to_owned(),
        edition: "Enterprise".to_owned(),
        arch: Arch::X86_64,
    }
}

fn server_2019_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows Server 2019 Standard".to_owned(),
        version: "10.0".to_owned(),
        build: "17763.9625".to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    }
}

fn server_2022_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows Server 2022 Standard".to_owned(),
        version: "10.0".to_owned(),
        build: "20348.2760".to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    }
}

fn linux_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Linux,
        name: "Ubuntu 24.04".to_owned(),
        version: "24.04".to_owned(),
        build: "6.8.0".to_owned(),
        edition: String::new(),
        arch: Arch::X86_64,
    }
}

fn caps(defender: Option<Capability>, wsc: Option<Capability>) -> BTreeMap<String, Capability> {
    let mut map = BTreeMap::new();
    if let Some(d) = defender {
        map.insert(CAP_DEFENDER_MODERN.to_owned(), d);
    }
    if let Some(s) = wsc {
        map.insert(CAP_SECURITY_CENTER2.to_owned(), s);
    }
    map
}

fn cap_ok() -> Capability {
    Capability { available: true, value: Some("4.18.24080.9".to_owned()), detail: None }
}

fn cap_no(detail: &str) -> Capability {
    Capability { available: false, value: None, detail: Some(detail.to_owned()) }
}

#[test]
fn mt_59_pr_96_changing_only_device_capabilities_keeps_compiled_bytes_identical() {
    let device_id = id(0x01);
    let tenant_id = id(0x10);

    let mut input = DefenderCompileInput::new(device_id);
    input.layers.push(DefenderLayer::tenant(
        &tenant_id,
        id(0x20),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            asr_rule_exclusions: BTreeMap::from([(
                rule_id(ASR_RULES[3].guid),
                SetOverride::unlocked([r"C:\Tools\reader.exe"]),
            )]),
            ..Default::default()
        },
    ));

    // Device starts on Windows 11 with Defender unavailable, then gains Defender, then turns off WSC,
    // then even appears with Linux capabilities: compilation takes NO capabilities and produces byte-for-byte
    // identical output and identical SHA-256 every time (`MT-59`).
    let profiles = [
        DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_no("namespace_missing")), Some(cap_ok()))),
        DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok()))),
        DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_no("wscsvc_stopped")))),
        DeviceProfile::from_hello(&win10_1809_os(), &caps(Some(cap_ok()), Some(cap_ok()))),
        DeviceProfile::from_hello(&server_2019_os(), &caps(Some(cap_ok()), None)),
        DeviceProfile::from_hello(&linux_os(), &caps(None, None)),
    ];

    let baseline = compile_defender(&input).expect("compiles cleanly");
    for profile in &profiles {
        let recompiled = compile_defender(&input).expect("recompiles cleanly");
        assert_eq!(recompiled.canonical_bytes, baseline.canonical_bytes);
        assert_eq!(recompiled.sha256, baseline.sha256);

        // Evaluating applicability against every profile succeeds and never fails or mutates the document.
        let app = evaluate_defender_applicability(defender_settings(&recompiled.document), profile);
        // `asr_rule_exclusions` is always `not_applicable` (`no_local_interface`, `DF-29`) when Defender is present,
        // or the family's not-applicable reason when Defender/Windows is absent.
        assert!(!app.asr_rule_exclusions_setting.is_applicable());
    }
}

#[test]
fn mt_59_df_2_df_11_df_24_df_29_df_48_server_and_agent_applicability_reasons() {
    let mut input = DefenderCompileInput::new(id(0x02));
    input.layers.push(DefenderLayer::global(
        id(0x21),
        1,
        DefenderPolicyDocument {
            asr_rule_exclusions: BTreeMap::from([(
                rule_id(ASR_RULES[0].guid),
                SetOverride::unlocked([r"C:\Driver\signed.sys"]),
            )]),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compiles");
    let settings = defender_settings(&compiled.document);

    // 1. Healthy Windows 11 Pro client (`security_center2` available).
    let win11 = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok())));
    assert_eq!(win11.windows_role, Some(WindowsRole::Client));
    assert_eq!(win11.windows_build, Some(26100));
    let app_w11 = evaluate_defender_applicability(settings, &win11);
    assert_eq!(app_w11.realtime_protection, Applicability::Applicable);
    assert_eq!(app_w11.network_protection, Applicability::Applicable);
    assert_eq!(app_w11.asr_rules[&rule_id(ASR_RULE_WMI_PERSISTENCE)], Applicability::Applicable);
    assert_eq!(
        app_w11.asr_rules[&rule_id(ASR_RULE_WEBSHELL_SERVER)],
        Applicability::NotApplicable(NotApplicableReason::ServerOnly)
    );
    assert_eq!(app_w11.asr_rules[&rule_id(ASR_RULE_OFFICE_MACRO_WIN32)], Applicability::Applicable);
    assert_eq!(app_w11.server_primary_antivirus, Applicability::NotApplicable(NotApplicableReason::ServerOnly));
    assert_eq!(
        app_w11.asr_rule_exclusions_setting,
        Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
    );
    assert_eq!(
        app_w11.asr_rule_exclusions[&rule_id(ASR_RULES[0].guid)],
        Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
    );

    // 2. Windows 10 1809 client: ASR rule 3 (WMI event subscription) requires 1903+ (`18362`, `DF-24`).
    let win10_1809 = DeviceProfile::from_hello(&win10_1809_os(), &caps(Some(cap_ok()), Some(cap_ok())));
    let app_1809 = evaluate_defender_applicability(settings, &win10_1809);
    assert_eq!(
        app_1809.asr_rules[&rule_id(ASR_RULE_WMI_PERSISTENCE)],
        Applicability::NotApplicable(NotApplicableReason::UnsupportedOsVersion)
    );
    assert_eq!(
        app_1809.asr_rules[&rule_id(ASR_RULE_WEBSHELL_SERVER)],
        Applicability::NotApplicable(NotApplicableReason::ServerOnly)
    );
    assert_eq!(app_1809.asr_rules[&rule_id(ASR_RULE_OFFICE_MACRO_WIN32)], Applicability::Applicable);

    // 3. Windows client whose Security Center service is disabled (`DF-48`): `server_primary_antivirus` applies!
    let client_no_wsc = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_no("wscsvc_disabled"))));
    assert!(client_no_wsc.requires_server_primary_av_declaration());
    let app_no_wsc = evaluate_defender_applicability(settings, &client_no_wsc);
    assert_eq!(app_no_wsc.server_primary_antivirus, Applicability::Applicable);

    // 4. Windows Server 2019 (`17763`): rule 3 is `unsupported_os_version` (`DF-24`, §11 item 11),
    //    rule 17 applies, rule 18 is `client_only`, `server_primary_antivirus` applies.
    let srv2019 = DeviceProfile::from_hello(&server_2019_os(), &caps(Some(cap_ok()), None));
    assert_eq!(srv2019.windows_role, Some(WindowsRole::Server));
    assert_eq!(srv2019.windows_build, Some(17763));
    let app_srv = evaluate_defender_applicability(settings, &srv2019);
    assert_eq!(
        app_srv.asr_rules[&rule_id(ASR_RULE_WMI_PERSISTENCE)],
        Applicability::NotApplicable(NotApplicableReason::UnsupportedOsVersion)
    );
    assert_eq!(app_srv.asr_rules[&rule_id(ASR_RULE_WEBSHELL_SERVER)], Applicability::Applicable);
    assert_eq!(
        app_srv.asr_rules[&rule_id(ASR_RULE_OFFICE_MACRO_WIN32)],
        Applicability::NotApplicable(NotApplicableReason::ClientOnly)
    );
    assert_eq!(app_srv.server_primary_antivirus, Applicability::Applicable);

    // 4b. Windows Server 2022 (`20348 >= 18362`): rule 3 applies (`DF-24`).
    let srv2022 = DeviceProfile::from_hello(&server_2022_os(), &caps(Some(cap_ok()), None));
    assert_eq!(srv2022.windows_role, Some(WindowsRole::Server));
    assert_eq!(srv2022.windows_build, Some(20348));
    let app_srv2022 = evaluate_defender_applicability(settings, &srv2022);
    assert_eq!(app_srv2022.asr_rules[&rule_id(ASR_RULE_WMI_PERSISTENCE)], Applicability::Applicable);
    assert_eq!(app_srv2022.asr_rules[&rule_id(ASR_RULE_WEBSHELL_SERVER)], Applicability::Applicable);
    assert_eq!(
        app_srv2022.asr_rules[&rule_id(ASR_RULE_OFFICE_MACRO_WIN32)],
        Applicability::NotApplicable(NotApplicableReason::ClientOnly)
    );

    // 5. Missing or unavailable `defender_modern` (`PR-68`, `DF-11`): every Defender setting is `not_applicable`.
    let no_def_detail =
        DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_no("wmi_namespace_absent")), Some(cap_ok())));
    let app_no_def = evaluate_defender_applicability(settings, &no_def_detail);
    let expected_unavail = Applicability::NotApplicable(NotApplicableReason::DefenderUnavailable {
        detail: Some("wmi_namespace_absent".to_owned()),
    });
    assert_eq!(app_no_def.realtime_protection, expected_unavail);
    assert_eq!(app_no_def.exclusion_paths, expected_unavail);
    assert_eq!(app_no_def.drift_interval_minutes, expected_unavail);
    for rule_app in app_no_def.asr_rules.values() {
        assert_eq!(rule_app, &expected_unavail);
    }

    // Absent capability counts as unavailable (`PR-68`).
    let missing_cap = DeviceProfile::from_hello(&win11_os(), &BTreeMap::new());
    let app_missing = evaluate_defender_applicability(settings, &missing_cap);
    assert_eq!(
        app_missing.realtime_protection,
        Applicability::NotApplicable(NotApplicableReason::DefenderUnavailable { detail: None })
    );

    // 6. Non-Windows OS (`DF-2`, `PR-67`): `unsupported_os`, never an error.
    let linux = DeviceProfile::from_hello(&linux_os(), &BTreeMap::new());
    let app_linux = evaluate_defender_applicability(settings, &linux);
    assert_eq!(app_linux.realtime_protection, Applicability::NotApplicable(NotApplicableReason::UnsupportedOs));
    assert_eq!(app_linux.asr_exclusions, Applicability::NotApplicable(NotApplicableReason::UnsupportedOs));
    assert_eq!(app_linux.realtime_protection.reason().expect("reason").code(), "unsupported_os");
}

#[test]
fn df_7_agent_side_missing_wmi_parameter_marks_only_that_setting_no_parameter() {
    let compiled = compile_defender(&DefenderCompileInput::new(id(0x03))).expect("compiles");
    let settings = defender_settings(&compiled.document);

    // Agent discovered only core WMI parameters and lacks `EnableNetworkProtection` and ASR parameters (`DF-7`).
    let profile = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok()))).with_wmi_parameters([
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "PUAProtection",
        "MAPSReporting",
        "DisableBlockAtFirstSeen",
        "SubmitSamplesConsent",
        "CloudBlockLevel",
        "CloudExtendedTimeout",
        "ExclusionPath",
        "ExclusionExtension",
        "ExclusionProcess",
        "ExclusionIpAddress",
        "AttackSurfaceReductionOnlyExclusions",
    ]);

    let app = evaluate_defender_applicability(settings, &profile);
    assert_eq!(app.realtime_protection, Applicability::Applicable);
    assert_eq!(
        app.network_protection,
        Applicability::NotApplicable(NotApplicableReason::NoParameter { parameter: "EnableNetworkProtection" })
    );
    assert_eq!(
        app.asr_rules[&rule_id(ASR_RULES[0].guid)],
        Applicability::NotApplicable(NotApplicableReason::NoParameter { parameter: "AttackSurfaceReductionRules_Ids" })
    );
    // Policy-only settings (no Defender WMI parameter) stay applicable.
    assert_eq!(app.drift_interval_minutes, Applicability::Applicable);
    assert_eq!(app.signature_max_age_hours, Applicability::Applicable);

    // Diff also turns missing-parameter settings into `not_applicable` (`no_parameter`), never `error` or `drift`.
    let diff = diff_defender(settings, &DefenderActualState::compliant_builtin_defaults(), &profile);
    assert_eq!(diff.network_protection.state, ComplianceState::NotApplicable);
    assert_eq!(
        diff.network_protection.detail,
        ComplianceDetail::NotApplicable(NotApplicableReason::NoParameter { parameter: "EnableNetworkProtection" })
    );
    assert!(!diff.network_protection.needs_write());
}

#[test]
fn mt_61_pr_93_pr_171_unknown_minor_schema_settings_values_and_rules_are_not_applicable_not_error() {
    let device_id = id(0x04);
    let compiled = compile_defender(&DefenderCompileInput::new(device_id.clone())).expect("compiles");
    let mut doc = compiled.document.clone();
    let future_rule_guid = id(0xee);

    if let Some(CompiledFamily::Defender { schema_version, settings }) = doc.families.get_mut(DEFENDER_FAMILY) {
        schema_version.minor = 1;
        // 1. Unknown top-level setting.
        settings.unknown_settings.insert("future_hardening_knob".to_owned(), Value::Str("strict".to_owned()));
        // 2. Unknown effective value on a known setting (`cloud_block_level`).
        settings.cloud_block_level.value = PolicyValue::Unknown(UnknownPolicyValue::String("ultra_strict".to_owned()));
        // 3. Unknown lock value while effective value IS known (`pua_protection` must remain APPLICABLE, `PR-171`!).
        let builtin_src = settings.pua_protection.source.clone();
        settings.pua_protection.lock = Some(ownrmm_proto::policy::ScalarLock {
            value: PolicyValue::Unknown(UnknownPolicyValue::String("super_block".to_owned())),
            source: builtin_src.clone(),
        });
        // 4. Unknown ASR rule GUID added in 1.1.
        settings.asr_rules.insert(
            future_rule_guid.clone(),
            ownrmm_proto::policy::MergedScalar {
                value: PolicyValue::Known(AsrRuleMode::Block),
                source: builtin_src,
                lock: None,
                refused: Vec::new(),
            },
        );
    }

    let settings = defender_settings(&doc);
    let profile = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok())));
    let app = evaluate_defender_applicability(settings, &profile);

    assert_eq!(
        app.unknown_settings["future_hardening_knob"],
        Applicability::NotApplicable(NotApplicableReason::UnknownSetting)
    );
    assert_eq!(app.cloud_block_level, Applicability::NotApplicable(NotApplicableReason::UnknownSetting));
    // Known effective value with unknown lock value remains Applicable (`PR-171`).
    assert_eq!(app.pua_protection, Applicability::Applicable);
    assert_eq!(app.asr_rules[&future_rule_guid], Applicability::NotApplicable(NotApplicableReason::UnknownSetting));
    // Other known settings remain unaffected.
    assert_eq!(app.realtime_protection, Applicability::Applicable);

    // Diff matches: unknown settings/values/rules are `NotApplicable(UnknownSetting)`, never `Error` or `Drift`.
    let diff = diff_defender(settings, &DefenderActualState::compliant_builtin_defaults(), &profile);
    assert_eq!(diff.cloud_block_level.state, ComplianceState::NotApplicable);
    assert_eq!(diff.cloud_block_level.detail, ComplianceDetail::NotApplicable(NotApplicableReason::UnknownSetting));
    assert_eq!(diff.asr_rules[&future_rule_guid].state, ComplianceState::NotApplicable);
    assert_eq!(
        diff.unknown_settings["future_hardening_knob"],
        ComplianceDetail::NotApplicable(NotApplicableReason::UnknownSetting)
    );
    assert_eq!(diff.pua_protection.state, ComplianceState::Compliant);
    assert!(!diff.needs_any_write());
}

#[test]
fn q_105_df_29_asr_rule_exclusions_enable_only_when_both_wmi_params_present() {
    let mut input = DefenderCompileInput::new(id(0x05));
    input.layers.push(DefenderLayer::global(
        id(0x25),
        1,
        DefenderPolicyDocument {
            asr_rule_exclusions: BTreeMap::from([
                (rule_id(ASR_RULE_WMI_PERSISTENCE), SetOverride::unlocked([r"C:\Tools\wmi.exe"])),
                (rule_id(ASR_RULE_WEBSHELL_SERVER), SetOverride::unlocked([r"C:\Inetpub\ws.aspx"])),
                (rule_id(ASR_RULE_OFFICE_MACRO_WIN32), SetOverride::unlocked([r"C:\Office\macro.xlsm"])),
                (rule_id(ASR_RULES[12].guid), SetOverride::unlocked([r"C:\Tools\psexec.exe"])),
            ]),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compiles");
    let settings = defender_settings(&compiled.document);

    // 1. Server-side / no WMI params -> stays `NotApplicable(NoLocalInterface)`.
    let no_wmi = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok())));
    assert!(!no_wmi.local_asr_rule_exclusions_supported);
    let app_no_wmi = evaluate_defender_applicability(settings, &no_wmi);
    assert_eq!(
        app_no_wmi.asr_rule_exclusions_setting,
        Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
    );
    assert_eq!(
        app_no_wmi.asr_rule_exclusions[&rule_id(ASR_RULES[12].guid)],
        Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
    );

    // 2. Older Defender WMI schema missing either parameter -> stays `NotApplicable(NoLocalInterface)`.
    let partial_wmi = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok())))
        .with_wmi_parameters([ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS_ID]);
    assert!(!partial_wmi.local_asr_rule_exclusions_supported);
    let app_partial = evaluate_defender_applicability(settings, &partial_wmi);
    assert_eq!(
        app_partial.asr_rule_exclusions_setting,
        Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
    );

    // 3. Modern Defender WMI schema exposing both parameters -> enabled per OS role & build (`DF-24`, `Q-105`).
    let win11_modern = DeviceProfile::from_hello(&win11_os(), &caps(Some(cap_ok()), Some(cap_ok())))
        .with_wmi_parameters([
            ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS_ID,
            ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS,
        ]);
    assert!(win11_modern.local_asr_rule_exclusions_supported);
    let app_modern = evaluate_defender_applicability(settings, &win11_modern);
    assert_eq!(app_modern.asr_rule_exclusions_setting, Applicability::Applicable);
    assert_eq!(app_modern.asr_rule_exclusions[&rule_id(ASR_RULES[12].guid)], Applicability::Applicable);
    assert_eq!(app_modern.asr_rule_exclusions[&rule_id(ASR_RULE_WMI_PERSISTENCE)], Applicability::Applicable);
    assert_eq!(app_modern.asr_rule_exclusions[&rule_id(ASR_RULE_OFFICE_MACRO_WIN32)], Applicability::Applicable);
    assert_eq!(
        app_modern.asr_rule_exclusions[&rule_id(ASR_RULE_WEBSHELL_SERVER)],
        Applicability::NotApplicable(NotApplicableReason::ServerOnly)
    );

    // 4. Windows Server 2019 (`17763`) with both parameters -> Rule 3 unsupported_os_version, Rule 17 applicable,
    //    Rule 18 client_only, Rule 13 applicable.
    let srv_modern = DeviceProfile::from_hello(&server_2019_os(), &caps(Some(cap_ok()), None)).with_wmi_parameters([
        ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS_ID,
        ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS,
    ]);
    let app_srv = evaluate_defender_applicability(settings, &srv_modern);
    assert_eq!(app_srv.asr_rule_exclusions_setting, Applicability::Applicable);
    assert_eq!(
        app_srv.asr_rule_exclusions[&rule_id(ASR_RULE_WMI_PERSISTENCE)],
        Applicability::NotApplicable(NotApplicableReason::UnsupportedOsVersion)
    );
    assert_eq!(app_srv.asr_rule_exclusions[&rule_id(ASR_RULE_WEBSHELL_SERVER)], Applicability::Applicable);
    assert_eq!(
        app_srv.asr_rule_exclusions[&rule_id(ASR_RULE_OFFICE_MACRO_WIN32)],
        Applicability::NotApplicable(NotApplicableReason::ClientOnly)
    );
    assert_eq!(app_srv.asr_rule_exclusions[&rule_id(ASR_RULES[12].guid)], Applicability::Applicable);
}
