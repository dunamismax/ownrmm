//! Exhaustive unit and property tests for Defender desired-against-actual diffing (`P2.1` criterion 1,
//! `DF-12` to `DF-63`, `MT-59`, `MT-61`, `PR-96`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeMap;

use ownrmm_policy::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, ASR_WARN_MIN_ENGINE,
    ASR_WARN_MIN_PLATFORM, AgentAddedExclusion, CAP_DEFENDER_MODERN, CAP_SECURITY_CENTER2, ComplianceDetail,
    ComplianceState, DefenderActualState, DefenderCompileInput, DefenderLayer, DefenderRunningMode, DeviceProfile,
    ExclusionsByKind, HIDDEN_EXCLUSIONS_SENTINEL, MANAGED_DEFENDER_CONFIGMGR, NotAuditableReason, NotEnforcedReason,
    ObservedAsrRuleMode, ObservedCloudBlockLevel, ObservedSet, ObservedSetting, PolicyOwner, SIGNATURE_ALERT_GRACE_MS,
    SettingErrorReason, SignatureAge, UnlistedExclusion, UnmetDependency, classify_running_mode, compile_defender,
    compute_signature_age, diff_defender, is_hidden_exclusion_sentinel, normalize_exclusion_for_compare,
    signature_age_alert_due, tamper_protection_alert_due, version_at_least,
};
use ownrmm_proto::channel::{Capability, OsInfo};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument,
    DEFENDER_FAMILY, DefenderPolicyDocument, ExclusionKind, ProtectionMode, SampleSubmission, ScalarOverride,
    ServerPrimaryAntivirus, SetOverride, Toggle,
};
use proptest::prelude::*;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn rule_id(number: u8) -> Id {
    let spec = ASR_RULES.iter().find(|r| r.number == number).expect("valid rule number");
    Id::parse(spec.guid).expect("canonical GUID")
}

fn defender_settings(doc: &CompiledPolicyDocument) -> &CompiledDefenderSettings {
    match doc.families.get(DEFENDER_FAMILY).expect("defender family") {
        CompiledFamily::Defender { settings, .. } => settings,
        CompiledFamily::WindowsUpdate { .. } => panic!("the defender family"),
    }
}

fn win11_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows 11 Pro".to_owned(),
        version: "10.0".to_owned(),
        build: "26100.2314".to_owned(),
        edition: "Professional".to_owned(),
        arch: Arch::X86_64,
    };
    let caps = BTreeMap::from([
        (CAP_DEFENDER_MODERN.to_owned(), Capability { available: true, value: None, detail: None }),
        (CAP_SECURITY_CENTER2.to_owned(), Capability { available: true, value: None, detail: None }),
    ]);
    DeviceProfile::from_hello(&os, &caps)
}

fn win10_1809_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows 10 Enterprise".to_owned(),
        version: "10.0".to_owned(),
        build: "17763".to_owned(),
        edition: "Enterprise".to_owned(),
        arch: Arch::X86_64,
    };
    let caps = BTreeMap::from([
        (CAP_DEFENDER_MODERN.to_owned(), Capability { available: true, value: None, detail: None }),
        (CAP_SECURITY_CENTER2.to_owned(), Capability { available: true, value: None, detail: None }),
    ]);
    DeviceProfile::from_hello(&os, &caps)
}

fn server_2019_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows Server 2019 Standard".to_owned(),
        version: "10.0".to_owned(),
        build: "17763.9625".to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    };
    let caps =
        BTreeMap::from([(CAP_DEFENDER_MODERN.to_owned(), Capability { available: true, value: None, detail: None })]);
    DeviceProfile::from_hello(&os, &caps)
}

fn server_2022_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Microsoft Windows Server 2022 Standard".to_owned(),
        version: "10.0".to_owned(),
        build: "20348.2760".to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    };
    let caps =
        BTreeMap::from([(CAP_DEFENDER_MODERN.to_owned(), Capability { available: true, value: None, detail: None })]);
    DeviceProfile::from_hello(&os, &caps)
}

#[test]
fn df_52_df_54_compliant_machine_sees_zero_writes() {
    let compiled = compile_defender(&DefenderCompileInput::new(id(0x01))).expect("compiles");
    let settings = defender_settings(&compiled.document);
    let actual = DefenderActualState::compliant_builtin_defaults();
    let diff = diff_defender(settings, &actual, &win11_profile());

    assert!(!diff.needs_any_write(), "compliant machine must see zero writes (DF-54)");
    assert_eq!(diff.realtime_protection.state, ComplianceState::Compliant);
    assert_eq!(diff.network_protection.state, ComplianceState::Compliant);
    assert_eq!(diff.cloud_block_level.state, ComplianceState::Compliant);
    assert_eq!(diff.cloud_extended_timeout_s.state, ComplianceState::Compliant);
    assert_eq!(diff.exclusion_paths.state, ComplianceState::Compliant);
    assert!(!diff.tamper_protection_alert);
    assert!(!diff.signature_age_alert);
    // Rule 17 is Server-only on Win11 client.
    assert_eq!(
        diff.asr_rules[&Id::parse(ASR_RULE_WEBSHELL_SERVER).expect("guid")].state,
        ComplianceState::NotApplicable
    );
    // Rule 18 is applicable and compliant on Win11 client.
    assert_eq!(
        diff.asr_rules[&Id::parse(ASR_RULE_OFFICE_MACRO_WIN32).expect("guid")].state,
        ComplianceState::Compliant
    );
}

#[test]
fn df_61_builtin_floor_leaves_stricter_local_state_alone_while_explicit_override_lowers_it() {
    let device_id = id(0x02);
    let tenant_id = id(0x20);
    let profile = win11_profile();

    // Machine has local settings STRICTER than built-in defaults:
    // - network_protection = block (built-in is audit)
    // - pua_protection = block (built-in is audit)
    // - cloud_block_level = zero_tolerance (built-in is high)
    // - sample_submission = all (built-in is safe)
    // - asr_rules[4] = block (built-in is audit)
    let mut stricter = DefenderActualState::compliant_builtin_defaults();
    stricter.network_protection = ObservedSetting::Value(ProtectionMode::Block);
    stricter.pua_protection = ObservedSetting::Value(ProtectionMode::Block);
    stricter.cloud_block_level = ObservedSetting::Value(ObservedCloudBlockLevel::ZeroTolerance);
    stricter.sample_submission = ObservedSetting::Value(SampleSubmission::All);
    stricter.asr_rules.insert(rule_id(4), ObservedSetting::Value(ObservedAsrRuleMode::Block));

    // 1. With built-in policy only: every stricter local value is `Compliant` and gets ZERO writes (`DF-61`)!
    let builtin_compiled = compile_defender(&DefenderCompileInput::new(device_id.clone())).expect("compiles");
    let builtin_diff = diff_defender(defender_settings(&builtin_compiled.document), &stricter, &profile);
    assert!(!builtin_diff.needs_any_write());
    assert_eq!(builtin_diff.network_protection.state, ComplianceState::Compliant);
    assert_eq!(builtin_diff.pua_protection.state, ComplianceState::Compliant);
    assert_eq!(builtin_diff.cloud_block_level.state, ComplianceState::Compliant);
    assert_eq!(builtin_diff.sample_submission.state, ComplianceState::Compliant);
    assert_eq!(builtin_diff.asr_rules[&rule_id(4)].state, ComplianceState::Compliant);

    // 2. With EXPLICIT overrides at the exact same values as built-in: held exact, so every stricter local
    //    value is `Drift` with a write to lower it (`DF-61`, `MT-96`)!
    let mut explicit_input = DefenderCompileInput::new(device_id);
    explicit_input.layers.push(DefenderLayer::tenant(
        &tenant_id,
        id(0x30),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::High)),
            sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::Safe)),
            asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::unlocked(AsrRuleMode::Audit))]),
            ..Default::default()
        },
    ));
    let explicit_compiled = compile_defender(&explicit_input).expect("compiles");
    let explicit_diff = diff_defender(defender_settings(&explicit_compiled.document), &stricter, &profile);
    assert!(explicit_diff.needs_any_write());
    assert_eq!(explicit_diff.network_protection.state, ComplianceState::Drift);
    assert_eq!(explicit_diff.network_protection.write_value, Some(ProtectionMode::Audit));
    assert_eq!(explicit_diff.pua_protection.state, ComplianceState::Drift);
    assert_eq!(explicit_diff.pua_protection.write_value, Some(ProtectionMode::Audit));
    assert_eq!(explicit_diff.cloud_block_level.state, ComplianceState::Drift);
    assert_eq!(explicit_diff.cloud_block_level.write_value, Some(CloudBlockLevel::High));
    assert_eq!(explicit_diff.sample_submission.state, ComplianceState::Drift);
    assert_eq!(explicit_diff.sample_submission.write_value, Some(SampleSubmission::Safe));
    assert_eq!(explicit_diff.asr_rules[&rule_id(4)].state, ComplianceState::Drift);
    assert_eq!(explicit_diff.asr_rules[&rule_id(4)].write_value, Some(AsrRuleMode::Audit));
}

#[test]
fn df_16_moderate_cloud_block_level_and_unknown_values_never_overwritten() {
    let device_id = id(0x03);
    let profile = win11_profile();

    // `CloudBlockLevel = 1` (`Moderate`) lies strictly between `Default` and `High` (`DF-16`):
    // - against built-in `High`: weaker -> `Drift` (raise to `High`).
    let mut actual = DefenderActualState::compliant_builtin_defaults();
    actual.cloud_block_level = ObservedSetting::Value(ObservedCloudBlockLevel::Moderate);
    let builtin = compile_defender(&DefenderCompileInput::new(device_id.clone())).expect("compiles");
    let d1 = diff_defender(defender_settings(&builtin.document), &actual, &profile);
    assert_eq!(d1.cloud_block_level.state, ComplianceState::Drift);
    assert_eq!(d1.cloud_block_level.write_value, Some(CloudBlockLevel::High));

    // - against explicit `Default`: exact mismatch -> `Drift` (lower to `Default`).
    let mut exp_default = DefenderCompileInput::new(device_id.clone());
    exp_default.layers.push(DefenderLayer::global(
        id(0x31),
        1,
        DefenderPolicyDocument {
            cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::Default)),
            ..Default::default()
        },
    ));
    let d2 = diff_defender(
        defender_settings(&compile_defender(&exp_default).expect("compiles").document),
        &actual,
        &profile,
    );
    assert_eq!(d2.cloud_block_level.state, ComplianceState::Drift);
    assert_eq!(d2.cloud_block_level.write_value, Some(CloudBlockLevel::Default));

    // - `UnknownValue` and `ReadError`: reported `Error`, NEVER overwritten (`DF-10`, `DF-16`).
    actual.cloud_block_level = ObservedSetting::UnknownValue("99".to_owned());
    actual.pua_protection = ObservedSetting::ReadError("wmi_timeout".to_owned());
    let d3 = diff_defender(defender_settings(&builtin.document), &actual, &profile);
    assert_eq!(d3.cloud_block_level.state, ComplianceState::Error);
    assert_eq!(d3.cloud_block_level.detail, ComplianceDetail::Error(SettingErrorReason::UnknownValue("99".to_owned())));
    assert_eq!(d3.cloud_block_level.write_value, None);
    assert_eq!(d3.pua_protection.state, ComplianceState::Error);
    assert_eq!(
        d3.pua_protection.detail,
        ComplianceDetail::Error(SettingErrorReason::ReadError("wmi_timeout".to_owned()))
    );
    assert_eq!(d3.pua_protection.write_value, None);
}

#[test]
fn df_19_df_22_df_46_df_48_df_60_server_gates_and_not_enforced_precedence() {
    let device_id = id(0x04);
    let srv_profile = server_2019_profile();
    let mut actual = DefenderActualState::compliant_builtin_defaults();
    actual.realtime_protection = ObservedSetting::Value(Toggle::Off);
    actual.allow_network_protection_on_win_server = Some(false);

    // 1. Windows Server with built-in `server_primary_antivirus = undeclared` (`DF-60`):
    //    EVERY managed setting is `not_enforced (server_antivirus_undeclared)` and ZERO writes occur!
    let undeclared = compile_defender(&DefenderCompileInput::new(device_id.clone())).expect("compiles");
    let diff_undec = diff_defender(defender_settings(&undeclared.document), &actual, &srv_profile);
    assert!(!diff_undec.needs_any_write());
    assert_eq!(diff_undec.realtime_protection.state, ComplianceState::NotEnforced);
    assert_eq!(
        diff_undec.realtime_protection.detail,
        ComplianceDetail::NotEnforced(NotEnforcedReason::ServerAntivirusUndeclared)
    );
    // `network_protection` also reports `server_antivirus_undeclared` (DF-60 gate wins before DF-19).
    assert_eq!(
        diff_undec.network_protection.detail,
        ComplianceDetail::NotEnforced(NotEnforcedReason::ServerAntivirusUndeclared)
    );
    assert_eq!(diff_undec.exclusion_paths.state, ComplianceState::NotEnforced);

    // 2. Windows Server with `server_primary_antivirus = third_party` (`DF-60`):
    //    EVERY managed setting is `managed_elsewhere (other_antivirus)` and ZERO writes occur!
    let mut third_party_in = DefenderCompileInput::new(device_id.clone());
    third_party_in.layers.push(DefenderLayer::global(
        id(0x32),
        1,
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
            ..Default::default()
        },
    ));
    let diff_tp = diff_defender(
        defender_settings(&compile_defender(&third_party_in).expect("compiles").document),
        &actual,
        &srv_profile,
    );
    assert!(!diff_tp.needs_any_write());
    assert_eq!(diff_tp.realtime_protection.state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff_tp.realtime_protection.detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::OtherAntivirus));
    assert_eq!(diff_tp.exclusion_paths.state, ComplianceState::ManagedElsewhere);

    // 3. Windows Server with `server_primary_antivirus = defender`:
    //    - `realtime_protection` drifts and writes `On`.
    //    - Built-in `network_protection` is `not_enforced (server_opt_in)` (`DF-19`).
    //    - On Server 2019 (`17763`), ASR rule 3 is `not_applicable (unsupported_os_version)` (`DF-24`, §11 item 11).
    //    - On Server 2022 (`20348`) with ConfigMgr (`ManagedDefenderProductType == 7`), built-in ASR rule 3 is
    //      `not_enforced (configuration_manager)` (`DF-22`).
    let mut def_srv_in = DefenderCompileInput::new(device_id.clone());
    def_srv_in.layers.push(DefenderLayer::global(
        id(0x33),
        1,
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
            ..Default::default()
        },
    ));
    let def_srv_doc = compile_defender(&def_srv_in).expect("compiles");
    actual.managed_defender_product_type = Some(MANAGED_DEFENDER_CONFIGMGR);
    let diff_srv = diff_defender(defender_settings(&def_srv_doc.document), &actual, &srv_profile);
    assert_eq!(diff_srv.realtime_protection.state, ComplianceState::Drift);
    assert_eq!(diff_srv.realtime_protection.write_value, Some(Toggle::On));
    assert_eq!(diff_srv.network_protection.state, ComplianceState::NotEnforced);
    assert_eq!(diff_srv.network_protection.detail, ComplianceDetail::NotEnforced(NotEnforcedReason::ServerOptIn));
    assert!(!diff_srv.network_protection.needs_write());
    assert_eq!(
        diff_srv.asr_rules[&Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("guid")].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        diff_srv.asr_rules[&Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("guid")].detail,
        ComplianceDetail::NotApplicable(ownrmm_policy::NotApplicableReason::UnsupportedOsVersion)
    );
    // On Server 2022 (`20348 >= 18362`) under ConfigMgr, built-in ASR rule 3 is `not_enforced (configuration_manager)` (`DF-22`).
    let diff_srv2022 = diff_defender(defender_settings(&def_srv_doc.document), &actual, &server_2022_profile());
    assert_eq!(
        diff_srv2022.asr_rules[&Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("guid")].state,
        ComplianceState::NotEnforced
    );
    assert_eq!(
        diff_srv2022.asr_rules[&Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("guid")].detail,
        ComplianceDetail::NotEnforced(NotEnforcedReason::ConfigurationManager)
    );
    // Rule 17 (Webshell for Servers) is built-in `unmanaged` -> `Compliant` with zero writes (`DF-21`).
    assert_eq!(
        diff_srv.asr_rules[&Id::parse(ASR_RULE_WEBSHELL_SERVER).expect("guid")].state,
        ComplianceState::Compliant
    );
    // Rule 18 is Client-only -> `NotApplicable`.
    assert_eq!(
        diff_srv.asr_rules[&Id::parse(ASR_RULE_OFFICE_MACRO_WIN32).expect("guid")].state,
        ComplianceState::NotApplicable
    );

    // 4. Explicit `network_protection = audit` on Windows Server opts in (`DF-19`):
    //    even when `EnableNetworkProtection` already reads `audit`, `AllowNetworkProtectionOnWinServer == false`
    //    causes `Drift` with `set_allow_network_protection_on_win_server = true`!
    let mut opt_in = DefenderCompileInput::new(device_id.clone());
    opt_in.layers.push(DefenderLayer::global(
        id(0x34),
        1,
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            ..Default::default()
        },
    ));
    let diff_opt_in =
        diff_defender(defender_settings(&compile_defender(&opt_in).expect("compiles").document), &actual, &srv_profile);
    assert_eq!(diff_opt_in.network_protection.state, ComplianceState::Drift);
    assert!(diff_opt_in.network_protection.set_allow_network_protection_on_win_server);

    // 5. Client with Defender passive/off:
    //    - With another AV active -> `managed_elsewhere (other_antivirus)` (`DF-46`).
    //    - With NO other AV active -> `defender_off` (`DF-46`).
    let client_policy = compile_defender(&DefenderCompileInput::new(device_id)).expect("compiles");
    let mut passive_other_av = DefenderActualState::compliant_builtin_defaults();
    passive_other_av.running_mode = DefenderRunningMode::Passive;
    passive_other_av.other_antivirus_active = true;
    let diff_other = diff_defender(defender_settings(&client_policy.document), &passive_other_av, &win11_profile());
    assert!(!diff_other.needs_any_write());
    assert_eq!(diff_other.realtime_protection.state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff_other.realtime_protection.detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::OtherAntivirus));

    let mut off_unprotected = passive_other_av;
    off_unprotected.running_mode = DefenderRunningMode::Off;
    off_unprotected.other_antivirus_active = false;
    let diff_off = diff_defender(defender_settings(&client_policy.document), &off_unprotected, &win11_profile());
    assert!(!diff_off.needs_any_write());
    assert_eq!(diff_off.realtime_protection.state, ComplianceState::DefenderOff);
    assert_eq!(diff_off.exclusion_paths.state, ComplianceState::DefenderOff);
}

#[test]
fn df_39_df_53_pre_write_owners_suppress_writes() {
    let compiled = compile_defender(&DefenderCompileInput::new(id(0x05))).expect("compiles");
    let settings = defender_settings(&compiled.document);
    let mut actual = DefenderActualState::compliant_builtin_defaults();
    actual.realtime_protection = ObservedSetting::Value(Toggle::Off);
    actual.behavior_monitoring = ObservedSetting::Value(Toggle::Off);
    actual.ioav_protection = ObservedSetting::Value(Toggle::Off);
    actual.group_policy_owned.insert("realtime_protection".to_owned());
    actual.flapping_managed_elsewhere.insert("behavior_monitoring".to_owned());

    let diff = diff_defender(settings, &actual, &win11_profile());
    assert_eq!(diff.realtime_protection.state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff.realtime_protection.detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::GroupPolicy));
    assert!(!diff.realtime_protection.needs_write());

    assert_eq!(diff.behavior_monitoring.state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff.behavior_monitoring.detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::Unknown));
    assert!(!diff.behavior_monitoring.needs_write());

    // Unowned setting still drifts and requests write.
    assert_eq!(diff.ioav_protection.state, ComplianceState::Drift);
    assert_eq!(diff.ioav_protection.write_value, Some(Toggle::On));

    // `ControlledConfigurationState` overrides before GP (`DF-39` check 2).
    actual.controlled_configuration_enforced = true;
    let diff_cc = diff_defender(settings, &actual, &win11_profile());
    assert_eq!(
        diff_cc.realtime_protection.detail,
        ComplianceDetail::ManagedElsewhere(PolicyOwner::ControlledConfiguration)
    );
    assert_eq!(
        diff_cc.ioav_protection.detail,
        ComplianceDetail::ManagedElsewhere(PolicyOwner::ControlledConfiguration)
    );
    assert!(!diff_cc.needs_any_write());
}

#[test]
fn df_32_df_33_df_34_df_36_df_37_df_59_df_63_exclusion_diff_cases() {
    let device_id = id(0x06);
    let profile = win11_profile();

    // Policy allows `C:\Corp\App\` and `C:\Missing\Tool`, with `remove_unlisted_exclusions = off` first.
    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers.push(DefenderLayer::global(
        id(0x35),
        1,
        DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride::unlocked([r"C:\Corp\App\", r"C:\Missing\Tool"])),
            exclusion_extensions: Some(SetOverride::unlocked([".log"])),
            ..Default::default()
        },
    ));
    let compiled_keep = compile_defender(&input).expect("compiles");

    let mut actual = DefenderActualState::compliant_builtin_defaults();
    // Machine has:
    // - `c:\corp\app` (matches `C:\Corp\App\` via DF-32 case + trailing slash normalization!)
    // - `C:\Program Files\OldOwn` (previously added by OwnRMM for `%ProgramFiles%\OldOwn`, now removed from policy -> DF-63 remove!)
    // - `C:\Gpo\Excluded` (unlisted, owned by GP -> DF-59 never removed!)
    // - `C:\Rogue\Dropper` (unlisted, unowned -> DF-34!)
    actual.exclusion_paths = ObservedSet::Values(vec![
        r"c:\corp\app".to_owned(),
        r"C:\Program Files\OldOwn".to_owned(),
        r"C:\Gpo\Excluded".to_owned(),
        r"C:\Rogue\Dropper".to_owned(),
    ]);
    actual.agent_added_exclusions = ExclusionsByKind {
        paths: vec![AgentAddedExclusion {
            policy_text: r"%ProgramFiles%\OldOwn".to_owned(),
            readback_text: r"C:\Program Files\OldOwn".to_owned(),
        }],
        ..Default::default()
    };
    actual.group_policy_exclusions =
        ExclusionsByKind { paths: vec![r"C:\Gpo\Excluded\".to_owned()], ..Default::default() };
    // Hidden exclusions (`DF-36`) on `exclusion_extensions`.
    actual.exclusion_extensions = ObservedSet::Hidden;

    let diff_keep = diff_defender(defender_settings(&compiled_keep.document), &actual, &profile);
    assert_eq!(diff_keep.exclusion_paths.state, ComplianceState::Drift);
    assert_eq!(diff_keep.exclusion_paths.to_add, vec![r"C:\Missing\Tool".to_owned()]);
    assert_eq!(diff_keep.exclusion_paths.to_remove_own.len(), 1);
    assert_eq!(diff_keep.exclusion_paths.to_remove_own[0].readback_text, r"C:\Program Files\OldOwn");
    // With `remove_unlisted_exclusions = off`, rogue entry is reported in `unlisted` and NOT removed.
    assert!(diff_keep.exclusion_paths.to_remove_unlisted.is_empty());
    assert_eq!(
        diff_keep.exclusion_paths.unlisted,
        vec![
            UnlistedExclusion { value: r"C:\Gpo\Excluded".to_owned(), owner: Some(PolicyOwner::GroupPolicy) },
            UnlistedExclusion { value: r"C:\Rogue\Dropper".to_owned(), owner: None },
        ]
    );
    // Hidden extensions -> `not_auditable (hidden)`, zero adds (`DF-36`).
    assert_eq!(diff_keep.exclusion_extensions.state, ComplianceState::NotAuditable);
    assert_eq!(diff_keep.exclusion_extensions.detail, ComplianceDetail::NotAuditable(NotAuditableReason::Hidden));
    assert!(diff_keep.exclusion_extensions.to_add.is_empty());

    // Now turn `remove_unlisted_exclusions = on`: removes `C:\Rogue\Dropper`, STILL leaves `C:\Gpo\Excluded` (`DF-59`)!
    input.layers[0].document.remove_unlisted_exclusions = Some(ScalarOverride::unlocked(Toggle::On));
    let compiled_remove = compile_defender(&input).expect("compiles");
    let diff_remove = diff_defender(defender_settings(&compiled_remove.document), &actual, &profile);
    assert_eq!(diff_remove.exclusion_paths.to_remove_unlisted, vec![r"C:\Rogue\Dropper".to_owned()]);

    // Now set `DisableLocalAdminMerge = 1` (`DF-37`): policy exclusions become `managed_elsewhere` with zero writes!
    actual.disable_local_admin_merge = true;
    let diff_no_merge = diff_defender(defender_settings(&compiled_remove.document), &actual, &profile);
    assert_eq!(diff_no_merge.exclusion_paths.state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff_no_merge.exclusion_paths.detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::GroupPolicy));
    assert!(!diff_no_merge.exclusion_paths.needs_write());
    assert_eq!(diff_no_merge.exclusion_paths.unlisted.len(), 2);
}

#[test]
fn q_105_df_29_df_34_df_36_df_59_df_63_per_rule_asr_exclusions_diff() {
    let r13 = rule_id(13);
    let r16 = rule_id(16);
    let r4 = rule_id(4);
    let mut profile = win11_profile().with_wmi_parameters([
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "EnableNetworkProtection",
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
        ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS_ID,
        ownrmm_policy::WMI_PARAM_ASR_RULE_EXCLUSIONS,
    ]);
    assert!(profile.local_asr_rule_exclusions_supported);

    let mut input = DefenderCompileInput::new(id(0x09));
    input.layers.push(DefenderLayer::tenant(
        &id(0x19),
        id(0x39),
        1,
        DefenderPolicyDocument {
            asr_rule_exclusions: BTreeMap::from([
                (r13.clone(), SetOverride::unlocked([r"C:\Tools\a.exe"])),
                (r4.clone(), SetOverride::unlocked([r"C:\Tools\gpo_want.exe"])),
            ]),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compiles");

    let mut actual = DefenderActualState::compliant_builtin_defaults();
    // Rule 13 is missing `C:\Tools\a.exe` and has an independent entry `C:\Indep\keep.exe`.
    actual.asr_rule_exclusions.insert(r13.clone(), ObservedSet::Values(vec![r"C:\Indep\keep.exe".to_owned()]));
    // Rule 16 was previously in policy and tracked by OwnRMM (`DF-63`), now omitted from compiled `desired`!
    actual.asr_rule_exclusions.insert(r16.clone(), ObservedSet::Values(vec![r"C:\Old\own.exe".to_owned()]));
    actual.agent_added_asr_rule_exclusions.insert(
        r16.clone(),
        vec![AgentAddedExclusion {
            policy_text: r"C:\Old\own.exe".to_owned(),
            readback_text: r"C:\Old\own.exe".to_owned(),
        }],
    );
    // Rule 4 is overridden by GPO `ASROnlyPerRuleExclusions` (`DF-40`, `DF-59`).
    actual.asr_rule_exclusions.insert(r4.clone(), ObservedSet::Values(vec![r"C:\Gpo\only.exe".to_owned()]));
    actual.group_policy_owned.insert(format!("asr_rule_exclusions.{r4}"));
    actual.group_policy_asr_rule_exclusions.insert(r4.clone(), vec![r"C:\Gpo\only.exe".to_owned()]);

    let diff = diff_defender(defender_settings(&compiled.document), &actual, &profile);
    // Rule 13: adds `C:\Tools\a.exe`, leaves independent `C:\Indep\keep.exe` unlisted.
    assert_eq!(diff.asr_rule_exclusions[&r13].state, ComplianceState::Drift);
    assert_eq!(diff.asr_rule_exclusions[&r13].to_add, vec![r"C:\Tools\a.exe".to_owned()]);
    assert_eq!(
        diff.asr_rule_exclusions[&r13].unlisted,
        vec![UnlistedExclusion { value: r"C:\Indep\keep.exe".to_owned(), owner: None }]
    );
    // Rule 16: even though omitted from compiled `desired.asr_rule_exclusions`, OwnRMM's tracked entry is scheduled for `DF-63` removal!
    assert_eq!(diff.asr_rule_exclusions[&r16].state, ComplianceState::Drift);
    assert_eq!(diff.asr_rule_exclusions[&r16].to_remove_own.len(), 1);
    assert_eq!(diff.asr_rule_exclusions[&r16].to_remove_own[0].readback_text, r"C:\Old\own.exe");
    assert!(diff.asr_rule_exclusions[&r16].unlisted.is_empty());
    // Rule 4: GPO-owned -> `ManagedElsewhere(GroupPolicy)` with zero writes.
    assert_eq!(diff.asr_rule_exclusions[&r4].state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff.asr_rule_exclusions[&r4].detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::GroupPolicy));
    assert!(!diff.asr_rule_exclusions[&r4].needs_write());

    // Hidden per-rule exclusions -> `NotAuditable(Hidden)` with zero writes (`DF-36`).
    actual.asr_rule_exclusions.insert(r13.clone(), ObservedSet::Hidden);
    let diff_hidden = diff_defender(defender_settings(&compiled.document), &actual, &profile);
    assert_eq!(diff_hidden.asr_rule_exclusions[&r13].state, ComplianceState::NotAuditable);
    assert!(!diff_hidden.asr_rule_exclusions[&r13].needs_write());

    // DF-62: an incomplete read matters even for a rule with no requested or tracked paths.
    let settings = defender_settings(&compiled.document);
    let r3 = rule_id(3);
    actual.asr_rule_exclusions.insert(r3.clone(), ObservedSet::ReadError("read_error".to_owned()));
    actual.asr_rule_exclusions.insert(rule_id(17), ObservedSet::Hidden);
    let incomplete = diff_defender(settings, &actual, &profile);
    assert_eq!(incomplete.asr_rule_exclusions[&r3].state, ComplianceState::Error);
    assert!(!incomplete.asr_rule_exclusions[&r3].needs_write());
    assert!(!incomplete.asr_rule_exclusions.contains_key(&rule_id(17)), "server-only rule");

    // Without WMI support -> falls back to `NotApplicable(NoLocalInterface)` and omits R16 (`Q-105`).
    profile.local_asr_rule_exclusions_supported = false;
    let diff_fallback = diff_defender(defender_settings(&compiled.document), &actual, &profile);
    assert_eq!(diff_fallback.asr_rule_exclusions[&r13].state, ComplianceState::NotApplicable);
    assert_eq!(
        diff_fallback.asr_rule_exclusions[&r13].detail,
        ComplianceDetail::NotApplicable(ownrmm_policy::NotApplicableReason::NoLocalInterface)
    );
    assert!(!diff_fallback.asr_rule_exclusions.contains_key(&r16));
    assert!(!diff_fallback.asr_rule_exclusions.contains_key(&r3));
}

#[test]
fn df_18_df_23_df_26_df_27_unmet_dependencies_and_extra_machine_asr_rules() {
    let device_id = id(0x07);
    let mut input = DefenderCompileInput::new(device_id);
    input.layers.push(DefenderLayer::global(
        id(0x36),
        1,
        DefenderPolicyDocument {
            asr_rules: BTreeMap::from([(rule_id(7), ScalarOverride::unlocked(AsrRuleMode::Warn))]),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compiles");

    let mut actual = DefenderActualState::compliant_builtin_defaults();
    actual.cloud_protection = ObservedSetting::Value(Toggle::Off);
    actual.block_at_first_sight = ObservedSetting::Value(Toggle::Off);
    actual.sample_submission = ObservedSetting::Value(SampleSubmission::Never);
    actual.platform_version = Some("4.18.2001.1".to_owned()); // older than 4.18.2008.9
    actual.engine_version = Some("1.1.17000.1".to_owned()); // older than 1.1.17400.5
    actual.asr_rules.insert(rule_id(7), ObservedSetting::Value(ObservedAsrRuleMode::Warn));
    let extra_machine_rule = id(0xfe);
    actual.asr_rules.insert(extra_machine_rule.clone(), ObservedSetting::Value(ObservedAsrRuleMode::Block));

    let diff = diff_defender(defender_settings(&compiled.document), &actual, &win11_profile());
    // `network_protection` is compliant itself, yet reports its unmet `cloud_protection` dependency beside it (`DF-56`).
    assert_eq!(diff.network_protection.state, ComplianceState::Compliant);
    assert_eq!(diff.network_protection.unmet_dependencies, vec![UnmetDependency::CloudProtectionOff]);
    // `cloud_extended_timeout_s` reports all 3 unmet dependencies (`DF-18`).
    assert_eq!(
        diff.cloud_extended_timeout_s.unmet_dependencies,
        vec![
            UnmetDependency::CloudProtectionOff,
            UnmetDependency::BlockAtFirstSightOff,
            UnmetDependency::SampleSubmissionNever,
        ]
    );
    // ASR rule 7 (requires cloud + warn) reports cloud + platform + engine unmet dependencies (`DF-23`, `DF-27`).
    let r7 = &diff.asr_rules[&rule_id(7)];
    assert_eq!(r7.state, ComplianceState::Compliant);
    assert!(r7.unmet_dependencies.contains(&UnmetDependency::CloudProtectionOff));
    assert!(
        r7.unmet_dependencies
            .contains(&UnmetDependency::WarnRequiresPlatform { actual: Some("4.18.2001.1".to_owned()) })
    );
    assert!(
        r7.unmet_dependencies.contains(&UnmetDependency::WarnRequiresEngine { actual: Some("1.1.17000.1".to_owned()) })
    );
    // Extra machine rule not in table is preserved in `unmanaged_machine_asr_rules` (`DF-26`).
    assert_eq!(
        diff.unmanaged_machine_asr_rules.get(&extra_machine_rule),
        Some(&ObservedSetting::Value(ObservedAsrRuleMode::Block))
    );
}

#[test]
fn df_12_df_14_df_15_df_23_df_32_df_43_pure_helper_edge_cases() {
    // `DF-12` running mode classification (including exact `ProtectionManagement.dll` strings from §11 item 5).
    assert_eq!(classify_running_mode(true, Some("Normal"), None), DefenderRunningMode::Active);
    assert_eq!(classify_running_mode(false, Some("Normal"), None), DefenderRunningMode::Off);
    assert_eq!(classify_running_mode(true, Some("Passive"), None), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("Passive mode"), None), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("Passive Mode"), None), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("SxS Passive Mode"), None), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("Passive Audit Mode"), None), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("EDR Block Mode"), None), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("EDR Block Mode"), Some(1)), DefenderRunningMode::Passive);
    assert_eq!(classify_running_mode(true, Some("EDR Block Mode"), Some(0)), DefenderRunningMode::Active);
    assert_eq!(classify_running_mode(true, Some("Not running"), None), DefenderRunningMode::Off);
    assert_eq!(classify_running_mode(false, Some("Not running"), None), DefenderRunningMode::Off);
    assert_eq!(classify_running_mode(true, Some("SomethingNew"), None), DefenderRunningMode::Off);
    assert_eq!(classify_running_mode(true, None, None), DefenderRunningMode::Off);

    // `DF-36` hidden-exclusions sentinel detection (§11 item 7).
    assert!(is_hidden_exclusion_sentinel(&[HIDDEN_EXCLUSIONS_SENTINEL.to_owned()]));
    assert!(is_hidden_exclusion_sentinel(&["  n/a: administrators are not allowed to view exclusions  ".to_owned()]));
    assert!(!is_hidden_exclusion_sentinel(&[r"C:\App\Tool.exe".to_owned()]));
    assert!(!is_hidden_exclusion_sentinel(&[]));

    // `DF-14` / `DF-15` signature age: exact 48h does NOT alert, 49h DOES alert, grace period < 4h does NOT alert.
    let now = 1_750_000_000_000i64;
    assert_eq!(compute_signature_age(None, now, None), SignatureAge::NeverUpdated);
    assert_eq!(compute_signature_age(Some(now), now, Some(65535)), SignatureAge::NeverUpdated);
    assert_eq!(compute_signature_age(Some(now - 48 * 3_600_000), now, Some(2)), SignatureAge::Hours(48));
    assert_eq!(compute_signature_age(Some(now - 49 * 3_600_000), now, Some(2)), SignatureAge::Hours(49));

    assert!(!signature_age_alert_due(
        SignatureAge::Hours(48),
        48,
        DefenderRunningMode::Active,
        SIGNATURE_ALERT_GRACE_MS
    ));
    assert!(signature_age_alert_due(
        SignatureAge::Hours(49),
        48,
        DefenderRunningMode::Active,
        SIGNATURE_ALERT_GRACE_MS
    ));
    assert!(signature_age_alert_due(
        SignatureAge::Hours(49),
        48,
        DefenderRunningMode::Passive,
        SIGNATURE_ALERT_GRACE_MS
    ));
    assert!(!signature_age_alert_due(SignatureAge::Hours(49), 48, DefenderRunningMode::Off, SIGNATURE_ALERT_GRACE_MS));
    assert!(!signature_age_alert_due(
        SignatureAge::Hours(100),
        48,
        DefenderRunningMode::Active,
        SIGNATURE_ALERT_GRACE_MS - 1
    ));
    assert!(signature_age_alert_due(
        SignatureAge::NeverUpdated,
        48,
        DefenderRunningMode::Active,
        SIGNATURE_ALERT_GRACE_MS
    ));

    // `DF-43` Tamper Protection alert + built-in exemption on Server 2019 & Windows 10 1809.
    let builtin_doc = compile_defender(&DefenderCompileInput::new(id(0x08))).expect("compiles");
    let builtin_tp = &defender_settings(&builtin_doc.document).expect_tamper_protection;
    assert!(tamper_protection_alert_due(builtin_tp, Some(false), &win11_profile()));
    assert!(!tamper_protection_alert_due(builtin_tp, Some(true), &win11_profile()));
    assert!(!tamper_protection_alert_due(builtin_tp, None, &win11_profile()));
    assert!(!tamper_protection_alert_due(builtin_tp, Some(false), &server_2019_profile()));
    assert!(!tamper_protection_alert_due(builtin_tp, Some(false), &win10_1809_profile()));

    let mut explicit_tp_in = DefenderCompileInput::new(id(0x08));
    explicit_tp_in.layers.push(DefenderLayer::global(
        id(0x37),
        1,
        DefenderPolicyDocument {
            expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        },
    ));
    let explicit_doc = compile_defender(&explicit_tp_in).expect("compiles");
    let explicit_tp = &defender_settings(&explicit_doc.document).expect_tamper_protection;
    // Explicit override alerts even on Server 2019 and Windows 10 1809 (`DF-43`).
    assert!(tamper_protection_alert_due(explicit_tp, Some(false), &server_2019_profile()));
    assert!(tamper_protection_alert_due(explicit_tp, Some(false), &win10_1809_profile()));

    // `DF-23` version check.
    assert!(version_at_least(Some("4.18.2008.9"), ASR_WARN_MIN_PLATFORM));
    assert!(version_at_least(Some("4.18.24080.9"), ASR_WARN_MIN_PLATFORM));
    assert!(!version_at_least(Some("4.18.2008.8"), ASR_WARN_MIN_PLATFORM));
    assert!(version_at_least(Some("1.1.17400.5"), ASR_WARN_MIN_ENGINE));
    assert!(!version_at_least(Some("1.1.17400.4"), ASR_WARN_MIN_ENGINE));
    assert!(!version_at_least(Some("bad"), ASR_WARN_MIN_ENGINE));

    // `DF-32` exclusion normalization.
    assert_eq!(
        normalize_exclusion_for_compare(ExclusionKind::Path, r"C:\App\Folder\\\"),
        normalize_exclusion_for_compare(ExclusionKind::Path, r"c:\app\folder")
    );
    assert_eq!(
        normalize_exclusion_for_compare(ExclusionKind::IpAddress, "2001:DB8::1"),
        normalize_exclusion_for_compare(ExclusionKind::IpAddress, "2001:db8::1")
    );
    assert_ne!(
        normalize_exclusion_for_compare(ExclusionKind::IpAddress, "2001:0DB8:0000:0000:0000:0000:0000:0001"),
        normalize_exclusion_for_compare(ExclusionKind::IpAddress, "2001:db8::1")
    );
}

#[test]
fn df_64_pr_174_observation_only_makes_zero_writes_and_preserves_visibility_and_key_parity() {
    use ownrmm_proto::json::Value;
    use ownrmm_proto::policy::EnforcementMode;
    use ownrmm_proto::policy_report::DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS;
    use std::collections::BTreeSet;

    // 1. Key-set parity (`PR-174`): DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS + map keys == compiled Defender 1.0 keys.
    let compiled_default = compile_defender(&DefenderCompileInput::new(id(0x64))).expect("compiles");
    let Value::Object(root) = compiled_default.document.to_json_value() else {
        panic!("compiled root must be object");
    };
    let Value::Object(families) = &root["families"] else { panic!("families") };
    let Value::Object(defender) = &families["defender"] else { panic!("defender") };
    let Value::Object(settings_map) = &defender["settings"] else { panic!("settings") };
    let compiled_keys: BTreeSet<&str> = settings_map.keys().map(String::as_str).collect();
    let mut expected_keys: BTreeSet<&str> = DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS.into_iter().collect();
    expected_keys.insert("asr_rules");
    expected_keys.insert("asr_rule_exclusions");
    assert_eq!(compiled_keys, expected_keys, "PR-174 report setting allowlist must match compiled Defender 1.0");

    // 2. Explicit `enforcement_mode = observe` makes ZERO writes even when everything is drifted,
    //    `remove_unlisted_exclusions = on`, and exclusions are missing/unlisted (`DF-64`, `P6.4`).
    let mut observe_in = DefenderCompileInput::new(id(0x64));
    observe_in.layers.push(DefenderLayer::tenant(
        &id(0x10),
        id(0x11),
        1,
        DefenderPolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
            remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
            exclusion_paths: Some(SetOverride::unlocked([r"C:\Required\ByPolicy"])),
            asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::unlocked(AsrRuleMode::Block))]),
            ..Default::default()
        },
    ));
    let compiled_obs = compile_defender(&observe_in).expect("compiles");
    let settings = defender_settings(&compiled_obs.document);

    let mut actual = DefenderActualState::compliant_builtin_defaults();
    actual.realtime_protection = ObservedSetting::Value(Toggle::Off);
    actual.behavior_monitoring = ObservedSetting::ReadError("wmi timeout".to_owned());
    actual.cloud_block_level = ObservedSetting::UnknownValue("99".to_owned());
    actual.asr_rules.insert(rule_id(4), ObservedSetting::Value(ObservedAsrRuleMode::Off));
    actual.exclusion_paths = ObservedSet::Values(vec![r"C:\Rogue\Unlisted".to_owned()]);
    actual.exclusion_extensions = ObservedSet::Hidden;

    let diff = diff_defender(settings, &actual, &win11_profile());
    assert!(!diff.needs_any_write(), "DF-64 observation-only must NEVER request any write");
    assert_eq!(diff.enforcement_mode.state, ComplianceState::Compliant);
    assert_eq!(diff.realtime_protection.state, ComplianceState::NotEnforced);
    assert_eq!(diff.realtime_protection.detail, ComplianceDetail::NotEnforced(NotEnforcedReason::ObservationOnly));
    assert_eq!(diff.realtime_protection.actual, Some(ObservedSetting::Value(Toggle::Off)));
    // `DF-10`/`DF-16` read and unknown-value errors are NOT masked by `observation_only`.
    assert_eq!(diff.behavior_monitoring.state, ComplianceState::Error);
    assert_eq!(diff.cloud_block_level.state, ComplianceState::Error);
    // `DF-21` unmanaged rule stays compliant; managed drifted rule is `not_enforced(observation_only)` with deps.
    assert_eq!(diff.asr_rules[&rule_id(17)].state, ComplianceState::NotApplicable);
    assert_eq!(diff.asr_rules[&rule_id(4)].state, ComplianceState::NotEnforced);
    assert!(diff.asr_rules[&rule_id(4)].unmet_dependencies.contains(&UnmetDependency::RealtimeProtectionOff));
    // `DF-36` hidden exclusions are NOT masked; readable exclusions report `unlisted` read-only with zero writes.
    assert_eq!(diff.exclusion_extensions.state, ComplianceState::NotAuditable);
    assert_eq!(diff.exclusion_paths.state, ComplianceState::NotEnforced);
    assert_eq!(diff.exclusion_paths.detail, ComplianceDetail::NotEnforced(NotEnforcedReason::ObservationOnly));
    assert_eq!(diff.exclusion_paths.unlisted.len(), 1);
    assert_eq!(diff.exclusion_paths.unlisted[0].value, r"C:\Rogue\Unlisted");
    assert!(diff.exclusion_paths.to_add.is_empty());
    assert!(diff.exclusion_paths.to_remove_unlisted.is_empty());

    // 3. `DF-64` does NOT mask `defender_off` or `managed_elsewhere(other_antivirus)` (`DF-46`).
    let mut off_actual = DefenderActualState::compliant_builtin_defaults();
    off_actual.running_mode = DefenderRunningMode::Off;
    let diff_off = diff_defender(settings, &off_actual, &win11_profile());
    assert!(!diff_off.needs_any_write());
    assert_eq!(diff_off.realtime_protection.state, ComplianceState::DefenderOff);

    off_actual.other_antivirus_active = true;
    let diff_other = diff_defender(settings, &off_actual, &win11_profile());
    assert!(!diff_other.needs_any_write());
    assert_eq!(diff_other.realtime_protection.state, ComplianceState::ManagedElsewhere);
    assert_eq!(diff_other.realtime_protection.detail, ComplianceDetail::ManagedElsewhere(PolicyOwner::OtherAntivirus));

    // 4. On Windows Server with `server_primary_antivirus = undeclared` + `enforcement_mode = observe`,
    //    `observation_only` takes precedence over `server_antivirus_undeclared` and `server_opt_in`.
    let srv_diff = diff_defender(settings, &DefenderActualState::compliant_builtin_defaults(), &server_2019_profile());
    assert!(!srv_diff.needs_any_write());
    assert_eq!(srv_diff.realtime_protection.detail, ComplianceDetail::NotEnforced(NotEnforcedReason::ObservationOnly));
    assert_eq!(srv_diff.network_protection.detail, ComplianceDetail::NotEnforced(NotEnforcedReason::ObservationOnly));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 200, ..ProptestConfig::default() })]

    #[test]
    fn df_52_df_54_df_61_diff_is_idempotent_and_never_writes_when_actual_matches_desired(
        rt in prop_oneof![Just(Toggle::Off), Just(Toggle::On)],
        np in prop_oneof![Just(ProtectionMode::Off), Just(ProtectionMode::Audit), Just(ProtectionMode::Block)],
        cb in prop_oneof![Just(CloudBlockLevel::Default), Just(CloudBlockLevel::High), Just(CloudBlockLevel::HighPlus), Just(CloudBlockLevel::ZeroTolerance)],
        timeout in 0..=50u64,
        r4 in prop_oneof![Just(AsrRuleMode::Off), Just(AsrRuleMode::Unmanaged), Just(AsrRuleMode::Audit), Just(AsrRuleMode::Warn), Just(AsrRuleMode::Block)],
        explicit in any::<bool>(),
    ) {
        let mut input = DefenderCompileInput::new(id(0x09));
        if explicit {
            input.layers.push(DefenderLayer::global(
                id(0x40),
                1,
                DefenderPolicyDocument {
                    realtime_protection: Some(ScalarOverride::unlocked(rt)),
                    network_protection: Some(ScalarOverride::unlocked(np)),
                    cloud_block_level: Some(ScalarOverride::unlocked(cb)),
                    cloud_extended_timeout_s: Some(ScalarOverride::unlocked(timeout)),
                    asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::unlocked(r4))]),
                    ..Default::default()
                },
            ));
        }
        let compiled = compile_defender(&input).expect("compiles");
        let settings = defender_settings(&compiled.document);
        let profile = win11_profile();

        let mut actual = DefenderActualState::compliant_builtin_defaults();
        if explicit {
            actual.realtime_protection = ObservedSetting::Value(rt);
            actual.network_protection = ObservedSetting::Value(np);
            actual.cloud_block_level = ObservedSetting::Value(ObservedCloudBlockLevel::from(cb));
            actual.cloud_extended_timeout_s = ObservedSetting::Value(timeout);
            let obs_r4 = match r4 {
                AsrRuleMode::Off | AsrRuleMode::Unmanaged => ObservedAsrRuleMode::Off,
                AsrRuleMode::Audit => ObservedAsrRuleMode::Audit,
                AsrRuleMode::Warn => ObservedAsrRuleMode::Warn,
                AsrRuleMode::Block => ObservedAsrRuleMode::Block,
            };
            actual.asr_rules.insert(rule_id(4), ObservedSetting::Value(obs_r4));
        }

        let diff = diff_defender(settings, &actual, &profile);
        prop_assert!(!diff.needs_any_write());
        prop_assert_eq!(diff.realtime_protection.state, ComplianceState::Compliant);
        prop_assert_eq!(diff.network_protection.state, ComplianceState::Compliant);
        prop_assert_eq!(diff.cloud_block_level.state, ComplianceState::Compliant);
        prop_assert_eq!(diff.cloud_extended_timeout_s.state, ComplianceState::Compliant);
        prop_assert_eq!(diff.asr_rules[&rule_id(4)].state, ComplianceState::Compliant);
    }
}

#[test]
fn df_24_df_43_builtin_tamper_protection_uses_client_1903_allowlist() {
    use ownrmm_policy::{MonitorEval, WindowsRole, evaluate_defender_tamper_protection};
    use ownrmm_proto::policy_report::DefenderReportObservation;

    let builtin_doc = compile_defender(&DefenderCompileInput::new(id(0x43))).expect("compiles");
    let builtin_tp = &defender_settings(&builtin_doc.document).expect_tamper_protection;

    let mut explicit_in = DefenderCompileInput::new(id(0x43));
    explicit_in.layers.push(DefenderLayer::tenant(
        &id(0x10),
        id(0x44),
        1,
        DefenderPolicyDocument {
            expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        },
    ));
    let explicit_doc = compile_defender(&explicit_in).expect("compiles");
    let explicit_tp = &defender_settings(&explicit_doc.document).expect_tamper_protection;

    let server_2025 =
        DeviceProfile { windows_role: Some(WindowsRole::Server), windows_build: Some(26100), ..server_2022_profile() };
    let unknown_role = DeviceProfile { windows_role: None, windows_build: Some(26100), ..win11_profile() };
    let unknown_build =
        DeviceProfile { windows_role: Some(WindowsRole::Client), windows_build: None, ..win11_profile() };
    let client_18361 =
        DeviceProfile { windows_role: Some(WindowsRole::Client), windows_build: Some(18361), ..win11_profile() };
    let client_18362 =
        DeviceProfile { windows_role: Some(WindowsRole::Client), windows_build: Some(18362), ..win11_profile() };

    // Built-in `expect_tamper_protection = on` follows the positive `DF-24`/`DF-43` Client >= 18362 allowlist.
    for (label, profile) in [
        ("Server 2019 (17763)", server_2019_profile()),
        ("Server 2022 (20348)", server_2022_profile()),
        ("Server 2025 (26100)", server_2025.clone()),
        ("unknown windows_role", unknown_role.clone()),
        ("unknown windows_build", unknown_build.clone()),
        ("Client 18361", client_18361.clone()),
    ] {
        assert!(
            !tamper_protection_alert_due(builtin_tp, Some(false), &profile),
            "builtin expect_tamper_protection must NOT alert on {label}"
        );
        assert!(
            tamper_protection_alert_due(explicit_tp, Some(false), &profile),
            "explicit expect_tamper_protection=On MUST alert on {label}"
        );
    }

    for (label, profile) in [("Client 18362", client_18362.clone()), ("Win11 26100", win11_profile())] {
        assert!(
            tamper_protection_alert_due(builtin_tp, Some(false), &profile),
            "builtin expect_tamper_protection MUST alert on {label}"
        );
        assert!(
            tamper_protection_alert_due(explicit_tp, Some(false), &profile),
            "explicit expect_tamper_protection=On MUST alert on {label}"
        );
    }

    // `AL-14.5`: missing `tamper_protected` fails closed to `NoOpinion`.
    let obs_none = DefenderReportObservation {
        running_mode: DefenderRunningMode::Active,
        raw_running_mode: Some("Normal".to_owned()),
        disable_antispyware_gpo: Some(false),
        tamper_protected: None,
        tamper_protection_source: None,
        signature_age_hours: Some(1),
        signature_never_updated: false,
        signature_version: None,
        product_version: None,
        engine_version: None,
        managed_defender_product_type: None,
        controlled_configuration_state: None,
        security_center_available: Some(true),
        registered_antivirus: Vec::new(),
        unmanaged_asr_rules: BTreeMap::new(),
        unlisted_exclusions: BTreeMap::new(),
    };
    assert_eq!(
        evaluate_defender_tamper_protection(&id(0x99), &obs_none, builtin_tp, &win11_profile()).1,
        MonitorEval::NoOpinion
    );
    assert_eq!(
        evaluate_defender_tamper_protection(&id(0x99), &obs_none, builtin_tp, &server_2022_profile()).1,
        MonitorEval::NoOpinion
    );

    let obs_false = DefenderReportObservation { tamper_protected: Some(false), ..obs_none };
    assert_eq!(
        evaluate_defender_tamper_protection(&id(0x99), &obs_false, builtin_tp, &server_2022_profile()).1,
        MonitorEval::Healthy
    );
    assert!(matches!(
        evaluate_defender_tamper_protection(&id(0x99), &obs_false, explicit_tp, &server_2022_profile()).1,
        MonitorEval::Failing { .. }
    ));
}

#[test]
fn df_32_df_34_df_63_ip_exclusions_compare_case_insensitively_without_ipv6_canonicalization() {
    let mut input = DefenderCompileInput::new(id(0x46));
    input.layers.push(DefenderLayer::tenant(
        &id(0x10),
        id(0x47),
        1,
        DefenderPolicyDocument {
            exclusion_ip_addresses: Some(SetOverride::unlocked(["2001:db8::1"])),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compiles");
    let settings = defender_settings(&compiled.document);
    let profile = win11_profile();

    // 1. Expanded IPv6 spelling is a distinct Defender entry (`DF-32`, §11 item 7): must be reported unlisted.
    let mut actual = DefenderActualState::compliant_builtin_defaults();
    actual.exclusion_ip_addresses =
        ObservedSet::Values(vec!["2001:db8::1".to_owned(), "2001:0DB8:0000:0000:0000:0000:0000:0001".to_owned()]);
    let diff = diff_defender(settings, &actual, &profile);
    assert!(diff.exclusion_ip_addresses.to_add.is_empty());
    assert_eq!(
        diff.exclusion_ip_addresses.unlisted,
        vec![UnlistedExclusion { value: "2001:0DB8:0000:0000:0000:0000:0000:0001".to_owned(), owner: None }]
    );

    // 1b. With GPO ownership + `remove_unlisted_exclusions = on`, expanded entry is attributed to GPO and not removed.
    let mut remove_in = DefenderCompileInput::new(id(0x46));
    remove_in.layers.push(DefenderLayer::tenant(
        &id(0x10),
        id(0x48),
        1,
        DefenderPolicyDocument {
            exclusion_ip_addresses: Some(SetOverride::unlocked(["2001:db8::1"])),
            remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        },
    ));
    let compiled_remove = compile_defender(&remove_in).expect("compiles");
    let settings_remove = defender_settings(&compiled_remove.document);
    let mut actual_gpo = actual.clone();
    actual_gpo.group_policy_exclusions.ip_addresses = vec!["2001:0db8:0000:0000:0000:0000:0000:0001".to_owned()];
    let diff_gpo = diff_defender(settings_remove, &actual_gpo, &profile);
    assert_eq!(
        diff_gpo.exclusion_ip_addresses.unlisted,
        vec![UnlistedExclusion {
            value: "2001:0DB8:0000:0000:0000:0000:0000:0001".to_owned(),
            owner: Some(PolicyOwner::GroupPolicy),
        }]
    );
    assert!(diff_gpo.exclusion_ip_addresses.to_remove_unlisted.is_empty());

    // 2. Same IPv6 spelling differing only in ASCII hex case matches with 0 unlisted and 0 `to_add`.
    let mut actual_case = DefenderActualState::compliant_builtin_defaults();
    actual_case.exclusion_ip_addresses = ObservedSet::Values(vec!["2001:DB8::1".to_owned()]);
    let diff_case = diff_defender(settings, &actual_case, &profile);
    assert!(diff_case.exclusion_ip_addresses.to_add.is_empty());
    assert!(diff_case.exclusion_ip_addresses.unlisted.is_empty());
    assert_eq!(diff_case.exclusion_ip_addresses.state, ComplianceState::Compliant);

    // 3. `DF-63`: `agent_added` removal uses `readback_text` for the dropped entry without colliding with expanded IPv6.
    let empty_doc = compile_defender(&DefenderCompileInput::new(id(0x46))).expect("compiles");
    let empty_settings = defender_settings(&empty_doc.document);
    let mut actual_remove_own = DefenderActualState::compliant_builtin_defaults();
    actual_remove_own.exclusion_ip_addresses =
        ObservedSet::Values(vec!["2001:DB8::1".to_owned(), "2001:0DB8:0000:0000:0000:0000:0000:0001".to_owned()]);
    actual_remove_own.agent_added_exclusions.ip_addresses =
        vec![AgentAddedExclusion { policy_text: "2001:db8::1".to_owned(), readback_text: "2001:DB8::1".to_owned() }];
    let diff_remove_own = diff_defender(empty_settings, &actual_remove_own, &profile);
    assert_eq!(
        diff_remove_own.exclusion_ip_addresses.to_remove_own,
        vec![AgentAddedExclusion { policy_text: "2001:db8::1".to_owned(), readback_text: "2001:DB8::1".to_owned() }]
    );
    assert_eq!(
        diff_remove_own.exclusion_ip_addresses.unlisted,
        vec![UnlistedExclusion { value: "2001:0DB8:0000:0000:0000:0000:0000:0001".to_owned(), owner: None }]
    );
}
