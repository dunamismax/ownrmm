//! Exhaustive unit and property tests for Defender policy weakening detection (`P2.1` criterion 3,
//! `TM-20`, `MT-63`, `MT-81`, `MT-96`, `DF-19`, `DF-21`, `DF-22`, `DF-31`, `DF-43`, `DF-60`, `DF-61`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeMap;

use ownrmm_policy::{
    CAP_DEFENDER_MODERN, CAP_SECURITY_CENTER2, ComplianceState, DefenderActualState, DefenderCompileInput,
    DefenderLayer, DeviceProfile, ObservedSetting, WeakeningKind, WeakeningPass, compare_defender_device,
    compare_defender_empty_target, compare_defender_fleet, compare_defender_global_policy, compare_defender_settings,
    compile_defender, diff_defender,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{Capability, OsInfo};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY,
    DefenderPolicyDocument, PolicyValue, ProtectionMode, SampleSubmission, ScalarOverride, ServerPrimaryAntivirus,
    SetOverride, Toggle, UnknownPolicyValue,
};
use proptest::prelude::*;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn rule_id(number: u8) -> Id {
    let spec = ASR_RULES.iter().find(|r| r.number == number).expect("valid rule number");
    Id::parse(spec.guid).expect("canonical GUID")
}

#[test]
fn tm_20_mt_63_every_graded_direction_and_all_six_exclusion_sets_weaken() {
    let dev = id(0x01);
    let tenant = id(0x20);
    let base = DefenderCompileInput::new(dev.clone());

    // Helper: compare baseline (built-in) against one tenant document.
    let check_doc = |doc: DefenderPolicyDocument, expected_setting: &str, expected_kind: WeakeningKind| {
        let mut after = DefenderCompileInput::new(dev.clone());
        after.layers.push(DefenderLayer::tenant(&tenant, id(0x30), 1, doc));
        let report = compare_defender_device(&base, &after).expect("compares");
        assert!(report.is_weakening(), "expected weakening for {expected_setting}");
        assert!(
            report.findings.iter().any(|f| f.setting == expected_setting && f.kind == expected_kind),
            "missing ({expected_setting}, {expected_kind:?}) in {:?}",
            report.findings
        );
    };

    // 1. Graded enums (`Toggle`, `ProtectionMode`, `SampleSubmission`, `CloudBlockLevel`, `AsrRuleMode`).
    check_doc(
        DefenderPolicyDocument {
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
            ..Default::default()
        },
        "realtime_protection",
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
            ..Default::default()
        },
        "network_protection",
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
            ..Default::default()
        },
        "pua_protection",
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument {
            sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::Prompt)),
            ..Default::default()
        },
        "sample_submission",
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument {
            cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::Default)),
            ..Default::default()
        },
        "cloud_block_level",
        WeakeningKind::ValueWeakened,
    );
    // ASR rule `audit -> unmanaged` AND `unmanaged -> off` BOTH weaken (`DF-21`).
    check_doc(
        DefenderPolicyDocument {
            asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::unlocked(AsrRuleMode::Unmanaged))]),
            ..Default::default()
        },
        &format!("asr_rules.{}", rule_id(4)),
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument {
            asr_rules: BTreeMap::from([(rule_id(17), ScalarOverride::unlocked(AsrRuleMode::Off))]),
            ..Default::default()
        },
        &format!("asr_rules.{}", rule_id(17)),
        WeakeningKind::ValueWeakened,
    );

    // 2. Both integer strength directions:
    //    - `cloud_extended_timeout_s`: LOWER is weaker (50 -> 49).
    //    - `signature_max_age_hours`: HIGHER is weaker (48 -> 49).
    //    - `drift_interval_minutes`: HIGHER is weaker (30 -> 31).
    check_doc(
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(49)), ..Default::default() },
        "cloud_extended_timeout_s",
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument { signature_max_age_hours: Some(ScalarOverride::unlocked(49)), ..Default::default() },
        "signature_max_age_hours",
        WeakeningKind::ValueWeakened,
    );
    check_doc(
        DefenderPolicyDocument { drift_interval_minutes: Some(ScalarOverride::unlocked(31)), ..Default::default() },
        "drift_interval_minutes",
        WeakeningKind::ValueWeakened,
    );

    // 3. All 6 exclusion sets (`LargerIsWeaker`, `DF-31`).
    check_doc(
        DefenderPolicyDocument {
            asr_exclusions: Some(SetOverride::unlocked([r"C:\Tools\a.exe"])),
            ..Default::default()
        },
        "asr_exclusions",
        WeakeningKind::SetGainedMembers,
    );
    check_doc(
        DefenderPolicyDocument {
            asr_rule_exclusions: BTreeMap::from([(rule_id(4), SetOverride::unlocked([r"C:\Tools\b.exe"]))]),
            ..Default::default()
        },
        &format!("asr_rule_exclusions.{}", rule_id(4)),
        WeakeningKind::SetGainedMembers,
    );
    check_doc(
        DefenderPolicyDocument { exclusion_paths: Some(SetOverride::unlocked([r"C:\Corp\App"])), ..Default::default() },
        "exclusion_paths",
        WeakeningKind::SetGainedMembers,
    );
    check_doc(
        DefenderPolicyDocument { exclusion_extensions: Some(SetOverride::unlocked([".tmp"])), ..Default::default() },
        "exclusion_extensions",
        WeakeningKind::SetGainedMembers,
    );
    check_doc(
        DefenderPolicyDocument {
            exclusion_processes: Some(SetOverride::unlocked([r"C:\Bin\svc.exe"])),
            ..Default::default()
        },
        "exclusion_processes",
        WeakeningKind::SetGainedMembers,
    );
    check_doc(
        DefenderPolicyDocument {
            exclusion_ip_addresses: Some(SetOverride::unlocked(["10.0.0.0/24"])),
            ..Default::default()
        },
        "exclusion_ip_addresses",
        WeakeningKind::SetGainedMembers,
    );

    // 4. Pure strengthening (strictly stronger graded values, locking empty sets, etc.) does NOT weaken!
    let mut stronger = DefenderCompileInput::new(dev);
    stronger.layers.push(DefenderLayer::tenant(
        &tenant,
        id(0x31),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            pua_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            sample_submission: Some(ScalarOverride::locked(SampleSubmission::All)),
            cloud_block_level: Some(ScalarOverride::locked(CloudBlockLevel::HighPlus)),
            signature_max_age_hours: Some(ScalarOverride::locked(24)),
            drift_interval_minutes: Some(ScalarOverride::locked(15)),
            remove_unlisted_exclusions: Some(ScalarOverride::locked(Toggle::On)),
            asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::locked(AsrRuleMode::Block))]),
            exclusion_paths: Some(SetOverride::lock_empty()),
            ..Default::default()
        },
    ));
    let stronger_report = compare_defender_device(&base, &stronger).expect("compares");
    assert!(!stronger_report.is_weakening(), "pure strengthening must not weaken: {:?}", stronger_report.findings);
}

#[test]
fn tm_20_mt_63_mt_96_weakening_when_effective_value_does_not_change() {
    let dev = id(0x02);
    let tenant = id(0x20);
    let site = id(0x21);

    // 1. Weak value parked beneath a wider lock (`MT-63`): effective value stays `Block`, caught via `LocksIgnored`!
    let locked_global = DefenderLayer::global(
        id(0x40),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            exclusion_paths: Some(SetOverride::lock_empty()),
            server_primary_antivirus: Some(ScalarOverride::locked(ServerPrimaryAntivirus::Defender)),
            ..Default::default()
        },
    );
    let mut before = DefenderCompileInput::new(dev.clone());
    before.layers = vec![locked_global.clone()];

    let mut after_parked = DefenderCompileInput::new(dev.clone());
    after_parked.layers = vec![
        locked_global,
        DefenderLayer::tenant(
            &tenant,
            id(0x41),
            1,
            DefenderPolicyDocument {
                network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
                exclusion_paths: Some(SetOverride::unlocked([r"C:\Parked\Bypass"])),
                server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
                ..Default::default()
            },
        ),
    ];

    // Confirm effective values did NOT change at all!
    let c_before = compile_defender(&before).expect("compiles");
    let c_after = compile_defender(&after_parked).expect("compiles");
    let CompiledFamily::Defender { settings: s_before, .. } = &c_before.document.families[DEFENDER_FAMILY] else {
        panic!("the defender family")
    };
    let CompiledFamily::Defender { settings: s_after, .. } = &c_after.document.families[DEFENDER_FAMILY] else {
        panic!("the defender family")
    };
    assert_eq!(s_before.network_protection.value, s_after.network_protection.value);
    assert_eq!(s_before.exclusion_paths.members, s_after.exclusion_paths.members);
    assert_eq!(s_before.server_primary_antivirus.value, s_after.server_primary_antivirus.value);

    // Yet weakening detection catches ALL THREE under `LocksIgnored` (`MT-63`)!
    let report = compare_defender_device(&before, &after_parked).expect("compares");
    assert!(report.is_weakening());
    assert!(report.findings.iter().any(|f| {
        f.setting == "network_protection"
            && f.pass == WeakeningPass::LocksIgnored
            && f.kind == WeakeningKind::ValueWeakened
    }));
    assert!(report.findings.iter().any(|f| {
        f.setting == "exclusion_paths"
            && f.pass == WeakeningPass::LocksIgnored
            && f.kind == WeakeningKind::SetGainedMembers
    }));
    assert!(report.findings.iter().any(|f| {
        f.setting == "server_primary_antivirus"
            && f.pass == WeakeningPass::LocksIgnored
            && f.kind == WeakeningKind::ChoiceChanged
    }));

    // 2. Lock removed while effective value stays identical (`MT-63`).
    let mut lock_before = DefenderCompileInput::new(dev.clone());
    lock_before.layers = vec![DefenderLayer::tenant(
        &tenant,
        id(0x42),
        1,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            exclusion_paths: Some(SetOverride::lock_empty()),
            ..Default::default()
        },
    )];
    let mut lock_after = DefenderCompileInput::new(dev.clone());
    lock_after.layers = vec![DefenderLayer::tenant(
        &tenant,
        id(0x42),
        2,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..Default::default()
        },
    )];
    let lock_rep = compare_defender_device(&lock_before, &lock_after).expect("compiles");
    assert!(lock_rep.is_weakening());
    assert!(lock_rep.findings.iter().any(|f| f.setting == "pua_protection" && f.kind == WeakeningKind::LockRemoved));
    assert!(lock_rep.findings.iter().any(|f| f.setting == "exclusion_paths" && f.kind == WeakeningKind::LockRemoved));

    // 3. Lock floor lowered (`locked(Block)` -> `locked(Audit)`) while site keeps effective value `Block` (`MT-96`).
    let mut floor_before = DefenderCompileInput::new(dev.clone());
    floor_before.layers = vec![
        DefenderLayer::tenant(
            &tenant,
            id(0x43),
            1,
            DefenderPolicyDocument {
                pua_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
                ..Default::default()
            },
        ),
        DefenderLayer::site(
            &site,
            id(0x44),
            1,
            DefenderPolicyDocument {
                pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
                ..Default::default()
            },
        ),
    ];
    let mut floor_after = floor_before.clone();
    floor_after.layers[0].document.pua_protection = Some(ScalarOverride::locked(ProtectionMode::Audit));
    let floor_rep = compare_defender_device(&floor_before, &floor_after).expect("compares");
    assert!(floor_rep.is_weakening());
    assert!(floor_rep.findings.iter().any(|f| f.setting == "pua_protection" && f.kind == WeakeningKind::LockWeakened));

    // 4. Lock scope narrowed: both Tenant and Device lock `Block`, then Tenant drops its lock -> effective value
    //    AND lock value stay `Block`, but `lock.source` moved from `Tenant` to `Device` (`MT-96`).
    let mut scope_before = DefenderCompileInput::new(dev.clone());
    scope_before.layers = vec![
        DefenderLayer::tenant(
            &tenant,
            id(0x45),
            1,
            DefenderPolicyDocument {
                pua_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
                ..Default::default()
            },
        ),
        DefenderLayer::device(
            &dev,
            id(0x46),
            1,
            DefenderPolicyDocument {
                pua_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
                ..Default::default()
            },
        ),
    ];
    let mut scope_after = DefenderCompileInput::new(dev);
    scope_after.layers = vec![scope_before.layers[1].clone()];
    let scope_rep = compare_defender_device(&scope_before, &scope_after).expect("compares");
    assert!(scope_rep.is_weakening());
    assert!(
        scope_rep.findings.iter().any(|f| f.setting == "pua_protection" && f.kind == WeakeningKind::LockScopeNarrowed)
    );
}

#[test]
fn mt_96_df_61_explicit_override_equal_to_builtin_weakens_and_giving_back_respects_df_19_22_43() {
    let dev = id(0x03);
    let tenant = id(0x20);
    let builtin_only = DefenderCompileInput::new(dev.clone());

    // 1. Explicit override equal to built-in floor (`pua_protection = audit`, `cloud_block_level = high`,
    //    `asr_rules[4] = audit`) WEAKENS (`BuiltinFloorToExplicit`, `MT-96`, `DF-61`), because built-in leaves
    //    a stricter local setting alone while an explicit override lowers it!
    let mut explicit_equal = DefenderCompileInput::new(dev.clone());
    explicit_equal.layers = vec![DefenderLayer::tenant(
        &tenant,
        id(0x50),
        1,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::High)),
            asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::unlocked(AsrRuleMode::Audit))]),
            ..Default::default()
        },
    )];

    let to_explicit = compare_defender_device(&builtin_only, &explicit_equal).expect("compares");
    assert!(to_explicit.is_weakening());
    assert!(
        to_explicit
            .findings
            .iter()
            .any(|f| f.setting == "pua_protection" && f.kind == WeakeningKind::BuiltinFloorToExplicit)
    );
    assert!(
        to_explicit
            .findings
            .iter()
            .any(|f| f.setting == "cloud_block_level" && f.kind == WeakeningKind::BuiltinFloorToExplicit)
    );
    assert!(
        to_explicit.findings.iter().any(
            |f| f.setting == format!("asr_rules.{}", rule_id(4)) && f.kind == WeakeningKind::BuiltinFloorToExplicit
        )
    );

    // End-to-end proof on a device already stricter than the built-in default (`MT-96`, `DF-61`):
    // before the explicit equal override, `diff_defender` leaves local `Block` untouched (`Compliant`);
    // after it, `diff_defender` lowers local `Block` to `Audit` (`Drift`, `write_value = Some(Audit)`).
    let profile = DeviceProfile::from_hello(
        &OsInfo {
            family: OsFamily::Windows,
            name: "Microsoft Windows 11 Pro".to_owned(),
            version: "10.0".to_owned(),
            build: "26100".to_owned(),
            edition: "Professional".to_owned(),
            arch: Arch::X86_64,
        },
        &BTreeMap::from([
            (CAP_DEFENDER_MODERN.to_owned(), Capability { available: true, value: None, detail: None }),
            (CAP_SECURITY_CENTER2.to_owned(), Capability { available: true, value: None, detail: None }),
        ]),
    );
    let mut stricter_device = DefenderActualState::compliant_builtin_defaults();
    stricter_device.pua_protection = ObservedSetting::Value(ProtectionMode::Block);
    let CompiledFamily::Defender { settings: s_builtin, .. } =
        &compile_defender(&builtin_only).expect("compiles").document.families[DEFENDER_FAMILY]
    else {
        panic!("the defender family")
    };
    let CompiledFamily::Defender { settings: s_explicit, .. } =
        &compile_defender(&explicit_equal).expect("compiles").document.families[DEFENDER_FAMILY]
    else {
        panic!("the defender family")
    };
    let diff_before = diff_defender(s_builtin, &stricter_device, &profile);
    let diff_after = diff_defender(s_explicit, &stricter_device, &profile);
    assert_eq!(diff_before.pua_protection.state, ComplianceState::Compliant);
    assert_eq!(diff_before.pua_protection.write_value, None);
    assert_eq!(diff_after.pua_protection.state, ComplianceState::Drift);
    assert_eq!(diff_after.pua_protection.write_value, Some(ProtectionMode::Audit));

    // 2. Giving those ordinary `DF-61` settings BACK to `builtin` at an equal value does NOT weaken (`MT-96`)!
    let back_to_builtin = compare_defender_device(&explicit_equal, &builtin_only).expect("compares");
    assert!(
        !back_to_builtin.is_weakening(),
        "returning ordinary explicit equal values to builtin must not weaken (MT-96): {:?}",
        back_to_builtin.findings
    );

    // 3. Reverting explicit opt-in enforcement-scope settings (`network_protection` `DF-19`, ASR rule 3 `DF-22`,
    //    `expect_tamper_protection` `DF-43`) back to `builtin` at an equal value DOES weaken
    //    (`EnforcementScopeRelaxed`, `MT-96`)!
    let mut scope_explicit = DefenderCompileInput::new(dev.clone());
    scope_explicit.layers = vec![DefenderLayer::tenant(
        &tenant,
        id(0x51),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            asr_rules: BTreeMap::from([(rule_id(3), ScalarOverride::unlocked(AsrRuleMode::Block))]),
            expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        },
    )];
    let revert_scope = compare_defender_device(&scope_explicit, &builtin_only).expect("compares");
    assert!(revert_scope.is_weakening());
    assert!(
        revert_scope
            .findings
            .iter()
            .any(|f| f.setting == "network_protection" && f.kind == WeakeningKind::EnforcementScopeRelaxed)
    );
    assert!(
        revert_scope
            .findings
            .iter()
            .any(|f| f.setting == format!("asr_rules.{}", rule_id(3))
                && f.kind == WeakeningKind::EnforcementScopeRelaxed)
    );
    assert!(
        revert_scope
            .findings
            .iter()
            .any(|f| f.setting == "expect_tamper_protection" && f.kind == WeakeningKind::EnforcementScopeRelaxed)
    );

    // 4. `server_primary_antivirus` asks in EVERY direction (`MT-96`, `DF-60`).
    let mut srv_def = DefenderCompileInput::new(dev.clone());
    srv_def.layers = vec![DefenderLayer::tenant(
        &tenant,
        id(0x52),
        1,
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
            ..Default::default()
        },
    )];
    let mut srv_tp = DefenderCompileInput::new(dev);
    srv_tp.layers = vec![DefenderLayer::tenant(
        &tenant,
        id(0x53),
        1,
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
            ..Default::default()
        },
    )];
    for (a, b) in [
        (&builtin_only, &srv_def),
        (&srv_def, &builtin_only),
        (&builtin_only, &srv_tp),
        (&srv_tp, &builtin_only),
        (&srv_def, &srv_tp),
        (&srv_tp, &srv_def),
    ] {
        let rep = compare_defender_device(a, b).expect("compares");
        assert!(
            rep.findings
                .iter()
                .any(|f| f.setting == "server_primary_antivirus" && f.kind == WeakeningKind::ChoiceChanged)
        );
    }
}

#[test]
fn tm_20_mt_63_moving_device_across_sites_rings_tags_and_reordering_or_deleting_tags() {
    let dev = id(0x04);
    let site_strict = id(0x21);
    let site_relaxed = id(0x22);
    let tag_hard = id(0x23);
    let tag_soft = id(0x24);

    // 1. Moving device from a stricter site to a weaker site weakens (`MT-63`).
    let mut in_strict = DefenderCompileInput::new(dev.clone());
    in_strict.layers = vec![DefenderLayer::site(
        &site_strict,
        id(0x60),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            ..Default::default()
        },
    )];
    let mut in_relaxed = DefenderCompileInput::new(dev.clone());
    in_relaxed.layers = vec![DefenderLayer::site(
        &site_relaxed,
        id(0x61),
        1,
        DefenderPolicyDocument {
            network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            ..Default::default()
        },
    )];
    let move_site = compare_defender_device(&in_strict, &in_relaxed).expect("compares");
    assert!(move_site.is_weakening());
    // Moving the other direction (relaxed -> strict) does NOT weaken!
    assert!(!compare_defender_device(&in_relaxed, &in_strict).expect("compares").is_weakening());

    // 2. Moving device between rings (`Canary` with `block` -> `Standard` with no ring override).
    let mut ring_canary = DefenderCompileInput::new(dev.clone());
    ring_canary.layers = vec![DefenderLayer::ring(
        DeviceRing::Canary,
        id(0x62),
        1,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..Default::default()
        },
    )];
    let ring_standard = DefenderCompileInput::new(dev.clone());
    assert!(compare_defender_device(&ring_canary, &ring_standard).expect("compares").is_weakening());

    // 3. Reordering tag priorities: `tag_soft` (priority 10 -> 30) moves AFTER `tag_hard` (priority 20) and wins!
    let hard_doc = DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        ..Default::default()
    };
    let soft_doc = DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        ..Default::default()
    };
    let mut prio_before = DefenderCompileInput::new(dev.clone());
    prio_before.layers = vec![
        DefenderLayer::tag(&tag_soft, 10, id(0x63), 1, soft_doc.clone()),
        DefenderLayer::tag(&tag_hard, 20, id(0x64), 1, hard_doc.clone()),
    ];
    let mut prio_after = DefenderCompileInput::new(dev.clone());
    prio_after.layers = vec![
        DefenderLayer::tag(&tag_hard, 20, id(0x64), 1, hard_doc.clone()),
        DefenderLayer::tag(&tag_soft, 30, id(0x63), 1, soft_doc),
    ];
    let reorder_rep = compare_defender_device(&prio_before, &prio_after).expect("compares");
    assert!(reorder_rep.is_weakening());
    assert!(
        reorder_rep.findings.iter().any(|f| f.setting == "pua_protection" && f.kind == WeakeningKind::ValueWeakened)
    );

    // 4. Deleting `tag_hard` from a device drops `pua_protection` back from `Block` to `Builtin(Audit)` -> weakens!
    let mut before_del = DefenderCompileInput::new(dev.clone());
    before_del.layers = vec![DefenderLayer::tag(&tag_hard, 20, id(0x64), 1, hard_doc)];
    let after_del = DefenderCompileInput::new(dev);
    assert!(compare_defender_device(&before_del, &after_del).expect("compares").is_weakening());
}

#[test]
fn tm_20_mt_63_mt_96_empty_tag_assignment_and_fleet_mixed_effect() {
    let tenant = id(0x20);
    let empty_tag = id(0x29);

    // 1. Assigning a weak policy to an EMPTY tag (zero devices) is judged on an imagined device and caught!
    let tenant_lock = DefenderLayer::tenant(
        &tenant,
        id(0x70),
        1,
        DefenderPolicyDocument { realtime_protection: Some(ScalarOverride::locked(Toggle::On)), ..Default::default() },
    );
    let weak_tag = DefenderLayer::tag(
        &empty_tag,
        10,
        id(0x71),
        1,
        DefenderPolicyDocument {
            // Parked beneath tenant's lock AND adds an exclusion AND sets explicit equal to built-in!
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            exclusion_paths: Some(SetOverride::unlocked([r"C:\EmptyTag\Skip"])),
            ..Default::default()
        },
    );
    let empty_rep = compare_defender_empty_target(
        vec![tenant_lock.clone()],
        vec![tenant_lock.clone(), weak_tag.clone()],
        DEFENDER_BUILTIN_VERSION,
    )
    .expect("compares empty tag");
    assert!(empty_rep.is_weakening());
    assert!(empty_rep.findings.iter().any(|f| {
        f.setting == "realtime_protection"
            && f.pass == WeakeningPass::LocksIgnored
            && f.kind == WeakeningKind::ValueWeakened
    }));
    assert!(
        empty_rep
            .findings
            .iter()
            .any(|f| f.setting == "pua_protection" && f.kind == WeakeningKind::BuiltinFloorToExplicit)
    );
    assert!(
        empty_rep.findings.iter().any(|f| f.setting == "exclusion_paths" && f.kind == WeakeningKind::SetGainedMembers)
    );

    // Then giving that tag to a real device ALSO reports weakening (`TM-20`).
    let target_dev = id(0x99);
    let mut before_attach = DefenderCompileInput::new(target_dev.clone());
    before_attach.layers = vec![tenant_lock.clone()];
    let mut after_attach = DefenderCompileInput::new(target_dev);
    after_attach.layers = vec![tenant_lock, weak_tag];
    let attach_rep = compare_defender_device(&before_attach, &after_attach).expect("compares tag attach");
    assert!(attach_rep.is_weakening());
    assert_eq!(attach_rep.findings, empty_rep.findings);

    // 2. Assigning a strictly stronger policy to an empty tag does NOT weaken!
    let strong_tag = DefenderLayer::tag(
        &empty_tag,
        10,
        id(0x72),
        1,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
            ..Default::default()
        },
    );
    let strong_empty = compare_defender_empty_target(vec![], vec![strong_tag], DEFENDER_BUILTIN_VERSION).expect("ok");
    assert!(!strong_empty.is_weakening());

    // 3. Fleet check (`MT-63`): Device A strengthens while Device B weakens -> fleet report IS weakening and names B!
    let dev_a = id(0xa1);
    let dev_b = id(0xb2);
    let mut a_before = DefenderCompileInput::new(dev_a.clone());
    a_before.layers = vec![DefenderLayer::device(
        &dev_a,
        id(0x73),
        1,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
            ..Default::default()
        },
    )];
    let mut a_after = DefenderCompileInput::new(dev_a);
    a_after.layers = vec![DefenderLayer::device(
        &id(0xa1),
        id(0x73),
        2,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..Default::default()
        },
    )];

    let mut b_before = DefenderCompileInput::new(dev_b.clone());
    b_before.layers = vec![DefenderLayer::device(
        &dev_b,
        id(0x74),
        1,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
            ..Default::default()
        },
    )];
    let mut b_after = DefenderCompileInput::new(dev_b.clone());
    b_after.layers = vec![DefenderLayer::device(
        &dev_b,
        id(0x74),
        2,
        DefenderPolicyDocument {
            pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Audit)),
            ..Default::default()
        },
    )];

    let fleet = compare_defender_fleet(&[(a_before, a_after), (b_before, b_after)]).expect("compares fleet");
    assert!(fleet.is_weakening());
    assert_eq!(fleet.weakened_devices.len(), 1);
    assert_eq!(fleet.weakened_devices[0].device_id, dev_b);
}

#[test]
fn mt_96_unknown_minor_schema_settings_or_values_cannot_exclude_weakening() {
    let base = compile_defender(&DefenderCompileInput::new(id(0x05))).expect("compiles");
    let CompiledFamily::Defender { settings: s_before, .. } = &base.document.families[DEFENDER_FAMILY] else {
        panic!("the defender family")
    };
    let mut s_after = s_before.clone();
    s_after.unknown_settings.insert("future_setting".to_owned(), Value::Str("relaxed".to_owned()));
    s_after.cloud_block_level.value = PolicyValue::Unknown(UnknownPolicyValue::String("future_level".to_owned()));

    let rep = compare_defender_settings(s_before, &s_after, WeakeningPass::Effective);
    assert!(rep.is_weakening());
    assert!(
        rep.findings.iter().any(|f| f.setting == "future_setting" && f.kind == WeakeningKind::UnknownSettingChanged)
    );
    assert!(
        rep.findings.iter().any(|f| f.setting == "cloud_block_level" && f.kind == WeakeningKind::UnknownSettingChanged)
    );
}

// ---------------------------------------------------------------------------------------------------------
// Property tests: reflexivity & global-policy over-approximation soundness (`MT-63`, `MT-96`)
// ---------------------------------------------------------------------------------------------------------

fn any_toggle() -> impl Strategy<Value = Toggle> {
    prop_oneof![Just(Toggle::Off), Just(Toggle::On)]
}

fn any_protection() -> impl Strategy<Value = ProtectionMode> {
    prop_oneof![Just(ProtectionMode::Off), Just(ProtectionMode::Audit), Just(ProtectionMode::Block)]
}

fn any_cloud_block() -> impl Strategy<Value = CloudBlockLevel> {
    prop_oneof![
        Just(CloudBlockLevel::Default),
        Just(CloudBlockLevel::High),
        Just(CloudBlockLevel::HighPlus),
        Just(CloudBlockLevel::ZeroTolerance),
    ]
}

fn any_server_av() -> impl Strategy<Value = ServerPrimaryAntivirus> {
    prop_oneof![
        Just(ServerPrimaryAntivirus::Undeclared),
        Just(ServerPrimaryAntivirus::Defender),
        Just(ServerPrimaryAntivirus::ThirdParty),
    ]
}

fn any_enforcement_mode() -> impl Strategy<Value = ownrmm_proto::policy::EnforcementMode> {
    prop_oneof![
        Just(ownrmm_proto::policy::EnforcementMode::Enforce),
        Just(ownrmm_proto::policy::EnforcementMode::Observe),
    ]
}

fn any_asr_mode() -> impl Strategy<Value = AsrRuleMode> {
    prop_oneof![
        Just(AsrRuleMode::Off),
        Just(AsrRuleMode::Unmanaged),
        Just(AsrRuleMode::Audit),
        Just(AsrRuleMode::Warn),
        Just(AsrRuleMode::Block),
    ]
}

fn opt_scalar<T: std::fmt::Debug + Clone + 'static>(
    val: impl Strategy<Value = T> + 'static,
) -> impl Strategy<Value = Option<ScalarOverride<T>>> {
    prop::option::of((val, any::<bool>()).prop_map(|(value, locked)| ScalarOverride { value, locked }))
}

fn opt_paths() -> impl Strategy<Value = Option<SetOverride>> {
    let pool = vec![r"C:\App\a.exe".to_owned(), r"C:\App\b.exe".to_owned(), r"C:\Vendor\c".to_owned()];
    prop::option::of(
        (prop::collection::btree_set(prop::sample::select(pool), 0..=3), any::<bool>())
            .prop_map(|(values, locked)| SetOverride { values, locked }),
    )
}

fn any_doc() -> BoxedStrategy<DefenderPolicyDocument> {
    let part1 = (
        opt_scalar(any_toggle()),
        opt_scalar(any_protection()),
        opt_scalar(any_protection()),
        opt_scalar(any_cloud_block()),
        opt_scalar(0..=50u64),
        opt_scalar(12..=168u64),
        opt_scalar(15..=60u64),
        opt_scalar(any_server_av()),
        opt_scalar(any_toggle()),
    );
    let part2 = (
        opt_scalar(any_asr_mode()),
        opt_scalar(any_asr_mode()),
        opt_paths(),
        opt_paths(),
        opt_paths(),
        opt_scalar(any_enforcement_mode()),
    );
    (part1, part2)
        .prop_map(|((rt, np, pua, cb, to, sig, drift, sav, tp), (r3, r4, ep, asr_e, r4_e, enf))| {
            let mut asr_rules = BTreeMap::new();
            if let Some(m) = r3 {
                asr_rules.insert(rule_id(3), m);
            }
            if let Some(m) = r4 {
                asr_rules.insert(rule_id(4), m);
            }
            let mut asr_rule_exclusions = BTreeMap::new();
            if let Some(e) = r4_e {
                asr_rule_exclusions.insert(rule_id(4), e);
            }
            DefenderPolicyDocument {
                realtime_protection: rt,
                network_protection: np,
                pua_protection: pua,
                cloud_block_level: cb,
                cloud_extended_timeout_s: to,
                signature_max_age_hours: sig,
                drift_interval_minutes: drift,
                server_primary_antivirus: sav,
                enforcement_mode: enf,
                expect_tamper_protection: tp,
                asr_rules,
                asr_exclusions: asr_e,
                asr_rule_exclusions,
                exclusion_paths: ep,
                ..Default::default()
            }
        })
        .boxed()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    #[test]
    fn mt_63_mt_96_global_policy_judgement_never_misses_any_tenant_cascade_weakening(
        global_before in prop::option::of(any_doc()),
        global_after in prop::option::of(any_doc()),
        tenant_doc in prop::option::of(any_doc()),
        site_doc in prop::option::of(any_doc()),
        ring_doc in prop::option::of(any_doc()),
        tag_docs in prop::collection::btree_map(-20..=20i32, any_doc(), 0..=2),
        device_doc in prop::option::of(any_doc()),
    ) {
        let dev = id(0xaa);
        let tenant = id(0xbb);
        let site = id(0xcc);

        let build = |g: Option<DefenderPolicyDocument>| {
            let mut layers = Vec::new();
            if let Some(doc) = g {
                layers.push(DefenderLayer::global(id(0x11), 1, doc));
            }
            if let Some(doc) = tenant_doc.clone() {
                layers.push(DefenderLayer::tenant(&tenant, id(0x12), 1, doc));
            }
            if let Some(doc) = site_doc.clone() {
                layers.push(DefenderLayer::site(&site, id(0x13), 1, doc));
            }
            if let Some(doc) = ring_doc.clone() {
                layers.push(DefenderLayer::ring(DeviceRing::Standard, id(0x14), 1, doc));
            }
            for (idx, (&priority, doc)) in tag_docs.iter().enumerate() {
                layers.push(DefenderLayer::tag(&id(0x30 + idx as u8), priority, id(0x50 + idx as u8), 1, doc.clone()));
            }
            if let Some(doc) = device_doc.clone() {
                layers.push(DefenderLayer::device(&dev, id(0x15), 1, doc));
            }
            DefenderCompileInput { device_id: dev.clone(), builtin_version: DEFENDER_BUILTIN_VERSION, layers }
        };

        let in_before = build(global_before.clone());
        let in_after = build(global_after.clone());

        // Reflexivity: comparing an identical cascade with itself is NEVER a weakening.
        let self_rep = compare_defender_device(&in_before, &in_before).expect("reflexive");
        prop_assert!(!self_rep.is_weakening());

        // Soundness (`MT-63`): if ANY tenant/site/device cascade weakens under `global_before -> global_after`,
        // then `compare_defender_global_policy(global_before, global_after)` MUST report weakening!
        let dev_rep = compare_defender_device(&in_before, &in_after).expect("device compare");
        let global_rep =
            compare_defender_global_policy(global_before.as_ref(), global_after.as_ref()).expect("global compare");

        if dev_rep.is_weakening() {
            prop_assert!(
                global_rep.is_weakening(),
                "global policy judgement missed a weakening!\ndevice findings: {:?}\nglobal_before: {:?}\nglobal_after: {:?}",
                dev_rep.findings,
                global_before,
                global_after
            );
        }
    }
}

#[test]
fn mt_121_df_61_defender_builtins_validation_provenance_and_global_weakening() {
    use ownrmm_policy::{
        CompileError, DefenderBuiltins, compare_defender_global_policy_with_builtins, compile_defender_with_builtins,
    };
    use ownrmm_proto::policy::{CompiledFamily, PolicyLevel, PolicyValue};

    // Validation catches version 0, out-of-range integer defaults, missing ASR rule, and unsupported `warn`.
    let mut bad_ver = DefenderBuiltins::v1();
    bad_ver.version = 0;
    assert_eq!(bad_ver.validate(), Err(CompileError::InvalidBuiltinVersion));

    let mut bad_sig = DefenderBuiltins::v1();
    bad_sig.signature_max_age_hours = 11;
    assert_eq!(bad_sig.validate(), Err(CompileError::InvalidBuiltins));

    let mut bad_asr_missing = DefenderBuiltins::v1();
    let first_guid = bad_asr_missing.asr_rules.keys().next().expect("guid").clone();
    bad_asr_missing.asr_rules.remove(&first_guid);
    assert_eq!(bad_asr_missing.validate(), Err(CompileError::InvalidBuiltins));

    let mut bad_warn = DefenderBuiltins::v1();
    let no_warn_guid = Id::parse(ASR_RULES.iter().find(|r| !r.supports_warn).expect("rule 2/11").guid).expect("guid");
    bad_warn.asr_rules.insert(no_warn_guid, AsrRuleMode::Warn);
    assert_eq!(bad_warn.validate(), Err(CompileError::InvalidBuiltins));

    // Upgraded built-ins v2: network_protection = block, signature_max_age_hours = 24.
    let mut v2 = DefenderBuiltins::v1();
    v2.version = 2;
    v2.network_protection = ProtectionMode::Block;
    v2.signature_max_age_hours = 24;
    v2.validate().expect("v2 valid");

    // Mismatched input.builtin_version vs builtins.version is refused (`MT-121.1`).
    let dev = id(0x42);
    let mismatched = DefenderCompileInput { device_id: dev.clone(), builtin_version: 1, layers: vec![] };
    assert_eq!(compile_defender_with_builtins(&mismatched, &v2), Err(CompileError::InvalidBuiltinVersion));

    // Compiled document preserves DF-61 `builtin` floor provenance at `policy_version = 2`.
    let input_v1 = DefenderCompileInput { device_id: dev.clone(), builtin_version: 1, layers: vec![] };
    let input_v2 = DefenderCompileInput { device_id: dev, builtin_version: 2, layers: vec![] };
    let compiled_v1 = compile_defender_with_builtins(&input_v1, &DefenderBuiltins::v1()).expect("v1");
    let compiled_v2 = compile_defender_with_builtins(&input_v2, &v2).expect("v2");
    assert_ne!(compiled_v1.sha256, compiled_v2.sha256);

    let CompiledFamily::Defender { settings, .. } = compiled_v2.document.families.get("defender").expect("defender")
    else {
        panic!("the defender family")
    };
    assert_eq!(settings.network_protection.value, PolicyValue::Known(ProtectionMode::Block));
    assert_eq!(settings.network_protection.source.level, PolicyLevel::Builtin);
    assert_eq!(settings.network_protection.source.policy_version, 2);
    assert_eq!(settings.signature_max_age_hours.value, PolicyValue::Known(24));
    assert_eq!(settings.signature_max_age_hours.source.level, PolicyLevel::Builtin);
    assert_eq!(settings.signature_max_age_hours.source.policy_version, 2);

    // Global policy weakening judgement uses `v2`: setting `signature_max_age_hours = 36` (stronger than v1's 48,
    // weaker than v2's 24) MUST be flagged as `ValueWeakened` under v2, and `network_protection = block`
    // (stronger than v1's audit, equal to v2's block) MUST be flagged as `BuiltinFloorToExplicit` under v2!
    let doc = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride { value: ProtectionMode::Block, locked: false }),
        signature_max_age_hours: Some(ScalarOverride { value: 36, locked: false }),
        ..Default::default()
    };
    let rep_v1 = compare_defender_global_policy_with_builtins(None, Some(&doc), &DefenderBuiltins::v1()).expect("v1");
    assert!(!rep_v1.is_weakening(), "under v1, block > audit and 36h < 48h are tightenings");
    let rep_v2 = compare_defender_global_policy_with_builtins(None, Some(&doc), &v2).expect("v2");
    assert!(rep_v2.is_weakening(), "under v2, block == builtin (DF-61) and 36h > 24h weaken");
    assert!(
        rep_v2
            .findings
            .iter()
            .any(|f| f.setting == "network_protection" && f.kind == WeakeningKind::BuiltinFloorToExplicit)
    );
    assert!(
        rep_v2
            .findings
            .iter()
            .any(|f| f.setting == "signature_max_age_hours" && f.kind == WeakeningKind::ValueWeakened)
    );
}

#[test]
fn mt_96_df_64_enforcement_mode_ownership_transitions_and_global_locks_require_step_up() {
    use ownrmm_proto::policy::EnforcementMode;

    let dev = id(0x64);
    let tenant = id(0x10);
    let observe_layer = DefenderLayer::tenant(
        &tenant,
        id(0x21),
        1,
        DefenderPolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
            ..Default::default()
        },
    );
    let enforce_layer = DefenderLayer::tenant(
        &tenant,
        id(0x21),
        2,
        DefenderPolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
            ..Default::default()
        },
    );

    // 1. `enforce (builtin) -> observe` weakens and requires step-up (`MT-96`).
    let mut before = DefenderCompileInput::new(dev.clone());
    let mut after = DefenderCompileInput::new(dev.clone());
    after.layers = vec![observe_layer.clone()];
    let r_to_obs = compare_defender_device(&before, &after).expect("compares");
    assert!(r_to_obs.is_weakening());
    assert!(
        r_to_obs.findings.iter().any(|f| f.setting == "enforcement_mode" && f.kind == WeakeningKind::ChoiceChanged)
    );

    // 2. `observe -> enforce` (transferring ownership to OwnRMM for `P6.4`) ALSO requires step-up (`MT-96`).
    before.layers = vec![observe_layer.clone()];
    after.layers = vec![enforce_layer];
    let r_to_enf = compare_defender_device(&before, &after).expect("compares");
    assert!(r_to_enf.is_weakening());
    assert!(
        r_to_enf.findings.iter().any(|f| f.setting == "enforcement_mode" && f.kind == WeakeningKind::ChoiceChanged)
    );

    // 3. Global policy adding a lock on `enforcement_mode = enforce` (or `server_primary_antivirus = undeclared`)
    //    MUST require step-up because it can flip narrower tenants' effective choice (`MT-96`).
    let lock_enforce_global = DefenderPolicyDocument {
        enforcement_mode: Some(ScalarOverride::locked(EnforcementMode::Enforce)),
        ..Default::default()
    };
    let g_lock = compare_defender_global_policy(None, Some(&lock_enforce_global)).expect("compares");
    assert!(g_lock.is_weakening(), "adding a global lock on enforcement_mode must require step-up");
    assert!(g_lock.findings.iter().any(|f| f.setting == "enforcement_mode" && f.kind == WeakeningKind::ChoiceChanged));

    let lock_sav_global = DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::locked(ServerPrimaryAntivirus::Undeclared)),
        ..Default::default()
    };
    let g_sav_lock = compare_defender_global_policy(None, Some(&lock_sav_global)).expect("compares");
    assert!(g_sav_lock.is_weakening(), "adding a global lock on server_primary_antivirus must require step-up");
}
