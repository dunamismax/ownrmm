//! Exhaustive unit and property tests for Defender policy compilation (`P2.1a`, `MT-52` to `MT-63`, `MT-81`,
//! `MT-85`, `MT-96`, `PR-92` to `PR-96`, `PR-168` to `PR-172`, `DF-16` to `DF-31`, `DF-61`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeMap;

use ownrmm_policy::{
    CompileError, DefenderCompileInput, DefenderLayer, FoldMode, SetGrowth, compile_defender,
    compile_defender_unblocked, compile_for_device, fold_choice, fold_graded, fold_set,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{Framed, PolicyRefusal, ServerFrame, decode_server_frame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::limits::{EffectiveLimits, POLICY_BYTES};
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument,
    DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, DefenderPolicyDocument, MergedScalar,
    POLICY_DOCUMENT_FORMAT_V1, PolicyLevel, PolicyValue, ProtectionMode, ProvenanceSource, SampleSubmission,
    ScalarOverride, ServerPrimaryAntivirus, SetOverride, Toggle,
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

fn supported_v1() -> BTreeMap<String, u16> {
    BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)])
}

#[test]
fn mt_60_mt_61_pr_92_pr_168_builtin_defaults_version_determinism_and_policy_set_round_trip() {
    let device_id = id(0x01);
    let input = DefenderCompileInput::new(device_id.clone());

    let first = compile_defender(&input).expect("builtin compiles");
    let second = compile_defender(&input).expect("recompiles identically");
    assert_eq!(first.canonical_bytes, second.canonical_bytes);
    assert_eq!(first.sha256, second.sha256);
    assert_eq!(first.document.format_version, POLICY_DOCUMENT_FORMAT_V1);
    assert_eq!(first.document.device_id, device_id);
    assert_eq!(first.document.sources.len(), 1);
    assert_eq!(first.document.sources[0].family, DEFENDER_FAMILY);
    assert_eq!(first.document.sources[0].provenance, ProvenanceSource::builtin(DEFENDER_BUILTIN_VERSION));

    let CompiledFamily::Defender { schema_version, settings } =
        first.document.families.get(DEFENDER_FAMILY).expect("defender")
    else {
        panic!("the defender family")
    };
    assert_eq!(*schema_version, DEFENDER_SCHEMA_V1_0);

    // Every built-in default from `defender-baseline.md` sections 4 and 5.
    assert_eq!(settings.realtime_protection.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.behavior_monitoring.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.ioav_protection.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.script_scanning.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.network_protection.value, PolicyValue::Known(ProtectionMode::Audit));
    assert_eq!(settings.pua_protection.value, PolicyValue::Known(ProtectionMode::Audit));
    assert_eq!(settings.cloud_protection.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.block_at_first_sight.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.sample_submission.value, PolicyValue::Known(SampleSubmission::Safe));
    assert_eq!(settings.cloud_block_level.value, PolicyValue::Known(CloudBlockLevel::High));
    assert_eq!(settings.cloud_extended_timeout_s.value, PolicyValue::Known(50));
    assert_eq!(settings.remove_unlisted_exclusions.value, PolicyValue::Known(Toggle::Off));
    assert_eq!(settings.server_primary_antivirus.value, PolicyValue::Known(ServerPrimaryAntivirus::Undeclared));
    assert_eq!(settings.expect_tamper_protection.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.signature_max_age_hours.value, PolicyValue::Known(48));
    assert_eq!(settings.drift_interval_minutes.value, PolicyValue::Known(30));

    assert_eq!(settings.asr_rules.len(), 19);
    for rule in ASR_RULES {
        let entry = settings.asr_rules.get(&Id::parse(rule.guid).expect("guid")).expect("present");
        assert_eq!(entry.value, PolicyValue::Known(rule.builtin_mode));
        assert_eq!(entry.source.level, PolicyLevel::Builtin);
        assert!(entry.lock.is_none());
        assert!(entry.refused.is_empty());
    }
    assert!(settings.asr_exclusions.is_trivial());
    assert!(settings.asr_rule_exclusions.is_empty());
    assert!(settings.exclusion_paths.is_trivial());
    assert!(settings.exclusion_extensions.is_trivial());
    assert!(settings.exclusion_processes.is_trivial());
    assert!(settings.exclusion_ip_addresses.is_trivial());

    // Changing per-device `policy.set.version` keeps the document bytes and hash unchanged (`MT-62`).
    let ps1 = first.to_policy_set(1);
    let ps2 = first.to_policy_set(42);
    assert_eq!(ps1.sha256, ps2.sha256);
    assert_eq!(ps1.document, ps2.document);
    assert_eq!(ps1.version, 1);
    assert_eq!(ps2.version, 42);

    // Round-trip through real `policy.set` wire frame and `PR-93`/`PR-171` decoder.
    let framed = Framed { seq: 1, re: None, frame: ServerFrame::PolicySet(ps1.clone()) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("frame encodes");
    let decoded_frame = decode_server_frame(&wire, &EffectiveLimits::BUILT_IN).expect("frame decodes");
    let ServerFrame::PolicySet(decoded_ps) = decoded_frame.frame else {
        panic!("expected PolicySet");
    };
    let decoded_doc =
        CompiledPolicyDocument::decode_policy_set(&decoded_ps, &device_id, &supported_v1()).expect("PR-93 accepts");
    assert_eq!(decoded_doc, first.document);

    // Bumping `builtin_version` changes the compiled bytes and hash (`MT-61`, `MT-62`).
    let mut bumped = input;
    bumped.builtin_version = 2;
    let v2 = compile_defender(&bumped).expect("v2 compiles");
    assert_ne!(v2.sha256, first.sha256);
    assert_eq!(v2.document.sources[0].provenance.policy_version, 2);
}

#[test]
fn pr_95_unsupported_family_is_omitted_from_families_and_sources() {
    let device_id = id(0x02);
    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers.push(DefenderLayer::global(id(0x10), 1, DefenderPolicyDocument::default()));

    let empty_schemas = BTreeMap::new();
    let compiled = compile_for_device(&input, &empty_schemas).expect("compiles empty");
    assert!(compiled.document.families.is_empty());
    assert!(compiled.document.sources.is_empty());
    let ps = compiled.to_policy_set(1);
    let decoded = CompiledPolicyDocument::decode_policy_set(&ps, &device_id, &empty_schemas).expect("decodes empty");
    assert_eq!(decoded, compiled.document);

    // Agent supporting major 2 still gets Defender 1.0 (`PR-95`).
    let v2_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 2u16)]);
    let compiled_v2 = compile_for_device(&input, &v2_schemas).expect("compiles v1.0 for major 2 agent");
    assert!(compiled_v2.document.families.contains_key(DEFENDER_FAMILY));
    assert_eq!(compiled_v2.document.sources.len(), 2);
}

#[test]
fn df_61_mt_96_explicit_override_equal_to_builtin_records_non_builtin_source() {
    let device_id = id(0x03);
    let tenant_id = id(0x20);
    let policy_id = id(0x30);
    let doc = DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::unlocked(Toggle::On)), // same as built-in `on`
        ..DefenderPolicyDocument::default()
    };

    let mut input = DefenderCompileInput::new(device_id);
    input.layers.push(DefenderLayer::tenant(&tenant_id, policy_id.clone(), 4, doc));

    let compiled = compile_defender(&input).expect("compiles");
    let settings = defender_settings(&compiled.document);
    assert_eq!(settings.realtime_protection.value, PolicyValue::Known(Toggle::On));
    assert_eq!(settings.realtime_protection.source, ProvenanceSource::tenant(&tenant_id, policy_id, 4));
    // Unmentioned setting stays `builtin`.
    assert_eq!(settings.behavior_monitoring.source.level, PolicyLevel::Builtin);
}

#[test]
fn mt_53_mt_56_mt_85_choice_setting_lock_refusal_void_lock_and_equal_value_lock() {
    let device_id = id(0x04);
    let tenant_id = id(0x21);
    let site_id = id(0x22);
    let tag1_id = id(0x23);

    let g_pol = DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::locked(ServerPrimaryAntivirus::Defender)),
        ..DefenderPolicyDocument::default()
    };
    let t_pol = DefenderPolicyDocument {
        // Differs from locked choice: refused, and its lock is void!
        server_primary_antivirus: Some(ScalarOverride::locked(ServerPrimaryAntivirus::ThirdParty)),
        ..DefenderPolicyDocument::default()
    };
    let s_pol = DefenderPolicyDocument {
        // Equal to locked choice and also locked: accepted, `source` becomes site, `lock.source` stays global!
        server_primary_antivirus: Some(ScalarOverride::locked(ServerPrimaryAntivirus::Defender)),
        ..DefenderPolicyDocument::default()
    };
    let tag_pol = DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Undeclared)),
        ..DefenderPolicyDocument::default()
    };

    let mut input = DefenderCompileInput::new(device_id);
    input.layers = vec![
        DefenderLayer::global(id(0x40), 1, g_pol),
        DefenderLayer::tenant(&tenant_id, id(0x41), 2, t_pol),
        DefenderLayer::site(&site_id, id(0x42), 3, s_pol),
        DefenderLayer::tag(&tag1_id, 5, id(0x43), 4, tag_pol),
    ];

    let compiled = compile_defender(&input).expect("compiles");
    let av = &defender_settings(&compiled.document).server_primary_antivirus;
    assert_eq!(av.value, PolicyValue::Known(ServerPrimaryAntivirus::Defender));
    assert_eq!(av.source.level, PolicyLevel::Site);
    let lock = av.lock.as_ref().expect("locked");
    assert_eq!(lock.value, PolicyValue::Known(ServerPrimaryAntivirus::Defender));
    assert_eq!(lock.source.level, PolicyLevel::Global);
    assert_eq!(av.refused.len(), 2);
    assert_eq!(av.refused[0].value, PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty));
    assert_eq!(av.refused[0].source.level, PolicyLevel::Tenant);
    assert_eq!(av.refused[1].value, PolicyValue::Known(ServerPrimaryAntivirus::Undeclared));
    assert_eq!(av.refused[1].source.level, PolicyLevel::Tag);

    // Locks-ignored fold (`MT-63`/`MT-96`) sees the parked `undeclared` value at tag!
    let unblocked = compile_defender_unblocked(&input).expect("unblocked");
    assert_eq!(unblocked.server_primary_antivirus.value, PolicyValue::Known(ServerPrimaryAntivirus::Undeclared));
    assert!(unblocked.server_primary_antivirus.lock.is_none());
    assert!(unblocked.server_primary_antivirus.refused.is_empty());
}

#[test]
fn mt_54_mt_56_mt_85_graded_enums_and_both_integer_directions_and_conflicts_at_every_level() {
    let device_id = id(0x05);
    let tenant_id = id(0x21);
    let site_id = id(0x22);
    let tag1_id = id(0x23);
    let tag2_id = id(0x24);

    // Test conflicts at EVERY single cascade level:
    // global -> tenant -> site -> ring -> tag(-10) -> tag(20) -> device
    // 1. `asr_rules[rule 4]`:
    //    - global locks `audit`
    //    - tenant tries `off` (locked) -> REFUSED, lock void
    //    - site sets `warn` (unlocked) -> ACCEPTED
    //    - ring locks `block` -> ACCEPTED, upgrades floor to `block` (ring)
    //    - tag(-10) tries `warn` (locked) -> REFUSED against ring's `block`!
    //    - tag(20) locks `block` -> ACCEPTED (source=tag2), floor stays ring (`MT-85` equal-value lock)
    //    - device tries `audit` -> REFUSED
    // 2. `cloud_extended_timeout_s` (higher is stronger):
    //    - global locks `20`
    //    - tenant tries `10` -> REFUSED
    //    - site locks `40` -> upgrades floor to `40`
    //    - ring tries `30` -> REFUSED (between old floor 20 and new floor 40)
    //    - device sets `50` -> ACCEPTED
    // 3. `signature_max_age_hours` (lower is stronger: 12 strongest, 168 weakest):
    //    - global locks `48`
    //    - tenant tries `72` (weaker) -> REFUSED
    //    - site locks `24` (stronger) -> upgrades floor to `24`
    //    - ring tries `36` (weaker than 24) -> REFUSED
    //    - device sets `12` (strongest) -> ACCEPTED
    // 4. `drift_interval_minutes` (lower is stronger: 15 strongest, 60 weakest):
    //    - tenant locks `30`
    //    - site tries `45` (weaker) -> REFUSED
    //    - tag(-10) locks `20` (stronger) -> upgrades floor to `20`
    //    - tag(20) locks `20` (equal) -> ACCEPTED, lock stays tag(-10)
    //    - device tries `25` (weaker than 20) -> REFUSED
    let r4 = rule_id(4);

    let g = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::locked(AsrRuleMode::Audit))]),
        cloud_extended_timeout_s: Some(ScalarOverride::locked(20)),
        signature_max_age_hours: Some(ScalarOverride::locked(48)),
        ..DefenderPolicyDocument::default()
    };
    let t = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::locked(AsrRuleMode::Off))]),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(10)),
        signature_max_age_hours: Some(ScalarOverride::unlocked(72)),
        drift_interval_minutes: Some(ScalarOverride::locked(30)),
        ..DefenderPolicyDocument::default()
    };
    let s = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::unlocked(AsrRuleMode::Warn))]),
        cloud_extended_timeout_s: Some(ScalarOverride::locked(40)),
        signature_max_age_hours: Some(ScalarOverride::locked(24)),
        drift_interval_minutes: Some(ScalarOverride::unlocked(45)),
        ..DefenderPolicyDocument::default()
    };
    let r = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::locked(AsrRuleMode::Block))]),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(30)),
        signature_max_age_hours: Some(ScalarOverride::unlocked(36)),
        ..DefenderPolicyDocument::default()
    };
    let tag1 = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::locked(AsrRuleMode::Warn))]),
        drift_interval_minutes: Some(ScalarOverride::locked(20)),
        ..DefenderPolicyDocument::default()
    };
    let tag2 = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::locked(AsrRuleMode::Block))]),
        drift_interval_minutes: Some(ScalarOverride::locked(20)),
        ..DefenderPolicyDocument::default()
    };
    let d = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(r4.clone(), ScalarOverride::unlocked(AsrRuleMode::Audit))]),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
        signature_max_age_hours: Some(ScalarOverride::unlocked(12)),
        drift_interval_minutes: Some(ScalarOverride::unlocked(25)),
        ..DefenderPolicyDocument::default()
    };

    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers = vec![
        DefenderLayer::global(id(0x50), 1, g),
        DefenderLayer::tenant(&tenant_id, id(0x51), 1, t),
        DefenderLayer::site(&site_id, id(0x52), 1, s),
        DefenderLayer::ring(DeviceRing::Standard, id(0x53), 1, r),
        DefenderLayer::tag(&tag1_id, -10, id(0x54), 1, tag1),
        DefenderLayer::tag(&tag2_id, 20, id(0x55), 1, tag2),
        DefenderLayer::device(&device_id, id(0x56), 1, d),
    ];

    let compiled = compile_defender(&input).expect("compiles");
    let settings = defender_settings(&compiled.document);

    // Check rule 4.
    let rule4 = settings.asr_rules.get(&r4).expect("r4");
    assert_eq!(rule4.value, PolicyValue::Known(AsrRuleMode::Block));
    assert_eq!(rule4.source.level, PolicyLevel::Tag);
    assert_eq!(rule4.source.tag_priority, Some(20));
    let r4_lock = rule4.lock.as_ref().expect("locked");
    assert_eq!(r4_lock.value, PolicyValue::Known(AsrRuleMode::Block));
    assert_eq!(r4_lock.source.level, PolicyLevel::Ring);
    assert_eq!(rule4.refused.len(), 3);
    assert_eq!(rule4.refused[0].source.level, PolicyLevel::Tenant);
    assert_eq!(rule4.refused[0].value, PolicyValue::Known(AsrRuleMode::Off));
    assert_eq!(rule4.refused[1].source.tag_priority, Some(-10));
    assert_eq!(rule4.refused[1].value, PolicyValue::Known(AsrRuleMode::Warn));
    assert_eq!(rule4.refused[2].source.level, PolicyLevel::Device);
    assert_eq!(rule4.refused[2].value, PolicyValue::Known(AsrRuleMode::Audit));

    // Check `cloud_extended_timeout_s`.
    let timeout = &settings.cloud_extended_timeout_s;
    assert_eq!(timeout.value, PolicyValue::Known(50));
    assert_eq!(timeout.source.level, PolicyLevel::Device);
    assert_eq!(timeout.lock.as_ref().expect("locked").value, PolicyValue::Known(40));
    assert_eq!(timeout.lock.as_ref().expect("locked").source.level, PolicyLevel::Site);
    assert_eq!(timeout.refused.len(), 2);
    assert_eq!(timeout.refused[0].value, PolicyValue::Known(10));
    assert_eq!(timeout.refused[1].value, PolicyValue::Known(30));

    // Check `signature_max_age_hours`.
    let sig = &settings.signature_max_age_hours;
    assert_eq!(sig.value, PolicyValue::Known(12));
    assert_eq!(sig.source.level, PolicyLevel::Device);
    assert_eq!(sig.lock.as_ref().expect("locked").value, PolicyValue::Known(24));
    assert_eq!(sig.lock.as_ref().expect("locked").source.level, PolicyLevel::Site);
    assert_eq!(sig.refused.len(), 2);
    assert_eq!(sig.refused[0].value, PolicyValue::Known(72));
    assert_eq!(sig.refused[1].value, PolicyValue::Known(36));

    // Check `drift_interval_minutes`.
    let drift = &settings.drift_interval_minutes;
    assert_eq!(drift.value, PolicyValue::Known(20));
    assert_eq!(drift.source.tag_priority, Some(20));
    assert_eq!(drift.lock.as_ref().expect("locked").value, PolicyValue::Known(20));
    assert_eq!(drift.lock.as_ref().expect("locked").tag_priority_or_none(), Some(-10));
    assert_eq!(drift.refused.len(), 2);
    assert_eq!(drift.refused[0].value, PolicyValue::Known(45));
    assert_eq!(drift.refused[1].value, PolicyValue::Known(25));

    // Confirm `PR-171` accepts the entire multi-level conflict document!
    let ps = compiled.to_policy_set(1);
    let roundtrip =
        CompiledPolicyDocument::decode_policy_set(&ps, &device_id, &supported_v1()).expect("PR-171 accepts");
    assert_eq!(roundtrip, compiled.document);
}

trait LockExt {
    fn tag_priority_or_none(&self) -> Option<i32>;
}
impl<V> LockExt for ownrmm_proto::policy::ScalarLock<V> {
    fn tag_priority_or_none(&self) -> Option<i32> {
        self.source.tag_priority
    }
}

#[test]
fn mt_55_mt_56_mt_85_exclusions_union_provenance_lock_empty_and_post_lock_duplicate_refusal() {
    let device_id = id(0x06);
    let tenant_id = id(0x21);
    let site_id = id(0x22);
    let tag1_id = id(0x23);

    // 1. `exclusion_paths`:
    //    - global contributes ["C:\\Corp"] (unlocked)
    //    - tenant contributes ["C:\\Corp", "C:\\App"] AND locks!
    //    - site contributes ["C:\\Corp", "C:\\SiteOnly"] (locked) -> BOTH refused (even "C:\\Corp" already in
    //      effective set per MT-85!), site's lock is void.
    // 2. `asr_exclusions`:
    //    - global locks with EMPTY values (`lock_empty`) -> "nothing narrower may add here" (`MT-85`)
    //    - tenant tries ["C:\\Bypass"] -> refused, members remains empty!
    // 3. `asr_rule_exclusions`:
    //    - rule 1 gets empty unlocked override -> omitted from compiled map (`PR-170`)
    //    - rule 4 gets empty LOCKED override -> retained in compiled map with lock!
    //    - rule 5 gets entries across global + tenant -> unioned with multi-source provenance!
    let r1 = rule_id(1);
    let r4 = rule_id(4);
    let r5 = rule_id(5);

    let g = DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Corp"])),
        asr_exclusions: Some(SetOverride::lock_empty()),
        asr_rule_exclusions: BTreeMap::from([
            (r1.clone(), SetOverride::default()),
            (r4.clone(), SetOverride::lock_empty()),
            (r5.clone(), SetOverride::unlocked([r"C:\Shared"])),
        ]),
        ..DefenderPolicyDocument::default()
    };
    let t = DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::locked([r"C:\Corp", r"C:\App"])),
        asr_exclusions: Some(SetOverride::unlocked([r"C:\Bypass"])),
        asr_rule_exclusions: BTreeMap::from([
            (r4.clone(), SetOverride::unlocked([r"C:\Blocked"])),
            (r5.clone(), SetOverride::unlocked([r"C:\Shared", r"C:\TenantOnly"])),
        ]),
        ..DefenderPolicyDocument::default()
    };
    let s = DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::locked([r"C:\SiteOnly", r"C:\Corp"])),
        ..DefenderPolicyDocument::default()
    };
    // Empty assigned policy at tag must still appear in top-level `sources` (`PR-168`).
    let tag_empty = DefenderPolicyDocument::default();

    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers = vec![
        DefenderLayer::global(id(0x60), 1, g),
        DefenderLayer::tenant(&tenant_id, id(0x61), 2, t),
        DefenderLayer::site(&site_id, id(0x62), 3, s),
        DefenderLayer::tag(&tag1_id, 10, id(0x63), 4, tag_empty),
    ];

    let compiled = compile_defender(&input).expect("compiles");
    // Top-level sources includes builtin + all 4 assigned layers (including empty tag policy).
    assert_eq!(compiled.document.sources.len(), 5);
    assert_eq!(compiled.document.sources[4].provenance.level, PolicyLevel::Tag);

    let settings = defender_settings(&compiled.document);

    // Check `exclusion_paths`: sorted ascending UTF-8 ("C:\App" < "C:\Corp").
    let paths = &settings.exclusion_paths;
    assert_eq!(paths.members.len(), 2);
    assert_eq!(paths.members[0].value, r"C:\App");
    assert_eq!(paths.members[0].sources.len(), 1);
    assert_eq!(paths.members[0].sources[0].level, PolicyLevel::Tenant);
    assert_eq!(paths.members[1].value, r"C:\Corp");
    assert_eq!(paths.members[1].sources.len(), 2);
    assert_eq!(paths.members[1].sources[0].level, PolicyLevel::Global);
    assert_eq!(paths.members[1].sources[1].level, PolicyLevel::Tenant);
    assert_eq!(paths.lock.as_ref().expect("locked").level, PolicyLevel::Tenant);
    // Site's BOTH entries refused in ascending UTF-8 byte order ("C:\Corp" < "C:\SiteOnly").
    assert_eq!(paths.refused.len(), 2);
    assert_eq!(paths.refused[0].value, r"C:\Corp");
    assert_eq!(paths.refused[0].source.level, PolicyLevel::Site);
    assert_eq!(paths.refused[1].value, r"C:\SiteOnly");
    assert_eq!(paths.refused[1].source.level, PolicyLevel::Site);

    // Check `asr_exclusions` empty lock.
    assert!(settings.asr_exclusions.members.is_empty());
    assert_eq!(settings.asr_exclusions.lock.as_ref().expect("locked").level, PolicyLevel::Global);
    assert_eq!(settings.asr_exclusions.refused.len(), 1);
    assert_eq!(settings.asr_exclusions.refused[0].value, r"C:\Bypass");

    // Check `asr_rule_exclusions`.
    assert!(!settings.asr_rule_exclusions.contains_key(&r1), "trivial unlocked empty rule omitted");
    let r4_excl = settings.asr_rule_exclusions.get(&r4).expect("lock-only empty rule kept");
    assert!(r4_excl.members.is_empty());
    assert_eq!(r4_excl.lock.as_ref().expect("locked").level, PolicyLevel::Global);
    assert_eq!(r4_excl.refused.len(), 1);
    let r5_excl = settings.asr_rule_exclusions.get(&r5).expect("r5 exclusions");
    assert_eq!(r5_excl.members.len(), 2);
    assert_eq!(r5_excl.members[0].value, r"C:\Shared");
    assert_eq!(r5_excl.members[0].sources.len(), 2);

    // Round-trip through `PR-171`.
    let ps = compiled.to_policy_set(1);
    assert_eq!(CompiledPolicyDocument::decode_policy_set(&ps, &device_id, &supported_v1()), Ok(compiled.document));
}

#[test]
fn mt_55_mt_63_set_limits_and_over_64_refused_entries_and_unblocked_exemption() {
    let device_id = id(0x07);
    let tenant_id = id(0x21);
    let site_id = id(0x22);

    // 1. Unlocked union exceeding 64 entries fails with `SetLimitExceeded` and never truncates (`MT-55`).
    let g_paths: Vec<String> = (0..40).map(|i| format!(r"C:\Global\p{i:02}")).collect();
    let t_paths: Vec<String> = (0..30).map(|i| format!(r"C:\Tenant\p{i:02}")).collect();
    let mut overflow = DefenderCompileInput::new(device_id.clone());
    overflow.layers = vec![
        DefenderLayer::global(
            id(0x70),
            1,
            DefenderPolicyDocument {
                exclusion_paths: Some(SetOverride::unlocked(g_paths.clone())),
                ..Default::default()
            },
        ),
        DefenderLayer::tenant(
            &tenant_id,
            id(0x71),
            1,
            DefenderPolicyDocument {
                exclusion_paths: Some(SetOverride::unlocked(t_paths.clone())),
                ..Default::default()
            },
        ),
    ];
    assert_eq!(
        compile_defender(&overflow),
        Err(CompileError::SetLimitExceeded {
            family: DEFENDER_FAMILY,
            setting: "exclusion_paths",
            count: 70,
            limit: 64,
        })
    );

    // 2. When global locks with 40 paths, and tenant (30) + site (35) are refused -> 40 effective (<= 64),
    //    65 refused (> 64): compiles cleanly, decodes cleanly under `PR-171`, AND `compile_defender_unblocked`
    //    succeeds with 105 members (`PR-169` item 4)!
    let s_paths: Vec<String> = (0..35).map(|i| format!(r"C:\Site\p{i:02}")).collect();
    let mut locked_ok = DefenderCompileInput::new(device_id.clone());
    locked_ok.layers = vec![
        DefenderLayer::global(
            id(0x72),
            1,
            DefenderPolicyDocument { exclusion_paths: Some(SetOverride::locked(g_paths)), ..Default::default() },
        ),
        DefenderLayer::tenant(
            &tenant_id,
            id(0x73),
            1,
            DefenderPolicyDocument { exclusion_paths: Some(SetOverride::unlocked(t_paths)), ..Default::default() },
        ),
        DefenderLayer::site(
            &site_id,
            id(0x74),
            1,
            DefenderPolicyDocument { exclusion_paths: Some(SetOverride::unlocked(s_paths)), ..Default::default() },
        ),
    ];
    let compiled = compile_defender(&locked_ok).expect("40 effective + 65 refused compiles");
    let excl = &defender_settings(&compiled.document).exclusion_paths;
    assert_eq!(excl.members.len(), 40);
    assert_eq!(excl.refused.len(), 65);
    assert_eq!(
        CompiledPolicyDocument::decode_policy_set(&compiled.to_policy_set(1), &device_id, &supported_v1()),
        Ok(compiled.document)
    );
    let unblocked = compile_defender_unblocked(&locked_ok).expect("unblocked skips 64-entry cap");
    assert_eq!(unblocked.exclusion_paths.members.len(), 105);
}

#[test]
fn pr_92_mt_55_document_over_262144_bytes_fails_without_truncating() {
    let device_id = id(0x08);
    // Put 64 entries of ~480 bytes each across 10 ASR rule exclusion sets => > 300 KiB canonical JSON!
    let mut asr_rule_exclusions = BTreeMap::new();
    for rule_num in 1..=10u8 {
        let entries: Vec<String> =
            (0..64).map(|i| format!("C:\\R{rule_num:02}\\E{i:02}\\{}", "x".repeat(450))).collect();
        asr_rule_exclusions.insert(rule_id(rule_num), SetOverride::unlocked(entries));
    }
    let mut input = DefenderCompileInput::new(device_id);
    input.layers.push(DefenderLayer::global(
        id(0x75),
        1,
        DefenderPolicyDocument { asr_rule_exclusions, ..Default::default() },
    ));
    assert_eq!(compile_defender(&input), Err(CompileError::DocumentTooLarge { limit: POLICY_BYTES }));
}

#[test]
fn mt_51_mt_52_mt_85_generic_larger_is_stronger_and_duplicate_slot_errors() {
    // Generic `fold_set` with `SetGrowth::LargerIsStronger`: narrower levels can STILL add after a lock (`MT-56`).
    let g = ProvenanceSource::global(id(0x80), 1);
    let t = ProvenanceSource::tenant(&id(0x21), id(0x81), 1);
    let g_set = SetOverride::locked(["KB5000001"]);
    let t_set = SetOverride::locked(["KB5000001", "KB5000002"]);
    let merged = fold_set(
        &[(g.clone(), &g_set), (t.clone(), &t_set)],
        SetGrowth::LargerIsStronger,
        "windows_update",
        "approved_kbs",
        64,
        FoldMode::EnforceLocks,
    )
    .expect("larger-is-stronger allows post-lock additions");
    assert_eq!(merged.members.len(), 2);
    assert_eq!(merged.members[0].value, "KB5000001");
    assert_eq!(merged.members[0].sources, vec![g.clone(), t]);
    assert_eq!(merged.members[1].value, "KB5000002");
    assert_eq!(merged.lock, Some(g));
    assert!(merged.refused.is_empty());

    // Duplicate non-tag level, duplicate tag priority, duplicate tag ID, wrong device target, builtin layer.
    let dev = id(0x09);
    let mut dup_site = DefenderCompileInput::new(dev.clone());
    dup_site.layers = vec![
        DefenderLayer::site(&id(0x21), id(0x82), 1, DefenderPolicyDocument::default()),
        DefenderLayer::site(&id(0x22), id(0x83), 1, DefenderPolicyDocument::default()),
    ];
    assert_eq!(compile_defender(&dup_site), Err(CompileError::DuplicateLevel(PolicyLevel::Site)));

    let mut dup_prio = DefenderCompileInput::new(dev.clone());
    dup_prio.layers = vec![
        DefenderLayer::tag(&id(0x21), 10, id(0x84), 1, DefenderPolicyDocument::default()),
        DefenderLayer::tag(&id(0x22), 10, id(0x85), 1, DefenderPolicyDocument::default()),
    ];
    assert_eq!(compile_defender(&dup_prio), Err(CompileError::DuplicateTagPriority(10)));

    let mut dup_tag = DefenderCompileInput::new(dev.clone());
    dup_tag.layers = vec![
        DefenderLayer::tag(&id(0x21), 10, id(0x86), 1, DefenderPolicyDocument::default()),
        DefenderLayer::tag(&id(0x21), 20, id(0x87), 1, DefenderPolicyDocument::default()),
    ];
    assert_eq!(compile_defender(&dup_tag), Err(CompileError::DuplicateTagId(id(0x21).as_str().to_owned())));

    let mut wrong_dev = DefenderCompileInput::new(dev.clone());
    wrong_dev.layers = vec![DefenderLayer::device(&id(0x99), id(0x88), 1, DefenderPolicyDocument::default())];
    assert!(matches!(compile_defender(&wrong_dev), Err(CompileError::InvalidLayerSource(_))));

    let mut builtin_layer = DefenderCompileInput::new(dev.clone());
    builtin_layer.layers =
        vec![DefenderLayer { source: ProvenanceSource::builtin(1), document: DefenderPolicyDocument::default() }];
    assert!(matches!(compile_defender(&builtin_layer), Err(CompileError::InvalidLayerSource(_))));

    let mut zero_ver = DefenderCompileInput::new(dev);
    zero_ver.builtin_version = 0;
    assert_eq!(compile_defender(&zero_ver), Err(CompileError::InvalidBuiltinVersion));
}

#[test]
fn mt_81_pr_172_reordering_equivalent_inputs_preserves_bytes_locks_values_and_provenance() {
    let device_id = id(0x0a);
    let tenant_id = id(0x21);
    let site_id = id(0x22);
    let tag_a = id(0x23);
    let tag_b = id(0x24);

    // Parse source documents with different JSON key/array orders.
    let g_doc_a = DefenderPolicyDocument::decode(
        br#"{"exclusion_paths":{"values":["C:\\Z","C:\\A"],"locked":false},"network_protection":{"value":"audit","locked":true}}"#,
    )
    .expect("g_a");
    let g_doc_b = DefenderPolicyDocument::decode(
        br#"{"network_protection":{"locked":true,"value":"audit"},"exclusion_paths":{"locked":false,"values":["C:\\A","C:\\Z"]}}"#,
    )
    .expect("g_b");
    assert_eq!(g_doc_a, g_doc_b);

    let t_doc = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        exclusion_paths: Some(SetOverride::locked([r"C:\M", r"C:\A"])),
        asr_rules: BTreeMap::from([
            (rule_id(10), ScalarOverride::locked(AsrRuleMode::Warn)),
            (rule_id(4), ScalarOverride::locked(AsrRuleMode::Audit)),
        ]),
        ..Default::default()
    };
    let s_doc = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\S2", r"C:\S1"])),
        ..Default::default()
    };
    let tag_a_doc = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::locked(AsrRuleMode::Block))]),
        ..Default::default()
    };
    let tag_b_doc = DefenderPolicyDocument {
        asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::locked(AsrRuleMode::Warn))]),
        ..Default::default()
    };
    let dev_doc = DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        ..Default::default()
    };

    let layers_forward = vec![
        DefenderLayer::global(id(0x90), 1, g_doc_a),
        DefenderLayer::tenant(&tenant_id, id(0x91), 2, t_doc.clone()),
        DefenderLayer::site(&site_id, id(0x92), 3, s_doc.clone()),
        DefenderLayer::tag(&tag_a, -5, id(0x93), 4, tag_a_doc.clone()),
        DefenderLayer::tag(&tag_b, 50, id(0x94), 5, tag_b_doc.clone()),
        DefenderLayer::device(&device_id, id(0x95), 6, dev_doc.clone()),
    ];
    let layers_shuffled = vec![
        DefenderLayer::tag(&tag_b, 50, id(0x94), 5, tag_b_doc),
        DefenderLayer::device(&device_id, id(0x95), 6, dev_doc),
        DefenderLayer::site(&site_id, id(0x92), 3, s_doc),
        DefenderLayer::global(id(0x90), 1, g_doc_b),
        DefenderLayer::tag(&tag_a, -5, id(0x93), 4, tag_a_doc),
        DefenderLayer::tenant(&tenant_id, id(0x91), 2, t_doc),
    ];

    let mut in_a = DefenderCompileInput::new(device_id.clone());
    in_a.layers = layers_forward;
    let mut in_b = DefenderCompileInput::new(device_id);
    in_b.layers = layers_shuffled;

    let out_a = compile_defender(&in_a).expect("a compiles");
    let out_b = compile_defender(&in_b).expect("b compiles");
    assert_eq!(out_a.canonical_bytes, out_b.canonical_bytes);
    assert_eq!(out_a.sha256, out_b.sha256);
    assert_eq!(out_a.document, out_b.document);
}

// ---------------------------------------------------------------------------------------------------------
// Property tests (`P2.1a` criteria 2 & 3, `MT-81`, `MT-85`, `PR-171`, `PR-172`)
// ---------------------------------------------------------------------------------------------------------

fn any_toggle() -> impl Strategy<Value = Toggle> {
    prop_oneof![Just(Toggle::Off), Just(Toggle::On)]
}

fn any_protection() -> impl Strategy<Value = ProtectionMode> {
    prop_oneof![Just(ProtectionMode::Off), Just(ProtectionMode::Audit), Just(ProtectionMode::Block)]
}

fn any_sample() -> impl Strategy<Value = SampleSubmission> {
    prop_oneof![
        Just(SampleSubmission::Never),
        Just(SampleSubmission::Prompt),
        Just(SampleSubmission::Safe),
        Just(SampleSubmission::All),
    ]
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

fn any_asr_mode(supports_warn: bool) -> impl Strategy<Value = AsrRuleMode> {
    if supports_warn {
        prop_oneof![
            Just(AsrRuleMode::Off),
            Just(AsrRuleMode::Unmanaged),
            Just(AsrRuleMode::Audit),
            Just(AsrRuleMode::Warn),
            Just(AsrRuleMode::Block),
        ]
        .boxed()
    } else {
        prop_oneof![
            Just(AsrRuleMode::Off),
            Just(AsrRuleMode::Unmanaged),
            Just(AsrRuleMode::Audit),
            Just(AsrRuleMode::Block),
        ]
        .boxed()
    }
}

fn opt_scalar<T: std::fmt::Debug + Clone + 'static>(
    val: impl Strategy<Value = T> + 'static,
) -> impl Strategy<Value = Option<ScalarOverride<T>>> {
    prop::option::of((val, any::<bool>()).prop_map(|(value, locked)| ScalarOverride { value, locked }))
}

fn opt_path_set() -> impl Strategy<Value = Option<SetOverride>> {
    let pool = vec![
        r"C:\App\a.exe".to_owned(),
        r"C:\App\b.exe".to_owned(),
        r"C:\Vendor\tool".to_owned(),
        r"%ProgramFiles%\Tool".to_owned(),
        r"C:\Logs\out".to_owned(),
    ];
    prop::option::of(
        (prop::collection::btree_set(prop::sample::select(pool), 0..=4), any::<bool>())
            .prop_map(|(values, locked)| SetOverride { values, locked }),
    )
}

fn any_defender_doc() -> BoxedStrategy<DefenderPolicyDocument> {
    let part1 = (
        opt_scalar(any_toggle()),
        opt_scalar(any_protection()),
        opt_scalar(any_sample()),
        opt_scalar(any_cloud_block()),
        opt_scalar(0..=50u64),
        opt_scalar(any_server_av()),
        opt_scalar(12..=168u64),
        opt_scalar(15..=60u64),
    );
    let part2 = (
        opt_path_set(),
        opt_path_set(),
        opt_scalar(any_asr_mode(true)),
        opt_scalar(any_asr_mode(false)),
        opt_path_set(),
    );
    (part1, part2)
        .prop_map(|((rt, np, ss, cb, to, sav, sig, drift), (ep, asr_e, r1_m, r2_m, r4_e))| {
            let mut asr_rules = BTreeMap::new();
            if let Some(m) = r1_m {
                asr_rules.insert(rule_id(1), m);
            }
            if let Some(m) = r2_m {
                asr_rules.insert(rule_id(2), m);
            }
            let mut asr_rule_exclusions = BTreeMap::new();
            if let Some(e) = r4_e {
                asr_rule_exclusions.insert(rule_id(4), e);
            }
            DefenderPolicyDocument {
                realtime_protection: rt,
                network_protection: np,
                sample_submission: ss,
                cloud_block_level: cb,
                cloud_extended_timeout_s: to,
                server_primary_antivirus: sav,
                signature_max_age_hours: sig,
                drift_interval_minutes: drift,
                exclusion_paths: ep,
                asr_exclusions: asr_e,
                asr_rules,
                asr_rule_exclusions,
                ..DefenderPolicyDocument::default()
            }
        })
        .boxed()
}

fn any_cascade() -> impl Strategy<Value = DefenderCompileInput> {
    let device_id = id(0xaa);
    let tenant_id = id(0xbb);
    let site_id = id(0xcc);
    (
        prop::option::of(any_defender_doc()),
        prop::option::of(any_defender_doc()),
        prop::option::of(any_defender_doc()),
        prop::option::of(any_defender_doc()),
        prop::collection::btree_map(-50..=50i32, any_defender_doc(), 0..=4),
        prop::option::of(any_defender_doc()),
    )
        .prop_map(move |(g, t, s, r, tags, d)| {
            let mut layers = Vec::new();
            if let Some(doc) = g {
                layers.push(DefenderLayer::global(id(0x11), 1, doc));
            }
            if let Some(doc) = t {
                layers.push(DefenderLayer::tenant(&tenant_id, id(0x12), 2, doc));
            }
            if let Some(doc) = s {
                layers.push(DefenderLayer::site(&site_id, id(0x13), 3, doc));
            }
            if let Some(doc) = r {
                layers.push(DefenderLayer::ring(DeviceRing::Standard, id(0x14), 4, doc));
            }
            for (idx, (priority, doc)) in tags.into_iter().enumerate() {
                let tag_id = id(0x30 + idx as u8);
                let pol_id = id(0x50 + idx as u8);
                layers.push(DefenderLayer::tag(&tag_id, priority, pol_id, (idx as u64) + 1, doc));
            }
            if let Some(doc) = d {
                layers.push(DefenderLayer::device(&device_id, id(0x15), 5, doc));
            }
            DefenderCompileInput { device_id: device_id.clone(), builtin_version: DEFENDER_BUILTIN_VERSION, layers }
        })
}

fn assert_graded_invariants<T: Copy + Eq + std::fmt::Debug>(
    scalar: &MergedScalar<PolicyValue<T>>,
    cmp_strength: impl Fn(&T, &T) -> std::cmp::Ordering,
) {
    if let Some(lock) = &scalar.lock {
        assert_ne!(lock.source.level, PolicyLevel::Builtin);
        assert!(scalar.source.cascade_key() >= lock.source.cascade_key());
        let PolicyValue::Known(val) = scalar.value else { panic!("expected known") };
        let PolicyValue::Known(floor) = lock.value else { panic!("expected known") };
        assert_ne!(cmp_strength(&val, &floor), std::cmp::Ordering::Less);
        for refused in &scalar.refused {
            assert_ne!(refused.source.level, PolicyLevel::Builtin);
            let PolicyValue::Known(rv) = refused.value else { panic!("expected known") };
            assert_eq!(cmp_strength(&rv, &floor), std::cmp::Ordering::Less);
        }
    } else {
        assert!(scalar.refused.is_empty());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    #[test]
    fn mt_81_pr_172_shuffling_layers_always_produces_identical_canonical_bytes_and_provenance(
        input in any_cascade(),
        shuffle_seed in any::<u64>(),
    ) {
        let base = compile_defender(&input).expect("valid cascade compiles");

        // Deterministic permutation of `layers` derived from `shuffle_seed`.
        let mut shuffled = input.clone();
        let mut state = shuffle_seed.wrapping_add(1);
        for i in (1..shuffled.layers.len()).rev() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let j = (state as usize) % (i + 1);
            shuffled.layers.swap(i, j);
        }

        let permuted = compile_defender(&shuffled).expect("permuted cascade compiles");
        prop_assert_eq!(&base.canonical_bytes, &permuted.canonical_bytes);
        prop_assert_eq!(base.sha256, permuted.sha256);
        prop_assert_eq!(&base.document, &permuted.document);

        // Round-trips cleanly through `PR-93`/`PR-171` and fuzz invariant checker.
        let ps = base.to_policy_set(7);
        let decoded = CompiledPolicyDocument::decode_policy_set(&ps, &input.device_id, &supported_v1());
        prop_assert_eq!(decoded, Ok(base.document.clone()));
        ownrmm_proto::fuzz::decode_everything(&base.canonical_bytes);

        // Verify lock soundness across every setting kind.
        let s = defender_settings(&base.document);
        assert_graded_invariants(&s.realtime_protection, Ord::cmp);
        assert_graded_invariants(&s.network_protection, Ord::cmp);
        assert_graded_invariants(&s.sample_submission, Ord::cmp);
        assert_graded_invariants(&s.cloud_block_level, Ord::cmp);
        assert_graded_invariants(&s.cloud_extended_timeout_s, Ord::cmp);
        assert_graded_invariants(&s.signature_max_age_hours, |a, b| b.cmp(a));
        assert_graded_invariants(&s.drift_interval_minutes, |a, b| b.cmp(a));
        for rule_scalar in s.asr_rules.values() {
            assert_graded_invariants(rule_scalar, Ord::cmp);
        }

        // Choice invariant.
        if let Some(lock) = &s.server_primary_antivirus.lock {
            prop_assert_eq!(&s.server_primary_antivirus.value, &lock.value);
            for refused in &s.server_primary_antivirus.refused {
                prop_assert_ne!(&refused.value, &lock.value);
            }
        } else {
            prop_assert!(s.server_primary_antivirus.refused.is_empty());
        }

        // Set invariants for exclusions (`LargerIsWeaker`).
        for set in [&s.exclusion_paths, &s.asr_exclusions] {
            if let Some(lock) = &set.lock {
                for m in &set.members {
                    for src in &m.sources {
                        prop_assert!(src.cascade_key() <= lock.cascade_key());
                    }
                }
                for r in &set.refused {
                    prop_assert!(r.source.cascade_key() > lock.cascade_key());
                }
            } else {
                prop_assert!(set.refused.is_empty());
            }
        }

        // Unblocked fold never fails on any valid cascade (`PR-169` item 4).
        let unblocked = compile_defender_unblocked(&input).expect("unblocked compiles");
        prop_assert!(unblocked.realtime_protection.lock.is_none());
        prop_assert!(unblocked.exclusion_paths.lock.is_none());
    }

    #[test]
    fn mt_85_generic_fold_graded_choice_and_both_set_growths_obey_spec(
        steps in prop::collection::vec((0..5u8, any::<bool>()), 0..=8),
        set_steps in prop::collection::vec((prop::collection::btree_set(prop::sample::select(vec!["a", "b", "c", "d"]), 0..=3), any::<bool>()), 0..=6),
    ) {
        let builtin = ProvenanceSource::builtin(1);
        let overrides: Vec<(ProvenanceSource, ScalarOverride<u8>)> = steps
            .iter()
            .enumerate()
            .map(|(i, &(v, locked))| {
                (ProvenanceSource::tag(&id(0x40 + i as u8), i as i32, id(0x60 + i as u8), 1), ScalarOverride { value: v, locked })
            })
            .collect();

        let graded = fold_graded(2u8, &builtin, &overrides, Ord::cmp, FoldMode::EnforceLocks);
        assert_graded_invariants(&graded, Ord::cmp);

        let choice = fold_choice(2u8, &builtin, &overrides, FoldMode::EnforceLocks);
        if let Some(lock) = &choice.lock {
            prop_assert_eq!(&choice.value, &lock.value);
            for r in &choice.refused {
                prop_assert_ne!(&r.value, &lock.value);
            }
        } else {
            prop_assert!(choice.refused.is_empty());
        }

        let set_overrides_owned: Vec<(ProvenanceSource, SetOverride)> = set_steps
            .iter()
            .enumerate()
            .map(|(i, (items, locked))| {
                (
                    ProvenanceSource::tag(&id(0x40 + i as u8), i as i32, id(0x60 + i as u8), 1),
                    SetOverride { values: items.iter().map(|s| (*s).to_owned()).collect(), locked: *locked },
                )
            })
            .collect();
        let set_refs: Vec<(ProvenanceSource, &SetOverride)> =
            set_overrides_owned.iter().map(|(s, o)| (s.clone(), o)).collect();

        // LargerIsWeaker: no member has a source after lock; all post-lock items appear in refused.
        let weaker = fold_set(&set_refs, SetGrowth::LargerIsWeaker, "f", "s", 64, FoldMode::EnforceLocks)
            .expect("weaker fold");
        if let Some(lock) = &weaker.lock {
            for m in &weaker.members {
                for src in &m.sources {
                    prop_assert!(src.cascade_key() <= lock.cascade_key());
                }
            }
            for r in &weaker.refused {
                prop_assert!(r.source.cascade_key() > lock.cascade_key());
            }
        }

        // LargerIsStronger: every contributed member across ALL levels is present, zero refused (`MT-56`).
        let stronger = fold_set(&set_refs, SetGrowth::LargerIsStronger, "f", "s", 64, FoldMode::EnforceLocks)
            .expect("stronger fold");
        prop_assert!(stronger.refused.is_empty());
        let expected_union: std::collections::BTreeSet<String> =
            set_overrides_owned.iter().flat_map(|(_, o)| o.values.iter().cloned()).collect();
        let actual_union: std::collections::BTreeSet<String> =
            stronger.members.iter().map(|m| m.value.clone()).collect();
        prop_assert_eq!(actual_union, expected_union);
    }
}

#[test]
fn pr_93_wrong_device_id_is_refused_as_invalid() {
    let device_a = id(0x01);
    let device_b = id(0x02);
    let compiled = compile_defender(&DefenderCompileInput::new(device_a)).expect("compiles");
    let ps = compiled.to_policy_set(1);
    assert_eq!(CompiledPolicyDocument::decode_policy_set(&ps, &device_b, &supported_v1()), Err(PolicyRefusal::Invalid));
}

#[test]
#[ignore = "prints canonical policy fuzz seeds for crates/ownrmm-proto/fuzz/seeds/"]
fn print_policy_fuzz_seeds() {
    use ownrmm_proto::json::{self, Value};
    use ownrmm_proto::policy::UnknownPolicyValue;

    let device = id(0x01);
    let tenant = id(0x21);
    let site = id(0x22);
    let tag1 = id(0x23);

    let g_doc = DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::locked(Toggle::On)),
        network_protection: Some(ScalarOverride::locked(ProtectionMode::Audit)),
        exclusion_paths: Some(SetOverride::locked([r"C:\ProgramData\Corp"])),
        asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::locked(AsrRuleMode::Audit))]),
        asr_rule_exclusions: BTreeMap::from([(rule_id(4), SetOverride::unlocked([r"C:\Tools\reader"]))]),
        ..Default::default()
    };
    let t_doc = DefenderPolicyDocument {
        network_protection: Some(ScalarOverride::locked(ProtectionMode::Block)),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Blocked"])),
        asr_rules: BTreeMap::from([(rule_id(4), ScalarOverride::unlocked(AsrRuleMode::Off))]),
        ..Default::default()
    };
    let s_doc = DefenderPolicyDocument {
        signature_max_age_hours: Some(ScalarOverride::locked(24)),
        drift_interval_minutes: Some(ScalarOverride::unlocked(20)),
        server_primary_antivirus: Some(ScalarOverride::locked(ServerPrimaryAntivirus::Defender)),
        ..Default::default()
    };
    let tag_doc = DefenderPolicyDocument {
        signature_max_age_hours: Some(ScalarOverride::unlocked(72)),
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
        ..Default::default()
    };

    let source_bytes = g_doc.encode_canonical().expect("source encodes");
    let mut input = DefenderCompileInput::new(device);
    input.layers = vec![
        DefenderLayer::global(id(0x40), 1, g_doc),
        DefenderLayer::tenant(&tenant, id(0x41), 2, t_doc),
        DefenderLayer::site(&site, id(0x42), 1, s_doc),
        DefenderLayer::tag(&tag1, 10, id(0x43), 1, tag_doc),
    ];
    let compiled = compile_defender(&input).expect("compiles");
    let frame_bytes = Framed { seq: 7, re: None, frame: ServerFrame::PolicySet(compiled.to_policy_set(1)) }
        .encode(&EffectiveLimits::BUILT_IN)
        .expect("frame encodes");

    // Forward-compatible 1.1 document derived from `compiled`.
    let mut doc_1_1 = compiled.document.clone();
    if let Some(CompiledFamily::Defender { schema_version, settings }) = doc_1_1.families.get_mut(DEFENDER_FAMILY) {
        schema_version.minor = 1;
        settings.unknown_settings.insert("future_knob".to_owned(), Value::Str("enabled".to_owned()));
        settings.network_protection.value = PolicyValue::Unknown(UnknownPolicyValue::String("strict_block".to_owned()));
        settings.asr_rules.insert(
            Id::parse("ffffffff-ffff-ffff-ffff-ffffffffffff").expect("guid"),
            ownrmm_proto::policy::MergedScalar {
                value: PolicyValue::Known(AsrRuleMode::Block),
                source: ProvenanceSource::global(id(0x40), 1),
                lock: None,
                refused: Vec::new(),
            },
        );
    }
    let v1_1_bytes = json::to_canonical(&doc_1_1.to_json_value());

    println!("SEED policy-source-defender.json {}", String::from_utf8(source_bytes).expect("utf8"));
    println!("SEED policy-compiled-defender-v1-0.json {}", String::from_utf8(compiled.canonical_bytes).expect("utf8"));
    println!("SEED policy-compiled-defender-v1-1.json {}", String::from_utf8(v1_1_bytes).expect("utf8"));
    println!("SEED policy-set-frame.json {}", String::from_utf8(frame_bytes).expect("utf8"));
}
