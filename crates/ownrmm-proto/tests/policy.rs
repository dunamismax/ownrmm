//! Protocol contract tests and fixtures for compiled and source policy documents
//! (`PR-92` to `PR-96`, `PR-168` to `PR-172`, `MT-60`, `MT-61`, `DF-23`, `DF-30`).

use std::collections::BTreeMap;

use ownrmm_proto::DecodeError;
use ownrmm_proto::channel::{PolicyRefusal, PolicySet};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::POLICY_BYTES;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, CompiledFamily, CompiledPolicyDocument, DEFENDER_FAMILY,
    DefenderPolicyDocument, PolicyValue, ProtectionMode, ScalarOverride, SetOverride, Toggle, UnknownPolicyValue,
};

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn supported_v1() -> BTreeMap<String, u16> {
    BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)])
}

/// Builds a minimal valid compiled Defender 1.0 JSON object for targeted mutation tests.
fn minimal_compiled_v1_json(device: &Id) -> Value {
    let builtin_src = |with_family: bool| {
        let mut m = BTreeMap::new();
        if with_family {
            m.insert("family".to_owned(), Value::Str(DEFENDER_FAMILY.to_owned()));
        }
        m.insert("level".to_owned(), Value::Str("builtin".to_owned()));
        m.insert("policy_version".to_owned(), Value::Int(1));
        Value::Object(m)
    };
    let scalar = |val: Value| {
        let mut m = BTreeMap::new();
        m.insert("value".to_owned(), val);
        m.insert("source".to_owned(), builtin_src(false));
        Value::Object(m)
    };
    let empty_set = || {
        let mut m = BTreeMap::new();
        m.insert("members".to_owned(), Value::Array(Vec::new()));
        Value::Object(m)
    };

    let mut asr_rules = BTreeMap::new();
    for rule in ASR_RULES {
        asr_rules.insert(rule.guid.to_owned(), scalar(Value::Str(rule.builtin_mode.as_str().to_owned())));
    }

    let mut settings = BTreeMap::new();
    for name in [
        "realtime_protection",
        "behavior_monitoring",
        "ioav_protection",
        "script_scanning",
        "cloud_protection",
        "block_at_first_sight",
        "expect_tamper_protection",
    ] {
        settings.insert(name.to_owned(), scalar(Value::Str("on".to_owned())));
    }
    settings.insert("remove_unlisted_exclusions".to_owned(), scalar(Value::Str("off".to_owned())));
    settings.insert("network_protection".to_owned(), scalar(Value::Str("audit".to_owned())));
    settings.insert("pua_protection".to_owned(), scalar(Value::Str("audit".to_owned())));
    settings.insert("sample_submission".to_owned(), scalar(Value::Str("safe".to_owned())));
    settings.insert("cloud_block_level".to_owned(), scalar(Value::Str("high".to_owned())));
    settings.insert("cloud_extended_timeout_s".to_owned(), scalar(Value::Int(50)));
    settings.insert("server_primary_antivirus".to_owned(), scalar(Value::Str("undeclared".to_owned())));
    settings.insert("enforcement_mode".to_owned(), scalar(Value::Str("enforce".to_owned())));
    settings.insert("signature_max_age_hours".to_owned(), scalar(Value::Int(48)));
    settings.insert("drift_interval_minutes".to_owned(), scalar(Value::Int(30)));
    settings.insert("asr_rules".to_owned(), Value::Object(asr_rules));
    settings.insert("asr_exclusions".to_owned(), empty_set());
    settings.insert("asr_rule_exclusions".to_owned(), Value::Object(BTreeMap::new()));
    settings.insert("exclusion_paths".to_owned(), empty_set());
    settings.insert("exclusion_extensions".to_owned(), empty_set());
    settings.insert("exclusion_processes".to_owned(), empty_set());
    settings.insert("exclusion_ip_addresses".to_owned(), empty_set());

    let mut family = BTreeMap::new();
    family.insert("schema_version".to_owned(), Value::Str("1.0".to_owned()));
    family.insert("settings".to_owned(), Value::Object(settings));

    let mut families = BTreeMap::new();
    families.insert(DEFENDER_FAMILY.to_owned(), Value::Object(family));

    let mut root = BTreeMap::new();
    root.insert("format_version".to_owned(), Value::Int(1));
    root.insert("device_id".to_owned(), Value::Str(device.as_str().to_owned()));
    root.insert("sources".to_owned(), Value::Array(vec![builtin_src(true)]));
    root.insert("families".to_owned(), Value::Object(families));
    Value::Object(root)
}

fn decode_val(
    val: &Value,
    device: &Id,
    supported: &BTreeMap<String, u16>,
) -> Result<CompiledPolicyDocument, PolicyRefusal> {
    let bytes = json::to_canonical(val);
    let sha = Sha256Hex::of(&bytes);
    CompiledPolicyDocument::decode_canonical_bytes(&bytes, &sha, device, supported)
}

#[test]
fn pr_93_pr_171_refusal_reasons_step_precedence_and_strict_envelope() {
    let device = id(0x01);
    let base = minimal_compiled_v1_json(&device);
    let base_bytes = json::to_canonical(&base);
    let base_sha = Sha256Hex::of(&base_bytes);

    // Baseline accepts cleanly.
    assert!(CompiledPolicyDocument::decode_canonical_bytes(&base_bytes, &base_sha, &device, &supported_v1()).is_ok());

    // Step 1: oversized bytes refuse with `Invalid` before hashing.
    let huge = vec![b' '; POLICY_BYTES + 1];
    assert_eq!(
        CompiledPolicyDocument::decode_canonical_bytes(&huge, &Sha256Hex([0; 32]), &device, &supported_v1()),
        Err(PolicyRefusal::Invalid)
    );

    // Step 1: mismatched SHA-256 -> `HashMismatch`.
    let ps_bad_hash =
        PolicySet { version: 1, sha256: Sha256Hex([0xff; 32]), document: Bytes(base_bytes.clone()), statement: None };
    assert_eq!(
        CompiledPolicyDocument::decode_policy_set(&ps_bad_hash, &device, &supported_v1()),
        Err(PolicyRefusal::HashMismatch)
    );

    // Step 2: non-canonical whitespace even with matching SHA-256 -> `Invalid`.
    let mut padded = base_bytes.clone();
    padded.push(b'\n');
    let padded_sha = Sha256Hex::of(&padded);
    assert_eq!(
        CompiledPolicyDocument::decode_canonical_bytes(&padded, &padded_sha, &device, &supported_v1()),
        Err(PolicyRefusal::Invalid)
    );

    // Step 3: `format_version: 2` -> `UnsupportedSchema`; `format_version: 0` -> `Invalid`.
    let mut fv2 = base.clone();
    if let Value::Object(ref mut m) = fv2 {
        m.insert("format_version".to_owned(), Value::Int(2));
    }
    assert_eq!(decode_val(&fv2, &device, &supported_v1()), Err(PolicyRefusal::UnsupportedSchema));

    let mut fv0 = base.clone();
    if let Value::Object(ref mut m) = fv0 {
        m.insert("format_version".to_owned(), Value::Int(0));
    }
    assert_eq!(decode_val(&fv0, &device, &supported_v1()), Err(PolicyRefusal::Invalid));

    // Step 4 vs Step 5 ordering: unknown family alphabetically BEFORE malformed family must still answer `Invalid`!
    let mut order_test = BTreeMap::new();
    order_test.insert("format_version".to_owned(), Value::Int(1));
    order_test.insert("device_id".to_owned(), Value::Str(device.as_str().to_owned()));
    order_test.insert("sources".to_owned(), Value::Array(Vec::new()));
    let mut fams = BTreeMap::new();
    fams.insert(
        "aaa_future".to_owned(),
        Value::Object(BTreeMap::from([
            ("schema_version".to_owned(), Value::Str("1.0".to_owned())),
            ("settings".to_owned(), Value::Object(BTreeMap::new())),
        ])),
    );
    fams.insert(
        "zzz_broken".to_owned(),
        Value::Object(BTreeMap::from([
            ("schema_version".to_owned(), Value::Str("not_a_version".to_owned())),
            ("settings".to_owned(), Value::Object(BTreeMap::new())),
        ])),
    );
    order_test.insert("families".to_owned(), Value::Object(fams));
    assert_eq!(decode_val(&Value::Object(order_test), &device, &supported_v1()), Err(PolicyRefusal::Invalid));

    // Step 5: valid envelope with future major (`defender` `2.0`) or unknown family (`windows_update` `1.0`)
    // answers `UnsupportedSchema`, even when its `settings` has an unknown layout!
    let mut v2_def = base.clone();
    if let Value::Object(ref mut m) = v2_def
        && let Some(Value::Object(fams)) = m.get_mut("families")
        && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
    {
        def.insert("schema_version".to_owned(), Value::Str("2.0".to_owned()));
        def.insert("settings".to_owned(), Value::Object(BTreeMap::from([("totally_new".to_owned(), Value::Int(99))])));
    }
    assert_eq!(decode_val(&v2_def, &device, &supported_v1()), Err(PolicyRefusal::UnsupportedSchema));

    // Step 4: explicit `null` for optional field or unknown envelope member -> `Invalid`.
    let mut with_null = base.clone();
    if let Value::Object(ref mut m) = with_null
        && let Some(Value::Array(srcs)) = m.get_mut("sources")
        && let Some(Value::Object(src0)) = srcs.first_mut()
    {
        src0.insert("target".to_owned(), Value::Null);
    }
    assert_eq!(decode_val(&with_null, &device, &supported_v1()), Err(PolicyRefusal::Invalid));

    // Step 6: missing one of the 19 ASR rules -> `Invalid`.
    let mut missing_asr = base.clone();
    if let Value::Object(ref mut m) = missing_asr
        && let Some(Value::Object(fams)) = m.get_mut("families")
        && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
        && let Some(Value::Object(settings)) = def.get_mut("settings")
        && let Some(Value::Object(rules)) = settings.get_mut("asr_rules")
    {
        rules.remove(ASR_RULES[0].guid);
    }
    assert_eq!(decode_val(&missing_asr, &device, &supported_v1()), Err(PolicyRefusal::Invalid));

    // Step 6: `minor == 0` refuses explicit empty `refused: []`, trivial `asr_rule_exclusions` entry, and
    // `warn` on rule 2.
    let mut empty_refused = base.clone();
    if let Value::Object(ref mut m) = empty_refused
        && let Some(Value::Object(fams)) = m.get_mut("families")
        && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
        && let Some(Value::Object(settings)) = def.get_mut("settings")
        && let Some(Value::Object(rt)) = settings.get_mut("realtime_protection")
    {
        rt.insert("refused".to_owned(), Value::Array(Vec::new()));
    }
    assert_eq!(decode_val(&empty_refused, &device, &supported_v1()), Err(PolicyRefusal::Invalid));

    let mut trivial_rule_excl = base.clone();
    if let Value::Object(ref mut m) = trivial_rule_excl
        && let Some(Value::Object(fams)) = m.get_mut("families")
        && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
        && let Some(Value::Object(settings)) = def.get_mut("settings")
        && let Some(Value::Object(excl)) = settings.get_mut("asr_rule_exclusions")
    {
        excl.insert(
            ASR_RULES[0].guid.to_owned(),
            Value::Object(BTreeMap::from([("members".to_owned(), Value::Array(Vec::new()))])),
        );
    }
    assert_eq!(decode_val(&trivial_rule_excl, &device, &supported_v1()), Err(PolicyRefusal::Invalid));

    let mut warn_rule2 = base;
    if let Value::Object(ref mut m) = warn_rule2
        && let Some(Value::Object(fams)) = m.get_mut("families")
        && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
        && let Some(Value::Object(settings)) = def.get_mut("settings")
        && let Some(Value::Object(rules)) = settings.get_mut("asr_rules")
        && let Some(Value::Object(r2)) = rules.get_mut(ASR_RULES[1].guid)
    {
        r2.insert("value".to_owned(), Value::Str("warn".to_owned()));
    }
    assert_eq!(decode_val(&warn_rule2, &device, &supported_v1()), Err(PolicyRefusal::Invalid));
}

#[test]
fn pr_93_mt_61_pr_171_minor_version_1_1_forward_compatibility() {
    let device = id(0x02);
    let mut doc = minimal_compiled_v1_json(&device);
    let global_src = Value::Object(BTreeMap::from([
        ("level".to_owned(), Value::Str("global".to_owned())),
        ("policy_id".to_owned(), Value::Str(id(0x44).as_str().to_owned())),
        ("policy_version".to_owned(), Value::Int(3)),
    ]));
    let tenant_src = Value::Object(BTreeMap::from([
        ("level".to_owned(), Value::Str("tenant".to_owned())),
        ("target".to_owned(), Value::Str(id(0x22).as_str().to_owned())),
        ("policy_id".to_owned(), Value::Str(id(0x45).as_str().to_owned())),
        ("policy_version".to_owned(), Value::Int(1)),
    ]));

    let new_asr_guid = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    if let Value::Object(ref mut root) = doc {
        if let Some(Value::Array(srcs)) = root.get_mut("sources") {
            let mut g = match &global_src {
                Value::Object(m) => m.clone(),
                _ => unreachable!(),
            };
            g.insert("family".to_owned(), Value::Str(DEFENDER_FAMILY.to_owned()));
            srcs.push(Value::Object(g));
            let mut t = match &tenant_src {
                Value::Object(m) => m.clone(),
                _ => unreachable!(),
            };
            t.insert("family".to_owned(), Value::Str(DEFENDER_FAMILY.to_owned()));
            srcs.push(Value::Object(t));
        }
        if let Some(Value::Object(fams)) = root.get_mut("families")
            && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
        {
            def.insert("schema_version".to_owned(), Value::Str("1.1".to_owned()));
            if let Some(Value::Object(settings)) = def.get_mut("settings") {
                // 1. Unknown top-level setting.
                settings.insert(
                    "future_protection".to_owned(),
                    Value::Object(BTreeMap::from([("mode".to_owned(), Value::Str("strict".to_owned()))])),
                );
                // 2. Known effective value with unknown lock/refused enum strings.
                settings.insert(
                    "cloud_block_level".to_owned(),
                    Value::Object(BTreeMap::from([
                        ("value".to_owned(), Value::Str("high".to_owned())),
                        ("source".to_owned(), global_src.clone()),
                        (
                            "lock".to_owned(),
                            Value::Object(BTreeMap::from([
                                ("value".to_owned(), Value::Str("moderate".to_owned())),
                                ("source".to_owned(), global_src.clone()),
                            ])),
                        ),
                        (
                            "refused".to_owned(),
                            Value::Array(vec![Value::Object(BTreeMap::from([
                                ("value".to_owned(), Value::Str("low_plus".to_owned())),
                                ("source".to_owned(), tenant_src.clone()),
                            ]))]),
                        ),
                    ])),
                );
                // 3. Unknown effective enum string.
                if let Some(Value::Object(np)) = settings.get_mut("network_protection") {
                    np.insert("value".to_owned(), Value::Str("strict_block".to_owned()));
                }
                // 4. Out-of-1.0-range integer in `1.1`.
                if let Some(Value::Object(to)) = settings.get_mut("cloud_extended_timeout_s") {
                    to.insert("value".to_owned(), Value::Int(60));
                }
                // 5. Rule 2 in `warn` + 20th ASR rule GUID.
                if let Some(Value::Object(rules)) = settings.get_mut("asr_rules") {
                    if let Some(Value::Object(r2)) = rules.get_mut(ASR_RULES[1].guid) {
                        r2.insert("value".to_owned(), Value::Str("warn".to_owned()));
                    }
                    rules.insert(
                        new_asr_guid.to_owned(),
                        Value::Object(BTreeMap::from([
                            ("value".to_owned(), Value::Str("block".to_owned())),
                            ("source".to_owned(), global_src),
                        ])),
                    );
                }
            }
        }
    }

    let bytes = json::to_canonical(&doc);
    let parsed =
        CompiledPolicyDocument::decode_canonical_bytes(&bytes, &Sha256Hex::of(&bytes), &device, &supported_v1())
            .expect("1.1 forward-compatible document accepted");
    // Exact canonical round-trip!
    assert_eq!(parsed.encode_canonical().as_deref(), Ok(bytes.as_slice()));

    let CompiledFamily::Defender { schema_version, settings } = parsed.families.get(DEFENDER_FAMILY).expect("defender")
    else {
        panic!("the defender family")
    };
    assert_eq!(schema_version.minor, 1);
    assert!(settings.unknown_settings.contains_key("future_protection"));
    assert_eq!(settings.cloud_block_level.value, PolicyValue::Known(CloudBlockLevel::High));
    assert_eq!(
        settings.cloud_block_level.lock.as_ref().expect("lock").value,
        PolicyValue::Unknown(UnknownPolicyValue::String("moderate".to_owned()))
    );
    assert_eq!(
        settings.network_protection.value,
        PolicyValue::Unknown(UnknownPolicyValue::String("strict_block".to_owned()))
    );
    assert_eq!(settings.cloud_extended_timeout_s.value, PolicyValue::Unknown(UnknownPolicyValue::Int(60)));
    assert_eq!(
        settings.asr_rules.get(&Id::parse(ASR_RULES[1].guid).expect("r2")).expect("r2").value,
        PolicyValue::Known(AsrRuleMode::Warn)
    );
    assert!(settings.asr_rules.contains_key(&Id::parse(new_asr_guid).expect("new guid")));

    // Even in `1.1`, wrong primitive type (bool for string enum) is STILL refused as `Invalid`.
    let mut bad_type = doc;
    if let Value::Object(ref mut root) = bad_type
        && let Some(Value::Object(fams)) = root.get_mut("families")
        && let Some(Value::Object(def)) = fams.get_mut(DEFENDER_FAMILY)
        && let Some(Value::Object(settings)) = def.get_mut("settings")
        && let Some(Value::Object(rt)) = settings.get_mut("realtime_protection")
    {
        rt.insert("value".to_owned(), Value::Bool(true));
    }
    assert_eq!(decode_val(&bad_type, &device, &supported_v1()), Err(PolicyRefusal::Invalid));
}

#[test]
fn pr_170_source_policy_validation_rejects_typos_duplicates_bad_ranges_and_warn_rules() {
    // Valid source policy round-trips.
    let valid = DefenderPolicyDocument {
        realtime_protection: Some(ScalarOverride::locked(Toggle::On)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
        signature_max_age_hours: Some(ScalarOverride::unlocked(12)),
        drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\App\bin"])),
        exclusion_extensions: Some(SetOverride::unlocked(["log"])),
        exclusion_processes: Some(SetOverride::unlocked(["agent.exe"])),
        exclusion_ip_addresses: Some(SetOverride::unlocked(["192.0.2.0/24"])),
        asr_rules: BTreeMap::from([(
            Id::parse(ASR_RULES[0].guid).expect("r1"),
            ScalarOverride::unlocked(AsrRuleMode::Warn),
        )]),
        ..Default::default()
    };
    let encoded = valid.encode_canonical().expect("encodes");
    assert_eq!(DefenderPolicyDocument::decode(&encoded), Ok(valid));

    // Invalid JSON fixtures.
    let r2 = ASR_RULES[1].guid;
    let r11 = ASR_RULES[10].guid;
    for bad in [
        // Unknown top-level key.
        r#"{"unknown_setting":{"value":"on"}}"#,
        // Typo `lock` instead of `locked` (`deny_unknown_fields` catches silent lock drop!).
        r#"{"realtime_protection":{"value":"on","lock":true}}"#,
        // Boolean instead of `"off"`/`"on"`.
        r#"{"realtime_protection":{"value":true}}"#,
        // Explicit `null` for optional field.
        r#"{"realtime_protection":{"value":"on","locked":null}}"#,
        // Duplicate exclusion in one policy's `values`.
        r#"{"exclusion_paths":{"values":["C:\\App","C:\\App"]}}"#,
        // Out-of-range integers.
        r#"{"cloud_extended_timeout_s":{"value":51}}"#,
        r#"{"signature_max_age_hours":{"value":11}}"#,
        r#"{"signature_max_age_hours":{"value":169}}"#,
        r#"{"drift_interval_minutes":{"value":14}}"#,
        r#"{"drift_interval_minutes":{"value":61}}"#,
        // `warn` on rules 2 and 11 (`DF-23`).
        &format!(r#"{{"asr_rules":{{"{r2}":{{"value":"warn"}}}}}}"#),
        &format!(r#"{{"asr_rules":{{"{r11}":{{"value":"warn"}}}}}}"#),
        // Unknown ASR rule GUID.
        r#"{"asr_rules":{"00000000-0000-0000-0000-000000000000":{"value":"block"}}}"#,
        // Bad exclusion (`DF-30`).
        r#"{"exclusion_paths":{"values":["C:\\"]}}"#,
        r#"{"exclusion_ip_addresses":{"values":["0.0.0.0/0"]}}"#,
    ] {
        assert_eq!(DefenderPolicyDocument::decode(bad.as_bytes()), Err(DecodeError::Invalid), "must reject: {bad}");
    }
}

#[test]
fn pr_168_committed_policy_fuzz_seeds_decode_and_round_trip() {
    let source_seed = include_bytes!("../fuzz/seeds/policy-source-defender.json");
    let compiled_v1_0_seed = include_bytes!("../fuzz/seeds/policy-compiled-defender-v1-0.json");
    let compiled_v1_1_seed = include_bytes!("../fuzz/seeds/policy-compiled-defender-v1-1.json");
    let policy_set_seed = include_bytes!("../fuzz/seeds/policy-set-frame.json");

    let decoded_src = DefenderPolicyDocument::decode(source_seed).expect("source seed valid");
    assert_eq!(decoded_src.encode_canonical().as_deref(), Ok(source_seed.as_slice()));

    let device = id(0x01);
    let doc_1_0 = CompiledPolicyDocument::decode_canonical_bytes(
        compiled_v1_0_seed,
        &Sha256Hex::of(compiled_v1_0_seed),
        &device,
        &supported_v1(),
    )
    .expect("compiled v1.0 seed valid");
    assert_eq!(doc_1_0.encode_canonical().as_deref(), Ok(compiled_v1_0_seed.as_slice()));

    let doc_1_1 = CompiledPolicyDocument::decode_canonical_bytes(
        compiled_v1_1_seed,
        &Sha256Hex::of(compiled_v1_1_seed),
        &device,
        &supported_v1(),
    )
    .expect("compiled v1.1 seed valid");
    assert_eq!(doc_1_1.encode_canonical().as_deref(), Ok(compiled_v1_1_seed.as_slice()));

    for seed in [
        source_seed.as_slice(),
        compiled_v1_0_seed.as_slice(),
        compiled_v1_1_seed.as_slice(),
        policy_set_seed.as_slice(),
    ] {
        ownrmm_proto::fuzz::decode_everything(seed);
    }
}
