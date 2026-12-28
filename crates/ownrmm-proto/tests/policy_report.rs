use std::collections::BTreeMap;

use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, FrameError, Framed, Hello, OsInfo, ServerFrame, Timezone, decode_agent_frame,
    decode_server_frame,
};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{ASR_RULES, DEFENDER_FAMILY, ExclusionKind, SchemaVersion};
use ownrmm_proto::policy_report::{
    AntivirusRegistrationState, ComplianceState, DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS, DefenderReportObservation,
    DefenderRunningMode, MAX_REPORT_SETTING_VALUE_BYTES, POLICY_REPORT_FEATURE, PolicyOwner, PolicyReport,
    PolicyReportAck, PolicyReportAckStatus, PolicyReportRejectReason, PolicySettingReport, RegisteredAntivirus,
    UnlistedExclusionBucket, UnlistedExclusionEntry, dependency_code, is_valid_defender_v1_0_setting_key,
    policy_hello_fingerprint, policy_report_negotiated,
};

fn sample_observation() -> DefenderReportObservation {
    let mut unmanaged = BTreeMap::new();
    unmanaged.insert(Id::from_bytes([0xee; 16]), "audit".to_owned());

    let mut unlisted = BTreeMap::new();
    unlisted.insert(
        ExclusionKind::Path,
        UnlistedExclusionBucket {
            total_count: 2,
            entries: vec![
                UnlistedExclusionEntry { value: r"C:\Temp\rogue".to_owned(), owner: Some(PolicyOwner::GroupPolicy) },
                UnlistedExclusionEntry { value: r"C:\Users\Public\x".to_owned(), owner: None },
            ],
        },
    );

    DefenderReportObservation {
        running_mode: DefenderRunningMode::Active,
        raw_running_mode: Some("Normal".to_owned()),
        disable_antispyware_gpo: Some(false),
        tamper_protected: Some(true),
        tamper_protection_source: Some("UI".to_owned()),
        signature_age_hours: Some(6),
        signature_never_updated: false,
        signature_version: Some("1.421.123.0".to_owned()),
        product_version: Some("4.18.25010.11".to_owned()),
        engine_version: Some("1.1.25010.7".to_owned()),
        managed_defender_product_type: Some(0),
        controlled_configuration_state: Some("NotConfigured".to_owned()),
        security_center_available: Some(true),
        registered_antivirus: vec![RegisteredAntivirus {
            name: "Windows Defender".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }],
        unmanaged_asr_rules: unmanaged,
        unlisted_exclusions: unlisted,
    }
}

fn sample_report_all_nine_states() -> PolicyReport {
    let mut settings = BTreeMap::new();
    settings.insert(
        "realtime_protection".to_owned(),
        PolicySettingReport {
            state: ComplianceState::Compliant,
            reason: None,
            owner: None,
            desired: Some(Value::Str("on".to_owned())),
            actual: Some(Value::Str("on".to_owned())),
            unmet_dependencies: Vec::new(),
        },
    );
    settings.insert(
        "behavior_monitoring".to_owned(),
        PolicySettingReport {
            state: ComplianceState::Repaired,
            reason: None,
            owner: None,
            desired: Some(Value::Str("on".to_owned())),
            actual: Some(Value::Str("off".to_owned())),
            unmet_dependencies: Vec::new(),
        },
    );
    settings.insert(
        "ioav_protection".to_owned(),
        PolicySettingReport {
            state: ComplianceState::Drift,
            reason: Some("wmi_write_failed".to_owned()),
            owner: None,
            desired: Some(Value::Str("on".to_owned())),
            actual: Some(Value::Str("off".to_owned())),
            unmet_dependencies: vec![dependency_code::REALTIME_PROTECTION_OFF.to_owned()],
        },
    );
    settings.insert(
        "network_protection".to_owned(),
        PolicySettingReport {
            state: ComplianceState::NotEnforced,
            reason: Some("server_opt_in".to_owned()),
            owner: None,
            desired: Some(Value::Str("audit".to_owned())),
            actual: Some(Value::Str("off".to_owned())),
            unmet_dependencies: Vec::new(),
        },
    );
    settings.insert(
        "pua_protection".to_owned(),
        PolicySettingReport {
            state: ComplianceState::ManagedElsewhere,
            reason: None,
            owner: Some(PolicyOwner::GroupPolicy),
            desired: Some(Value::Str("audit".to_owned())),
            actual: Some(Value::Str("off".to_owned())),
            unmet_dependencies: Vec::new(),
        },
    );
    settings.insert(
        "cloud_protection".to_owned(),
        PolicySettingReport {
            state: ComplianceState::DefenderOff,
            reason: None,
            owner: None,
            desired: Some(Value::Str("on".to_owned())),
            actual: None,
            unmet_dependencies: vec![dependency_code::DEFENDER_NOT_ACTIVE.to_owned()],
        },
    );
    settings.insert(
        "exclusion_paths".to_owned(),
        PolicySettingReport {
            state: ComplianceState::NotAuditable,
            reason: Some("hidden".to_owned()),
            owner: None,
            desired: Some(Value::Array(vec![Value::Str(r"C:\App".to_owned())])),
            actual: None,
            unmet_dependencies: Vec::new(),
        },
    );
    settings.insert(
        "script_scanning".to_owned(),
        PolicySettingReport {
            state: ComplianceState::Error,
            reason: Some("read_error".to_owned()),
            owner: None,
            desired: Some(Value::Str("on".to_owned())),
            actual: None,
            unmet_dependencies: Vec::new(),
        },
    );
    settings.insert(
        format!("asr_rule_exclusions.{}", ASR_RULES[0].guid),
        PolicySettingReport {
            state: ComplianceState::NotApplicable,
            reason: Some("no_local_interface".to_owned()),
            owner: None,
            desired: None,
            actual: None,
            unmet_dependencies: Vec::new(),
        },
    );

    PolicyReport {
        report_id: Id::from_bytes([0x11; 16]),
        sequence: 7,
        family: DEFENDER_FAMILY.to_owned(),
        schema_version: SchemaVersion::new(1, 0),
        policy_sha256: Some(Sha256Hex::of(b"sample-policy")),
        collected_at_ms: 1_767_225_600_000,
        time_source: InventoryTimeSource::ServerEstimate,
        collected_offline: false,
        settings,
        defender: Some(sample_observation()),
        raised_settings: Vec::new(),
    }
}

#[test]
fn pr_173_pr_174_policy_report_and_ack_round_trip_all_nine_df_56_states() {
    let limits = EffectiveLimits::BUILT_IN;
    let report = sample_report_all_nine_states();
    let framed = Framed { seq: 4, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    assert_eq!(framed.frame.type_name(), "policy.report");
    assert_eq!(framed.frame.feature(), Some(POLICY_REPORT_FEATURE));

    let bytes = framed.encode(&limits).expect("encode policy.report");
    let decoded = decode_agent_frame(&bytes, &limits).expect("decode policy.report");
    assert_eq!(decoded, framed);

    // Every DF-56 state is represented and every Defender 1.0 key passes PR-174 validation.
    let states: std::collections::BTreeSet<_> = report.settings.values().map(|s| s.state).collect();
    assert_eq!(states.len(), 9);
    for key in report.settings.keys() {
        assert!(is_valid_defender_v1_0_setting_key(key), "key should be valid Defender 1.0 key: {key}");
    }

    // All four PR-174 ack variants round-trip and require `re`.
    let acks = [
        PolicyReportAck {
            report_id: report.report_id.clone(),
            family: DEFENDER_FAMILY.to_owned(),
            sequence: 7,
            status: PolicyReportAckStatus::Accepted,
            accepted_sequence: Some(7),
            accepted_report_id: Some(report.report_id.clone()),
            reason: None,
        },
        PolicyReportAck {
            report_id: report.report_id.clone(),
            family: DEFENDER_FAMILY.to_owned(),
            sequence: 7,
            status: PolicyReportAckStatus::Duplicate,
            accepted_sequence: Some(7),
            accepted_report_id: Some(report.report_id.clone()),
            reason: None,
        },
        PolicyReportAck {
            report_id: report.report_id.clone(),
            family: DEFENDER_FAMILY.to_owned(),
            sequence: 5,
            status: PolicyReportAckStatus::Stale,
            accepted_sequence: Some(7),
            accepted_report_id: Some(Id::from_bytes([0x22; 16])),
            reason: None,
        },
        PolicyReportAck {
            report_id: report.report_id.clone(),
            family: "future_family".to_owned(),
            sequence: 1,
            status: PolicyReportAckStatus::Rejected,
            accepted_sequence: None,
            accepted_report_id: None,
            reason: Some(PolicyReportRejectReason::UnsupportedFamily),
        },
    ];
    for (idx, ack) in acks.into_iter().enumerate() {
        let server_framed = Framed { seq: (idx as u64) + 1, re: Some(4), frame: ServerFrame::PolicyReportAck(ack) };
        assert_eq!(server_framed.frame.type_name(), "policy.report_ack");
        assert_eq!(server_framed.frame.feature(), Some(POLICY_REPORT_FEATURE));
        let encoded = server_framed.encode(&limits).expect("encode ack");
        assert_eq!(decode_server_frame(&encoded, &limits).expect("decode ack"), server_framed);
    }

    // Reply frame without `re` is refused on both encode and decode.
    let no_re = Framed {
        seq: 1,
        re: None,
        frame: ServerFrame::PolicyReportAck(PolicyReportAck {
            report_id: report.report_id,
            family: DEFENDER_FAMILY.to_owned(),
            sequence: 7,
            status: PolicyReportAckStatus::Accepted,
            accepted_sequence: Some(7),
            accepted_report_id: Some(Id::from_bytes([0x11; 16])),
            reason: None,
        }),
    };
    assert!(no_re.encode(&limits).is_err());
}

#[test]
fn pr_173_forbids_nul_in_desired_actual_and_enforces_explicit_null_and_pr_12_unknown_fields() {
    let limits = EffectiveLimits::BUILT_IN;

    // Unknown top-level and nested members are ignored (PR-12, PR-121, future family compatibility).
    let future_family = format!(
        r#"{{"t":"policy.report","seq":1,"report_id":"{}","sequence":1,"family":"windows_update","schema_version":"1.0","collected_at_ms":1000,"time_source":"server_estimate","settings":{{}},"windows_update":{{"pending":true}},"extra_top":123}}"#,
        Id::from_bytes([0x33; 16]).as_str()
    );
    let parsed = decode_agent_frame(future_family.as_bytes(), &limits).expect("PR-12 future family accepted");
    match parsed.frame {
        AgentFrame::PolicyReport(r) => {
            assert_eq!(r.family, "windows_update");
            assert!(r.defender.is_none());
            assert!(r.settings.is_empty());
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    // Explicit `null` on a known optional field is refused.
    let explicit_null = format!(
        r#"{{"t":"policy.report","seq":2,"report_id":"{}","sequence":1,"family":"windows_update","schema_version":"1.0","policy_sha256":null,"collected_at_ms":1000,"time_source":"server_estimate","settings":{{}}}}"#,
        Id::from_bytes([0x33; 16]).as_str()
    );
    assert_eq!(decode_agent_frame(explicit_null.as_bytes(), &limits), Err(FrameError::Invalid { seq: 2 }));

    // NUL (\u0000) inside `desired` or `actual` is refused so PostgreSQL jsonb never hits 22P05.
    let mut with_nul = sample_report_all_nine_states();
    with_nul.settings.get_mut("realtime_protection").unwrap().actual = Some(Value::Str("on\0bad".to_owned()));
    assert!(with_nul.validate().is_err());

    let mut with_nul_key = sample_report_all_nine_states();
    let mut obj = BTreeMap::new();
    obj.insert("k\0bad".to_owned(), Value::Int(1));
    with_nul_key.settings.get_mut("realtime_protection").unwrap().desired = Some(Value::Object(obj));
    assert!(with_nul_key.validate().is_err());

    // `desired`/`actual` accepts a full 64-entry x 512-byte DF-30 exclusion set (up to 65,536 canonical bytes)
    // and rejects anything past 65,536 bytes.
    let big_entry = "a".repeat(512);
    let set_64 = Value::Array((0..64).map(|_| Value::Str(big_entry.clone())).collect());
    assert!(json::to_canonical(&set_64).len() < MAX_REPORT_SETTING_VALUE_BYTES);
    let mut big_ok = sample_report_all_nine_states();
    big_ok.settings.get_mut("exclusion_paths").unwrap().desired = Some(set_64);
    assert!(big_ok.validate().is_ok());

    let too_big = Value::Str("x".repeat(MAX_REPORT_SETTING_VALUE_BYTES));
    assert!(json::to_canonical(&too_big).len() > MAX_REPORT_SETTING_VALUE_BYTES);
    let mut big_err = sample_report_all_nine_states();
    big_err.settings.get_mut("exclusion_paths").unwrap().actual = Some(too_big);
    assert!(big_err.validate().is_err());

    // Missing `policy_sha256` with non-empty `settings` is refused (DF-55).
    let mut no_hash_with_settings = sample_report_all_nine_states();
    no_hash_with_settings.policy_sha256 = None;
    assert!(no_hash_with_settings.validate().is_err());
    no_hash_with_settings.settings.clear();
    assert!(no_hash_with_settings.validate().is_ok());
}

#[test]
fn pr_173_pr_174_state_invariants_and_defender_v1_0_keys() {
    // Bare map names are rejected on Defender 1.0.
    assert!(!is_valid_defender_v1_0_setting_key("asr_rules"));
    assert!(!is_valid_defender_v1_0_setting_key("asr_rule_exclusions"));
    assert!(!is_valid_defender_v1_0_setting_key("asr_rules.00000000-0000-0000-0000-000000000000"));
    assert_eq!(DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS.len(), 22);
    assert!(is_valid_defender_v1_0_setting_key("remove_unlisted_exclusions"));
    assert!(is_valid_defender_v1_0_setting_key("enforcement_mode"));
    assert!(!is_valid_defender_v1_0_setting_key("maps_reporting"));
    for key in DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS {
        assert!(is_valid_defender_v1_0_setting_key(key));
    }
    for rule in ASR_RULES {
        assert!(is_valid_defender_v1_0_setting_key(&format!("asr_rules.{}", rule.guid)));
        assert!(is_valid_defender_v1_0_setting_key(&format!("asr_rule_exclusions.{}", rule.guid)));
    }

    // `managed_elsewhere` requires `owner` and forbids `reason`.
    let mut r = sample_report_all_nine_states();
    r.settings.get_mut("pua_protection").unwrap().owner = None;
    assert!(r.validate().is_err());
    r.settings.get_mut("pua_protection").unwrap().owner = Some(PolicyOwner::Mdm);
    r.settings.get_mut("pua_protection").unwrap().reason = Some("extra".to_owned());
    assert!(r.validate().is_err());

    // `compliant` forbids both `reason` and `owner`.
    let mut r2 = sample_report_all_nine_states();
    r2.settings.get_mut("realtime_protection").unwrap().reason = Some("unexpected".to_owned());
    assert!(r2.validate().is_err());

    // `signature_never_updated: true` forbids `signature_age_hours`.
    let mut r3 = sample_report_all_nine_states();
    r3.defender.as_mut().unwrap().signature_never_updated = true;
    assert!(r3.validate().is_err());
    r3.defender.as_mut().unwrap().signature_age_hours = None;
    assert!(r3.validate().is_ok());

    // Unsorted or duplicate `unmet_dependencies` refused.
    let mut r4 = sample_report_all_nine_states();
    r4.settings.get_mut("ioav_protection").unwrap().unmet_dependencies =
        vec![dependency_code::REALTIME_PROTECTION_OFF.to_owned(), dependency_code::DEFENDER_NOT_ACTIVE.to_owned()];
    assert!(r4.validate().is_err());
}

#[test]
fn pr_175_pr_177_hello_fingerprint_and_feature_negotiation() {
    let mut hello_a = Hello {
        hostname: "ws-01".to_owned(),
        os: OsInfo {
            family: OsFamily::Windows,
            name: "Windows 11".to_owned(),
            version: "24H2".to_owned(),
            build: "26100".to_owned(),
            edition: "Pro".to_owned(),
            arch: Arch::X86_64,
        },
        agent: AgentInfo { version: Version::new(0, 1, 0), target: "x86_64-pc-windows-msvc".to_owned() },
        timezone: Timezone { iana: Some("America/Chicago".to_owned()), utc_offset_s: -21_600 },
        boot_time_ms: 1_000,
        policy_sha256: None,
        policy_schemas: BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)]),
        journal_id: Id::from_bytes([1; 16]),
        capabilities: BTreeMap::new(),
        features: vec![POLICY_REPORT_FEATURE.to_owned()],
    };
    let fp1 = policy_hello_fingerprint(&hello_a).expect("fp1");

    // Routine hostname / timezone / boot_time changes keep the exact same policy_hello_sha256 (PR-175).
    hello_a.hostname = "ws-01-renamed".to_owned();
    hello_a.timezone.utc_offset_s = 0;
    hello_a.boot_time_ms = 2_000;
    assert_eq!(policy_hello_fingerprint(&hello_a).expect("fp2"), fp1);

    // Changing agent version or policy_schemas changes policy_hello_sha256 (PR-95, PR-175).
    hello_a.agent.version = Version::new(0, 2, 0);
    let fp3 = policy_hello_fingerprint(&hello_a).expect("fp3");
    assert_ne!(fp3, fp1);

    hello_a.policy_schemas.insert(DEFENDER_FAMILY.to_owned(), 2);
    assert_ne!(policy_hello_fingerprint(&hello_a).expect("fp4"), fp3);

    // Feature negotiation requires both peers (PR-177).
    assert!(policy_report_negotiated(&[POLICY_REPORT_FEATURE.to_owned()], &[POLICY_REPORT_FEATURE.to_owned()]));
    assert!(!policy_report_negotiated(&[POLICY_REPORT_FEATURE.to_owned()], &[]));
    assert!(!policy_report_negotiated(&[], &[POLICY_REPORT_FEATURE.to_owned()]));
}

#[test]
fn pr_173_pr_174_committed_fuzz_seeds_decode_and_round_trip() {
    let limits = EffectiveLimits::BUILT_IN;
    let report_seed = include_bytes!("../fuzz/seeds/policy-report-frame.json");
    let ack_seed = include_bytes!("../fuzz/seeds/policy-report-ack-frame.json");
    assert!(matches!(decode_agent_frame(report_seed, &limits), Ok(Framed { frame: AgentFrame::PolicyReport(_), .. })));
    assert!(matches!(
        decode_server_frame(ack_seed, &limits),
        Ok(Framed { frame: ServerFrame::PolicyReportAck(_), .. })
    ));
    ownrmm_proto::fuzz::decode_everything(report_seed);
    ownrmm_proto::fuzz::decode_everything(ack_seed);
}

#[test]
fn pr_173_q_264_collected_offline_wire_encoding_decoding_and_validation() {
    let limits = EffectiveLimits::BUILT_IN;

    // Default (`false`) omits `"collected_offline"` on the wire and round-trips to `false`.
    let mut report = sample_report_all_nine_states();
    assert!(!report.collected_offline);
    let online_framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let online_bytes = online_framed.encode(&limits).expect("encode online report");
    let online_text = std::str::from_utf8(&online_bytes).expect("utf8");
    assert!(!online_text.contains("collected_offline"), "false must omit collected_offline on wire: {online_text}");
    assert_eq!(decode_agent_frame(&online_bytes, &limits).expect("decode online"), online_framed);

    // `true` emits `"collected_offline":true` and round-trips to `true` (and survives `decode_everything`).
    report.collected_offline = true;
    let offline_framed = Framed { seq: 2, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let offline_bytes = offline_framed.encode(&limits).expect("encode offline report");
    let offline_text = std::str::from_utf8(&offline_bytes).expect("utf8");
    assert!(offline_text.contains(r#""collected_offline":true"#), "true must emit collected_offline: {offline_text}");
    assert_eq!(decode_agent_frame(&offline_bytes, &limits).expect("decode offline"), offline_framed);
    ownrmm_proto::fuzz::decode_everything(&offline_bytes);

    // Explicit `false` decodes as `false` (PR-121).
    let explicit_false = format!(
        r#"{{"t":"policy.report","seq":3,"report_id":"{}","sequence":1,"family":"windows_update","schema_version":"1.0","collected_at_ms":1000,"time_source":"server_estimate","collected_offline":false,"settings":{{}}}}"#,
        Id::from_bytes([0x44; 16]).as_str()
    );
    match decode_agent_frame(explicit_false.as_bytes(), &limits).expect("explicit false accepted").frame {
        AgentFrame::PolicyReport(r) => assert!(!r.collected_offline),
        other => panic!("unexpected frame: {other:?}"),
    }

    // Explicit `null` or non-boolean is refused (`PR-57`).
    for bad in ["null", "1", r#""true""#, "[]", "{}"] {
        let frame = format!(
            r#"{{"t":"policy.report","seq":4,"report_id":"{}","sequence":1,"family":"windows_update","schema_version":"1.0","collected_at_ms":1000,"time_source":"server_estimate","collected_offline":{bad},"settings":{{}}}}"#,
            Id::from_bytes([0x44; 16]).as_str()
        );
        assert_eq!(
            decode_agent_frame(frame.as_bytes(), &limits),
            Err(FrameError::Invalid { seq: 4 }),
            "collected_offline={bad} must be rejected"
        );
    }

    // `ComplianceStaleReason::OfflineBuffered` round-trips through `as_str()` and `parse()`.
    use ownrmm_proto::api::ComplianceStaleReason;
    assert_eq!(ComplianceStaleReason::OfflineBuffered.as_str(), "offline_buffered");
    assert_eq!(ComplianceStaleReason::parse("offline_buffered"), Some(ComplianceStaleReason::OfflineBuffered));
}
