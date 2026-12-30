//! Contract tests for `protection-floor.v1` (`PR-270`–`PR-275`, `SI-56` item 2, `MT-284` item 1, and `PF-24` removal).
#![expect(clippy::expect_used, reason = "tests build fixed, valid values")]

use std::collections::BTreeMap;

use ownrmm_proto::channel::{
    AgentFrame, Framed, PolicyAck, PolicyRefusal, PolicySet, ServerFrame, decode_agent_frame, decode_server_frame,
};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex};
use ownrmm_proto::intent::protection::{EXCEPTIONS_BYTES, PcAct, PcStatement, TenantExceptions, in_order};
use ownrmm_proto::intent::{
    Clock, Clocks, Exception, Field, KeyEntry, KeyList, KeyListDraft, Ledger, PROTECTION_FLOOR_FEATURE, Pc, Refusal,
    SMALL_STATEMENT_BYTES, StoredEntry, StoredFloor, StoredOne, StoredTrust, Target, TrustAnchor, TrustExceptions,
    TrustRefusal, check_tenant_exceptions, protection_floor_negotiated,
};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::{
    AutomaticUpdates, PatchControl, PatchReport, PatchSource, RestartReport, SourceKind, UpdateManager,
};
use ownrmm_proto::policy::{DEFENDER_FAMILY, SchemaVersion};
use ownrmm_proto::policy_report::{DefenderReportObservation, DefenderRunningMode, PolicyReport};
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SigningKey};
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn root() -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32])
}

fn alice() -> SigningKey {
    SigningKey::from_seed(KeyFamily::Operator, &[2; 32])
}

fn mallory() -> SigningKey {
    SigningKey::from_seed(KeyFamily::Operator, &[9; 32])
}

fn device_key() -> SigningKey {
    SigningKey::from_seed(KeyFamily::Device, &[3; 32])
}

fn anchor() -> TrustAnchor {
    TrustAnchor::new(id(0x10), root().public_key(), 1).expect("anchor")
}

fn key_list(tenant_id: Id) -> KeyList {
    let draft = KeyListDraft {
        tenant_id,
        serial: 1,
        signed_ms: NOW - DAY,
        expires_ms: NOW + 10 * DAY,
        keys: vec![KeyEntry::for_scripts(&alice().public_key(), "Alice")],
    };
    let env = draft.sign(&root()).expect("sign list");
    KeyList::read(&env, &anchor()).expect("read list")
}

fn tenant_exceptions(tenant_id: Id) -> TenantExceptions {
    TenantExceptions {
        tenant_id,
        signed_ms: NOW - 60_000,
        expires_ms: NOW + DAY,
        exceptions: in_order(vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "pua_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: None,
        }]),
    }
}

fn pc_exceptions(tenant_id: Id) -> PcStatement {
    PcStatement {
        tenant_id,
        target: Target {
            device_id: id(0x20),
            device_key: ownrmm_proto::encoding::FixedBytes(device_key().public_key().to_bytes()),
            hostname: "LAB-PC".to_owned(),
        },
        statement_id: id(0x30),
        signed_ms: NOW - 60_000,
        expires_ms: NOW + DAY,
        act: PcAct::Exceptions(in_order(vec![Exception {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "network_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: None,
        }])),
    }
}

fn remove_statement(tenant_id: Id) -> PcStatement {
    PcStatement { act: PcAct::RemoveAgent, statement_id: id(0x40), ..pc_exceptions(tenant_id) }
}

fn defender_obs() -> DefenderReportObservation {
    DefenderReportObservation {
        running_mode: DefenderRunningMode::Active,
        raw_running_mode: Some("Normal".to_owned()),
        disable_antispyware_gpo: Some(false),
        tamper_protected: Some(true),
        tamper_protection_source: Some("Signatures".to_owned()),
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
    }
}

fn base_policy_report(raised_settings: Vec<String>) -> PolicyReport {
    PolicyReport {
        report_id: id(0x50),
        sequence: 1,
        family: DEFENDER_FAMILY.to_owned(),
        schema_version: SchemaVersion::new(1, 0),
        policy_sha256: None,
        collected_at_ms: NOW,
        time_source: InventoryTimeSource::ServerEstimate,
        collected_offline: false,
        settings: BTreeMap::new(),
        defender: Some(defender_obs()),
        raised_settings,
    }
}

fn base_patch_report(raised_settings: Vec<String>) -> PatchReport {
    PatchReport {
        report_id: id(0x60),
        sequence: 1,
        collected: ownrmm_proto::patch::Moment { at_ms: NOW, time_source: InventoryTimeSource::ServerEstimate },
        policy_sha256: None,
        control: PatchControl::Observe,
        manager: UpdateManager::None,
        source: PatchSource { kind: SourceKind::WindowsUpdate, service_id: None },
        automatic_updates: AutomaticUpdates::Left,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt: None,
        snapshot: None,
        outcomes: Vec::new(),
        restart: RestartReport::None,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        last_restart: None,
        raised_settings,
    }
}

#[test]
fn pr_270_feature_negotiation_and_probation_refusal() {
    let pf = vec![PROTECTION_FLOOR_FEATURE.to_owned()];
    assert_eq!(PROTECTION_FLOOR_FEATURE, "protection-floor.v1");
    assert!(protection_floor_negotiated(&pf, &pf));
    assert!(!protection_floor_negotiated(&pf, &[]));
    assert!(!protection_floor_negotiated(&[], &pf));
    assert_eq!(TrustRefusal::OnProbation.reason(), "on_probation");
    assert_eq!(TrustRefusal::OnProbation.outcome(), None);
}

#[test]
fn pr_271_trust_exceptions_round_trip_and_reject_null_wrong_purpose_oversize() {
    let limits = EffectiveLimits::BUILT_IN;
    let env = tenant_exceptions(id(0x10)).sign(&alice()).expect("sign");
    let frame = ServerFrame::TrustExceptions(Box::new(TrustExceptions { exceptions_list: env.clone() }));
    assert_eq!(frame.type_name(), "trust.exceptions");
    assert_eq!(frame.feature(), Some(PROTECTION_FLOOR_FEATURE));
    let encoded = Framed { seq: 1, re: None, frame: frame.clone() }.encode(&limits).expect("encode");
    let decoded = decode_server_frame(&encoded, &limits).expect("decode");
    assert_eq!(decoded.frame, frame);

    let null_frame = br#"{"t":"trust.exceptions","seq":1,"exceptions_list":null}"#;
    assert!(decode_server_frame(null_frame, &limits).is_err());

    let wrong_purpose =
        Envelope::seal(&alice(), Purpose::Withdrawal, &alice().public_key().key_id(), b"{}".to_vec()).expect("seal");
    let bad = TrustExceptions { exceptions_list: wrong_purpose };
    assert!(bad.validate().is_err());
    assert!(Framed { seq: 1, re: None, frame: ServerFrame::TrustExceptions(Box::new(bad)) }.encode(&limits).is_err());

    let mut oversized = env;
    oversized.payload.0.resize(EXCEPTIONS_BYTES + 1, b' ');
    assert!(TrustExceptions { exceptions_list: oversized }.validate().is_err());

    let mut obj = serde_json::json!({ "exceptions_list": null });
    assert!(TrustExceptions::from_value(json::from_serde(&obj).expect("value")).is_err());
    obj["exceptions_list"] =
        serde_json::to_value(tenant_exceptions(id(0x10)).sign(&alice()).expect("sign")).expect("json");
    obj["exceptions_list"]["key_id"] = serde_json::Value::Null;
    assert!(TrustExceptions::from_value(json::from_serde(&obj).expect("value")).is_err());
}

#[test]
fn pr_272_policy_set_statement_round_trip_and_rejects_null_or_oversize() {
    let limits = EffectiveLimits::BUILT_IN;
    let doc = Bytes(b"{}".to_vec());
    let sha256 = Sha256Hex::of(&doc.0);
    let env = pc_exceptions(id(0x10)).sign(&alice()).expect("sign");

    let without = PolicySet { version: 1, sha256, document: doc.clone(), statement: None };
    let wire =
        Framed { seq: 1, re: None, frame: ServerFrame::PolicySet(without.clone()) }.encode(&limits).expect("enc");
    assert!(!String::from_utf8_lossy(&wire).contains("statement"));
    assert_eq!(decode_server_frame(&wire, &limits).expect("dec").frame, ServerFrame::PolicySet(without));

    let with_stmt = PolicySet { version: 2, sha256, document: doc.clone(), statement: Some(env.clone()) };
    let wire =
        Framed { seq: 2, re: None, frame: ServerFrame::PolicySet(with_stmt.clone()) }.encode(&limits).expect("enc");
    assert_eq!(decode_server_frame(&wire, &limits).expect("dec").frame, ServerFrame::PolicySet(with_stmt));

    let null_stmt =
        format!(r#"{{"t":"policy.set","seq":3,"version":1,"sha256":"{sha256}","document":"e30","statement":null}}"#);
    assert!(decode_server_frame(null_stmt.as_bytes(), &limits).is_err());

    let mut oversized = env;
    oversized.payload.0.resize(EXCEPTIONS_BYTES + 1, b' ');
    let bad = PolicySet { version: 3, sha256, document: doc, statement: Some(oversized) };
    assert!(Framed { seq: 4, re: None, frame: ServerFrame::PolicySet(bad) }.encode(&limits).is_err());
}

#[test]
fn pr_273_policy_ack_below_floor_validation_and_null_refusal() {
    let limits = EffectiveLimits::BUILT_IN;
    let sha = Sha256Hex::of(b"policy");

    let ack = PolicyAck::below_floor(
        sha,
        vec!["a_setting".to_owned(), "defender.pua_protection".to_owned()],
        Some(35),
        Some("expired".to_owned()),
        Some("signed_floor".to_owned()),
    );
    let encoded = Framed { seq: 1, re: None, frame: AgentFrame::PolicyAck(ack.clone()) }.encode(&limits).expect("enc");
    assert_eq!(decode_agent_frame(&encoded, &limits).expect("dec").frame, AgentFrame::PolicyAck(ack));

    // Reject explicit null on every optional field (`PR-57`).
    for field in ["reason", "weakened_settings", "weakened_count", "check", "detail"] {
        let raw = format!(r#"{{"t":"policy.ack","seq":1,"sha256":"{sha}","accepted":true,"{field}":null}}"#);
        assert!(decode_agent_frame(raw.as_bytes(), &limits).is_err(), "{field}: null must fail");
    }

    // Non-below_floor must not carry below_floor fields.
    let mut bad = PolicyAck::rejected(sha, PolicyRefusal::Invalid);
    bad.weakened_count = Some(0);
    assert!(Framed { seq: 1, re: None, frame: AgentFrame::PolicyAck(bad) }.encode(&limits).is_err());

    // Unsorted, duplicate, >32, count < len, bad check, bad detail must fail.
    let bad_cases = [
        PolicyAck::below_floor(sha, vec!["b".to_owned(), "a".to_owned()], None, None, None),
        PolicyAck::below_floor(sha, vec!["a".to_owned(), "a".to_owned()], None, None, None),
        PolicyAck::below_floor(sha, (0..33).map(|n| format!("s{n:02}")).collect(), None, None, None),
        PolicyAck::below_floor(sha, vec!["a".to_owned(), "b".to_owned()], Some(1), None, None),
        PolicyAck::below_floor(sha, vec![], None, Some("BadCheck".to_owned()), None),
        PolicyAck::below_floor(sha, vec![], None, None, Some("Bad Detail!".to_owned())),
        PolicyAck::below_floor(sha, vec![], None, None, Some("x".repeat(65))),
    ];
    for case in bad_cases {
        assert!(Framed { seq: 1, re: None, frame: AgentFrame::PolicyAck(case) }.encode(&limits).is_err());
    }

    // `weakened_count = 0` before diff is permitted.
    let pre_diff = PolicyAck::below_floor(sha, Vec::new(), Some(0), Some("no_record".to_owned()), None);
    let encoded =
        Framed { seq: 1, re: None, frame: AgentFrame::PolicyAck(pre_diff.clone()) }.encode(&limits).expect("enc");
    assert_eq!(decode_agent_frame(&encoded, &limits).expect("dec").frame, AgentFrame::PolicyAck(pre_diff));
}

#[test]
fn pr_274_agent_uninstall_statement_round_trip_and_rejects_null_or_oversize() {
    let limits = EffectiveLimits::BUILT_IN;
    let env = remove_statement(id(0x10)).sign(&alice()).expect("sign");

    let without = AgentUninstall { request_id: id(0x40), requested_at_ms: NOW, statement: None };
    let wire =
        Framed { seq: 1, re: None, frame: ServerFrame::AgentUninstall(without.clone()) }.encode(&limits).expect("enc");
    assert!(!String::from_utf8_lossy(&wire).contains("statement"));
    assert_eq!(decode_server_frame(&wire, &limits).expect("dec").frame, ServerFrame::AgentUninstall(without));

    let with_stmt = AgentUninstall { request_id: id(0x40), requested_at_ms: NOW, statement: Some(env.clone()) };
    let wire = Framed { seq: 2, re: None, frame: ServerFrame::AgentUninstall(with_stmt.clone()) }
        .encode(&limits)
        .expect("enc");
    assert_eq!(decode_server_frame(&wire, &limits).expect("dec").frame, ServerFrame::AgentUninstall(with_stmt));

    let null_stmt = format!(
        r#"{{"t":"agent.uninstall","seq":3,"request_id":"{}","requested_at_ms":{NOW},"statement":null}}"#,
        id(0x40)
    );
    assert!(decode_server_frame(null_stmt.as_bytes(), &limits).is_err());

    let mut oversized = env;
    oversized.payload.0.resize(SMALL_STATEMENT_BYTES + 1, b' ');
    let bad = AgentUninstall { request_id: id(0x40), requested_at_ms: NOW, statement: Some(oversized) };
    assert!(Framed { seq: 4, re: None, frame: ServerFrame::AgentUninstall(bad) }.encode(&limits).is_err());
    assert_eq!(
        ServerFrame::AgentUninstall(AgentUninstall { request_id: id(0x40), requested_at_ms: NOW, statement: None })
            .feature(),
        Some(UNINSTALL_FEATURE)
    );
}

#[test]
fn pr_275_raised_settings_on_policy_and_patch_reports() {
    let limits = EffectiveLimits::BUILT_IN;
    let raised = vec!["defender.pua_protection".to_owned(), "windows_update.update_plan".to_owned()];

    // PolicyReport: omitted when empty, preserved when non-empty, rejects null/empty/unsorted.
    let empty_pr = base_policy_report(Vec::new());
    let wire = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(empty_pr.clone())) }
        .encode(&limits)
        .expect("enc");
    assert!(!String::from_utf8_lossy(&wire).contains("raised_settings"));
    assert_eq!(decode_agent_frame(&wire, &limits).expect("dec").frame, AgentFrame::PolicyReport(Box::new(empty_pr)));

    let full_pr = base_policy_report(raised.clone());
    let wire = Framed { seq: 2, re: None, frame: AgentFrame::PolicyReport(Box::new(full_pr.clone())) }
        .encode(&limits)
        .expect("enc");
    assert_eq!(decode_agent_frame(&wire, &limits).expect("dec").frame, AgentFrame::PolicyReport(Box::new(full_pr)));

    let mut pr_val = base_policy_report(Vec::new()).to_value().expect("value");
    if let Value::Object(ref mut m) = pr_val {
        m.insert("raised_settings".to_owned(), Value::Null);
    }
    assert!(PolicyReport::from_value(pr_val).is_err());

    let mut pr_empty = base_policy_report(Vec::new()).to_value().expect("value");
    if let Value::Object(ref mut m) = pr_empty {
        m.insert("raised_settings".to_owned(), Value::Array(Vec::new()));
    }
    assert!(PolicyReport::from_value(pr_empty).is_err());

    assert!(base_policy_report(vec!["b".to_owned(), "a".to_owned()]).validate().is_err());
    assert!(base_policy_report(vec!["BAD".to_owned()]).validate().is_err());

    // PatchReport: omitted when empty, preserved when non-empty, rejects null/empty/unsorted.
    let empty_patch = base_patch_report(Vec::new());
    let wire = Framed { seq: 1, re: None, frame: AgentFrame::PatchReport(Box::new(empty_patch.clone())) }
        .encode(&limits)
        .expect("enc");
    assert!(!String::from_utf8_lossy(&wire).contains("raised_settings"));
    assert_eq!(decode_agent_frame(&wire, &limits).expect("dec").frame, AgentFrame::PatchReport(Box::new(empty_patch)));

    let full_patch = base_patch_report(raised);
    let wire = Framed { seq: 2, re: None, frame: AgentFrame::PatchReport(Box::new(full_patch.clone())) }
        .encode(&limits)
        .expect("enc");
    assert_eq!(decode_agent_frame(&wire, &limits).expect("dec").frame, AgentFrame::PatchReport(Box::new(full_patch)));

    let mut patch_val = base_patch_report(Vec::new()).to_value().expect("value");
    if let Value::Object(ref mut m) = patch_val {
        m.insert("raised_settings".to_owned(), Value::Null);
    }
    assert!(PatchReport::from_value(patch_val).is_err());

    let mut patch_empty = base_patch_report(Vec::new()).to_value().expect("value");
    if let Value::Object(ref mut m) = patch_empty {
        m.insert("raised_settings".to_owned(), Value::Array(Vec::new()));
    }
    assert!(PatchReport::from_value(patch_empty).is_err());
}

#[test]
fn si_56_stored_trust_format_3_and_rollback_formats_1_and_2() {
    let anc = anchor();
    let list = key_list(anc.tenant_id().clone());
    let dev_pub = device_key().public_key();
    let ledger = Ledger::default();
    let pc = Pc {
        anchor: &anc,
        keys: Some(&list),
        ledger: &ledger,
        clocks: Clocks { signed_floor_ms: NOW - 10_000, server_ms: Some(NOW), wall_ms: NOW },
        device_id: &id(0x20),
        device_key: &dev_pub,
        hostname: Some("LAB-PC"),
        on_probation: false,
    };
    let env = tenant_exceptions(anc.tenant_id().clone()).sign(&alice()).expect("sign");
    let (_, newest) = check_tenant_exceptions(&env, &pc, None).expect("check");

    // No floor fields -> format 1 (rollback safe).
    let plain = StoredTrust {
        anchor: Some(anc.clone()),
        key_list: None,
        change_serial: 0,
        floor_ms: NOW,
        ledger: Ledger::default(),
        protection_floor: None,
        exceptions_list: None,
        newest_exceptions: None,
        removal_in_progress: None,
    };
    assert!(!plain.has_floor_fields());
    let plain_bytes = plain.to_bytes().expect("encode");
    let plain_json: serde_json::Value = serde_json::from_slice(&plain_bytes).expect("json");
    assert_eq!(plain_json["format"], 1);
    assert_eq!(StoredTrust::from_bytes(&plain_bytes), Ok(plain.clone()));

    // Format 3 with all four fields, including `One` with `exception`/`over` and `List` with `None` and `Some`.
    let mut settings = BTreeMap::new();
    settings.insert(
        "pua_protection".to_owned(),
        StoredEntry::One {
            base: StoredOne { value: Value::Str("block".to_owned()), operator_set: true, named: true },
            exception: Some((
                StoredOne { value: Value::Str("off".to_owned()), operator_set: true, named: true },
                NOW + DAY,
            )),
            over: Some(StoredOne { value: Value::Str("audit".to_owned()), operator_set: false, named: true }),
        },
    );
    let mut members = BTreeMap::new();
    members.insert(r"C:\A".to_owned(), None);
    members.insert(r"C:\B".to_owned(), Some(NOW + DAY));
    settings.insert("exclusion_paths".to_owned(), StoredEntry::List(members));
    let mut entries = BTreeMap::new();
    entries.insert(DEFENDER_FAMILY.to_owned(), settings);

    let full = StoredTrust {
        protection_floor: Some(StoredFloor { entries }),
        exceptions_list: Some(env),
        newest_exceptions: Some(newest),
        removal_in_progress: Some(id(0x40)),
        ..plain
    };
    assert!(full.has_floor_fields());
    let full_bytes = full.to_bytes().expect("encode format 3");
    let full_json: serde_json::Value = serde_json::from_slice(&full_bytes).expect("json");
    assert_eq!(full_json["format"], 3);
    assert_eq!(StoredTrust::from_bytes(&full_bytes), Ok(full));

    // Explicit null on top-level floor fields or `One` subfields is rejected.
    for field in ["protection_floor", "exceptions_list", "newest_exceptions", "removal_in_progress"] {
        let mut bad = full_json.clone();
        bad[field] = serde_json::Value::Null;
        assert!(StoredTrust::from_bytes(&serde_json::to_vec(&bad).expect("vec")).is_err(), "{field}");
    }
    let mut bad_one = full_json.clone();
    bad_one["protection_floor"]["entries"]["defender"]["pua_protection"]["one"]["over"] = serde_json::Value::Null;
    assert!(StoredTrust::from_bytes(&serde_json::to_vec(&bad_one).expect("vec")).is_err());

    // Wrong format number is rejected.
    let mut wrong_fmt = full_json;
    wrong_fmt["format"] = serde_json::json!(2);
    assert!(StoredTrust::from_bytes(&serde_json::to_vec(&wrong_fmt).expect("vec")).is_err());
}

#[test]
fn mt_284_key_list_protection_statement_and_pf_24_removal() {
    let list = key_list(id(0x10));

    let pc_env = pc_exceptions(id(0x10)).sign(&alice()).expect("sign pc");
    assert_eq!(list.protection_statement(&pc_env), Ok(pc_exceptions(id(0x10))));

    let rem_env = remove_statement(id(0x10)).sign(&alice()).expect("sign removal");
    assert_eq!(list.protection_statement(&rem_env), Ok(remove_statement(id(0x10))));

    let tenant_env = tenant_exceptions(id(0x10)).sign(&alice()).expect("sign tenant");
    assert_eq!(list.protection_statement(&tenant_env), Err(Refusal::Mismatch(Field::Kind)));

    let other_tenant_env = pc_exceptions(id(0x99)).sign(&alice()).expect("sign other tenant");
    assert_eq!(list.protection_statement(&other_tenant_env), Err(Refusal::WrongTenant));

    let unknown_env = pc_exceptions(id(0x10)).sign(&mallory()).expect("sign mallory");
    assert_eq!(list.protection_statement(&unknown_env), Err(Refusal::UnknownSigner));

    let mut oversized_payload = rem_env.payload.0.clone();
    oversized_payload.resize(SMALL_STATEMENT_BYTES + 1, b' ');
    let oversized_rem =
        Envelope::seal(&alice(), Purpose::Protection, &alice().public_key().key_id(), oversized_payload)
            .expect("seal oversized removal");
    assert_eq!(list.protection_statement(&oversized_rem), Err(Refusal::Malformed));

    // PF-24: `kind = "restart"` is no longer a known protection statement kind.
    let restart_payload = format!(
        r#"{{"away_sessions":"wait","expires_ms":{},"format":1,"kind":"restart","signed_ms":{},"statement_id":"{}","target":{{"device_id":"{}","device_key":"{}","hostname":"LAB-PC"}},"tenant_id":"{}"}}"#,
        NOW + DAY,
        NOW - 60_000,
        id(0x41),
        id(0x20),
        ownrmm_proto::encoding::b64_encode(&device_key().public_key().to_bytes()),
        id(0x10)
    );
    let restart_env =
        Envelope::seal(&alice(), Purpose::Protection, &alice().public_key().key_id(), restart_payload.into_bytes())
            .expect("seal restart");
    assert_eq!(list.protection_statement(&restart_env), Err(Refusal::Unsupported));
    let _ = Clock::Server;
}

#[test]
fn mt_288_si_118_to_si_120_protection_signing_request_and_opened_request_discrimination() {
    use ownrmm_proto::encoding::Sha256Hex;
    use ownrmm_proto::intent::{
        OpenedRequest, ProtectionSigningAct, ProtectionSigningRequest, RequestProblem, SIGNING_REQUEST_BYTES,
        STATEMENT_LIFE_MS,
    };

    let tenant = id(0x10);
    let key_list_env = KeyListDraft {
        tenant_id: tenant.clone(),
        serial: 1,
        signed_ms: NOW - DAY,
        expires_ms: NOW + 10 * DAY,
        keys: vec![KeyEntry::for_scripts(&alice().public_key(), "Alice")],
    }
    .sign(&root())
    .expect("sign key list");
    let current_env = tenant_exceptions(tenant.clone()).sign(&alice()).expect("sign current");
    let target = || Target {
        device_id: id(0x20),
        device_key: ownrmm_proto::encoding::FixedBytes(device_key().public_key().to_bytes()),
        hostname: "LAB-PC".to_owned(),
    };
    let exc = |setting: &str, val: &str| Exception {
        family: DEFENDER_FAMILY.to_owned(),
        setting: setting.to_owned(),
        value: Value::Str(val.to_owned()),
        until_ms: None,
    };

    // 1. TenantExceptions signing request round-trip through OpenedRequest::read.
    let req_tenant = ProtectionSigningRequest {
        request_id: id(0x50),
        tenant_id: tenant.clone(),
        server_ms: NOW,
        key_list: key_list_env.clone(),
        protection_act: ProtectionSigningAct::TenantExceptions {
            current_exceptions: Some(current_env.clone()),
            desired_exceptions: vec![exc("realtime_protection", "off")],
        },
    };
    let raw = serde_json::to_vec(&req_tenant).expect("json");
    assert_eq!(
        OpenedRequest::read(&raw, SIGNING_REQUEST_BYTES).expect("read"),
        OpenedRequest::Protection(Box::new(req_tenant.clone()))
    );
    assert_eq!(req_tenant.check(NOW), Ok(()));

    // 2. PcException and RemoveAgent enforce STATEMENT_LIFE_MS strictly (no double-added SIGNER_CLOCK_MS).
    let req_pc = ProtectionSigningRequest {
        request_id: id(0x51),
        tenant_id: tenant.clone(),
        server_ms: NOW,
        key_list: key_list_env.clone(),
        protection_act: ProtectionSigningAct::PcException {
            target: target(),
            site: "HQ".to_owned(),
            statement_id: id(0x52),
            policy_sha256: Sha256Hex([0xab; 32]),
            exceptions: vec![exc("pua_protection", "off")],
            expires_ms: NOW + STATEMENT_LIFE_MS,
        },
    };
    assert_eq!(req_pc.check(NOW), Ok(()));
    let mut req_pc_too_long = req_pc.clone();
    if let ProtectionSigningAct::PcException { expires_ms, .. } = &mut req_pc_too_long.protection_act {
        *expires_ms = NOW + STATEMENT_LIFE_MS + 1;
    }
    assert_eq!(req_pc_too_long.check(NOW), Err(RequestProblem::TooLong));

    let req_remove = ProtectionSigningRequest {
        request_id: id(0x53),
        tenant_id: tenant.clone(),
        server_ms: NOW,
        key_list: key_list_env,
        protection_act: ProtectionSigningAct::RemoveAgent {
            target: target(),
            site: "HQ".to_owned(),
            uninstall_request_id: id(0x54),
            expires_ms: NOW + DAY,
        },
    };
    assert_eq!(req_remove.check(NOW), Ok(()));

    // 3. OpenedRequest::read rejects conflicting discriminators (`rule_id` + `protection_act`).
    let mut conflict: serde_json::Value = serde_json::from_slice(&raw).expect("val");
    conflict["rule_id"] = serde_json::json!(id(0x99).as_str());
    let conflict_bytes = serde_json::to_vec(&conflict).expect("bytes");
    assert!(OpenedRequest::read(&conflict_bytes, SIGNING_REQUEST_BYTES).is_err());

    // 4. TenantExceptions::decode_unverified_envelope reads UnknownSigner payloads without trusting them,
    //    while rejecting wrong purpose/kind/malformed payloads.
    let unknown_env = tenant_exceptions(tenant.clone()).sign(&mallory()).expect("sign mallory");
    let decoded = TenantExceptions::decode_unverified_envelope(&unknown_env).expect("decode unverified");
    assert_eq!(decoded.tenant_id, tenant);
    let pc_env = pc_exceptions(tenant).sign(&mallory()).expect("sign pc");
    assert_eq!(TenantExceptions::decode_unverified_envelope(&pc_env), Err(Refusal::Mismatch(Field::Kind)));
}

#[test]
fn si_119_si_120_pr_20_protection_signing_request_rejects_invalid_device_key() {
    use ownrmm_proto::encoding::Sha256Hex;
    use ownrmm_proto::intent::{ProtectionSigningAct, ProtectionSigningRequest, RequestProblem};
    use ownrmm_proto::policy::DEFENDER_FAMILY;

    let tenant = id(0x10);
    let key_list_env = KeyListDraft {
        tenant_id: tenant.clone(),
        serial: 1,
        signed_ms: NOW - DAY,
        expires_ms: NOW + 10 * DAY,
        keys: vec![KeyEntry::for_scripts(&alice().public_key(), "Alice")],
    }
    .sign(&root())
    .expect("sign key list");

    let mut identity = [0u8; 32];
    identity[0] = 1;
    let invalid_keys =
        [("all-zero small-order point", [0u8; 32]), ("identity point", identity), ("non-canonical y >= p", [0xff; 32])];

    for (label, bad_key) in invalid_keys {
        let bad_target = Target {
            device_id: id(0x20),
            device_key: ownrmm_proto::encoding::FixedBytes(bad_key),
            hostname: "LAB-PC".to_owned(),
        };
        let req_pc = ProtectionSigningRequest {
            request_id: id(0x61),
            tenant_id: tenant.clone(),
            server_ms: NOW,
            key_list: key_list_env.clone(),
            protection_act: ProtectionSigningAct::PcException {
                target: bad_target.clone(),
                site: "HQ".to_owned(),
                statement_id: id(0x62),
                policy_sha256: Sha256Hex([0xab; 32]),
                exceptions: vec![Exception {
                    family: DEFENDER_FAMILY.to_owned(),
                    setting: "pua_protection".to_owned(),
                    value: Value::Str("off".to_owned()),
                    until_ms: None,
                }],
                expires_ms: NOW + DAY,
            },
        };
        assert_eq!(req_pc.check(NOW), Err(RequestProblem::Form), "PcException must reject {label}");

        let req_remove = ProtectionSigningRequest {
            request_id: id(0x63),
            tenant_id: tenant.clone(),
            server_ms: NOW,
            key_list: key_list_env.clone(),
            protection_act: ProtectionSigningAct::RemoveAgent {
                target: bad_target,
                site: "HQ".to_owned(),
                uninstall_request_id: id(0x64),
                expires_ms: NOW + DAY,
            },
        };
        assert_eq!(req_remove.check(NOW), Err(RequestProblem::Form), "RemoveAgent must reject {label}");
    }
}
