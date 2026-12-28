//! Wire contract tests for `uninstall.v1` (`PR-182` to `PR-186`), `AlertKind` (`AL-42`),
//! and `UninstallHistoryCursor` (`MT-141.2`).

use ownrmm_proto::alert::{AlertKind, MonitorKind, is_valid_alert_kind};
use ownrmm_proto::channel::{
    AgentFrame, FrameError, Framed, ServerFrame, close, decode_agent_frame, decode_server_frame,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::uninstall::{
    AgentUninstall, AgentUninstallAck, AgentUninstallReport, DeviceUninstallRequestStatus,
    MAX_UNINSTALL_ACTOR_NAME_BYTES, MAX_UNINSTALL_ACTOR_SID_BYTES, UNINSTALL_FEATURE, UninstallAckStatus,
    UninstallActorKind, UninstallActorReport, UninstallHistoryCursor, UninstallMechanism, UninstallRecordActorKind,
    UninstallRejectReason, UninstallSource, is_valid_actor_name, is_valid_actor_sid, sanitize_actor_name,
    sanitize_actor_sid, uninstall_negotiated,
};

fn sample_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

#[test]
fn pr_182_feature_negotiation_and_close_code_1000() {
    assert_eq!(UNINSTALL_FEATURE, "uninstall.v1");
    assert_eq!(close::NORMAL, 1000);
    assert!(uninstall_negotiated(
        &["uninstall.v1".to_owned()],
        &["job.start-grant".to_owned(), "uninstall.v1".to_owned()]
    ));
    assert!(!uninstall_negotiated(&["uninstall.v1".to_owned()], &["job.start-grant".to_owned()]));
    assert!(!uninstall_negotiated(&[], &["uninstall.v1".to_owned()]));
}

#[test]
fn pr_183_pr_184_pr_185_roundtrip_all_uninstall_frames_and_feature_tags() {
    let limits = EffectiveLimits::BUILT_IN;

    // 1. Server -> Agent: agent.uninstall (non-reply)
    let cmd = AgentUninstall { request_id: sample_id(1), requested_at_ms: 1_800_000_000_000, statement: None };
    let cmd_frame = Framed { seq: 3, re: None, frame: ServerFrame::AgentUninstall(cmd.clone()) };
    assert_eq!(cmd_frame.frame.type_name(), "agent.uninstall");
    assert_eq!(cmd_frame.frame.feature(), Some(UNINSTALL_FEATURE));
    let cmd_bytes = cmd_frame.encode(&limits).expect("encode agent.uninstall");
    let decoded_cmd = decode_server_frame(&cmd_bytes, &limits).expect("decode agent.uninstall");
    assert_eq!(decoded_cmd, cmd_frame);

    // 2. Agent -> Server: local removal with Windows account + SID
    let local_report = AgentUninstallReport {
        report_id: sample_id(2),
        source: UninstallSource::Local,
        request_id: None,
        mechanism: UninstallMechanism::Script,
        actor: UninstallActorReport {
            kind: UninstallActorKind::WindowsAccount,
            name: Some(r"CORP\jdoe".to_owned()),
            sid: Some("S-1-5-21-3623811015-3361044348-30300820-1013".to_owned()),
        },
        collected_at_ms: 1_800_000_005_000,
        time_source: InventoryTimeSource::ServerEstimate,
    };
    let report_frame = Framed { seq: 4, re: None, frame: AgentFrame::AgentUninstallReport(Box::new(local_report)) };
    assert_eq!(report_frame.frame.type_name(), "agent.uninstall_report");
    assert_eq!(report_frame.frame.feature(), Some(UNINSTALL_FEATURE));
    let report_bytes = report_frame.encode(&limits).expect("encode local report");
    assert_eq!(decode_agent_frame(&report_bytes, &limits).expect("decode local report"), report_frame);

    // 3. Agent -> Server: local removal with unknown actor fallback and MAX_INT timestamp
    let unknown_report = AgentUninstallReport {
        report_id: sample_id(3),
        source: UninstallSource::Local,
        request_id: None,
        mechanism: UninstallMechanism::Unknown,
        actor: UninstallActorReport::unknown(),
        collected_at_ms: MAX_INT as u64,
        time_source: InventoryTimeSource::DeviceWallClock,
    };
    let unknown_frame = Framed { seq: 5, re: None, frame: AgentFrame::AgentUninstallReport(Box::new(unknown_report)) };
    let unknown_bytes = unknown_frame.encode(&limits).expect("encode unknown report");
    assert_eq!(decode_agent_frame(&unknown_bytes, &limits).expect("decode unknown report"), unknown_frame);

    // 4. Agent -> Server: remote operator removal with request_id and system actor
    let remote_report = AgentUninstallReport {
        report_id: sample_id(4),
        source: UninstallSource::RemoteOperator,
        request_id: Some(sample_id(1)),
        mechanism: UninstallMechanism::ServiceCommand,
        actor: UninstallActorReport {
            kind: UninstallActorKind::System,
            name: Some(r"NT AUTHORITY\SYSTEM".to_owned()),
            sid: Some("S-1-5-18".to_owned()),
        },
        collected_at_ms: 1_800_000_010_000,
        time_source: InventoryTimeSource::ServerEstimate,
    };
    let remote_frame = Framed { seq: 6, re: None, frame: AgentFrame::AgentUninstallReport(Box::new(remote_report)) };
    let remote_bytes = remote_frame.encode(&limits).expect("encode remote report");
    assert_eq!(decode_agent_frame(&remote_bytes, &limits).expect("decode remote report"), remote_frame);

    // 5. Server -> Agent: agent.uninstall_ack (all four statuses, reply frame requiring `re`)
    for (status, confirmed_at_ms, reason) in [
        (UninstallAckStatus::Accepted, Some(1_800_000_011_000), None),
        (UninstallAckStatus::Duplicate, Some(1_800_000_011_000), None),
        (UninstallAckStatus::AlreadyRemoved, Some(1_800_000_011_000), None),
        (UninstallAckStatus::Rejected, None, Some(UninstallRejectReason::ArchivedTenant)),
        (UninstallAckStatus::Rejected, None, Some(UninstallRejectReason::UnknownRequest)),
    ] {
        let ack = AgentUninstallAck { report_id: sample_id(4), status, confirmed_at_ms, reason };
        let ack_frame = Framed { seq: 7, re: Some(6), frame: ServerFrame::AgentUninstallAck(ack) };
        assert_eq!(ack_frame.frame.type_name(), "agent.uninstall_ack");
        assert_eq!(ack_frame.frame.feature(), Some(UNINSTALL_FEATURE));
        let ack_bytes = ack_frame.encode(&limits).expect("encode ack");
        assert_eq!(decode_server_frame(&ack_bytes, &limits).expect("decode ack"), ack_frame);
    }
}

#[test]
fn pr_183_pr_184_pr_185_ignore_unknown_members_and_refuse_explicit_null_and_bad_cross_fields() {
    let limits = EffectiveLimits::BUILT_IN;

    // Unknown members ignored (`PR-12`, `PR-121`)
    let extra_cmd = br#"{"t":"agent.uninstall","seq":1,"request_id":"01010101-0101-0101-0101-010101010101","requested_at_ms":1000,"future_flag":true}"#;
    assert!(matches!(
        decode_server_frame(extra_cmd, &limits),
        Ok(Framed { frame: ServerFrame::AgentUninstall(_), .. })
    ));

    let extra_report = br#"{"t":"agent.uninstall_report","seq":2,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"unknown","future_nested":42},"collected_at_ms":1000,"time_source":"server_estimate","future_top":"ok"}"#;
    assert!(matches!(
        decode_agent_frame(extra_report, &limits),
        Ok(Framed { frame: AgentFrame::AgentUninstallReport(_), .. })
    ));

    let extra_ack = br#"{"t":"agent.uninstall_ack","seq":3,"re":2,"report_id":"02020202-0202-0202-0202-020202020202","status":"accepted","confirmed_at_ms":1005,"future":1}"#;
    assert!(matches!(
        decode_server_frame(extra_ack, &limits),
        Ok(Framed { frame: ServerFrame::AgentUninstallAck(_), .. })
    ));

    // Invalid agent.uninstall_report fixtures
    let bad_reports: &[&[u8]] = &[
        // local with request_id present
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","request_id":"01010101-0101-0101-0101-010101010101","mechanism":"cli","actor":{"kind":"unknown"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // local with explicit null request_id
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","request_id":null,"mechanism":"cli","actor":{"kind":"unknown"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // remote_operator without request_id
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"remote_operator","mechanism":"service_command","actor":{"kind":"system"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // endpoint attempting to claim actor kind = "operator"
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"operator","name":"Admin"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // unknown actor with name or sid or explicit null
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"unknown","name":"someone"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"unknown","name":null},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"unknown","sid":"S-1-5-18"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // windows_account without name
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"windows_account"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // unix_user with sid
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"unix_user","name":"root","sid":"S-1-5-18"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // untrimmed actor name or control char
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"windows_account","name":" admin "},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"windows_account","name":"ad\nmin"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
        // bad sid character
        br#"{"t":"agent.uninstall_report","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","source":"local","mechanism":"cli","actor":{"kind":"windows_account","name":"CORP\\bob","sid":"S-1-5-21;drop"},"collected_at_ms":1000,"time_source":"server_estimate"}"#,
    ];
    for (idx, raw) in bad_reports.iter().enumerate() {
        assert_eq!(decode_agent_frame(raw, &limits), Err(FrameError::Invalid { seq: 1 }), "bad report fixture {idx}");
    }

    // Invalid agent.uninstall_ack fixtures
    let bad_acks: &[&[u8]] = &[
        // missing `re` on reply frame
        br#"{"t":"agent.uninstall_ack","seq":1,"report_id":"02020202-0202-0202-0202-020202020202","status":"accepted","confirmed_at_ms":1000}"#,
        // accepted without confirmed_at_ms
        br#"{"t":"agent.uninstall_ack","seq":1,"re":1,"report_id":"02020202-0202-0202-0202-020202020202","status":"accepted"}"#,
        // accepted with reason
        br#"{"t":"agent.uninstall_ack","seq":1,"re":1,"report_id":"02020202-0202-0202-0202-020202020202","status":"accepted","confirmed_at_ms":1000,"reason":"archived_tenant"}"#,
        // accepted with explicit null reason
        br#"{"t":"agent.uninstall_ack","seq":1,"re":1,"report_id":"02020202-0202-0202-0202-020202020202","status":"accepted","confirmed_at_ms":1000,"reason":null}"#,
        // rejected without reason
        br#"{"t":"agent.uninstall_ack","seq":1,"re":1,"report_id":"02020202-0202-0202-0202-020202020202","status":"rejected"}"#,
        // rejected with confirmed_at_ms
        br#"{"t":"agent.uninstall_ack","seq":1,"re":1,"report_id":"02020202-0202-0202-0202-020202020202","status":"rejected","confirmed_at_ms":1000,"reason":"unknown_request"}"#,
    ];
    for (idx, raw) in bad_acks.iter().enumerate() {
        assert_eq!(decode_server_frame(raw, &limits), Err(FrameError::Invalid { seq: 1 }), "bad ack fixture {idx}");
    }
}

#[test]
fn pr_184_actor_validation_and_sanitization_bounds() {
    let max_name = "a".repeat(MAX_UNINSTALL_ACTOR_NAME_BYTES);
    let over_name = "a".repeat(MAX_UNINSTALL_ACTOR_NAME_BYTES + 1);
    assert!(is_valid_actor_name(&max_name));
    assert!(!is_valid_actor_name(&over_name));
    assert!(!is_valid_actor_name(""));
    assert_eq!(sanitize_actor_name("  CORP\\alice\r\n\0 "), Some("CORP\\alice".to_owned()));
    assert_eq!(sanitize_actor_name("\t\r\n\0"), None);
    let multi = "é".repeat(200);
    let truncated = sanitize_actor_name(&multi).expect("truncated utf-8");
    assert!(truncated.len() <= MAX_UNINSTALL_ACTOR_NAME_BYTES);
    assert!(is_valid_actor_name(&truncated));

    let max_sid = "S".repeat(MAX_UNINSTALL_ACTOR_SID_BYTES);
    let over_sid = "S".repeat(MAX_UNINSTALL_ACTOR_SID_BYTES + 1);
    assert!(is_valid_actor_sid(&max_sid));
    assert!(!is_valid_actor_sid(&over_sid));
    assert_eq!(sanitize_actor_sid(" S-1-5-18 "), Some("S-1-5-18".to_owned()));
    assert_eq!(sanitize_actor_sid("S-1-5-18/evil"), None);
}

#[test]
fn al_42_al_45_alert_kind_catalog_roundtrips_and_covers_the_direct_alerts() {
    let all = [
        AlertKind::DiskSpace,
        AlertKind::ServiceState,
        AlertKind::EventLogMatch,
        AlertKind::UnexpectedLocalAdmin,
        AlertKind::DefenderSignatureAge,
        AlertKind::DefenderUnauthorizedExclusion,
        AlertKind::DefenderManagedElsewhere,
        AlertKind::DefenderOff,
        AlertKind::DefenderTamperProtection,
        AlertKind::DefenderServerUndeclared,
        AlertKind::PendingReboot,
        AlertKind::SecureBoot2023Missing,
        AlertKind::DeviceOffline,
        AlertKind::DuplicateIdentity,
        AlertKind::PolicyCompileLimit,
        AlertKind::DeviceJournalFull,
        AlertKind::JobSecretUnreadable,
        AlertKind::AgentRemoved,
        AlertKind::UnapprovedRemoteAccess,
        AlertKind::RuleStopped,
    ];
    for kind in all {
        assert!(is_valid_alert_kind(kind.as_str()), "valid kind: {}", kind.as_str());
        let encoded = serde_json::to_string(&kind).expect("serialize AlertKind");
        assert_eq!(encoded, format!("\"{}\"", kind.as_str()));
        let decoded: AlertKind = serde_json::from_str(&encoded).expect("deserialize AlertKind");
        assert_eq!(decoded, kind);
        assert_eq!(AlertKind::parse(kind.as_str()), Some(kind));
    }
    assert_eq!(AlertKind::AgentRemoved.as_str(), "agent_removed");
    assert_eq!(AlertKind::RuleStopped.as_str(), "rule_stopped");
    assert_eq!(AlertKind::DefenderServerUndeclared.as_str(), "defender_server_undeclared");
    assert_eq!(AlertKind::from(MonitorKind::DeviceOffline), AlertKind::DeviceOffline);
    assert_eq!(AlertKind::from(MonitorKind::DefenderServerUndeclared), AlertKind::DefenderServerUndeclared);
    assert_eq!(
        serde_json::to_string(&AlertKind::SecureBoot2023Missing).expect("serialize"),
        "\"secure_boot_2023_missing\""
    );
}

#[test]
fn mt_141_uninstall_history_cursor_and_enum_strings() {
    let cursor = UninstallHistoryCursor { confirmed_ms: 1_800_000_000_000, id: sample_id(9) };
    let encoded = cursor.encode();
    assert_eq!(UninstallHistoryCursor::parse(&encoded), Ok(cursor));
    assert_eq!(
        UninstallHistoryCursor::parse("0:09090909-0909-0909-0909-090909090909").expect("zero ok").confirmed_ms,
        0
    );
    for bad in [
        "",
        "01:09090909-0909-0909-0909-090909090909",
        "-1:09090909-0909-0909-0909-090909090909",
        "9007199254740992:09090909-0909-0909-0909-090909090909",
        "1000:not-a-uuid",
        "1000",
    ] {
        assert!(UninstallHistoryCursor::parse(bad).is_err(), "must reject cursor {bad:?}");
    }

    for status in [
        DeviceUninstallRequestStatus::Pending,
        DeviceUninstallRequestStatus::Confirmed,
        DeviceUninstallRequestStatus::SupersededLocal,
        DeviceUninstallRequestStatus::DeviceRevoked,
        DeviceUninstallRequestStatus::TenantArchived,
    ] {
        assert_eq!(DeviceUninstallRequestStatus::parse(status.as_str()), Some(status));
    }
    for kind in [
        UninstallRecordActorKind::Operator,
        UninstallRecordActorKind::WindowsAccount,
        UninstallRecordActorKind::UnixUser,
        UninstallRecordActorKind::System,
        UninstallRecordActorKind::Unknown,
    ] {
        assert_eq!(UninstallRecordActorKind::parse(kind.as_str()), Some(kind));
    }
}
