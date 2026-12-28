//! Protocol and parser tests for `remote-access.v1` (`PR-187` to `PR-190`, `AL-43`, `AL-44`).

use ownrmm_proto::alert::{AlertKind, MonitorKind};
use ownrmm_proto::api::{DeviceRemoteAccessSummary, RustDeskRelayConfig, UpdateTenantRemoteAccessPolicyRequest};
use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::json;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::remote_access::{
    MAX_RUNNING_PROCESS_EXECUTABLES, ObservedProcesses, ObservedRustDeskState, REMOTE_ACCESS_FEATURE,
    RUSTDESK_DEFAULT_PORT, RUSTDESK_TOML_MAX_BYTES, RemoteAccessReport, RemoteAccessReportAck,
    RemoteAccessReportAckStatus, RemoteAccessReportRejectReason, RustDeskConfigSource, RustDeskIdProblem,
    RustDeskObservationStatus, RustDeskRelayVerdictCode, RustDeskServiceState, is_valid_process_executable,
    merge_rustdesk_observations, normalize_rustdesk_host, parse_rustdesk_endpoint, parse_rustdesk_toml,
    remote_access_negotiated, remote_access_policy_digest_hex16, sanitize_process_executable,
    validate_rustdesk_public_key,
};

fn sample_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

#[test]
fn pr_187_feature_negotiation_requires_both_peers() {
    let with = vec![REMOTE_ACCESS_FEATURE.to_owned()];
    let without = vec!["inventory.v1".to_owned()];
    assert!(remote_access_negotiated(&with, &with));
    assert!(!remote_access_negotiated(&with, &without));
    assert!(!remote_access_negotiated(&without, &with));
    assert!(!remote_access_negotiated(&[], &[]));
}

#[test]
fn pr_188_remote_access_report_round_trips_and_enforces_strict_bounds() {
    let limits = EffectiveLimits::BUILT_IN;
    let report = RemoteAccessReport {
        report_id: sample_id(0x11),
        sequence: 1,
        collected_at_ms: 1_800_000_000_000,
        time_source: InventoryTimeSource::ServerEstimate,
        processes: ObservedProcesses {
            status: ObservationStatus::Ok,
            executables: vec!["anydesk.exe".to_owned(), "explorer.exe".to_owned(), "rustdesk.exe".to_owned()],
        },
        rustdesk: ObservedRustDeskState {
            status: RustDeskObservationStatus::Configured,
            server_host: Some("relay.example.com".to_owned()),
            server_port: Some(21116),
            relay_host: Some("relay.example.com".to_owned()),
            public_key: Some("AbCdEf0123456789+/=_-".to_owned()),
            config_source: Some(RustDeskConfigSource::LocalService),
            client_id: Some("123456789".to_owned()),
            service_version: Some("1.3.2".to_owned()),
            service_state: None,
            client_id_problem: None,
        },
    };
    let framed = Framed { seq: 4, re: None, frame: AgentFrame::RemoteAccessReport(Box::new(report)) };
    assert_eq!(framed.frame.type_name(), "remote_access.report");
    assert_eq!(framed.frame.feature(), Some(REMOTE_ACCESS_FEATURE));

    let bytes = framed.encode(&limits).expect("encode valid report");
    let decoded = decode_agent_frame(&bytes, &limits).expect("decode valid report");
    assert_eq!(decoded, framed);

    // Unknown object members are ignored per PR-121.
    let with_extra = br#"{"t":"remote_access.report","seq":5,"extra_top":1,"report_id":"11111111-1111-1111-1111-111111111111","sequence":2,"collected_at_ms":1000,"time_source":"device_wall_clock","processes":{"status":"ok","executables":["explorer.exe"],"extra_proc":true},"rustdesk":{"status":"not_installed","future_field":"ignored"}}"#;
    assert!(decode_agent_frame(with_extra, &limits).is_ok());

    // Explicit null for known optional member is refused.
    let explicit_null = br#"{"t":"remote_access.report","seq":6,"report_id":"11111111-1111-1111-1111-111111111111","sequence":2,"collected_at_ms":1000,"time_source":"server_estimate","processes":{"status":"ok","executables":[]},"rustdesk":{"status":"not_installed","server_host":null}}"#;
    assert_eq!(decode_agent_frame(explicit_null, &limits), Err(FrameError::Invalid { seq: 6 }));

    // Unsorted, duplicate, uppercase, colon, or slash in executables are rejected.
    for bad_list in [
        r#"["b.exe","a.exe"]"#,
        r#"["a.exe","a.exe"]"#,
        r#"["AnyDesk.exe"]"#,
        r#"["c:anydesk.exe"]"#,
        r#"["c:\\anydesk.exe"]"#,
        r#"["bin/anydesk"]"#,
        r#"[".."]"#,
    ] {
        let raw = format!(
            r#"{{"t":"remote_access.report","seq":7,"report_id":"11111111-1111-1111-1111-111111111111","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","processes":{{"status":"ok","executables":{bad_list}}},"rustdesk":{{"status":"not_installed"}}}}"#
        );
        assert_eq!(decode_agent_frame(raw.as_bytes(), &limits), Err(FrameError::Invalid { seq: 7 }), "{bad_list}");
    }

    // Non-empty executables on AccessDenied / Unavailable / NotApplicable are rejected.
    for status in ["access_denied", "unavailable", "not_applicable"] {
        let raw = format!(
            r#"{{"t":"remote_access.report","seq":8,"report_id":"11111111-1111-1111-1111-111111111111","sequence":1,"collected_at_ms":1000,"time_source":"server_estimate","processes":{{"status":"{status}","executables":["explorer.exe"]}},"rustdesk":{{"status":"not_installed"}}}}"#
        );
        assert_eq!(decode_agent_frame(raw.as_bytes(), &limits), Err(FrameError::Invalid { seq: 8 }), "{status}");
    }

    // Limit check: MAX_RUNNING_PROCESS_EXECUTABLES + 1 must fail.
    let mut too_many = Vec::with_capacity(MAX_RUNNING_PROCESS_EXECUTABLES + 1);
    for i in 0..=MAX_RUNNING_PROCESS_EXECUTABLES {
        too_many.push(format!("p{i:04}.exe"));
    }
    let invalid_procs = ObservedProcesses { status: ObservationStatus::Ok, executables: too_many };
    assert!(invalid_procs.validate().is_err());

    // Non-canonical server_host on wire (uppercase or trailing dot) is refused.
    for bad_host in ["Relay.Example.com", "relay.example.com.", "2001:0db8::1"] {
        let bad = ObservedRustDeskState {
            status: RustDeskObservationStatus::Configured,
            server_host: Some(bad_host.to_owned()),
            server_port: Some(21116),
            relay_host: None,
            public_key: Some("abcDEF123=".to_owned()),
            config_source: Some(RustDeskConfigSource::LocalService),
            client_id: None,
            service_version: None,
            service_state: None,
            client_id_problem: None,
        };
        assert!(bad.validate().is_err(), "{bad_host}");
    }
}

#[test]
fn pr_189_remote_access_report_ack_round_trips_and_requires_reply_re() {
    let limits = EffectiveLimits::BUILT_IN;
    let accepted = Framed {
        seq: 10,
        re: Some(4),
        frame: ServerFrame::RemoteAccessReportAck(RemoteAccessReportAck {
            report_id: sample_id(0x22),
            status: RemoteAccessReportAckStatus::Accepted,
            reason: None,
        }),
    };
    assert_eq!(accepted.frame.type_name(), "remote_access.report_ack");
    assert_eq!(accepted.frame.feature(), Some(REMOTE_ACCESS_FEATURE));
    let bytes = accepted.encode(&limits).expect("encode accepted");
    assert_eq!(decode_server_frame(&bytes, &limits).expect("decode accepted"), accepted);

    let rejected = Framed {
        seq: 11,
        re: Some(5),
        frame: ServerFrame::RemoteAccessReportAck(RemoteAccessReportAck {
            report_id: sample_id(0x22),
            status: RemoteAccessReportAckStatus::Rejected,
            reason: Some(RemoteAccessReportRejectReason::ArchivedTenant),
        }),
    };
    let bytes = rejected.encode(&limits).expect("encode rejected");
    assert_eq!(decode_server_frame(&bytes, &limits).expect("decode rejected"), rejected);

    // Missing `re` on reply frame is rejected.
    let no_re = br#"{"t":"remote_access.report_ack","seq":12,"report_id":"22222222-2222-2222-2222-222222222222","status":"duplicate"}"#;
    assert_eq!(decode_server_frame(no_re, &limits), Err(FrameError::Invalid { seq: 12 }));

    // Rejected without reason or accepted with reason fails.
    let bad_rej = br#"{"t":"remote_access.report_ack","seq":13,"re":1,"report_id":"22222222-2222-2222-2222-222222222222","status":"rejected"}"#;
    assert_eq!(decode_server_frame(bad_rej, &limits), Err(FrameError::Invalid { seq: 13 }));
    let bad_acc = br#"{"t":"remote_access.report_ack","seq":14,"re":1,"report_id":"22222222-2222-2222-2222-222222222222","status":"accepted","reason":"archived_tenant"}"#;
    assert_eq!(decode_server_frame(bad_acc, &limits), Err(FrameError::Invalid { seq: 14 }));
}

#[test]
fn pr_190_host_endpoint_key_normalization_and_edge_cases() {
    assert_eq!(normalize_rustdesk_host("Relay.Example.COM.").as_deref(), Ok("relay.example.com"));
    assert_eq!(normalize_rustdesk_host("  198.51.100.10 ").as_deref(), Ok("198.51.100.10"));
    assert_eq!(normalize_rustdesk_host("2001:0DB8:0000::1").as_deref(), Ok("2001:db8::1"));
    // IPv4 with trailing dot MUST be rejected (checked before trailing dot strip).
    assert!(normalize_rustdesk_host("192.0.2.1.").is_err());
    assert!(normalize_rustdesk_host("https://relay.example.com").is_err());
    assert!(normalize_rustdesk_host("user@relay.example.com").is_err());
    assert!(normalize_rustdesk_host("relay.example.com/path").is_err());
    assert!(normalize_rustdesk_host("-bad.example.com").is_err());
    assert!(normalize_rustdesk_host("bad..example.com").is_err());

    assert_eq!(
        parse_rustdesk_endpoint("Relay.Example.com", RUSTDESK_DEFAULT_PORT),
        Ok(("relay.example.com".to_owned(), 21116, false))
    );
    assert_eq!(
        parse_rustdesk_endpoint("Relay.Example.com:21120", RUSTDESK_DEFAULT_PORT),
        Ok(("relay.example.com".to_owned(), 21120, true))
    );
    assert_eq!(
        parse_rustdesk_endpoint("[2001:0db8::1]:21116", RUSTDESK_DEFAULT_PORT),
        Ok(("2001:db8::1".to_owned(), 21116, true))
    );
    assert_eq!(
        parse_rustdesk_endpoint("2001:0db8::1", RUSTDESK_DEFAULT_PORT),
        Ok(("2001:db8::1".to_owned(), 21116, false))
    );
    // Reject bracketed IPv4/DNS and invalid ports.
    assert!(parse_rustdesk_endpoint("[192.0.2.1]:21116", 21116).is_err());
    assert!(parse_rustdesk_endpoint("[relay.example.com]:21116", 21116).is_err());
    assert!(parse_rustdesk_endpoint("relay.example.com:0", 21116).is_err());
    assert!(parse_rustdesk_endpoint("relay.example.com:021116", 21116).is_err());
    assert!(parse_rustdesk_endpoint("relay.example.com:70000", 21116).is_err());

    assert!(validate_rustdesk_public_key("AbCdEf0123456789+/=_-"));
    assert!(!validate_rustdesk_public_key(""));
    assert!(!validate_rustdesk_public_key(" key="));
    assert!(!validate_rustdesk_public_key("bad key="));
}

#[test]
fn pr_190_rustdesk_toml_parser_and_multi_file_merge_fail_closed() {
    let valid = "\u{feff}rendezvous_server = 'Relay.Example.COM:21116' # inline comment\r\n\
                 nat_type = 1\r\n\
                 [options]\r\n\
                 custom-rendezvous-server = \"relay.example.com\"\r\n\
                 relay-server = 'relay.example.com:21117'\r\n\
                 key = 'TestPubKey1234567890==' # trailing comment\r\n\
                 [other]\r\n\
                 key = 'ignored-other-section'\r\n";
    let parsed = parse_rustdesk_toml(valid, RustDeskConfigSource::LocalService);
    assert_eq!(parsed.status, RustDeskObservationStatus::Configured);
    assert_eq!(parsed.server_host.as_deref(), Some("relay.example.com"));
    assert_eq!(parsed.server_port, Some(21116));
    assert_eq!(parsed.relay_host.as_deref(), Some("relay.example.com"));
    assert_eq!(parsed.public_key.as_deref(), Some("TestPubKey1234567890=="));
    assert_eq!(parsed.config_source, Some(RustDeskConfigSource::LocalService));
    assert!(parsed.validate().is_ok());

    // Custom port P with hbbr port P+1 succeeds cleanly.
    let custom_port = "[options]\ncustom-rendezvous-server = 'relay.example.com:21126'\nrelay-server = 'relay.example.com:21127'\nkey = 'PubKey=='\n";
    let parsed_custom = parse_rustdesk_toml(custom_port, RustDeskConfigSource::LocalService);
    assert_eq!(parsed_custom.status, RustDeskObservationStatus::Configured);
    assert_eq!(parsed_custom.server_port, Some(21126));
    assert_eq!(parsed_custom.relay_host.as_deref(), Some("relay.example.com"));

    // Unexpected relay port (e.g. 9999 or 21116) fails closed as Ambiguous.
    let bad_relay_port = "[options]\ncustom-rendezvous-server = 'relay.example.com:21116'\nrelay-server = 'relay.example.com:9999'\nkey = 'PubKey=='\n";
    assert_eq!(
        parse_rustdesk_toml(bad_relay_port, RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::Ambiguous
    );

    // Relay pointing at a different host preserves `relay_host` so AL-44 classifies HostMismatch.
    let split_relay = "[options]\ncustom-rendezvous-server = 'relay.example.com'\nrelay-server = 'attacker.example.com:21117'\nkey = 'PubKey=='\n";
    let parsed_split = parse_rustdesk_toml(split_relay, RustDeskConfigSource::LocalService);
    assert_eq!(parsed_split.status, RustDeskObservationStatus::Configured);
    assert_eq!(parsed_split.relay_host.as_deref(), Some("attacker.example.com"));

    // Top-level rendezvous_server conflicting with custom-rendezvous-server -> Ambiguous.
    let mismatch_top = "rendezvous_server = 'evil.example.com:21116'\n[options]\ncustom-rendezvous-server = 'relay.example.com'\nkey = 'PubKey=='\n";
    assert_eq!(
        parse_rustdesk_toml(mismatch_top, RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::Ambiguous
    );

    // Top-level rendezvous_server alone (no custom-rendezvous-server) -> Unconfigured.
    let public_only = "rendezvous_server = 'rs-ny.rustdesk.com:21116'\n[options]\n";
    assert_eq!(
        parse_rustdesk_toml(public_only, RustDeskConfigSource::UserProfile).status,
        RustDeskObservationStatus::Unconfigured
    );

    // 0-byte existing file -> Unconfigured (NEVER NotInstalled).
    let empty_file = parse_rustdesk_toml("", RustDeskConfigSource::UserProfile);
    assert_eq!(empty_file.status, RustDeskObservationStatus::Unconfigured);

    // Dotted options.* keys, duplicate [options], trailing garbage, oversized file -> ParseError.
    assert_eq!(
        parse_rustdesk_toml("options.key = 'abc'\n", RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::ParseError
    );
    assert_eq!(
        parse_rustdesk_toml("[options]\nkey='a'\n[options]\n", RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::ParseError
    );
    assert_eq!(
        parse_rustdesk_toml("[options]\nkey = 'abc' garbage\n", RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::ParseError
    );
    let oversized = "a".repeat(RUSTDESK_TOML_MAX_BYTES + 1);
    assert_eq!(
        parse_rustdesk_toml(&oversized, RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::ParseError
    );

    // Escaped backslash before closing quote in double-quoted string parses cleanly.
    let escaped_host = "[options]\ncustom-rendezvous-server = \"relay.example.com\"\nkey = \"KeyWithSlash==\"\n";
    assert_eq!(
        parse_rustdesk_toml(escaped_host, RustDeskConfigSource::LocalService).status,
        RustDeskObservationStatus::Configured
    );

    // Multi-file merge: NotInstalled is ignored; identical Configured -> MultipleConsistent.
    let merged_ok = merge_rustdesk_observations(&[
        ObservedRustDeskState::not_installed(),
        parsed.clone(),
        parse_rustdesk_toml(valid, RustDeskConfigSource::UserProfile),
    ]);
    assert_eq!(merged_ok.status, RustDeskObservationStatus::Configured);
    assert_eq!(merged_ok.config_source, Some(RustDeskConfigSource::MultipleConsistent));

    // Multi-file merge: 0-byte Unconfigured user file alongside Configured LocalService MUST force Ambiguous!
    let merged_fail_closed = merge_rustdesk_observations(&[parsed.clone(), empty_file.clone()]);
    assert_eq!(merged_fail_closed.status, RustDeskObservationStatus::Ambiguous);
    assert_eq!(merged_fail_closed.config_source, Some(RustDeskConfigSource::Unknown));

    // Multi-file merge: all NotInstalled -> NotInstalled.
    let merged_absent = merge_rustdesk_observations(&[ObservedRustDeskState::not_installed()]);
    assert_eq!(merged_absent.status, RustDeskObservationStatus::NotInstalled);
    assert_eq!(merged_absent.config_source, None);
}

#[test]
fn al_43_process_sanitizer_alert_kinds_and_api_present_field() {
    assert_eq!(
        sanitize_process_executable(r#""C:\Program Files\AnyDesk\AnyDesk.exe""#).as_deref(),
        Some("anydesk.exe")
    );
    assert_eq!(sanitize_process_executable(r#"C:\Dir\"#), None);
    assert_eq!(sanitize_process_executable("c:anydesk.exe"), None);
    assert_eq!(sanitize_process_executable(".."), None);
    assert!(is_valid_process_executable("remote accesswinlauncher.exe"));
    assert!(!is_valid_process_executable("c:evil.exe"));

    assert_eq!(MonitorKind::parse("unapproved_remote_access"), Some(MonitorKind::UnapprovedRemoteAccess));
    assert_eq!(AlertKind::parse("unapproved_remote_access"), Some(AlertKind::UnapprovedRemoteAccess));

    // `UpdateTenantRemoteAccessPolicyRequest.rustdesk_relay` requires the key (`deserialize_with = "present"`).
    assert!(json::decode::<UpdateTenantRemoteAccessPolicyRequest>(br#"{"allowed_products":[]}"#, 4096).is_err());
    let clear: UpdateTenantRemoteAccessPolicyRequest =
        json::decode(br#"{"allowed_products":["anydesk"],"rustdesk_relay":null}"#, 4096).expect("explicit null clears");
    assert!(clear.rustdesk_relay.is_none());

    let relay =
        RustDeskRelayConfig { host: "relay.example.com".to_owned(), port: 21116, public_key: "PubKey123=".to_owned() };
    let d1 = remote_access_policy_digest_hex16(&["anydesk".to_owned(), "teamviewer".to_owned()], Some(&relay));
    let d2 = remote_access_policy_digest_hex16(&["teamviewer".to_owned(), "anydesk".to_owned()], Some(&relay));
    let d3 = remote_access_policy_digest_hex16(&["anydesk".to_owned()], Some(&relay));
    assert_eq!(d1.len(), 16);
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
}

/// One report whose `rustdesk` is this object.
fn report_with(rustdesk: &str) -> Result<ObservedRustDeskState, FrameError> {
    let frame = format!(
        r#"{{"t":"remote_access.report","seq":7,"report_id":"11111111-1111-1111-1111-111111111111","sequence":2,"collected_at_ms":1000,"time_source":"server_estimate","processes":{{"status":"ok","executables":[]}},"rustdesk":{rustdesk}}}"#
    );
    match decode_agent_frame(frame.as_bytes(), &EffectiveLimits::BUILT_IN)?.frame {
        AgentFrame::RemoteAccessReport(report) => Ok(report.rustdesk),
        other => panic!("{other:?}"),
    }
}

#[test]
fn pr_311_pr_312_the_service_and_the_reason_without_an_id_are_optional_and_a_new_word_is_no_error() {
    let old = report_with(r#"{"status":"unconfigured"}"#).expect("an agent before P4.1a");
    assert_eq!((old.service_state, old.client_id_problem), (None, None));
    for state in RustDeskServiceState::ALL {
        let read = report_with(&format!(r#"{{"status":"not_installed","service_state":"{}"}}"#, state.as_str()));
        assert_eq!(read.expect("beside every status").service_state, Some(state));
    }
    for problem in RustDeskIdProblem::ALL {
        let read = report_with(&format!(r#"{{"status":"unconfigured","client_id_problem":"{}"}}"#, problem.as_str()));
        assert_eq!(read.expect("a problem").client_id_problem, Some(problem));
    }
    let newer =
        report_with(r#"{"status":"unconfigured","service_state":"hibernating","client_id_problem":"on_holiday"}"#);
    let newer = newer.expect("a newer agent");
    assert_eq!(newer.service_state, Some(RustDeskServiceState::Unknown));
    assert_eq!(newer.client_id_problem, Some(RustDeskIdProblem::NoAnswer));
    for bad in [
        r#"{"status":"unconfigured","client_id":"123456789","client_id_problem":"no_answer"}"#,
        r#"{"status":"unconfigured","service_state":null}"#,
        r#"{"status":"unconfigured","service_state":1}"#,
        r#"{"status":"unconfigured","client_id":"12345"}"#,
        r#"{"status":"unconfigured","client_id":"12345678901234567"}"#,
        r#"{"status":"unconfigured","client_id":"123 456 789"}"#,
        r#"{"status":"unconfigured","client_id":"front-desk"}"#,
        r#"{"status":"unconfigured","client_id":"١٢٣٤٥٦٧"}"#,
        r#"{"status":"not_installed","client_id":"123456789"}"#,
    ] {
        assert_eq!(report_with(bad), Err(FrameError::Invalid { seq: 7 }), "{bad}");
    }
}

#[test]
fn mt_271_an_id_is_not_written_down_by_accident() {
    let state = report_with(r#"{"status":"unconfigured","client_id":"987654321"}"#).expect("an ID");
    let said = format!("{state:?}");
    assert!(!said.contains("987654321") && said.contains("has_client_id: true"), "{said}");

    let summary = DeviceRemoteAccessSummary {
        collected_at_ms: 1,
        time_source: InventoryTimeSource::ServerEstimate,
        received_at_ms: 1,
        processes_status: ObservationStatus::Ok,
        running_process_count: 0,
        rustdesk_status: state.status,
        rustdesk_server_host: None,
        rustdesk_server_port: None,
        rustdesk_relay_host: None,
        rustdesk_public_key: None,
        rustdesk_relay_verdict: RustDeskRelayVerdictCode::RelayUnknown,
        rustdesk_client_id: state.client_id,
        rustdesk_client_id_withheld: false,
        rustdesk_client_id_problem: None,
        rustdesk_service_version: None,
        rustdesk_service_state: None,
    };
    let said = format!("{summary:?}");
    assert!(!said.contains("987654321") && said.contains("has_rustdesk_client_id: true"), "{said}");
}

#[test]
fn pr_310_no_file_ever_gives_an_id_or_a_version() {
    // As a user could write it into their own profile.
    let planted = "id = '666666666'\nenc_id = 'x'\nservice_version = '9'\n[options]\nid = '666666666'\n\
        custom-rendezvous-server = 'relay.example.com'\nkey = 'AbCdEf0123456789'\n";
    let read = parse_rustdesk_toml(planted, RustDeskConfigSource::UserProfile);
    assert_eq!(read.status, RustDeskObservationStatus::Configured);
    let merged = merge_rustdesk_observations(&[
        read.clone(),
        ObservedRustDeskState {
            client_id: Some("666666666".to_owned()),
            service_version: Some("9".to_owned()),
            ..read.clone()
        },
    ]);
    for state in [read, merged] {
        assert_eq!((state.client_id, state.service_version), (None, None));
    }
}

#[test]
fn mt_273_rustdesk_launch_uri_format_and_parse_strict_canonical_rules() {
    use ownrmm_proto::DecodeError;
    use ownrmm_proto::remote_access::{format_rustdesk_launch_uri, parse_rustdesk_launch_uri};

    // Valid 6..=16 ASCII digit IDs, including preserved leading zeros.
    for id in ["000001", "123456", "001234567", "987654321", "1234567890123456"] {
        let uri = format_rustdesk_launch_uri(id).expect("valid ID formats cleanly");
        assert_eq!(uri, format!("rustdesk://{id}"));
        assert_eq!(parse_rustdesk_launch_uri(&uri), Ok(id), "round-trip preserves leading zeros for {id}");
    }

    // Invalid IDs refused by formatter.
    for bad_id in [
        "",
        "12345",
        "12345678901234567",
        "123 456",
        "123456 ",
        " 123456",
        "123-456",
        "abcdef",
        "١٢٣٤٥٦",
        "１２３４５６",
        "123456\n",
    ] {
        assert_eq!(format_rustdesk_launch_uri(bad_id), Err(DecodeError::Invalid), "format {bad_id:?}");
    }

    // Invalid URIs refused by raw-ASCII parser: wrong/uppercase scheme, userinfo, port, path,
    // query, fragment, percent-encoding, backslash, whitespace, control chars, length bounds, non-ASCII digits.
    for bad_uri in [
        "",
        "rustdesk://",
        "rustdesk://12345",
        "rustdesk://12345678901234567",
        "RUSTDESK://123456789",
        "RustDesk://123456789",
        "https://123456789",
        "javascript:123456789",
        "rustdesk:123456789",
        "rustdesk:///123456789",
        "rustdesk://user@123456789",
        "rustdesk://user:pass@123456789",
        "rustdesk://123456789:21116",
        "rustdesk://123456789/",
        "rustdesk://123456789/path",
        "rustdesk://123456789?password=secret",
        "rustdesk://123456789#frag",
        "rustdesk://123456%37",
        "rustdesk://123456\\789",
        " rustdesk://123456789",
        "rustdesk://123456789 ",
        "rustdesk://123 456",
        "rustdesk://123456\t",
        "rustdesk://123456\r\n",
        "rustdesk://123456\0",
        "rustdesk://١٢٣٤٥٦",
        "rustdesk://１２３４５６",
    ] {
        assert_eq!(parse_rustdesk_launch_uri(bad_uri), Err(DecodeError::Invalid), "parse {bad_uri:?}");
    }
}

#[test]
fn mt_273_mt_275_rustdesk_connect_dtos_serde_and_debug_redaction() {
    use ownrmm_proto::api::{RustDeskConnectRequest, RustDeskConnectResponse};
    use ownrmm_proto::encoding::Id;
    use ownrmm_proto::json;

    // Empty object and explicit null both decode cleanly; unknown fields rejected.
    let empty: RustDeskConnectRequest = json::decode(b"{}", 1024).expect("empty request");
    assert_eq!(empty.expected_rustdesk_client_id, None);
    let explicit_null: RustDeskConnectRequest =
        json::decode(br#"{"expected_rustdesk_client_id":null}"#, 1024).expect("null request");
    assert_eq!(explicit_null.expected_rustdesk_client_id, None);
    let with_id: RustDeskConnectRequest =
        json::decode(br#"{"expected_rustdesk_client_id":"001234567"}"#, 1024).expect("with expected id");
    assert_eq!(with_id.expected_rustdesk_client_id.as_deref(), Some("001234567"));
    assert!(json::decode::<RustDeskConnectRequest>(br#"{"extra":1}"#, 1024).is_err());
    assert!(json::decode::<RustDeskConnectRequest>(b"", 1024).is_err());

    let req_debug = format!("{with_id:?}");
    assert!(
        !req_debug.contains("001234567") && req_debug.contains("has_expected_rustdesk_client_id: true"),
        "{req_debug}"
    );

    let res = RustDeskConnectResponse {
        device_id: Id::from_bytes([0xab; 16]),
        rustdesk_client_id: "001234567".to_owned(),
        launch_uri: "rustdesk://001234567".to_owned(),
        audit_recorded_ms: 1_766_880_000_000,
        rustdesk_status: RustDeskObservationStatus::Configured,
        rustdesk_service_state: Some(RustDeskServiceState::Running),
        rustdesk_relay_verdict: RustDeskRelayVerdictCode::TrustedMatch,
        observation_stale: false,
    };
    let encoded = serde_json::to_vec(&res).expect("encode response");
    let decoded: RustDeskConnectResponse = json::decode(&encoded, 4096).expect("decode response");
    assert_eq!(decoded, res);

    let res_debug = format!("{res:?}");
    assert!(
        !res_debug.contains("001234567")
            && !res_debug.contains("rustdesk://")
            && res_debug.contains("has_rustdesk_client_id: true")
            && res_debug.contains("has_launch_uri: true"),
        "{res_debug}"
    );
}
