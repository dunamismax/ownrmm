//! Pinned threshold, debounce, flap, recovery, reopen, stale, replay, Defender, and site-offline fixtures
//! (`docs/spec/alerting.md`, `AL-1` to `AL-17`, `DF-14`, `DF-34`, `DF-41`, `DF-43`, `DF-49`, `DF-56`, `DF-62`,
//! `Q-50`, `TM-21`).

#![expect(clippy::expect_used, reason = "integration tests assert fixture construction")]

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{
    AlertMutation, DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT, DeviceProfile, DiskSpaceConfig, EvalOutcome,
    EventLogRuleConfig, HEARTBEAT_STALE_AFTER_MS, LocalAdminAllowlist, MonitorEval, MonitorObservation,
    MonitorPolicyConfig, MonitorSnapshot, PENDING_REBOOT_THRESHOLD_MS_DEFAULT, SITE_OFFLINE_COALESCE_MS_DEFAULT,
    ServiceWatchRule, SiteOfflineConfig, SiteOfflineDeviceInput, WindowsRole, evaluate_defender_managed_elsewhere,
    evaluate_defender_off, evaluate_defender_server_undeclared, evaluate_defender_signature_age,
    evaluate_defender_tamper_protection, evaluate_defender_unauthorized_exclusions, evaluate_disk_space,
    evaluate_event_log_matches, evaluate_monitor, evaluate_pending_reboot, evaluate_secure_boot_2023,
    evaluate_service_state, evaluate_site_offline, evaluate_unexpected_local_admins, expire_stale_monitor,
    parse_windows_domain_rid,
};
use ownrmm_proto::alert::{
    AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorKind, MonitorPhase, alert_event_id,
    alert_incident_id,
};
use ownrmm_proto::channel::Disk;
use ownrmm_proto::encoding::{Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::{
    AccountSource, InventoryTimeSource, LocalAdmin, ObservationStatus, Observed, PendingRebootReason, PrincipalType,
    SecureBoot2023Readiness, SecureBootServicingStatus, ServiceInfo, ServiceStartType, ServiceState, TriState,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    ExclusionKind, MergedScalar, PolicyLevel, PolicyValue, ProvenanceSource, SchemaVersion, Toggle,
};
use ownrmm_proto::policy_report::{
    ComplianceState, DefenderReportObservation, DefenderRunningMode, PolicyOwner, PolicyReport, PolicySettingReport,
    UnlistedExclusionBucket, UnlistedExclusionEntry,
};

const T0: u64 = 1_800_000_000_000;

fn tenant_a() -> Id {
    Id::parse("00000001-0000-4000-8000-000000000001").expect("tenant a")
}

fn tenant_b() -> Id {
    Id::parse("00000002-0000-4000-8000-000000000001").expect("tenant b")
}

fn site_1() -> Id {
    Id::parse("00000001-0000-4000-8000-000000000010").expect("site 1")
}

fn device_id(n: u8) -> Id {
    Id::parse(&format!("00000001-0000-4000-8000-0000000001{n:02x}")).expect("device id")
}

fn fail_obs(ts: u64, key: &str, severity: AlertSeverity) -> MonitorObservation {
    MonitorObservation {
        observed_at_ms: ts,
        observation_key: Some(key.to_owned()),
        verdict: MonitorEval::Failing {
            severity,
            title: "Fixture failure".to_owned(),
            detail: BTreeMap::from([("sample".to_owned(), Value::Str(key.to_owned()))]),
            owners_digest: None,
        },
    }
}

fn ok_obs(ts: u64, key: &str) -> MonitorObservation {
    MonitorObservation { observed_at_ms: ts, observation_key: Some(key.to_owned()), verdict: MonitorEval::Healthy }
}

fn sample_defender_obs() -> DefenderReportObservation {
    DefenderReportObservation {
        running_mode: DefenderRunningMode::Active,
        raw_running_mode: Some("Normal".to_owned()),
        disable_antispyware_gpo: Some(false),
        tamper_protected: Some(true),
        tamper_protection_source: Some("Signatures".to_owned()),
        signature_age_hours: Some(12),
        signature_never_updated: false,
        signature_version: Some("1.421.10.0".to_owned()),
        product_version: Some("4.18.26110.10".to_owned()),
        engine_version: Some("1.1.26110.10".to_owned()),
        managed_defender_product_type: Some(0),
        controlled_configuration_state: None,
        security_center_available: Some(true),
        registered_antivirus: Vec::new(),
        unmanaged_asr_rules: BTreeMap::new(),
        unlisted_exclusions: BTreeMap::new(),
    }
}

fn sample_policy_report(
    settings: BTreeMap<String, PolicySettingReport>,
    defender: DefenderReportObservation,
) -> PolicyReport {
    PolicyReport {
        report_id: Id::parse("00000001-0000-4000-8000-000000009999").expect("report id"),
        sequence: 1,
        family: "defender".to_owned(),
        schema_version: SchemaVersion { major: 1, minor: 0 },
        policy_sha256: Some(Sha256Hex::of(b"compiled-policy")),
        collected_at_ms: T0,
        time_source: InventoryTimeSource::ServerEstimate,
        collected_offline: false,
        settings,
        defender: Some(defender),
        raised_settings: Vec::new(),
    }
}

fn setting_row(state: ComplianceState, owner: Option<PolicyOwner>, reason: Option<&str>) -> PolicySettingReport {
    PolicySettingReport {
        state,
        reason: reason.map(str::to_owned),
        owner,
        desired: None,
        actual: None,
        unmet_dependencies: Vec::new(),
    }
}

#[test]
fn al_6_al_7_al_8_pinned_debounce_recovery_reopen_flap_stale_and_replay_fixtures() {
    let t_a = tenant_a();
    let t_b = tenant_b();
    let cfg = MonitorPolicyConfig::for_kind(MonitorKind::DiskSpace);
    assert_eq!(cfg.debounce_samples, 3);
    assert_eq!(cfg.debounce_ms, 120_000);
    assert_eq!(cfg.recovery_samples, 2);
    assert_eq!(cfg.recovery_ms, 60_000);
    assert_eq!(cfg.reopen_window_ms, 1_800_000);
    assert_eq!(cfg.flap_window_ms, 1_800_000);
    assert_eq!(cfg.flap_enter_transitions, 4);
    assert_eq!(cfg.flap_clear_ms, 900_000);
    assert_eq!(cfg.stale_after_ms, HEARTBEAT_STALE_AFTER_MS);
    cfg.validate().expect("default disk config valid");

    let key = "disk_space:test-dev:c";
    let mut snap = MonitorSnapshot::new();

    // 1. Debounce exact boundary: 3 samples AND 120_000 ms required.
    let r1 = evaluate_monitor(&t_a, key, &cfg, &snap, &fail_obs(T0, "k1", AlertSeverity::Warning), T0).expect("eval");
    assert_eq!(r1.outcome, EvalOutcome::Applied);
    assert_eq!(r1.next.phase, MonitorPhase::Debouncing);
    assert_eq!(r1.next.consecutive_fail, 1);
    assert_eq!(r1.alert_mutation, AlertMutation::None);
    assert!(r1.events.is_empty());

    // Replay of exact same observation key is a pure idempotent no-op.
    let replay1 =
        evaluate_monitor(&t_a, key, &cfg, &r1.next, &fail_obs(T0, "k1", AlertSeverity::Warning), T0).expect("replay");
    assert_eq!(replay1.outcome, EvalOutcome::DuplicateOrOutOfOrder);
    assert_eq!(replay1.next, r1.next);

    // Sample 2 at +60s -> still debouncing.
    let r2 =
        evaluate_monitor(&t_a, key, &cfg, &r1.next, &fail_obs(T0 + 60_000, "k2", AlertSeverity::Warning), T0 + 60_000)
            .expect("eval");
    assert_eq!(r2.next.phase, MonitorPhase::Debouncing);
    assert_eq!(r2.next.consecutive_fail, 2);

    // Sample 3 at +119_999 ms (1 ms short of debounce_ms) -> STILL debouncing!
    let r3_short = evaluate_monitor(
        &t_a,
        key,
        &cfg,
        &r2.next,
        &fail_obs(T0 + 119_999, "k3s", AlertSeverity::Warning),
        T0 + 119_999,
    )
    .expect("eval");
    assert_eq!(r3_short.next.phase, MonitorPhase::Debouncing);
    assert_eq!(r3_short.next.consecutive_fail, 3);
    assert_eq!(r3_short.alert_mutation, AlertMutation::None);

    // Healthy sample cancels debouncing cleanly with zero incident opened.
    let cancelled = evaluate_monitor(&t_a, key, &cfg, &r3_short.next, &ok_obs(T0 + 120_000, "k_cancel"), T0 + 120_000)
        .expect("eval");
    assert_eq!(cancelled.next.phase, MonitorPhase::Healthy);
    assert_eq!(cancelled.next.consecutive_fail, 0);
    assert_eq!(cancelled.next.stale_due_at_ms, None);

    // Stale expiry while debouncing resets to healthy without opening.
    let stale_db = expire_stale_monitor(&t_a, key, &cfg, &r1.next, T0 + HEARTBEAT_STALE_AFTER_MS).expect("expire");
    assert_eq!(stale_db.next.phase, MonitorPhase::Healthy);
    assert_eq!(stale_db.next.consecutive_fail, 0);
    assert_eq!(stale_db.alert_mutation, AlertMutation::None);

    // Now reach exact debounce boundary: 3 samples at +120_000 ms -> OPENS!
    let r3 = evaluate_monitor(
        &t_a,
        key,
        &cfg,
        &r2.next,
        &fail_obs(T0 + 120_000, "k3", AlertSeverity::Warning),
        T0 + 120_000,
    )
    .expect("eval");
    let expected_inc_1 = alert_incident_id(&t_a, key, 1);
    let expected_inc_b1 = alert_incident_id(&t_b, key, 1);
    assert_ne!(expected_inc_1, expected_inc_b1, "different tenants get distinct incident IDs");
    assert_eq!(r3.next.phase, MonitorPhase::Open);
    assert_eq!(r3.next.alert_id.as_ref(), Some(&expected_inc_1));
    assert_eq!(r3.events.len(), 1);
    assert_eq!(r3.events[0].event_kind, AlertEventKind::Opened);
    assert_eq!(r3.events[0].seq, 1);
    assert_eq!(r3.events[0].id, alert_event_id(&t_a, &expected_inc_1, 1));
    assert!(r3.events[0].notify_eligible);

    // 2. Stale observation refused from resolving active incident (exact boundary & future skew +300_001).
    let stale_exact = evaluate_monitor(
        &t_a,
        key,
        &cfg,
        &r3.next,
        &ok_obs(T0 + 120_000, "k_stale_eq"),
        T0 + 120_000 + HEARTBEAT_STALE_AFTER_MS,
    )
    .expect("eval");
    assert_eq!(stale_exact.outcome, EvalOutcome::IgnoredStale);
    let future_ok =
        evaluate_monitor(&t_a, key, &cfg, &r3.next, &ok_obs(T0 + 120_000 + 300_000, "k_fut_ok"), T0 + 120_000)
            .expect("eval");
    assert_eq!(future_ok.outcome, EvalOutcome::Applied, "+300_000 ms skew allowed");
    let future_bad =
        evaluate_monitor(&t_a, key, &cfg, &r3.next, &ok_obs(T0 + 120_000 + 300_001, "k_fut_bad"), T0 + 120_000)
            .expect("eval");
    assert_eq!(future_bad.outcome, EvalOutcome::IgnoredStale, "+300_001 ms skew rejected");

    // Stale expiry on active incident marks observation_stale = true and NEVER resolves!
    let stale_active =
        expire_stale_monitor(&t_a, key, &cfg, &r3.next, T0 + 120_000 + HEARTBEAT_STALE_AFTER_MS).expect("expire");
    assert_eq!(stale_active.next.phase, MonitorPhase::Open);
    assert!(stale_active.next.observation_stale);
    assert_eq!(stale_active.events.len(), 1);
    assert_eq!(stale_active.events[0].event_kind, AlertEventKind::StaleMarked);
    assert_eq!(stale_active.events[0].state_after, AlertState::Open);

    // Fresh failing observation clears observation_stale (`StaleCleared`) and keeps incident open.
    let t_fresh = T0 + 120_000 + HEARTBEAT_STALE_AFTER_MS + 10_000;
    let cleared = evaluate_monitor(
        &t_a,
        key,
        &cfg,
        &stale_active.next,
        &fail_obs(t_fresh, "k_fresh_fail", AlertSeverity::Critical),
        t_fresh,
    )
    .expect("eval");
    assert!(!cleared.next.observation_stale);
    assert_eq!(cleared.events.len(), 1);
    assert_eq!(cleared.events[0].event_kind, AlertEventKind::StaleCleared);

    // 3. Recovery exact boundary: 2 samples AND 60_000 ms.
    let ok1 = evaluate_monitor(&t_a, key, &cfg, &cleared.next, &ok_obs(t_fresh + 60_000, "ok1"), t_fresh + 60_000)
        .expect("eval");
    assert_eq!(ok1.next.phase, MonitorPhase::Recovering);
    let ok2_short = evaluate_monitor(&t_a, key, &cfg, &ok1.next, &ok_obs(t_fresh + 119_999, "ok2s"), t_fresh + 119_999)
        .expect("eval");
    assert_eq!(ok2_short.next.phase, MonitorPhase::Recovering, "1 ms short of recovery_ms must not resolve");
    let ok2 = evaluate_monitor(&t_a, key, &cfg, &ok1.next, &ok_obs(t_fresh + 120_000, "ok2"), t_fresh + 120_000)
        .expect("eval");
    assert_eq!(ok2.next.phase, MonitorPhase::Healthy);
    assert_eq!(ok2.next.alert_id, None);
    assert_eq!(ok2.next.last_resolved_alert_id.as_ref(), Some(&expected_inc_1));
    assert_eq!(ok2.events.len(), 1);
    assert_eq!(ok2.events[0].event_kind, AlertEventKind::Recovered);
    assert_eq!(ok2.events[0].state_after, AlertState::Resolved);

    // 4. Reopen exact boundary: <= reopen_window_ms (1_800_000) reopens SAME incident ID; +1 ms opens NEW epoch 2!
    let resolved_at = t_fresh + 120_000;
    let mut cfg_fast = cfg;
    cfg_fast.debounce_samples = 1;
    cfg_fast.debounce_ms = 0;
    cfg_fast.recovery_samples = 1;
    cfg_fast.recovery_ms = 0;

    let at_window = evaluate_monitor(
        &t_a,
        key,
        &cfg_fast,
        &ok2.next,
        &fail_obs(resolved_at + cfg_fast.reopen_window_ms, "reopen_exact", AlertSeverity::Warning),
        resolved_at + cfg_fast.reopen_window_ms,
    )
    .expect("eval");
    assert!(
        matches!(at_window.alert_mutation, AlertMutation::Reopen { ref alert_id, .. } if alert_id == &expected_inc_1)
    );
    assert_eq!(at_window.next.last_resolved_alert_id, None, "reopen clears last_resolved_alert_id");
    assert_eq!(at_window.events[0].event_kind, AlertEventKind::Reopened);

    let past_window = evaluate_monitor(
        &t_a,
        key,
        &cfg_fast,
        &ok2.next,
        &fail_obs(resolved_at + cfg_fast.reopen_window_ms + 1, "new_epoch", AlertSeverity::Warning),
        resolved_at + cfg_fast.reopen_window_ms + 1,
    )
    .expect("eval");
    let expected_inc_2 = alert_incident_id(&t_a, key, 2);
    assert!(
        matches!(past_window.alert_mutation, AlertMutation::Open { ref alert_id, .. } if alert_id == &expected_inc_2)
    );
    assert_ne!(expected_inc_1, expected_inc_2);

    // 5. Flapping exact boundary: 3 transitions do NOT flap; 4th enters flapping and suppresses resolution;
    //    stale gap resets flap_stable_since; flap_clear_ms - 1 stays flapping; flap_clear_ms clears & resolves!
    snap = MonitorSnapshot::new();
    let mut t = T0 + 10_000_000;
    // Transition 1: open
    let s1 = evaluate_monitor(&t_a, key, &cfg_fast, &snap, &fail_obs(t, "f1", AlertSeverity::Warning), t).expect("f1");
    assert!(!s1.next.flapping);
    // Transition 2: recover
    t += 60_000;
    let s2 = evaluate_monitor(&t_a, key, &cfg_fast, &s1.next, &ok_obs(t, "f2"), t).expect("f2");
    assert!(!s2.next.flapping);
    assert_eq!(s2.next.phase, MonitorPhase::Healthy);
    // Transition 3: reopen (still < 4 transitions -> NOT flapping)
    t += 60_000;
    let s3 =
        evaluate_monitor(&t_a, key, &cfg_fast, &s2.next, &fail_obs(t, "f3", AlertSeverity::Warning), t).expect("f3");
    assert!(!s3.next.flapping);
    assert_eq!(s3.next.flap_transitions_ms.len(), 3);
    // Transition 4: healthy arrives -> 4th transition in window -> ENTERS FLAPPING, suppresses resolve!
    t += 60_000;
    let s4 = evaluate_monitor(&t_a, key, &cfg_fast, &s3.next, &ok_obs(t, "f4"), t).expect("f4");
    assert!(s4.next.flapping);
    assert_eq!(s4.next.phase, MonitorPhase::Open);
    assert_eq!(s4.events.len(), 1);
    assert_eq!(s4.events[0].event_kind, AlertEventKind::FlappingSuppressed);
    assert!(s4.events[0].notify_eligible);

    // Keep sending healthy heartbeats every 60s up to flap_clear_ms - 1 (still flapping), then exact flap_clear_ms (clears & resolves!).
    let stable_start = t;
    let mut cur = s4.next.clone();
    let mut step = 1u64;
    while t + 60_000 < stable_start + cfg_fast.flap_clear_ms {
        t += 60_000;
        let r =
            evaluate_monitor(&t_a, key, &cfg_fast, &cur, &ok_obs(t, &format!("ok_flap_{step}")), t).expect("flap ok");
        assert!(r.next.flapping, "must stay flapping before flap_clear_ms");
        assert!(r.events.is_empty(), "suppressed while flapping");
        cur = r.next;
        step += 1;
    }
    let at_minus_1 = stable_start + cfg_fast.flap_clear_ms - 1;
    let r_m1 = evaluate_monitor(&t_a, key, &cfg_fast, &cur, &ok_obs(at_minus_1, "ok_m1"), at_minus_1).expect("m1");
    assert!(r_m1.next.flapping, "flap_clear_ms - 1 must remain flapping");

    let at_clear = stable_start + cfg_fast.flap_clear_ms;
    let r_clear =
        evaluate_monitor(&t_a, key, &cfg_fast, &r_m1.next, &ok_obs(at_clear, "ok_clear"), at_clear).expect("clear");
    assert!(!r_clear.next.flapping, "exact flap_clear_ms must clear flapping");
    assert!(r_clear.next.flap_transitions_ms.is_empty(), "flap_transitions_ms emptied on flap clear (AL-7.4)");
    assert_eq!(r_clear.next.phase, MonitorPhase::Healthy);
    assert_eq!(r_clear.events.len(), 2);
    assert_eq!(r_clear.events[0].event_kind, AlertEventKind::FlapCleared);
    assert!(!r_clear.events[0].notify_eligible);
    assert_eq!(r_clear.events[1].event_kind, AlertEventKind::Recovered);
    assert!(r_clear.events[1].notify_eligible);

    // Finding 11: Stale gap while flapping resets flap_stable_since so silence never clears flapping!
    let t_after_silence = stable_start + cfg_fast.flap_clear_ms + 60_000;
    let silent_jump =
        evaluate_monitor(&t_a, key, &cfg_fast, &s4.next, &ok_obs(t_after_silence, "ok_after_silence"), t_after_silence)
            .expect("jump");
    assert!(silent_jump.next.flapping, "stale silence must reset flap_stable_since and NOT clear flapping");
    assert_eq!(silent_jump.next.flap_stable_since_ms, Some(t_after_silence));
}

#[test]
fn al_10_disk_space_exact_thresholds_and_edge_cases() {
    let dev = device_id(1);
    let cfg = DiskSpaceConfig::default();
    let disks = vec![
        Disk { mount: "A:\\".to_owned(), total_kib: 100_000, free_kib: 10_001 }, // 10.001% -> healthy
        Disk { mount: "B:\\".to_owned(), total_kib: 100_000, free_kib: 10_000 }, // 10.000% -> warning (exact)
        Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 9_999 },  // 9.999% -> warning
        Disk { mount: "D:\\".to_owned(), total_kib: 100_000, free_kib: 5_001 },  // 5.001% -> warning
        Disk { mount: "E:\\".to_owned(), total_kib: 100_000, free_kib: 5_000 },  // 5.000% -> critical (exact)
        Disk { mount: "F:\\".to_owned(), total_kib: 100_000, free_kib: 4_999 },  // 4.999% -> critical
        Disk { mount: "Z:\\".to_owned(), total_kib: 0, free_kib: 0 },            // ignored
        Disk { mount: String::new(), total_kib: 100_000, free_kib: 0 },          // ignored
        // Duplicate mount: lower free ratio (4%) must win over higher (80%).
        Disk { mount: "G:\\".to_owned(), total_kib: 100_000, free_kib: 80_000 },
        Disk { mount: "G:\\".to_owned(), total_kib: 100_000, free_kib: 4_000 },
    ];
    let findings = evaluate_disk_space(&dev, &disks, &cfg).expect("disk eval");
    let by_mount: BTreeMap<&str, &MonitorEval> = findings.iter().map(|f| (f.mount.as_str(), &f.verdict)).collect();
    assert_eq!(by_mount.len(), 7);
    assert_eq!(by_mount["A:\\"], &MonitorEval::Healthy);
    assert!(matches!(by_mount["B:\\"], MonitorEval::Failing { severity: AlertSeverity::Warning, .. }));
    assert!(matches!(by_mount["C:\\"], MonitorEval::Failing { severity: AlertSeverity::Warning, .. }));
    assert!(matches!(by_mount["D:\\"], MonitorEval::Failing { severity: AlertSeverity::Warning, .. }));
    assert!(matches!(by_mount["E:\\"], MonitorEval::Failing { severity: AlertSeverity::Critical, .. }));
    assert!(matches!(by_mount["F:\\"], MonitorEval::Failing { severity: AlertSeverity::Critical, .. }));
    assert!(matches!(by_mount["G:\\"], MonitorEval::Failing { severity: AlertSeverity::Critical, .. }));
}

#[test]
fn al_11_service_state_exact_boundaries_and_partial_no_opinion() {
    let dev = device_id(2);
    let rule_req = ServiceWatchRule { service_name: "WinDefend".to_owned(), require_present: true };
    let rule_opt = ServiceWatchRule { service_name: "WinDefend".to_owned(), require_present: false };

    let mk = |name: &str, state: ServiceState| ServiceInfo {
        name: name.to_owned(),
        display_name: name.to_owned(),
        state,
        start_type: ServiceStartType::Auto,
        account: None,
        executable_path: None,
    };

    let running = Observed {
        status: ObservationStatus::Ok,
        value: Some(vec![mk("windefend", ServiceState::Running)]),
        detail: None,
    };
    assert_eq!(evaluate_service_state(&dev, &running, &rule_req).1, MonitorEval::Healthy);

    let stopped = Observed {
        status: ObservationStatus::Ok,
        value: Some(vec![mk("WinDefend", ServiceState::Stopped)]),
        detail: None,
    };
    assert!(matches!(
        evaluate_service_state(&dev, &stopped, &rule_req).1,
        MonitorEval::Failing { severity: AlertSeverity::High, .. }
    ));

    let missing = Observed { status: ObservationStatus::Ok, value: Some(Vec::new()), detail: None };
    assert!(matches!(evaluate_service_state(&dev, &missing, &rule_req).1, MonitorEval::Failing { .. }));
    assert_eq!(evaluate_service_state(&dev, &missing, &rule_opt).1, MonitorEval::NoOpinion);

    let partial = Observed { status: ObservationStatus::Partial, value: Some(Vec::new()), detail: None };
    assert_eq!(evaluate_service_state(&dev, &partial, &rule_req).1, MonitorEval::NoOpinion);
}

#[test]
fn al_12_event_log_matches_exact_threshold_subthreshold_and_quiet_recovery() {
    let t_a = tenant_a();
    let dev = device_id(3);
    let rule = EventLogRuleConfig {
        rule_key: "system_disk_error".to_owned(),
        channel: "System".to_owned(),
        min_matches: 3,
        match_window_ms: 900_000,
        severity: AlertSeverity::High,
    };
    let (key, v0) = evaluate_event_log_matches(&dev, &rule, 0, BTreeMap::new()).expect("0");
    assert_eq!(v0, MonitorEval::Healthy);
    let (_, v2) = evaluate_event_log_matches(&dev, &rule, 2, BTreeMap::new()).expect("2");
    assert!(matches!(v2, MonitorEval::SubThreshold { .. }), "min_matches - 1 is sub-threshold");
    let (_, v3) = evaluate_event_log_matches(&dev, &rule, 3, BTreeMap::new()).expect("3");
    assert!(matches!(v3, MonitorEval::Failing { severity: AlertSeverity::High, .. }), "exact min_matches triggers");
    let (_, v4) = evaluate_event_log_matches(&dev, &rule, 4, BTreeMap::new()).expect("4");
    assert!(matches!(v4, MonitorEval::Failing { severity: AlertSeverity::High, .. }));

    // Quiet-window recovery resolves with StaleQuietWindow only after continuous 0-match checkpoints for 15 min,
    // and sub-threshold matches cancel partial quiet recovery.
    let cfg = MonitorPolicyConfig::for_kind(MonitorKind::EventLogMatch);
    let s1 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &MonitorSnapshot::new(),
        &MonitorObservation { observed_at_ms: T0, observation_key: Some("e1".to_owned()), verdict: v3 },
        T0,
    )
    .expect("open");
    assert_eq!(s1.next.phase, MonitorPhase::Open);

    let s2 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s1.next,
        &MonitorObservation {
            observed_at_ms: T0 + 300_000,
            observation_key: Some("e2".to_owned()),
            verdict: v0.clone(),
        },
        T0 + 300_000,
    )
    .expect("quiet 1");
    assert_eq!(s2.next.phase, MonitorPhase::Recovering);

    let s3 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s2.next,
        &MonitorObservation { observed_at_ms: T0 + 600_000, observation_key: Some("e3".to_owned()), verdict: v2 },
        T0 + 600_000,
    )
    .expect("subthreshold cancels quiet");
    assert_eq!(s3.next.phase, MonitorPhase::Open);
    assert_eq!(s3.next.consecutive_ok, 0);

    let s4 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s3.next,
        &MonitorObservation {
            observed_at_ms: T0 + 900_000,
            observation_key: Some("e4".to_owned()),
            verdict: v0.clone(),
        },
        T0 + 900_000,
    )
    .expect("quiet restart");
    let s5 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s4.next,
        &MonitorObservation {
            observed_at_ms: T0 + 1_350_000,
            observation_key: Some("e5".to_owned()),
            verdict: v0.clone(),
        },
        T0 + 1_350_000,
    )
    .expect("quiet mid");
    assert_eq!(s5.next.phase, MonitorPhase::Recovering);
    let s6 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s5.next,
        &MonitorObservation { observed_at_ms: T0 + 1_800_000, observation_key: Some("e6".to_owned()), verdict: v0 },
        T0 + 1_800_000,
    )
    .expect("quiet exact 15m");
    assert_eq!(s6.next.phase, MonitorPhase::Healthy);
    assert!(matches!(s6.alert_mutation, AlertMutation::Resolve { reason: AlertResolvedReason::StaleQuietWindow, .. }));
}

#[test]
fn al_12_subthreshold_resets_debouncing_and_breaks_flapping_stability() {
    let t_a = tenant_a();
    let dev = device_id(30);
    let rule = EventLogRuleConfig {
        rule_key: "custom_threshold".to_owned(),
        channel: "Application".to_owned(),
        min_matches: 3,
        match_window_ms: 900_000,
        severity: AlertSeverity::Warning,
    };
    let (key, v0) = evaluate_event_log_matches(&dev, &rule, 0, BTreeMap::new()).expect("0");
    let (_, v_sub) = evaluate_event_log_matches(&dev, &rule, 2, BTreeMap::new()).expect("2");
    let (_, v_fail) = evaluate_event_log_matches(&dev, &rule, 3, BTreeMap::new()).expect("3");

    // 1. SubThreshold resets Debouncing back to Healthy so non-consecutive failing samples cannot combine.
    let mut deb_cfg = MonitorPolicyConfig::for_kind(MonitorKind::EventLogMatch);
    deb_cfg.debounce_samples = 2;
    let d1 = evaluate_monitor(
        &t_a,
        &key,
        &deb_cfg,
        &MonitorSnapshot::new(),
        &MonitorObservation { observed_at_ms: T0, observation_key: Some("d1".to_owned()), verdict: v_fail.clone() },
        T0,
    )
    .expect("d1");
    assert_eq!(d1.next.phase, MonitorPhase::Debouncing);
    assert_eq!(d1.next.consecutive_fail, 1);

    let d2 = evaluate_monitor(
        &t_a,
        &key,
        &deb_cfg,
        &d1.next,
        &MonitorObservation {
            observed_at_ms: T0 + 60_000,
            observation_key: Some("d2".to_owned()),
            verdict: v_sub.clone(),
        },
        T0 + 60_000,
    )
    .expect("d2 subthreshold");
    assert_eq!(d2.next.phase, MonitorPhase::Healthy);
    assert_eq!(d2.next.consecutive_fail, 0);
    assert_eq!(d2.next.first_fail_at_ms, None);
    assert_eq!(d2.next.last_sample_failing, None);

    // 2. While flapping, SubThreshold breaks both failing-stability and healthy-stability streaks (AL-7, AL-12).
    let mut flap_cfg = MonitorPolicyConfig::for_kind(MonitorKind::EventLogMatch);
    flap_cfg.recovery_ms = 0;
    flap_cfg.flap_enter_transitions = 2;
    flap_cfg.flap_clear_ms = 1_800_000;

    // Transition 1: open; Transition 2: recovery attempt -> enters flapping with last_sample_failing = Some(false).
    let f1 = evaluate_monitor(
        &t_a,
        &key,
        &flap_cfg,
        &MonitorSnapshot::new(),
        &MonitorObservation { observed_at_ms: T0, observation_key: Some("f1".to_owned()), verdict: v_fail.clone() },
        T0,
    )
    .expect("f1");
    let f2 = evaluate_monitor(
        &t_a,
        &key,
        &flap_cfg,
        &f1.next,
        &MonitorObservation {
            observed_at_ms: T0 + 60_000,
            observation_key: Some("f2".to_owned()),
            verdict: v0.clone(),
        },
        T0 + 60_000,
    )
    .expect("f2 flap enter");
    assert!(f2.next.flapping);
    assert_eq!(f2.next.flap_stable_since_ms, Some(T0 + 60_000));

    // SubThreshold at +300s resets flap_stable_since_ms and clears last_sample_failing to None.
    let f3 = evaluate_monitor(
        &t_a,
        &key,
        &flap_cfg,
        &f2.next,
        &MonitorObservation { observed_at_ms: T0 + 360_000, observation_key: Some("f3".to_owned()), verdict: v_sub },
        T0 + 360_000,
    )
    .expect("f3 subthreshold");
    assert!(f3.next.flapping);
    assert_eq!(f3.next.flap_stable_since_ms, Some(T0 + 360_000));
    assert_eq!(f3.next.last_sample_failing, None);

    // First Healthy at T0 + 660_000 (300 s after f3, still fresh) must restart healthy stability window
    // (cannot inherit f3's SubThreshold timestamp).
    let f4_t = T0 + 660_000;
    let mut cur = evaluate_monitor(
        &t_a,
        &key,
        &flap_cfg,
        &f3.next,
        &MonitorObservation { observed_at_ms: f4_t, observation_key: Some("f4".to_owned()), verdict: v0.clone() },
        f4_t,
    )
    .expect("f4 first healthy after subthreshold")
    .next;
    assert!(cur.flapping, "first Healthy after SubThreshold must restart healthy stability window");
    assert_eq!(cur.flap_stable_since_ms, Some(f4_t));

    // Periodic fresh Healthy checkpoints every 5 min stay flapping at flap_clear_ms - 1, then clear & resolve at exact flap_clear_ms.
    for step in 1..=5u64 {
        let t = f4_t + step * 300_000;
        let out = evaluate_monitor(
            &t_a,
            &key,
            &flap_cfg,
            &cur,
            &MonitorObservation { observed_at_ms: t, observation_key: Some(format!("fh-{step}")), verdict: v0.clone() },
            t,
        )
        .expect("fresh healthy step");
        assert!(out.next.flapping, "must stay flapping at +{} ms", step * 300_000);
        cur = out.next;
    }
    let f5_before = evaluate_monitor(
        &t_a,
        &key,
        &flap_cfg,
        &cur,
        &MonitorObservation {
            observed_at_ms: f4_t + 1_799_999,
            observation_key: Some("f5-before".to_owned()),
            verdict: v0.clone(),
        },
        f4_t + 1_799_999,
    )
    .expect("f5-before");
    assert!(f5_before.next.flapping, "flap_clear_ms - 1 stays flapping");

    let f5 = evaluate_monitor(
        &t_a,
        &key,
        &flap_cfg,
        &f5_before.next,
        &MonitorObservation { observed_at_ms: f4_t + 1_800_000, observation_key: Some("f5".to_owned()), verdict: v0 },
        f4_t + 1_800_000,
    )
    .expect("f5 clear");
    assert!(!f5.next.flapping);
    assert_eq!(f5.next.phase, MonitorPhase::Healthy);
    assert!(matches!(f5.alert_mutation, AlertMutation::Resolve { reason: AlertResolvedReason::StaleQuietWindow, .. }));

    // 3. Rule validation rejects bad rule_key, NUL/untrimmed channel, min_matches > 1000, window > 7d.
    let bad_rules = [
        EventLogRuleConfig { rule_key: "BadKey".to_owned(), ..rule.clone() },
        EventLogRuleConfig { channel: "System\0".to_owned(), ..rule.clone() },
        EventLogRuleConfig { channel: " System ".to_owned(), ..rule.clone() },
        EventLogRuleConfig { min_matches: 0, ..rule.clone() },
        EventLogRuleConfig { min_matches: 1_001, ..rule.clone() },
        EventLogRuleConfig { match_window_ms: 0, ..rule.clone() },
        EventLogRuleConfig { match_window_ms: 604_800_001, ..rule },
    ];
    for bad in bad_rules {
        assert!(bad.validate().is_err(), "must reject invalid rule {bad:?}");
    }
}

#[test]
fn al_13_unexpected_local_admin_strict_sid_and_boundaries() {
    let dev = device_id(4);
    let allowlist = LocalAdminAllowlist::default();

    assert_eq!(parse_windows_domain_rid("S-1-5-21-100-200-300-500"), Some(500));
    assert_eq!(parse_windows_domain_rid("S-1-5-21-100-200-300-512"), Some(512));
    assert_eq!(parse_windows_domain_rid("S-1-5-99-500"), None, "non-domain SID ending in -500 must NOT match");
    assert_eq!(parse_windows_domain_rid("evil-500"), None);

    let builtin = LocalAdmin {
        name: "Administrator".to_owned(),
        sid: Some("S-1-5-21-111-222-333-500".to_owned()),
        principal_type: PrincipalType::LocalUser,
        enabled: Some(true),
        source: AccountSource::LocalSam,
    };
    let spoofed = LocalAdmin {
        name: "Backdoor".to_owned(),
        sid: Some("S-1-5-99-500".to_owned()),
        principal_type: PrincipalType::LocalUser,
        enabled: Some(true),
        source: AccountSource::LocalSam,
    };

    // 0 unexpected -> Healthy
    let ok = Observed { status: ObservationStatus::Ok, value: Some(vec![builtin.clone()]), detail: None };
    assert_eq!(evaluate_unexpected_local_admins(&dev, &ok, &allowlist).1, MonitorEval::Healthy);

    // 1 unexpected (spoofed -500 SID) -> High
    let bad = Observed { status: ObservationStatus::Ok, value: Some(vec![builtin, spoofed]), detail: None };
    assert!(matches!(
        evaluate_unexpected_local_admins(&dev, &bad, &allowlist).1,
        MonitorEval::Failing { severity: AlertSeverity::High, .. }
    ));

    // Partial -> NoOpinion
    let partial = Observed { status: ObservationStatus::Partial, value: Some(Vec::new()), detail: None };
    assert_eq!(evaluate_unexpected_local_admins(&dev, &partial, &allowlist).1, MonitorEval::NoOpinion);
}

#[test]
fn al_14_2_df_62_old_and_unsupported_rule_reports_still_accept_global_recovery() {
    let device = device_id(1);
    let mut settings =
        BTreeMap::from([("asr_exclusions".to_owned(), setting_row(ComplianceState::Compliant, None, None))]);
    let rule = format!("asr_rule_exclusions.{}", ownrmm_policy::ASR_RULE_WMI_PERSISTENCE);
    for row in [None, Some(setting_row(ComplianceState::NotApplicable, None, Some("no_local_interface")))] {
        if let Some(row) = row {
            settings.insert(rule.clone(), row);
        }
        let mut report = sample_policy_report(settings.clone(), sample_defender_obs());
        for positive in [false, true] {
            if positive {
                report
                    .defender
                    .as_mut()
                    .expect("defender")
                    .unlisted_exclusions
                    .insert(ExclusionKind::AsrPath, UnlistedExclusionBucket { total_count: 1, entries: Vec::new() });
            }
            report.validate().expect("older report");
            let (_, key, verdict) = evaluate_defender_unauthorized_exclusions(&device, &report)
                .into_iter()
                .find(|(kind, _, _)| *kind == ExclusionKind::AsrPath)
                .expect("ASR");
            assert_eq!(key, format!("defender_unauthorized_exclusion:{device}:asr_exclusions"));
            if positive {
                assert!(matches!(verdict, MonitorEval::Failing { severity: AlertSeverity::High, .. }));
            } else {
                assert_eq!(verdict, MonitorEval::Healthy);
            }
        }
    }
}

#[test]
fn al_14_defender_monitors_exact_thresholds_and_fail_closed_exclusions_and_df_41() {
    let t_a = tenant_a();
    let dev = device_id(5);

    // 1. Signature age: 48h healthy, 49h failing (past 4h grace); 4h - 1ms grace healthy.
    let mut obs = sample_defender_obs();
    obs.signature_age_hours = Some(48);
    let (_, _, v48) = evaluate_defender_signature_age(&dev, &obs, 48, Some(T0 - 14_400_000), None, T0);
    assert_eq!(v48, MonitorEval::Healthy);
    obs.signature_age_hours = Some(49);
    let (_, _, v49_grace) = evaluate_defender_signature_age(&dev, &obs, 48, Some(T0 - 14_399_999), None, T0);
    assert_eq!(v49_grace, MonitorEval::Healthy, "1 ms before 4h grace must stay healthy");
    let (_, _, v49) = evaluate_defender_signature_age(&dev, &obs, 48, Some(T0 - 14_400_000), None, T0);
    assert!(matches!(v49, MonitorEval::Failing { severity: AlertSeverity::High, .. }));

    // 2. Unauthorized exclusions (`TM-21`, `DF-34`, `DF-59`, `DF-62`):
    //    - 1 unlisted path -> High; hidden (`NotAuditable`) or `Passive` or `DF-55` empty -> NoOpinion (never falsely resolves!).
    let mut def_excl = sample_defender_obs();
    def_excl.unlisted_exclusions.insert(
        ExclusionKind::Path,
        UnlistedExclusionBucket {
            total_count: 1,
            entries: vec![UnlistedExclusionEntry {
                value: "C:\\Temp\\evil".to_owned(),
                owner: Some(PolicyOwner::Unknown),
            }],
        },
    );
    let mut settings = BTreeMap::new();
    settings.insert("exclusion_paths".to_owned(), setting_row(ComplianceState::Compliant, None, None));
    settings
        .insert("exclusion_extensions".to_owned(), setting_row(ComplianceState::NotAuditable, None, Some("hidden")));
    let report = sample_policy_report(settings, def_excl);
    let excl_results = evaluate_defender_unauthorized_exclusions(&dev, &report);
    let by_kind: BTreeMap<ExclusionKind, &MonitorEval> = excl_results.iter().map(|(k, _, v)| (*k, v)).collect();
    assert!(matches!(by_kind[&ExclusionKind::Path], MonitorEval::Failing { severity: AlertSeverity::High, .. }));
    assert_eq!(by_kind[&ExclusionKind::Extension], &MonitorEval::NoOpinion, "hidden exclusion must yield NoOpinion");
    assert_eq!(by_kind[&ExclusionKind::Process], &MonitorEval::NoOpinion, "absent setting must yield NoOpinion");

    // 3. DF-41 managed_elsewhere: notifies on open, deduplicates identical owner, emits AuthorityChanged when owner flips!
    let mut s_gpo = BTreeMap::new();
    s_gpo.insert(
        "network_protection".to_owned(),
        setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::GroupPolicy), None),
    );
    let r_gpo = sample_policy_report(s_gpo, sample_defender_obs());
    let (me_key, v_gpo) = evaluate_defender_managed_elsewhere(&dev, &r_gpo);
    let cfg_me = MonitorPolicyConfig::for_kind(MonitorKind::DefenderManagedElsewhere);
    let open_me = evaluate_monitor(
        &t_a,
        &me_key,
        &cfg_me,
        &MonitorSnapshot::new(),
        &MonitorObservation { observed_at_ms: T0, observation_key: Some("me1".to_owned()), verdict: v_gpo.clone() },
        T0,
    )
    .expect("open me");
    assert_eq!(open_me.events.len(), 1);
    assert_eq!(open_me.events[0].event_kind, AlertEventKind::Opened);

    // Same owner on next cycle -> 0 events (DF-41: once, not in a loop).
    let repeat_me = evaluate_monitor(
        &t_a,
        &me_key,
        &cfg_me,
        &open_me.next,
        &MonitorObservation { observed_at_ms: T0 + 60_000, observation_key: Some("me2".to_owned()), verdict: v_gpo },
        T0 + 60_000,
    )
    .expect("repeat me");
    assert!(repeat_me.events.is_empty());

    // Owner changes from GroupPolicy -> Mdm -> emits AuthorityChanged once!
    let mut s_mdm = BTreeMap::new();
    s_mdm.insert(
        "network_protection".to_owned(),
        setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::Mdm), None),
    );
    let (_, v_mdm) = evaluate_defender_managed_elsewhere(&dev, &sample_policy_report(s_mdm, sample_defender_obs()));
    let changed_me = evaluate_monitor(
        &t_a,
        &me_key,
        &cfg_me,
        &repeat_me.next,
        &MonitorObservation { observed_at_ms: T0 + 120_000, observation_key: Some("me3".to_owned()), verdict: v_mdm },
        T0 + 120_000,
    )
    .expect("changed me");
    assert_eq!(changed_me.events.len(), 1);
    assert_eq!(changed_me.events[0].event_kind, AlertEventKind::AuthorityChanged);
    assert!(changed_me.events[0].notify_eligible);

    // 4. DF-49 defender_off requires 2 consecutive cycles.
    let mut s_off = BTreeMap::new();
    s_off.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));
    let (off_key, v_off) = evaluate_defender_off(&dev, &sample_policy_report(s_off, sample_defender_obs()));
    let cfg_off = MonitorPolicyConfig::for_kind(MonitorKind::DefenderOff);
    let off1 = evaluate_monitor(
        &t_a,
        &off_key,
        &cfg_off,
        &MonitorSnapshot::new(),
        &MonitorObservation { observed_at_ms: T0, observation_key: Some("off1".to_owned()), verdict: v_off.clone() },
        T0,
    )
    .expect("off1");
    assert_eq!(off1.next.phase, MonitorPhase::Debouncing);
    let off2 = evaluate_monitor(
        &t_a,
        &off_key,
        &cfg_off,
        &off1.next,
        &MonitorObservation { observed_at_ms: T0 + 60_000, observation_key: Some("off2".to_owned()), verdict: v_off },
        T0 + 60_000,
    )
    .expect("off2");
    assert_eq!(off2.next.phase, MonitorPhase::Open);

    // 5. DF-43 tamper protection: None -> NoOpinion (fail closed); Some(false) on Win11 -> Warning.
    let desired_on = MergedScalar {
        value: PolicyValue::Known(Toggle::On),
        lock: None,
        refused: Vec::new(),
        source: ProvenanceSource {
            level: PolicyLevel::Builtin,
            target: None,
            tag_priority: None,
            policy_id: None,
            policy_version: 1,
        },
    };
    let win11 = DeviceProfile {
        os_family: OsFamily::Windows,
        windows_role: Some(WindowsRole::Client),
        windows_build: Some(26_300),
        defender_modern_available: true,
        defender_modern_detail: None,
        security_center2_available: true,
        available_wmi_parameters: None,
        local_asr_rule_exclusions_supported: false,
    };
    let mut tp_unknown = sample_defender_obs();
    tp_unknown.tamper_protected = None;
    assert_eq!(evaluate_defender_tamper_protection(&dev, &tp_unknown, &desired_on, &win11).1, MonitorEval::NoOpinion);
    let mut tp_off = sample_defender_obs();
    tp_off.tamper_protected = Some(false);
    assert!(matches!(
        evaluate_defender_tamper_protection(&dev, &tp_off, &desired_on, &win11).1,
        MonitorEval::Failing { severity: AlertSeverity::Warning, .. }
    ));
}

#[test]
fn al_15_pending_reboot_and_al_16_secure_boot_exact_boundaries() {
    let t_a = tenant_a();
    let dev = device_id(6);

    // AL-15: 72h exact threshold (259_199_999 ms debounces; 259_200_000 ms opens).
    let cfg = MonitorPolicyConfig::for_kind(MonitorKind::PendingReboot);
    let (key, v_fail) = evaluate_pending_reboot(&dev, true, &[PendingRebootReason::WindowsUpdate]);
    let s1 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &MonitorSnapshot::new(),
        &MonitorObservation { observed_at_ms: T0, observation_key: Some("pr1".to_owned()), verdict: v_fail.clone() },
        T0,
    )
    .expect("pr1");
    assert_eq!(s1.next.phase, MonitorPhase::Debouncing);
    // Keep alive across 3 days (< 24h gaps) until 72h - 1ms.
    let s2 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s1.next,
        &MonitorObservation {
            observed_at_ms: T0 + 43_200_000,
            observation_key: Some("pr2".to_owned()),
            verdict: v_fail.clone(),
        },
        T0 + 43_200_000,
    )
    .expect("pr2");
    let s3 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s2.next,
        &MonitorObservation {
            observed_at_ms: T0 + 129_000_000,
            observation_key: Some("pr3".to_owned()),
            verdict: v_fail.clone(),
        },
        T0 + 129_000_000,
    )
    .expect("pr3");
    let s4 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s3.next,
        &MonitorObservation {
            observed_at_ms: T0 + 210_000_000,
            observation_key: Some("pr4".to_owned()),
            verdict: v_fail.clone(),
        },
        T0 + 210_000_000,
    )
    .expect("pr4");
    let at_m1 = T0 + PENDING_REBOOT_THRESHOLD_MS_DEFAULT - 1;
    let s_m1 = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s4.next,
        &MonitorObservation {
            observed_at_ms: at_m1,
            observation_key: Some("pr_m1".to_owned()),
            verdict: v_fail.clone(),
        },
        at_m1,
    )
    .expect("m1");
    assert_eq!(s_m1.next.phase, MonitorPhase::Debouncing);
    let at_exact = T0 + PENDING_REBOOT_THRESHOLD_MS_DEFAULT;
    let s_exact = evaluate_monitor(
        &t_a,
        &key,
        &cfg,
        &s_m1.next,
        &MonitorObservation { observed_at_ms: at_exact, observation_key: Some("pr_ex".to_owned()), verdict: v_fail },
        at_exact,
    )
    .expect("exact");
    assert_eq!(s_exact.next.phase, MonitorPhase::Open);

    // AL-16: Secure Boot 2023 certificates.
    let sb_ok = SecureBoot2023Readiness {
        firmware_capable: TriState::Yes,
        certificates_present: TriState::Yes,
        servicing_status: SecureBootServicingStatus::Updated,
        error_code: None,
        detail: None,
    };
    assert_eq!(evaluate_secure_boot_2023(&dev, &sb_ok).1, MonitorEval::Healthy);

    let sb_bios = SecureBoot2023Readiness {
        firmware_capable: TriState::No,
        certificates_present: TriState::No,
        servicing_status: SecureBootServicingStatus::NotApplicable,
        error_code: None,
        detail: None,
    };
    assert_eq!(evaluate_secure_boot_2023(&dev, &sb_bios).1, MonitorEval::Healthy);

    let sb_unknown = SecureBoot2023Readiness {
        firmware_capable: TriState::Yes,
        certificates_present: TriState::Unknown,
        servicing_status: SecureBootServicingStatus::Unknown,
        error_code: None,
        detail: None,
    };
    assert_eq!(evaluate_secure_boot_2023(&dev, &sb_unknown).1, MonitorEval::NoOpinion);

    let sb_missing = SecureBoot2023Readiness {
        firmware_capable: TriState::Yes,
        certificates_present: TriState::No,
        servicing_status: SecureBootServicingStatus::NotStarted,
        error_code: None,
        detail: None,
    };
    assert!(matches!(
        evaluate_secure_boot_2023(&dev, &sb_missing).1,
        MonitorEval::Failing { severity: AlertSeverity::Warning, .. }
    ));

    let sb_err = SecureBoot2023Readiness {
        firmware_capable: TriState::Yes,
        certificates_present: TriState::No,
        servicing_status: SecureBootServicingStatus::InProgress,
        error_code: Some(0x8007_0005),
        detail: None,
    };
    assert!(matches!(
        evaluate_secure_boot_2023(&dev, &sb_err).1,
        MonitorEval::Failing { severity: AlertSeverity::High, .. }
    ));
}

#[test]
fn al_17_site_offline_groups_ten_devices_restores_nine_keeps_one_visible_and_never_guesses_cause() {
    let t_a = tenant_a();
    let s1 = site_1();
    let cfg = SiteOfflineConfig::default();

    let devs: Vec<Id> = (1..=10).map(device_id).collect();

    // 1. At threshold - 1 ms (179_999 ms): all 10 are still online.
    let inputs_online: Vec<SiteOfflineDeviceInput> = devs
        .iter()
        .map(|id| SiteOfflineDeviceInput {
            device_id: id.clone(),
            last_seen_at_ms: Some(T0),
            revoked: false,
            agent_removed: false,
        })
        .collect();
    let r_before = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &MonitorSnapshot::new(),
        &inputs_online,
        &BTreeSet::new(),
        None,
        None,
        T0 + DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT - 1,
    )
    .expect("before threshold");
    assert!(r_before.offline_devices.is_empty());
    assert_eq!(r_before.eval.alert_mutation, AlertMutation::None);

    // 2. All 10 cross 180_000 ms -> ONE site incident opens with 60s coalescing hold & observation-only wording.
    let t_drop = T0 + DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT;
    let r_drop = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &r_before.eval.next,
        &inputs_online,
        &BTreeSet::new(),
        None,
        None,
        t_drop,
    )
    .expect("10 drop");
    assert_eq!(r_drop.offline_devices.len(), 10);
    assert_eq!(r_drop.newly_offline.len(), 10);
    let (alert_id, title, detail, notify_due) = match &r_drop.eval.alert_mutation {
        AlertMutation::Open { alert_id, severity, title, detail, notify_due_at_ms, .. } => {
            assert_eq!(*severity, AlertSeverity::High);
            (alert_id.clone(), title.clone(), detail.clone(), *notify_due_at_ms)
        }
        other => panic!("expected Open, got {other:?}"),
    };
    assert_eq!(notify_due, Some(t_drop + SITE_OFFLINE_COALESCE_MS_DEFAULT));
    assert_eq!(title, "10 devices lost connectivity at site");
    assert_eq!(detail.get("observation"), Some(&Value::Str("loss_of_connectivity".to_owned())));
    let lower_title = title.to_ascii_lowercase();
    for forbidden in ["power", "isp", "router", "network", "outage", "crash", "reboot"] {
        assert!(!lower_title.contains(forbidden), "title must not guess cause ({forbidden}): {title}");
    }
    assert_eq!(r_drop.eval.events.len(), 1);
    assert_eq!(r_drop.eval.events[0].event_kind, AlertEventKind::Opened);

    // 3. Restore 9 devices (D1..D9) after coalescing fired -> D10 stays visible, incident stays OPEN!
    let t_partial = t_drop + 120_000;
    let mut inputs_partial = inputs_online.clone();
    for dev in inputs_partial.iter_mut().take(9) {
        dev.last_seen_at_ms = Some(t_partial - 5_000);
    }
    let active_10: BTreeSet<Id> = devs.iter().cloned().collect();
    let r_partial = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &r_drop.eval.next,
        &inputs_partial,
        &active_10,
        Some(t_drop),
        Some(10),
        t_partial,
    )
    .expect("9 restored");
    assert_eq!(r_partial.offline_devices.len(), 1);
    assert_eq!(r_partial.offline_devices[0].0, devs[9]);
    assert_eq!(r_partial.newly_recovered.len(), 9);
    assert_eq!(r_partial.eval.next.phase, MonitorPhase::Open);
    match &r_partial.eval.alert_mutation {
        AlertMutation::UpdateActive { alert_id: aid, severity, title, detail, .. } => {
            assert_eq!(aid, &alert_id);
            assert_eq!(*severity, AlertSeverity::Warning);
            assert_eq!(title.as_deref(), Some("1 device lost connectivity at site"));
            let d = detail.as_ref().expect("detail");
            assert_eq!(d.get("offline_device_count"), Some(&Value::Int(1)));
        }
        other => panic!("expected UpdateActive, got {other:?}"),
    }
    assert_eq!(r_partial.eval.events.len(), 1);
    assert_eq!(r_partial.eval.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
    assert!(!r_partial.eval.events[0].notify_eligible);

    // 4. Restore the 10th device -> incident resolves cleanly!
    let t_all = t_partial + 60_000;
    let mut inputs_all = inputs_partial;
    inputs_all[9].last_seen_at_ms = Some(t_all - 5_000);
    let active_1: BTreeSet<Id> = [devs[9].clone()].into_iter().collect();
    let r_all = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &r_partial.eval.next,
        &inputs_all,
        &active_1,
        Some(t_drop),
        Some(1),
        t_all,
    )
    .expect("all restored");
    assert!(r_all.offline_devices.is_empty());
    assert_eq!(r_all.eval.next.phase, MonitorPhase::Healthy);
    assert!(matches!(
        r_all.eval.alert_mutation,
        AlertMutation::Resolve { reason: AlertResolvedReason::Recovered, clear_notify: false, .. }
    ));

    // 5. Coalesced-away recovery (all 10 recover at +30s < 60s coalesce window) advances delivery_watermark_seq!
    let t_fast_rec = t_drop + 30_000;
    let inputs_fast_rec: Vec<SiteOfflineDeviceInput> = devs
        .iter()
        .map(|id| SiteOfflineDeviceInput {
            device_id: id.clone(),
            last_seen_at_ms: Some(t_fast_rec - 1_000),
            revoked: false,
            agent_removed: false,
        })
        .collect();
    let r_coalesced = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &r_drop.eval.next,
        &inputs_fast_rec,
        &active_10,
        Some(t_drop),
        Some(10),
        t_fast_rec,
    )
    .expect("coalesced recovery");
    assert!(matches!(
        r_coalesced.eval.alert_mutation,
        AlertMutation::Resolve { clear_notify: true, delivery_watermark_seq: 2, .. }
    ));
    assert!(!r_coalesced.eval.events[0].notify_eligible);
}

#[test]
fn al_14_6_df_60_defender_server_undeclared_evaluator_and_drift_staleness() {
    let dev = device_id(0x60);

    let server_profile = DeviceProfile {
        os_family: OsFamily::Windows,
        windows_role: Some(WindowsRole::Server),
        windows_build: Some(20_348),
        defender_modern_available: true,
        defender_modern_detail: None,
        security_center2_available: false,
        available_wmi_parameters: None,
        local_asr_rule_exclusions_supported: false,
    };
    let client_profile = DeviceProfile {
        os_family: OsFamily::Windows,
        windows_role: Some(WindowsRole::Client),
        windows_build: Some(26_100),
        defender_modern_available: true,
        defender_modern_detail: None,
        security_center2_available: true,
        available_wmi_parameters: None,
        local_asr_rule_exclusions_supported: false,
    };

    let setting_with_desired =
        |state: ComplianceState, reason: Option<&str>, desired: Option<Value>| PolicySettingReport {
            state,
            reason: reason.map(str::to_owned),
            owner: None,
            desired,
            actual: None,
            unmet_dependencies: Vec::new(),
        };

    // 1. Pinned defaults & DF-65 drift-interval staleness (`15m -> 33m`, `30m -> 66m`, `60m -> 132m`).
    let cfg_default = MonitorPolicyConfig::for_kind(MonitorKind::DefenderServerUndeclared);
    assert_eq!(cfg_default.debounce_samples, 1);
    assert_eq!(cfg_default.debounce_ms, 0);
    assert_eq!(cfg_default.recovery_samples, 1);
    assert_eq!(cfg_default.recovery_ms, 0);
    assert_eq!(cfg_default.reopen_window_ms, 3_600_000);
    assert_eq!(cfg_default.flap_window_ms, 7_200_000);
    assert_eq!(cfg_default.flap_enter_transitions, 4);
    assert_eq!(cfg_default.flap_clear_ms, 3_600_000);
    assert_eq!(cfg_default.stale_after_ms, 3_960_000);
    assert_eq!(
        MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderServerUndeclared, 15).stale_after_ms,
        1_980_000
    );
    assert_eq!(
        MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderServerUndeclared, 60).stale_after_ms,
        7_920_000
    );

    // 2. Windows Server undeclared + enforce -> Warning with expected flat plain-text detail.
    let mut server_undeclared = BTreeMap::new();
    server_undeclared.insert(
        "realtime_protection".to_owned(),
        setting_row(ComplianceState::NotEnforced, None, Some("server_antivirus_undeclared")),
    );
    server_undeclared.insert(
        "behavior_monitoring".to_owned(),
        setting_row(ComplianceState::NotEnforced, None, Some("server_antivirus_undeclared")),
    );
    server_undeclared.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(ComplianceState::Compliant, None, Some(Value::Str("undeclared".to_owned()))),
    );
    let mut obs_server = sample_defender_obs();
    obs_server.security_center_available = None;
    let (dedup_key, verdict) = evaluate_defender_server_undeclared(
        &dev,
        &sample_policy_report(server_undeclared.clone(), obs_server.clone()),
        &server_profile,
    );
    assert_eq!(dedup_key, format!("defender_server_undeclared:{dev}"));
    match verdict {
        MonitorEval::Failing { severity, title, detail, owners_digest } => {
            assert_eq!(severity, AlertSeverity::Warning);
            assert_eq!(title, "Primary antivirus is undeclared; Defender is not enforced");
            assert_eq!(owners_digest, None);
            assert_eq!(detail.get("reason"), Some(&Value::Str("server_antivirus_undeclared".to_owned())));
            assert_eq!(detail.get("undeclared_settings"), Some(&Value::Int(2)));
            assert_eq!(detail.get("server_primary_antivirus"), Some(&Value::Str("undeclared".to_owned())));
            assert_eq!(detail.get("security_center_available"), None);
            assert_eq!(detail.get("windows_role"), Some(&Value::Str("server".to_owned())));
            assert_eq!(
                detail.get("action_required"),
                Some(&Value::Str(
                    "Declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site.".to_owned()
                ))
            );
        }
        other => panic!("expected Failing for server undeclared, got {other:?}"),
    }

    // 3. Unknown or non-string `server_primary_antivirus.desired` sanitizes to `"unknown"` (`AL-2`, `DF-58`).
    for bad_desired in [Value::Str("<script>alert(1)</script>".to_owned()), Value::Bool(true), Value::Int(42)] {
        let mut s = server_undeclared.clone();
        s.insert(
            "server_primary_antivirus".to_owned(),
            setting_with_desired(ComplianceState::Compliant, None, Some(bad_desired)),
        );
        match evaluate_defender_server_undeclared(&dev, &sample_policy_report(s, obs_server.clone()), &server_profile).1
        {
            MonitorEval::Failing { detail, .. } => {
                assert_eq!(detail.get("server_primary_antivirus"), Some(&Value::Str("unknown".to_owned())));
            }
            other => panic!("expected Failing with sanitized unknown, got {other:?}"),
        }
    }

    // 4. Declaring `defender` or `third_party` recovers cleanly to Healthy.
    let mut s_defender = BTreeMap::new();
    s_defender.insert("realtime_protection".to_owned(), setting_row(ComplianceState::Compliant, None, None));
    s_defender.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(ComplianceState::Compliant, None, Some(Value::Str("defender".to_owned()))),
    );
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_defender, obs_server.clone()),
            &server_profile
        )
        .1,
        MonitorEval::Healthy
    );

    let mut s_third_party = BTreeMap::new();
    s_third_party.insert(
        "realtime_protection".to_owned(),
        setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::OtherAntivirus), None),
    );
    s_third_party.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(ComplianceState::Compliant, None, Some(Value::Str("third_party".to_owned()))),
    );
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_third_party, obs_server.clone()),
            &server_profile
        )
        .1,
        MonitorEval::Healthy
    );

    // 5. `observe` mode (`DF-64`) reports `NotEnforced(observation_only)` -> Healthy (suppresses & recovers).
    let mut s_observe = BTreeMap::new();
    s_observe.insert(
        "realtime_protection".to_owned(),
        setting_row(ComplianceState::NotEnforced, None, Some("observation_only")),
    );
    s_observe.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(ComplianceState::Compliant, None, Some(Value::Str("undeclared".to_owned()))),
    );
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_observe, obs_server.clone()),
            &server_profile
        )
        .1,
        MonitorEval::Healthy
    );

    // 6. `DefenderOff` while undeclared -> NoOpinion; `DefenderOff` with `defender`/`third_party` declared -> Healthy.
    let mut s_off_undeclared = BTreeMap::new();
    s_off_undeclared.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));
    s_off_undeclared.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(ComplianceState::Compliant, None, Some(Value::Str("undeclared".to_owned()))),
    );
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_off_undeclared, obs_server.clone()),
            &server_profile
        )
        .1,
        MonitorEval::NoOpinion
    );

    for declared in ["defender", "third_party"] {
        let mut s_off_declared = BTreeMap::new();
        s_off_declared.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));
        s_off_declared.insert(
            "server_primary_antivirus".to_owned(),
            setting_with_desired(ComplianceState::Compliant, None, Some(Value::Str(declared.to_owned()))),
        );
        assert_eq!(
            evaluate_defender_server_undeclared(
                &dev,
                &sample_policy_report(s_off_declared, obs_server.clone()),
                &server_profile
            )
            .1,
            MonitorEval::Healthy
        );
    }

    // 7. `DF-48` Windows client with WSC unavailable -> Failing with client-WSC static `action_required`.
    let mut obs_client_no_wsc = sample_defender_obs();
    obs_client_no_wsc.security_center_available = Some(false);
    let mut s_client_no_wsc = BTreeMap::new();
    s_client_no_wsc.insert(
        "realtime_protection".to_owned(),
        setting_row(ComplianceState::NotEnforced, None, Some("server_antivirus_undeclared")),
    );
    match evaluate_defender_server_undeclared(
        &dev,
        &sample_policy_report(s_client_no_wsc, obs_client_no_wsc),
        &client_profile,
    )
    .1
    {
        MonitorEval::Failing { severity, detail, .. } => {
            assert_eq!(severity, AlertSeverity::Warning);
            assert_eq!(detail.get("security_center_available"), Some(&Value::Bool(false)));
            assert_eq!(detail.get("windows_role"), Some(&Value::Str("client".to_owned())));
            assert_eq!(detail.get("server_primary_antivirus"), Some(&Value::Str("undeclared".to_owned())));
            assert_eq!(
                detail.get("action_required"),
                Some(&Value::Str(
                    "Restore the Windows Security Center service on this client, or declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site.".to_owned()
                ))
            );
        }
        other => panic!("expected Failing for client with WSC unavailable, got {other:?}"),
    }

    // 8. `DF-48` client whose WSC recovered (`security_center_available = Some(true)` + `server_primary_antivirus`
    //    `NotApplicable(server_only)`) resolves cleanly even while Defender is `DefenderOff`!
    let mut obs_client_wsc_ok = sample_defender_obs();
    obs_client_wsc_ok.security_center_available = Some(true);
    let mut s_client_wsc_off = BTreeMap::new();
    s_client_wsc_off.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));
    s_client_wsc_off.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(
            ComplianceState::NotApplicable,
            Some("server_only"),
            Some(Value::Str("undeclared".to_owned())),
        ),
    );
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_client_wsc_off, obs_client_wsc_ok.clone()),
            &client_profile
        )
        .1,
        MonitorEval::Healthy
    );

    // Without WSC available (e.g. `Some(false)`), a client reporting `DefenderOff` while undeclared stays `NoOpinion`.
    let mut obs_client_wsc_down = obs_client_wsc_ok;
    obs_client_wsc_down.security_center_available = Some(false);
    let mut s_client_wsc_down_off = BTreeMap::new();
    s_client_wsc_down_off
        .insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));
    s_client_wsc_down_off.insert(
        "server_primary_antivirus".to_owned(),
        setting_with_desired(
            ComplianceState::NotApplicable,
            Some("server_only"),
            Some(Value::Str("undeclared".to_owned())),
        ),
    );
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_client_wsc_down_off, obs_client_wsc_down),
            &client_profile
        )
        .1,
        MonitorEval::NoOpinion
    );

    // 9. `status_read_error` (`DF-10`) yields `NoOpinion` so transient errors never falsely clear.
    let mut s_read_err = BTreeMap::new();
    s_read_err
        .insert("realtime_protection".to_owned(), setting_row(ComplianceState::Error, None, Some("status_read_error")));
    assert_eq!(
        evaluate_defender_server_undeclared(
            &dev,
            &sample_policy_report(s_read_err, obs_server.clone()),
            &server_profile
        )
        .1,
        MonitorEval::NoOpinion
    );

    // 10. `DF-55` empty / missing `policy_sha256` / wrong `family` / missing `defender` all yield `NoOpinion`.
    let empty_report = sample_policy_report(BTreeMap::new(), obs_server.clone());
    assert_eq!(evaluate_defender_server_undeclared(&dev, &empty_report, &server_profile).1, MonitorEval::NoOpinion);

    let mut no_sha = sample_policy_report(server_undeclared.clone(), obs_server.clone());
    no_sha.policy_sha256 = None;
    assert_eq!(evaluate_defender_server_undeclared(&dev, &no_sha, &server_profile).1, MonitorEval::NoOpinion);

    let mut wrong_family = sample_policy_report(server_undeclared.clone(), obs_server.clone());
    wrong_family.family = "windows_update".to_owned();
    assert_eq!(evaluate_defender_server_undeclared(&dev, &wrong_family, &server_profile).1, MonitorEval::NoOpinion);

    let mut no_defender = sample_policy_report(server_undeclared, obs_server);
    no_defender.defender = None;
    assert_eq!(evaluate_defender_server_undeclared(&dev, &no_defender, &server_profile).1, MonitorEval::NoOpinion);
}

#[test]
fn al_17_2_f106_reopened_site_outage_coalesces_away_and_boundaries_hold() {
    let t_a = tenant_a();
    let s1 = site_1();
    let cfg = SiteOfflineConfig::default();
    let d1 = device_id(1);
    let active_1: BTreeSet<Id> = [d1.clone()].into_iter().collect();

    let offline_input = |seen_ms: u64| {
        vec![SiteOfflineDeviceInput {
            device_id: d1.clone(),
            last_seen_at_ms: Some(seen_ms),
            revoked: false,
            agent_removed: false,
        }]
    };

    // Episode 1: open at T1, deliver seq 1, recover at T1 + 120s, deliver seq 2.
    let t1 = T0 + DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT;
    let r_open = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &MonitorSnapshot::new(),
        &offline_input(T0),
        &BTreeSet::new(),
        None,
        None,
        t1,
    )
    .expect("open");
    assert_eq!(r_open.eval.events[0].seq, 1);
    assert_eq!(r_open.eval.events[0].notify_after_ms, Some(t1 + SITE_OFFLINE_COALESCE_MS_DEFAULT));

    let mut snap = r_open.eval.next;
    snap.delivery_watermark_seq = 1;
    snap.notify_due_at_ms = None;

    let t1_rec = t1 + 120_000;
    let r_rec1 = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &snap,
        &offline_input(t1_rec - 1_000),
        &active_1,
        Some(t1),
        Some(1),
        t1_rec,
    )
    .expect("rec1");
    assert_eq!(r_rec1.eval.events[0].seq, 2);

    let mut snap2 = r_rec1.eval.next;
    snap2.delivery_watermark_seq = 2;
    snap2.notify_due_at_ms = None;

    // Episode 2: reopen in place at T2 (`delivery_watermark_seq == 2`, `reopened` is seq 3).
    // Place T2 inside `reopen_window_ms` (1_800_000 ms) from `t1_rec`, while `t1` has aged out of
    // `flap_window_ms` (1_800_000 ms) so recovery stays at 3 transitions (< 4) and does not enter flapping.
    let t2 = t1_rec + 1_700_000;
    let r_reopen = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &snap2,
        &offline_input(t2 - DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT),
        &BTreeSet::new(),
        None,
        None,
        t2,
    )
    .expect("reopen");
    assert_eq!(r_reopen.eval.events[0].event_kind, AlertEventKind::Reopened);
    assert_eq!(r_reopen.eval.events[0].seq, 3);
    assert_eq!(r_reopen.eval.events[0].notify_after_ms, Some(t2 + SITE_OFFLINE_COALESCE_MS_DEFAULT));
    assert_eq!(r_reopen.eval.next.opened_or_reopened_seq, 3);
    assert!(r_reopen.eval.next.opened_or_reopened_notify_eligible);
    assert_eq!(r_reopen.eval.next.opened_or_reopened_notify_after_ms, Some(t2 + SITE_OFFLINE_COALESCE_MS_DEFAULT));
    assert!(matches!(
        r_reopen.eval.alert_mutation,
        AlertMutation::Reopen { notify_due_at_ms: Some(due), .. } if due == t2 + SITE_OFFLINE_COALESCE_MS_DEFAULT
    ));

    // 1. Recover at T2 + 30s (< 60s): MUST coalesce away even though delivery_watermark_seq == 2!
    let t2_fast = t2 + 30_000;
    let r_fast = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &r_reopen.eval.next,
        &offline_input(t2_fast - 1_000),
        &active_1,
        Some(t2),
        Some(1),
        t2_fast,
    )
    .expect("fast recovery");
    assert!(
        matches!(
            r_fast.eval.alert_mutation,
            AlertMutation::Resolve { clear_notify: true, delivery_watermark_seq: 4, opened_or_reopened_seq: 3, .. }
        ),
        "reopened outage recovering at +30s must coalesce away: {:?}",
        r_fast.eval.alert_mutation
    );
    assert!(r_fast.eval.events[0].suppressed && !r_fast.eval.events[0].notify_eligible);
    assert_eq!(r_fast.eval.events[0].notify_after_ms, None);

    // 2. Exact boundary +60s: MUST NOT coalesce away.
    let t2_exact = t2 + SITE_OFFLINE_COALESCE_MS_DEFAULT;
    let r_exact = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg,
        &r_reopen.eval.next,
        &offline_input(t2_exact - 1_000),
        &active_1,
        Some(t2),
        Some(1),
        t2_exact,
    )
    .expect("exact 60s recovery");
    assert!(matches!(r_exact.eval.alert_mutation, AlertMutation::Resolve { clear_notify: false, .. }));
    assert!(!r_exact.eval.events[0].suppressed && r_exact.eval.events[0].notify_eligible);

    // 3. `coalesce_ms = 0` with backward clock (e.g. `notify_due_at_ms > now_ms` from clock step): MUST NOT coalesce away.
    let mut cfg_zero = cfg;
    cfg_zero.coalesce_ms = 0;
    let mut snap_skew = r_reopen.eval.next.clone();
    snap_skew.notify_due_at_ms = Some(t2 + 120_000);
    let r_zero = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg_zero,
        &snap_skew,
        &offline_input(t2_fast - 1_000),
        &active_1,
        Some(t2),
        Some(1),
        t2_fast,
    )
    .expect("zero coalesce");
    assert!(matches!(r_zero.eval.alert_mutation, AlertMutation::Resolve { clear_notify: false, .. }));
    assert!(!r_zero.eval.events[0].suppressed && r_zero.eval.events[0].notify_eligible);
}

#[test]
fn al_6_3_al_7_2_f239_flap_entry_on_site_reopen_does_not_delay_flapping_suppressed() {
    let t_a = tenant_a();
    let s1 = site_1();
    let cfg = SiteOfflineConfig::default();
    let d1 = device_id(1);
    let active_1: BTreeSet<Id> = [d1.clone()].into_iter().collect();

    let dev = |seen_ms: u64| {
        vec![SiteOfflineDeviceInput {
            device_id: d1.clone(),
            last_seen_at_ms: Some(seen_ms),
            revoked: false,
            agent_removed: false,
        }]
    };

    let mut cfg_flap = cfg;
    cfg_flap.state_machine.flap_enter_transitions = 3;

    let t1 = T0 + DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT;
    let r1 = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg_flap,
        &MonitorSnapshot::new(),
        &dev(T0),
        &BTreeSet::new(),
        None,
        None,
        t1,
    )
    .expect("open 1");
    let t2 = t1 + 120_000;
    let r2 =
        evaluate_site_offline(&t_a, &s1, &cfg_flap, &r1.eval.next, &dev(t2 - 1_000), &active_1, Some(t1), Some(1), t2)
            .expect("rec 1");
    let t3 = t2 + 200_000;
    let r3 = evaluate_site_offline(
        &t_a,
        &s1,
        &cfg_flap,
        &r2.eval.next,
        &dev(t3 - DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT),
        &BTreeSet::new(),
        None,
        None,
        t3,
    )
    .expect("reopen enters flap");
    assert!(r3.eval.next.flapping);
    assert_eq!(r3.eval.events.len(), 2);
    assert_eq!(r3.eval.events[0].event_kind, AlertEventKind::Reopened);
    assert!(!r3.eval.events[0].notify_eligible);
    assert_eq!(r3.eval.events[0].notify_after_ms, None);
    assert_eq!(r3.eval.events[1].event_kind, AlertEventKind::FlappingSuppressed);
    assert!(r3.eval.events[1].notify_eligible);
    assert_eq!(r3.eval.events[1].notify_after_ms, None);
    assert!(
        matches!(r3.eval.alert_mutation, AlertMutation::Reopen { notify_due_at_ms: Some(due), .. } if due == t3),
        "AL-7.2 flap entry on reopen must schedule immediate notification (now_ms={t3}), not +60s: {:?}",
        r3.eval.alert_mutation
    );
}

#[test]
fn al_17_2_h05_02_persisted_count_divergence_triggers_site_group_updated_without_bumping_occurrences() {
    let t_a = tenant_a();
    let s1 = site_1();
    let cfg = SiteOfflineConfig::default();
    let d1 = device_id(1);
    let d2 = device_id(2);
    let t1 = T0 + DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT;
    let both = vec![
        SiteOfflineDeviceInput {
            device_id: d1.clone(),
            last_seen_at_ms: Some(T0),
            revoked: false,
            agent_removed: false,
        },
        SiteOfflineDeviceInput {
            device_id: d2.clone(),
            last_seen_at_ms: Some(T0),
            revoked: false,
            agent_removed: false,
        },
    ];
    let r_open =
        evaluate_site_offline(&t_a, &s1, &cfg, &MonitorSnapshot::new(), &both, &BTreeSet::new(), None, None, t1)
            .expect("open 2");
    assert!(matches!(r_open.eval.alert_mutation, AlertMutation::Open { severity: AlertSeverity::High, .. }));

    // Simulate synchronous member closure (revoke / confirmed uninstall / site move of d2):
    // `active_member_ids` already has only `{d1}`, `devices` only has `d1` offline, while persisted alert detail still says `2`.
    let only_d1 = vec![SiteOfflineDeviceInput {
        device_id: d1.clone(),
        last_seen_at_ms: Some(T0),
        revoked: false,
        agent_removed: false,
    }];
    let active_d1: BTreeSet<Id> = [d1.clone()].into_iter().collect();
    let r_shrink =
        evaluate_site_offline(&t_a, &s1, &cfg, &r_open.eval.next, &only_d1, &active_d1, Some(t1), Some(2), t1 + 10_000)
            .expect("shrink");
    assert!(r_shrink.newly_offline.is_empty() && r_shrink.newly_recovered.is_empty());
    assert_eq!(r_shrink.eval.events.len(), 1);
    assert_eq!(r_shrink.eval.events[0].event_kind, AlertEventKind::SiteGroupUpdated);
    assert!(!r_shrink.eval.events[0].notify_eligible);
    assert!(matches!(
        &r_shrink.eval.alert_mutation,
        AlertMutation::UpdateActive {
            severity: AlertSeverity::Warning,
            title: Some(title),
            bump_occurrences: false,
            bump_version: true,
            ..
        } if title == "1 device lost connectivity at site"
    ));
}

#[test]
fn h03_04_al_14_3_al_14_4_al_14_6_read_errors_yield_no_opinion() {
    let dev = device_id(42);
    let server_profile = DeviceProfile {
        os_family: ownrmm_proto::encoding::OsFamily::Windows,
        windows_role: Some(WindowsRole::Server),
        windows_build: Some(17763),
        defender_modern_available: true,
        defender_modern_detail: None,
        security_center2_available: false,
        available_wmi_parameters: None,
        local_asr_rule_exclusions_supported: false,
    };

    for reason in ["status_read_error", "security_center_read_error"] {
        let mut settings = BTreeMap::new();
        settings.insert("realtime_protection".to_owned(), setting_row(ComplianceState::Error, None, Some(reason)));
        let report = sample_policy_report(settings, sample_defender_obs());

        assert_eq!(
            evaluate_defender_off(&dev, &report).1,
            MonitorEval::NoOpinion,
            "H03-04 AL-14.4: {reason} must yield NoOpinion so open defender_off alerts never falsely resolve"
        );
        assert_eq!(
            evaluate_defender_managed_elsewhere(&dev, &report).1,
            MonitorEval::NoOpinion,
            "H03-04 AL-14.3: {reason} must yield NoOpinion so open defender_managed_elsewhere alerts never falsely resolve"
        );
        assert_eq!(
            evaluate_defender_server_undeclared(&dev, &report, &server_profile).1,
            MonitorEval::NoOpinion,
            "H03-04 AL-14.6: {reason} must yield NoOpinion so open defender_server_undeclared alerts never falsely resolve"
        );
    }
}
