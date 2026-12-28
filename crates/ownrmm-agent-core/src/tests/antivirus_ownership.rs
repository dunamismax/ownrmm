//! Comprehensive cross-platform tests for `P2.3a · Detect antivirus ownership` (`DF-11`, `DF-12`,
//! `DF-15`, `DF-45`–`DF-49`, `DF-60`, `PR-92`–`PR-96`, `PR-173`, `MT-96`, `TM-19`–`TM-21`).
//!
//! Covers every `P2.3a` requirement:
//! 1. Windows Security Center product decoding (`on`, `off`, `snoozed`, `expired`; `up_to_date` / `out_of_date`;
//!    Defender self-name filtering; control-char/empty sanitization; unknown/error fail-safe).
//! 2. No antivirus provider registered (with Defender off, passive, and active).
//! 3. Windows Security Center unavailable on a Windows 10/11 client (including runtime loss after `hello`
//!    reported `security_center2: true`) -> judged as Windows Server per `DF-48`/`DF-60` AND reported in its
//!    own right via `security_center_available: false`.
//! 4. Stale third-party AV registration (`off`, `expired`, `snoozed`) alongside Defender off, passive, and active.
//! 5. Defender passive across all `ProtectionManagement.dll` strings (`Passive Mode`, `Passive`, `Passive mode`,
//!    `SxS Passive Mode`, `Passive Audit Mode`, `EDR Block Mode` without `ForceDefenderPassiveMode == 0`) beside
//!    an `on` third-party AV (`managed_elsewhere(other_antivirus)` — NEVER `drift`, zero writes, `DF-15`
//!    signature freshness still checked) vs without one (`defender_off`, zero writes, `DF-49` applies), plus
//!    `EDR Block Mode` with `ForceDefenderPassiveMode == 0` (`Active`) and `DisableAntiSpyware = 1` (`Off`).
//! 6. Windows Server explicit `server_primary_antivirus` declaration matrix (`undeclared`, `third_party`,
//!    `defender`).
//! 7. Unknown vs Unprotected reported separately (unreadable Defender status -> `error(status_read_error)` +
//!    `AntivirusOwnership::Unknown(DefenderStatusUnreadable)` vs confirmed unprotected -> `defender_off` +
//!    `AntivirusOwnership::Unprotected(...)`, and Server/WSC-unavailable undeclared -> `not_enforced` +
//!    `AntivirusOwnership::Unknown(...)`).
//! 8. `DF-49` two-consecutive-cycles-without-protection alert condition + 5-minute startup grace window
//!    (not firing during grace or on cycle 1, firing on cycle 2 running, resetting on recovery or transient
//!    unknown status, NOT firing on Windows Server with `server_primary_antivirus = third_party`, and NOT
//!    prematurely skipping startup grace on a WSC-capable client inheriting tenant `server_primary_antivirus =
//!    third_party`).

use std::collections::BTreeMap;

use ownrmm_policy::{
    ComplianceState, DefenderCompileInput, DefenderLayer, DefenderRunningMode, DeviceProfile, PolicyOwner,
    SIGNATURE_ALERT_GRACE_MS, compile_defender,
};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, PolicySet, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0,
    DefenderPolicyDocument, ProvenanceSource, ScalarOverride, ServerPrimaryAntivirus,
};
use ownrmm_proto::policy_report::{AntivirusRegistrationState, PolicyReport, RegisteredAntivirus};
use ownrmm_proto::sign::{KeyFamily, SigningKey};

use crate::agent::{AgentLoop, AgentLoopConfig};
use crate::clock::MonotonicClock;
use crate::defender::{
    AntivirusOwnership, AntivirusUnknownReason, AntivirusUnprotectedReason, DefenderEnforcementScope,
    DefenderEnforcementState, DefenderObservationContext, Df49NoAntivirusTracker, WscProductDecodeOutcome,
    decode_wsc_product_fields, enforce_defender_cycle, evaluate_defender_observation, is_defender_product_name,
    is_other_antivirus_active, parse_cim_datetime_utc_ms, report_counts_as_df49_unprotected,
};
use crate::os::{KeyCustody, KeySlot};
use crate::policy_engine::DEFAULT_STARTUP_GRACE_MS;
use crate::sim::{SimulatedDefenderBackend, SimulatedDriver};
use crate::store::{AgentStore, IdentityState, SpoolLimits, validate_policy_set};

fn sample_id(suffix: u8) -> Id {
    Id::parse(&format!("23232323-2222-4333-8444-5555555555{suffix:02x}")).expect("valid sample UUID")
}

fn win11_os_and_caps(wsc_available: bool) -> (OsInfo, BTreeMap<String, Capability>) {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 11 Pro".to_owned(),
        version: "26H2".to_owned(),
        build: "26300.10253".to_owned(),
        edition: "Professional".to_owned(),
        arch: Arch::X86_64,
    };
    let mut caps = BTreeMap::new();
    caps.insert("defender_modern".to_owned(), Capability { available: true, value: None, detail: None });
    caps.insert("security_center2".to_owned(), Capability { available: wsc_available, value: None, detail: None });
    (os, caps)
}

fn server_2019_os_and_caps() -> (OsInfo, BTreeMap<String, Capability>) {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows Server 2019 Standard".to_owned(),
        version: "1809".to_owned(),
        build: "17763.9625".to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    };
    let mut caps = BTreeMap::new();
    caps.insert("defender_modern".to_owned(), Capability { available: true, value: None, detail: None });
    caps.insert("security_center2".to_owned(), Capability { available: false, value: None, detail: None });
    (os, caps)
}

fn win11_profile(wsc_available: bool) -> DeviceProfile {
    let (os, caps) = win11_os_and_caps(wsc_available);
    DeviceProfile::from_hello(&os, &caps)
}

fn server_2019_profile() -> DeviceProfile {
    let (os, caps) = server_2019_os_and_caps();
    DeviceProfile::from_hello(&os, &caps)
}

struct CompiledPolicy {
    settings: CompiledDefenderSettings,
    sha256: Sha256Hex,
    policy_set: PolicySet,
}

fn compile_policy(device_id: Id, doc: DefenderPolicyDocument) -> CompiledPolicy {
    let compiled = compile_defender(&DefenderCompileInput {
        device_id,
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers: vec![DefenderLayer {
            source: ProvenanceSource::tenant(&sample_id(0xa0), sample_id(0xa1), 1),
            document: doc,
        }],
    })
    .expect("compile Defender policy");
    let CompiledFamily::Defender { settings, .. } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender family")
    else {
        panic!("the defender family")
    };
    CompiledPolicy { settings: (**settings).clone(), sha256: compiled.sha256, policy_set: compiled.to_policy_set(1) }
}

fn default_ctx(seq: u64, now_ms: i64) -> DefenderObservationContext {
    DefenderObservationContext::read_only(
        sample_id(u8::try_from(seq).unwrap_or(1)),
        seq,
        now_ms,
        InventoryTimeSource::ServerEstimate,
        SIGNATURE_ALERT_GRACE_MS + 60_000,
    )
}

fn assert_wire_roundtrip(report: &PolicyReport) {
    report.validate().expect("PR-173 report validates");
    let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
    let wire = framed.encode(&EffectiveLimits::BUILT_IN).expect("PR-173 encodes");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("PR-173 decodes");
    assert_eq!(decoded, framed);
}

fn assert_all_applicable_defender_settings_state(
    report: &PolicyReport,
    expected_state: ComplianceState,
    expected_owner: Option<PolicyOwner>,
    expected_reason: Option<&str>,
) {
    let managed_keys = [
        "realtime_protection",
        "behavior_monitoring",
        "ioav_protection",
        "script_scanning",
        "network_protection",
        "pua_protection",
        "cloud_protection",
        "block_at_first_sight",
        "sample_submission",
        "cloud_block_level",
        "cloud_extended_timeout_s",
        "asr_exclusions",
        "exclusion_paths",
        "exclusion_extensions",
        "exclusion_processes",
        "exclusion_ip_addresses",
    ];
    for key in managed_keys {
        let entry = &report.settings[key];
        assert_eq!(
            entry.state, expected_state,
            "setting {key} expected {expected_state:?}, got {:?} (reason={:?}, owner={:?})",
            entry.state, entry.reason, entry.owner
        );
        assert_eq!(entry.owner, expected_owner, "setting {key} owner mismatch");
        assert_eq!(entry.reason.as_deref(), expected_reason, "setting {key} reason mismatch");
        assert_ne!(entry.state, ComplianceState::Drift, "setting {key} must never report drift here");
    }
}

fn seed_enrolled_agent_with_policy(
    driver: &SimulatedDriver,
    device_id: &Id,
    policy_set: &PolicySet,
    startup_grace_ms: u64,
) -> AgentLoop {
    let seed = [0x23u8; 32];
    driver.keys.store_seed(KeySlot::Active, &seed).expect("store active seed");
    let pk = SigningKey::from_seed(KeyFamily::Device, &seed).public_key().to_bytes();
    let (mut store, _) = AgentStore::open(&driver.storage, &driver.policy_schemas, SpoolLimits::DEFAULT, &*driver.rng)
        .expect("open store");
    store
        .save_identity(
            &driver.storage,
            IdentityState::Enrolled {
                device_id: device_id.clone(),
                public_key: pk,
                revoked: false,
                pending_reenroll: None,
            },
            &*driver.rng,
        )
        .expect("save identity");
    let verified =
        validate_policy_set(policy_set, Some(device_id), &driver.policy_schemas, 262_144).expect("valid policy set");
    store.save_policy(&driver.storage, verified, &*driver.rng).expect("save policy");

    let mut cfg = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = startup_grace_ms;
    AgentLoop::open(cfg, driver).expect("open AgentLoop")
}

// ---------------------------------------------------------------------------------------------------------
// 1. WSC `IWscProduct` field decoder & Defender self-name filtering (`DF-48`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_48_wsc_product_field_decoding_and_defender_name_filtering() {
    // All four WSC_SECURITY_PRODUCT_STATE enum values + both WSC_SECURITY_SIGNATURE_STATUS values.
    let WscProductDecodeOutcome::Decoded(on_fresh) =
        decode_wsc_product_fields("Microsoft Defender Antivirus", Some(0), Some(1))
    else {
        panic!("expected Decoded(on_fresh)");
    };
    assert_eq!(on_fresh.name, "Microsoft Defender Antivirus");
    assert_eq!(on_fresh.state, AntivirusRegistrationState::On);
    assert_eq!(on_fresh.signatures_up_to_date, Some(true));

    let WscProductDecodeOutcome::Decoded(off_stale) =
        decode_wsc_product_fields("  CrowdStrike Falcon Sensor \t", Some(1), Some(0))
    else {
        panic!("expected Decoded(off_stale)");
    };
    assert_eq!(off_stale.name, "CrowdStrike Falcon Sensor");
    assert_eq!(off_stale.state, AntivirusRegistrationState::Off);
    assert_eq!(off_stale.signatures_up_to_date, Some(false));

    let WscProductDecodeOutcome::Decoded(snoozed) = decode_wsc_product_fields("Bitdefender Endpoint", Some(2), None)
    else {
        panic!("expected Decoded(snoozed)");
    };
    assert_eq!(snoozed.state, AntivirusRegistrationState::Snoozed);
    assert_eq!(snoozed.signatures_up_to_date, None);

    let WscProductDecodeOutcome::Decoded(expired) = decode_wsc_product_fields("Legacy AV", Some(3), Some(0)) else {
        panic!("expected Decoded(expired)");
    };
    assert_eq!(expired.state, AntivirusRegistrationState::Expired);
    assert_eq!(expired.signatures_up_to_date, Some(false));

    // Unrecognized/error `get_SignatureStatus` keeps the product with `signatures_up_to_date: None` (no partial error).
    let WscProductDecodeOutcome::Decoded(sig_unknown) =
        decode_wsc_product_fields("Signature Unknown AV", Some(0), Some(42))
    else {
        panic!("expected Decoded for unrecognized signature status");
    };
    assert_eq!(sig_unknown.state, AntivirusRegistrationState::On);
    assert_eq!(sig_unknown.signatures_up_to_date, None);

    // `H03-04` (`DF-48`): unknown/error state code for non-Defender products never fabricates `Off`.
    assert_eq!(
        decode_wsc_product_fields("Unknown State AV", Some(99), Some(42)),
        WscProductDecodeOutcome::UnreadableProduct
    );
    assert_eq!(decode_wsc_product_fields("Error State AV", None, None), WscProductDecodeOutcome::UnreadableProduct);

    // `H03-04` (`DF-48`): Defender's own unreadable/unknown WSC state is omitted without setting partial_read_error.
    assert_eq!(
        decode_wsc_product_fields("Microsoft Defender Antivirus", None, Some(1)),
        WscProductDecodeOutcome::UnreadableDefenderState
    );
    assert_eq!(
        decode_wsc_product_fields("Windows Defender", Some(99), Some(1)),
        WscProductDecodeOutcome::UnreadableDefenderState
    );

    // Control characters stripped; empty/whitespace-only names return `UnreadableProduct`.
    assert_eq!(decode_wsc_product_fields("   \0\r\n  ", Some(0), Some(1)), WscProductDecodeOutcome::UnreadableProduct);
    let WscProductDecodeOutcome::Decoded(sanitized) = decode_wsc_product_fields("Acme\0AV\nPro", Some(0), Some(1))
    else {
        panic!("expected Decoded(sanitized)");
    };
    assert_eq!(sanitized.name, "AcmeAV Pro");

    // Defender itself never counts as "another antivirus" (`DF-48`), regardless of case or whitespace.
    assert!(is_defender_product_name("Windows Defender"));
    assert!(is_defender_product_name("  microsoft defender antivirus  "));
    assert!(!is_defender_product_name("Microsoft Defender ThirdParty Wrapper"));
    assert!(!is_other_antivirus_active(std::slice::from_ref(&on_fresh)));
    assert!(!is_other_antivirus_active(&[off_stale, snoozed, expired]));
    assert!(is_other_antivirus_active(&[on_fresh, sanitized]));
}

// ---------------------------------------------------------------------------------------------------------
// 2. No antivirus provider registered (`DF-46`, `DF-48`, `DF-49`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_46_df_48_no_antivirus_provider_registered_off_passive_and_active() {
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let compiled = compile_policy(
        sample_id(0x01),
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(42)), ..Default::default() },
    );
    let profile = win11_profile(true);

    // 2a. WSC available, zero providers registered, Defender OFF -> confirmed Unprotected (`defender_off`), 0 writes.
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.security_center_available = Some(true);
    backend.snapshot.registered_antivirus.clear();
    if let Some(st) = backend.status_mut() {
        st.am_service_enabled = Some(false);
        st.antivirus_enabled = Some(false);
        st.am_running_mode = Some("Not running".to_owned());
        st.is_tamper_protected = Some(false);
    }
    backend.snapshot.preferences = Err("MSFT_MpPreference skipped: Defender service not running".to_owned());
    backend.snapshot.registry.disable_antispyware_gpo = Some(Some(1));

    let mut state = DefenderEnforcementState::default();
    let out = enforce_defender_cycle(
        &mut backend,
        &compiled.settings,
        compiled.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &default_ctx(1, now_ms),
        &mut state,
        DefenderEnforcementScope::All,
    )
    .expect("no-provider Defender off");
    assert_eq!(out.writes_attempted, 0, "DF-46: zero writes when Defender is off");
    assert!(backend.recorded_writes.is_empty());
    assert_eq!(
        out.evaluation.antivirus_ownership,
        AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv)
    );
    assert!(out.evaluation.antivirus_ownership.is_unprotected());
    assert!(!out.evaluation.antivirus_ownership.is_unknown());
    assert_all_applicable_defender_settings_state(&out.evaluation.report, ComplianceState::DefenderOff, None, None);
    let obs = out.evaluation.report.defender.as_ref().expect("defender obs");
    assert_eq!(obs.security_center_available, Some(true));
    assert!(obs.registered_antivirus.is_empty());
    assert_eq!(obs.running_mode, DefenderRunningMode::Off);
    assert_eq!(obs.raw_running_mode.as_deref(), Some("Not running"));
    assert_eq!(obs.disable_antispyware_gpo, Some(true));
    assert!(report_counts_as_df49_unprotected(&out.evaluation.report, &profile, &compiled.settings));
    assert_wire_roundtrip(&out.evaluation.report);

    // 2b. WSC available, zero providers registered, Defender ACTIVE -> DefenderActive, enforces normally.
    let mut active_backend = SimulatedDefenderBackend::default_win11();
    active_backend.snapshot.security_center_available = Some(true);
    active_backend.snapshot.registered_antivirus.clear();
    if let Some(st) = active_backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = active_backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(10);
    }
    let mut state2 = DefenderEnforcementState::default();
    let out_active = enforce_defender_cycle(
        &mut active_backend,
        &compiled.settings,
        compiled.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &default_ctx(2, now_ms),
        &mut state2,
        DefenderEnforcementScope::All,
    )
    .expect("no-provider Defender active");
    assert!(out_active.writes_attempted > 0, "active Defender must enforce policy even if WSC list is empty");
    assert_eq!(out_active.evaluation.antivirus_ownership, AntivirusOwnership::DefenderActive);
    assert!(!report_counts_as_df49_unprotected(&out_active.evaluation.report, &profile, &compiled.settings));
    assert_wire_roundtrip(&out_active.evaluation.report);
}

// ---------------------------------------------------------------------------------------------------------
// 3. Windows Security Center unavailable on client (`DF-48`, `DF-60`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_48_df_60_client_with_security_center_unavailable_judged_as_server_and_reported() {
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    // Even if `hello` initially reported `security_center2: true`, losing WSC at runtime (`security_center_available =
    // Some(false)`) MUST immediately fall back to server declaration rules (`DF-48`, `DF-60`).
    let hello_client_profile = win11_profile(true);

    // 3a. Built-in `undeclared` + Defender Active -> `Unknown(SecurityCenterUnavailable)`,
    //     `not_enforced(server_antivirus_undeclared)`, ZERO writes, `security_center_available: false` reported!
    let undeclared_policy = compile_policy(
        sample_id(0x02),
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(33)), ..Default::default() },
    );
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.security_center_available = Some(false);
    backend.snapshot.registered_antivirus.clear();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(10);
    }
    let mut state = DefenderEnforcementState::default();
    let out_undec = enforce_defender_cycle(
        &mut backend,
        &undeclared_policy.settings,
        undeclared_policy.sha256,
        DEFENDER_SCHEMA_V1_0,
        &hello_client_profile,
        &default_ctx(1, now_ms),
        &mut state,
        DefenderEnforcementScope::All,
    )
    .expect("client WSC unavailable undeclared");
    assert_eq!(out_undec.writes_attempted, 0, "DF-48/DF-60: zero writes on client without WSC when undeclared");
    assert_eq!(
        out_undec.evaluation.antivirus_ownership,
        AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterUnavailable)
    );
    assert!(out_undec.evaluation.antivirus_ownership.is_unknown());
    assert!(!out_undec.evaluation.antivirus_ownership.is_unprotected());
    assert_all_applicable_defender_settings_state(
        &out_undec.evaluation.report,
        ComplianceState::NotEnforced,
        None,
        Some("server_antivirus_undeclared"),
    );
    assert_eq!(
        out_undec.evaluation.report.settings["server_primary_antivirus"].state,
        ComplianceState::Compliant,
        "DF-48: server_primary_antivirus becomes applicable when client WSC is unavailable"
    );
    let obs = out_undec.evaluation.report.defender.as_ref().expect("defender obs");
    assert_eq!(
        obs.security_center_available,
        Some(false),
        "DF-48: WSC unavailability must be reported in its own right"
    );
    assert!(obs.registered_antivirus.is_empty());
    assert!(!report_counts_as_df49_unprotected(
        &out_undec.evaluation.report,
        &hello_client_profile,
        &undeclared_policy.settings
    ));
    assert_wire_roundtrip(&out_undec.evaluation.report);

    // 3b. Client without WSC + explicit `server_primary_antivirus = third_party` -> `OtherAntivirusDeclared`,
    //     `managed_elsewhere(other_antivirus)`, ZERO writes, NO DF-49 even when Defender is Off!
    let third_party_policy = compile_policy(
        sample_id(0x02),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
            ..Default::default()
        },
    );
    if let Some(st) = backend.status_mut() {
        st.am_service_enabled = Some(false);
        st.am_running_mode = Some("Not running".to_owned());
    }
    let out_tp = enforce_defender_cycle(
        &mut backend,
        &third_party_policy.settings,
        third_party_policy.sha256,
        DEFENDER_SCHEMA_V1_0,
        &hello_client_profile,
        &default_ctx(2, now_ms),
        &mut state,
        DefenderEnforcementScope::All,
    )
    .expect("client WSC unavailable third_party");
    assert_eq!(out_tp.writes_attempted, 0);
    assert_eq!(out_tp.evaluation.antivirus_ownership, AntivirusOwnership::OtherAntivirusDeclared);
    assert_all_applicable_defender_settings_state(
        &out_tp.evaluation.report,
        ComplianceState::ManagedElsewhere,
        Some(PolicyOwner::OtherAntivirus),
        None,
    );
    assert!(!report_counts_as_df49_unprotected(
        &out_tp.evaluation.report,
        &hello_client_profile,
        &third_party_policy.settings
    ));
    assert_wire_roundtrip(&out_tp.evaluation.report);

    // 3c. Client without WSC + explicit `server_primary_antivirus = defender` + Defender Active -> enforces!
    let defender_policy = compile_policy(
        sample_id(0x02),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
            cloud_extended_timeout_s: Some(ScalarOverride::unlocked(33)),
            ..Default::default()
        },
    );
    if let Some(st) = backend.status_mut() {
        st.am_service_enabled = Some(true);
        st.am_running_mode = Some("Normal".to_owned());
    }
    let out_def = enforce_defender_cycle(
        &mut backend,
        &defender_policy.settings,
        defender_policy.sha256,
        DEFENDER_SCHEMA_V1_0,
        &hello_client_profile,
        &default_ctx(3, now_ms),
        &mut state,
        DefenderEnforcementScope::All,
    )
    .expect("client WSC unavailable defender");
    assert!(out_def.writes_attempted > 0, "explicit defender declaration must enforce even when WSC is unavailable");
    assert_eq!(out_def.evaluation.antivirus_ownership, AntivirusOwnership::DefenderActive);
    assert_eq!(backend.prefs_mut().expect("prefs").cloud_extended_timeout_s, Some(33));
    assert_wire_roundtrip(&out_def.evaluation.report);
}

// ---------------------------------------------------------------------------------------------------------
// 4. Stale third-party AV registration (`off` / `expired` / `snoozed`) alongside Defender off, passive, active
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_46_df_48_stale_third_party_registration_does_not_mask_unprotected_or_block_active_defender() {
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let compiled = compile_policy(
        sample_id(0x03),
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(44)), ..Default::default() },
    );
    let profile = win11_profile(true);

    for stale_state in
        [AntivirusRegistrationState::Off, AntivirusRegistrationState::Expired, AntivirusRegistrationState::Snoozed]
    {
        // 4a. Stale third-party AV + Defender OFF -> NOT managed_elsewhere; confirmed Unprotected (`defender_off`)!
        let mut backend_off = SimulatedDefenderBackend::default_win11();
        backend_off.snapshot.registered_antivirus = vec![
            RegisteredAntivirus {
                name: "Microsoft Defender Antivirus".to_owned(),
                state: AntivirusRegistrationState::Off,
                signatures_up_to_date: Some(true),
            },
            RegisteredAntivirus {
                name: "Old Vendor AV".to_owned(),
                state: stale_state,
                signatures_up_to_date: Some(false),
            },
        ];
        if let Some(st) = backend_off.status_mut() {
            st.am_service_enabled = Some(false);
            st.am_running_mode = Some("Not running".to_owned());
        }
        let mut state = DefenderEnforcementState::default();
        let out_off = enforce_defender_cycle(
            &mut backend_off,
            &compiled.settings,
            compiled.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &default_ctx(1, now_ms),
            &mut state,
            DefenderEnforcementScope::All,
        )
        .expect("stale av + defender off");
        assert_eq!(out_off.writes_attempted, 0);
        assert_eq!(
            out_off.evaluation.antivirus_ownership,
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv),
            "stale state {stale_state:?} must NEVER be treated as active third-party protection"
        );
        assert_all_applicable_defender_settings_state(
            &out_off.evaluation.report,
            ComplianceState::DefenderOff,
            None,
            None,
        );
        let obs = out_off.evaluation.report.defender.as_ref().expect("defender obs");
        assert_eq!(obs.registered_antivirus.len(), 2, "all WSC entries including stale ones must be reported");
        assert_eq!(obs.registered_antivirus[1].state, stale_state);
        assert_eq!(obs.registered_antivirus[1].signatures_up_to_date, Some(false));
        assert!(report_counts_as_df49_unprotected(&out_off.evaluation.report, &profile, &compiled.settings));
        assert_wire_roundtrip(&out_off.evaluation.report);

        // 4b. Stale third-party AV + Defender ACTIVE -> Defender owns protection and enforces policy!
        let mut backend_act = SimulatedDefenderBackend::default_win11();
        backend_act.snapshot.registered_antivirus = vec![
            RegisteredAntivirus {
                name: "Microsoft Defender Antivirus".to_owned(),
                state: AntivirusRegistrationState::On,
                signatures_up_to_date: Some(true),
            },
            RegisteredAntivirus {
                name: "Old Vendor AV".to_owned(),
                state: stale_state,
                signatures_up_to_date: Some(false),
            },
        ];
        if let Some(st) = backend_act.status_mut() {
            st.is_tamper_protected = Some(false);
        }
        if let Some(prefs) = backend_act.prefs_mut() {
            prefs.cloud_extended_timeout_s = Some(15);
        }
        let mut state_act = DefenderEnforcementState::default();
        let out_act = enforce_defender_cycle(
            &mut backend_act,
            &compiled.settings,
            compiled.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &default_ctx(2, now_ms),
            &mut state_act,
            DefenderEnforcementScope::All,
        )
        .expect("stale av + defender active");
        assert!(out_act.writes_attempted > 0, "stale {stale_state:?} entry must not block active Defender");
        assert_eq!(out_act.evaluation.antivirus_ownership, AntivirusOwnership::DefenderActive);
        assert_eq!(backend_act.prefs_mut().expect("prefs").cloud_extended_timeout_s, Some(44));
        assert!(!report_counts_as_df49_unprotected(&out_act.evaluation.report, &profile, &compiled.settings));
        assert_wire_roundtrip(&out_act.evaluation.report);
    }
}

// ---------------------------------------------------------------------------------------------------------
// 5. Defender passive (all `ProtectionManagement.dll` strings + `EDR Block Mode`) beside `on` AV vs alone
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_12_df_15_df_45_df_46_defender_passive_beside_third_party_vs_unprotected_and_edr_block_mode() {
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let stale_sig_raw = "20261217100000.000000+000"; // 74 hours old (> 48h built-in, DF-15!)
    let compiled = compile_policy(
        sample_id(0x04),
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(45)), ..Default::default() },
    );
    let profile = win11_profile(true);

    let passive_modes = [
        "Passive Mode",
        "Passive",
        "Passive mode",
        "SxS Passive Mode",
        "Passive Audit Mode",
        "EDR Block Mode", // without ForceDefenderPassiveMode == 0 -> Passive (`DF-12`)
    ];

    for raw_mode in passive_modes {
        // 5a. Passive Defender BESIDE an `on` third-party AV -> `managed_elsewhere(other_antivirus)`, NEVER drift,
        //     ZERO Defender writes, DF-15 signature age STILL evaluated, DF-49 does NOT fire!
        let mut backend_coexist = SimulatedDefenderBackend::default_win11();
        backend_coexist.snapshot.registered_antivirus = vec![
            RegisteredAntivirus {
                name: "Microsoft Defender Antivirus".to_owned(),
                state: AntivirusRegistrationState::Snoozed,
                signatures_up_to_date: Some(false),
            },
            RegisteredAntivirus {
                name: "Datto EDR AV".to_owned(),
                state: AntivirusRegistrationState::On,
                signatures_up_to_date: Some(true),
            },
        ];
        if let Some(st) = backend_coexist.status_mut() {
            st.am_service_enabled = Some(true);
            st.am_running_mode = Some(raw_mode.to_owned());
            st.realtime_protection_enabled = Some(true); // DF-45: can read true in passive mode with zero AV enforcement
            st.signature_last_updated_raw = Some(stale_sig_raw.to_owned());
            st.is_tamper_protected = Some(false);
        }
        if let Some(prefs) = backend_coexist.prefs_mut() {
            // Deliberately drifted settings to prove ZERO writes and NEVER reported as `drift`!
            prefs.disable_realtime_monitoring = Some(true);
            prefs.cloud_extended_timeout_s = Some(5);
        }
        let mut state = DefenderEnforcementState::default();
        let out_coexist = enforce_defender_cycle(
            &mut backend_coexist,
            &compiled.settings,
            compiled.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &default_ctx(1, now_ms),
            &mut state,
            DefenderEnforcementScope::All,
        )
        .expect("passive beside third party");
        assert_eq!(out_coexist.writes_attempted, 0, "DF-46: zero writes while {raw_mode} beside third-party AV");
        assert_eq!(out_coexist.evaluation.actual.running_mode, DefenderRunningMode::Passive);
        assert_eq!(out_coexist.evaluation.antivirus_ownership, AntivirusOwnership::OtherAntivirusActive);
        assert_all_applicable_defender_settings_state(
            &out_coexist.evaluation.report,
            ComplianceState::ManagedElsewhere,
            Some(PolicyOwner::OtherAntivirus),
            None,
        );
        assert!(out_coexist.evaluation.signature_age_alert, "DF-15: passive mode still checks signature age");
        assert!(!report_counts_as_df49_unprotected(&out_coexist.evaluation.report, &profile, &compiled.settings));
        assert_wire_roundtrip(&out_coexist.evaluation.report);

        // 5b. Passive Defender WITHOUT any `on` third-party AV -> confirmed Unprotected (`defender_off`), ZERO writes,
        //     DF-49 APPLIES!
        let mut backend_alone = SimulatedDefenderBackend::default_win11();
        backend_alone.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::Off,
            signatures_up_to_date: Some(true),
        }];
        if let Some(st) = backend_alone.status_mut() {
            st.am_service_enabled = Some(true);
            st.am_running_mode = Some(raw_mode.to_owned());
            st.is_tamper_protected = Some(false);
        }
        let mut state2 = DefenderEnforcementState::default();
        let out_alone = enforce_defender_cycle(
            &mut backend_alone,
            &compiled.settings,
            compiled.sha256,
            DEFENDER_SCHEMA_V1_0,
            &profile,
            &default_ctx(2, now_ms),
            &mut state2,
            DefenderEnforcementScope::All,
        )
        .expect("passive without third party");
        assert_eq!(out_alone.writes_attempted, 0, "DF-46: zero writes while {raw_mode} without third-party AV");
        assert_eq!(out_alone.evaluation.actual.running_mode, DefenderRunningMode::Passive);
        assert_eq!(
            out_alone.evaluation.antivirus_ownership,
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderPassiveNoOtherAv)
        );
        assert_all_applicable_defender_settings_state(
            &out_alone.evaluation.report,
            ComplianceState::DefenderOff,
            None,
            None,
        );
        assert!(report_counts_as_df49_unprotected(&out_alone.evaluation.report, &profile, &compiled.settings));
        assert_wire_roundtrip(&out_alone.evaluation.report);
    }

    // 5c. `EDR Block Mode` WITH `ForceDefenderPassiveMode == 0` -> Active (`DF-12`), enforces policy!
    let mut backend_edr_active = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend_edr_active.status_mut() {
        st.am_service_enabled = Some(true);
        st.am_running_mode = Some("EDR Block Mode".to_owned());
        st.is_tamper_protected = Some(false);
    }
    backend_edr_active.snapshot.registry.force_defender_passive_mode = Some(0);
    if let Some(prefs) = backend_edr_active.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(12);
    }
    let mut state_edr = DefenderEnforcementState::default();
    let out_edr = enforce_defender_cycle(
        &mut backend_edr_active,
        &compiled.settings,
        compiled.sha256,
        DEFENDER_SCHEMA_V1_0,
        &profile,
        &default_ctx(3, now_ms),
        &mut state_edr,
        DefenderEnforcementScope::All,
    )
    .expect("EDR Block Mode with ForceDefenderPassiveMode=0");
    assert_eq!(out_edr.evaluation.actual.running_mode, DefenderRunningMode::Active);
    assert_eq!(out_edr.evaluation.antivirus_ownership, AntivirusOwnership::DefenderActive);
    assert!(out_edr.writes_attempted > 0);
    assert_eq!(backend_edr_active.prefs_mut().expect("prefs").cloud_extended_timeout_s, Some(45));
    assert_wire_roundtrip(&out_edr.evaluation.report);
}

// ---------------------------------------------------------------------------------------------------------
// 6. Unknown vs Unprotected reported separately (`P2.3a`, `DF-10`, `DF-46`, `DF-49`, `DF-56`, `DF-60`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_46_df_49_df_60_unknown_and_unprotected_reported_separately() {
    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let compiled = compile_policy(sample_id(0x05), DefenderPolicyDocument::default());
    let client_profile = win11_profile(true);
    let server_profile = server_2019_profile();

    // 6a. UNKNOWN (Defender status unreadable: WMI timeout / access denied while `defender_modern_available = true`,
    //     no other AV `on`):
    //     - Zero writes (`DF-4`)
    //     - `AntivirusOwnership::Unknown(DefenderStatusUnreadable)`
    //     - Wire settings report `ComplianceState::Error` with `reason = "status_read_error"` — NEVER `defender_off`!
    //     - Does NOT count toward `DF-49` (unknown != confirmed unprotected)!
    let mut unreadable_backend = SimulatedDefenderBackend::default_win11();
    unreadable_backend.snapshot.defender_modern_available = true;
    unreadable_backend.snapshot.status = Err("MSFT_MpComputerStatus: WMI query timed out".to_owned());
    unreadable_backend.snapshot.registered_antivirus.clear();
    let mut state = DefenderEnforcementState::default();
    let out_unknown = enforce_defender_cycle(
        &mut unreadable_backend,
        &compiled.settings,
        compiled.sha256,
        DEFENDER_SCHEMA_V1_0,
        &client_profile,
        &default_ctx(1, now_ms),
        &mut state,
        DefenderEnforcementScope::All,
    )
    .expect("unreadable Defender status");
    assert_eq!(out_unknown.writes_attempted, 0, "DF-4: zero writes when Defender status is unreadable");
    assert_eq!(
        out_unknown.evaluation.antivirus_ownership,
        AntivirusOwnership::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable)
    );
    assert!(out_unknown.evaluation.antivirus_ownership.is_unknown());
    assert!(!out_unknown.evaluation.antivirus_ownership.is_unprotected());
    assert_all_applicable_defender_settings_state(
        &out_unknown.evaluation.report,
        ComplianceState::Error,
        None,
        Some("status_read_error"),
    );
    assert!(
        !out_unknown.evaluation.report.settings.values().any(|s| s.state == ComplianceState::DefenderOff),
        "P2.3a: unreadable status must report error(status_read_error), never defender_off"
    );
    assert!(!report_counts_as_df49_unprotected(&out_unknown.evaluation.report, &client_profile, &compiled.settings));
    assert_wire_roundtrip(&out_unknown.evaluation.report);

    // 6b. UNKNOWN (Windows Server with `server_primary_antivirus = undeclared` and Defender Active):
    //     - Zero writes (`DF-60`)
    //     - `AntivirusOwnership::Unknown(ServerAntivirusUndeclared)`
    //     - Wire settings report `NotEnforced(server_antivirus_undeclared)` — distinct from `DefenderOff`!
    let mut srv_backend = SimulatedDefenderBackend::default_win11();
    srv_backend.snapshot.security_center_available = Some(false);
    srv_backend.snapshot.registered_antivirus.clear();
    let mut srv_state = DefenderEnforcementState::default();
    let out_srv_unknown = enforce_defender_cycle(
        &mut srv_backend,
        &compiled.settings,
        compiled.sha256,
        DEFENDER_SCHEMA_V1_0,
        &server_profile,
        &default_ctx(2, now_ms),
        &mut srv_state,
        DefenderEnforcementScope::All,
    )
    .expect("server undeclared");
    assert_eq!(out_srv_unknown.writes_attempted, 0);
    assert_eq!(
        out_srv_unknown.evaluation.antivirus_ownership,
        AntivirusOwnership::Unknown(AntivirusUnknownReason::ServerAntivirusUndeclared)
    );
    assert!(out_srv_unknown.evaluation.antivirus_ownership.is_unknown());
    assert!(!out_srv_unknown.evaluation.antivirus_ownership.is_unprotected());
    assert_all_applicable_defender_settings_state(
        &out_srv_unknown.evaluation.report,
        ComplianceState::NotEnforced,
        None,
        Some("server_antivirus_undeclared"),
    );
    assert!(!report_counts_as_df49_unprotected(
        &out_srv_unknown.evaluation.report,
        &server_profile,
        &compiled.settings
    ));
    assert_wire_roundtrip(&out_srv_unknown.evaluation.report);

    // 6c. UNPROTECTED (Windows client with Defender cleanly observed Off and no other AV):
    //     - Zero writes (`DF-46`)
    //     - `AntivirusOwnership::Unprotected(DefenderOffNoOtherAv)`
    //     - Wire settings report `ComplianceState::DefenderOff`!
    //     - Counts toward `DF-49`!
    let mut off_snap = SimulatedDefenderBackend::default_win11().snapshot;
    off_snap.registered_antivirus.clear();
    if let Ok(ref mut st) = off_snap.status {
        st.am_service_enabled = Some(false);
        st.am_running_mode = Some("Not running".to_owned());
    }
    let eval_unprotected = evaluate_defender_observation(
        &off_snap,
        Some(&compiled.settings),
        Some(compiled.sha256),
        DEFENDER_SCHEMA_V1_0,
        &client_profile,
        &default_ctx(3, now_ms),
    )
    .expect("confirmed unprotected");
    assert_eq!(
        eval_unprotected.antivirus_ownership,
        AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv)
    );
    assert!(eval_unprotected.antivirus_ownership.is_unprotected());
    assert!(!eval_unprotected.antivirus_ownership.is_unknown());
    assert_all_applicable_defender_settings_state(&eval_unprotected.report, ComplianceState::DefenderOff, None, None);
    assert!(report_counts_as_df49_unprotected(&eval_unprotected.report, &client_profile, &compiled.settings));
    assert_wire_roundtrip(&eval_unprotected.report);

    // 6d. Pure Df49NoAntivirusTracker check: Unknown resets/does not increment; 2 consecutive Unprotected fires.
    let mut tracker = Df49NoAntivirusTracker::new();
    assert!(!tracker.record_cycle(AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv)));
    assert_eq!(tracker.consecutive_unprotected_cycles(), 1);
    assert!(!tracker.record_cycle(AntivirusOwnership::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable)));
    assert_eq!(tracker.consecutive_unprotected_cycles(), 0, "unknown status must never complete a DF-49 pair");
    assert!(
        !tracker.record_cycle(AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderPassiveNoOtherAv))
    );
    assert!(tracker.record_cycle(AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv)));
    assert_eq!(tracker.consecutive_unprotected_cycles(), 2);
    assert!(tracker.alert_due());
    assert!(!tracker.record_cycle(AntivirusOwnership::OtherAntivirusActive));
    assert_eq!(tracker.consecutive_unprotected_cycles(), 0);
}

// ---------------------------------------------------------------------------------------------------------
// 7. `DF-49` end-to-end via `AgentLoop`: 5-minute startup grace, cycle 1 vs cycle 2, recovery, and Server `third_party`
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p2_3a_df_49_startup_grace_two_consecutive_cycles_and_server_third_party_exemption() {
    // Part A: Windows 11 client with Defender OFF and no other AV:
    //   - During 5-minute startup grace (`0..300_000 ms`): ZERO reports emitted, `DF-49` does NOT fire.
    //   - At `t = 300_000 ms` (cycle 1): emits `defender_off` report, `consecutive == 1`, `DF-49` does NOT fire!
    //   - After one drift interval (cycle 2): emits second `defender_off` report, `consecutive == 2`, `DF-49` FIRES!
    //   - When a third-party AV turns `on` (cycle 3): reports `managed_elsewhere(other_antivirus)` with 0 writes,
    //     `consecutive == 0`, `DF-49` clears!
    let client_id = sample_id(0x10);
    let client_policy = compile_policy(
        client_id.clone(),
        DefenderPolicyDocument {
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            // Deliberately inherit `server_primary_antivirus = third_party` on a WSC-capable client to prove
            // `probe_startup_grace_ready` does NOT skip the 5-minute grace when `server_primary_antivirus` is
            // `not_applicable(server_only)` (`DF-48`, `DF-60`).
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
            ..Default::default()
        },
    );
    let mut client_backend = SimulatedDefenderBackend::default_win11();
    client_backend.snapshot.security_center_available = Some(true);
    client_backend.snapshot.registered_antivirus.clear();
    if let Some(st) = client_backend.status_mut() {
        st.am_service_enabled = Some(false);
        st.am_running_mode = Some("Not running".to_owned());
    }
    let mut client_driver = SimulatedDriver::new(2301).with_defender_backend(client_backend);
    let mut client_agent = seed_enrolled_agent_with_policy(
        &client_driver,
        &client_id,
        &client_policy.policy_set,
        DEFAULT_STARTUP_GRACE_MS,
    );

    // Tick at t=0 and t=299_000ms (1 second before 5-minute grace expires): still in startup grace!
    client_agent.tick_policy_offline(&mut client_driver);
    assert_eq!(client_agent.store().policy_store().queued_len(), 0, "DF-49: no report during startup grace at t=0");
    assert!(!client_agent.policy_engine().df49_no_antivirus_alert());

    client_driver.clock.advance_both_ms(DEFAULT_STARTUP_GRACE_MS - 1_000);
    client_agent.tick_policy_offline(&mut client_driver);
    assert_eq!(
        client_agent.store().policy_store().queued_len(),
        0,
        "DF-49: must still wait at t=299s even when tenant policy sets server_primary_antivirus=third_party on a WSC client"
    );
    assert_eq!(client_agent.policy_engine().df49_consecutive_unprotected_cycles(), 0);
    assert!(!client_agent.policy_engine().df49_no_antivirus_alert());

    // Advance 1s to t=300_000ms (5 minutes): grace ends, Cycle 1 runs -> 1 unprotected cycle, NO DF-49 alert yet!
    client_driver.clock.advance_both_ms(1_000);
    client_agent.tick_policy_offline(&mut client_driver);
    assert_eq!(client_agent.store().policy_store().queued_len(), 1);
    assert_eq!(client_agent.policy_engine().df49_consecutive_unprotected_cycles(), 1);
    assert!(!client_agent.policy_engine().df49_no_antivirus_alert(), "DF-49 must NOT fire after only 1 cycle");
    assert_eq!(
        client_agent.policy_engine().last_antivirus_ownership(),
        Some(AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv))
    );

    // Advance past 15-min drift interval: Cycle 2 runs -> 2 consecutive unprotected cycles -> DF-49 FIRES!
    let next_due = client_agent.policy_engine().next_cycle_mono_ms().expect("next deadline");
    let now_mono = client_driver.clock.now_ms();
    client_driver.clock.advance_both_ms(next_due.saturating_sub(now_mono).saturating_add(1));
    client_agent.tick_policy_offline(&mut client_driver);
    assert_eq!(client_agent.store().policy_store().queued_len(), 2);
    assert_eq!(client_agent.policy_engine().df49_consecutive_unprotected_cycles(), 2);
    assert!(
        client_agent.policy_engine().df49_no_antivirus_alert(),
        "DF-49 MUST fire on cycle 2 running with Defender not active and no other AV"
    );

    // Verify wire reports emitted across cycles 1 & 2 independently confirm DF-49 on the server side (`DF-62`).
    let client_profile = DeviceProfile::from_hello(&client_driver.os_info, &client_driver.capabilities);
    let queued = client_agent.store().policy_store().queued_reports();
    assert!(report_counts_as_df49_unprotected(&queued[0], &client_profile, &client_policy.settings));
    assert!(report_counts_as_df49_unprotected(&queued[1], &client_profile, &client_policy.settings));

    // Cycle 3: third-party AV registers `on` -> WSC wakeup -> `managed_elsewhere(other_antivirus)`, DF-49 clears!
    client_driver.defender_backend.as_mut().expect("backend").snapshot.registered_antivirus.push(RegisteredAntivirus {
        name: "Managed Third Party AV".to_owned(),
        state: AntivirusRegistrationState::On,
        signatures_up_to_date: Some(true),
    });
    client_driver.trigger_wsc_change();
    client_agent.tick_policy_offline(&mut client_driver);
    assert_eq!(client_agent.store().policy_store().queued_len(), 3);
    assert_eq!(client_agent.policy_engine().df49_consecutive_unprotected_cycles(), 0);
    assert!(!client_agent.policy_engine().df49_no_antivirus_alert());
    assert_eq!(client_agent.policy_engine().last_antivirus_ownership(), Some(AntivirusOwnership::OtherAntivirusActive));
    let rep3 = &client_agent.store().policy_store().queued_reports()[2];
    assert_all_applicable_defender_settings_state(
        rep3,
        ComplianceState::ManagedElsewhere,
        Some(PolicyOwner::OtherAntivirus),
        None,
    );
    assert!(!report_counts_as_df49_unprotected(rep3, &client_profile, &client_policy.settings));
    assert!(client_driver.defender_backend.as_ref().expect("backend").recorded_writes.is_empty());

    // Part B: Windows Server with `server_primary_antivirus = third_party` and Defender OFF:
    //   - Exits startup grace immediately (`DF-50`, `DF-60`)
    //   - Zero writes across 3 consecutive cycles
    //   - `managed_elsewhere(other_antivirus)` on every cycle
    //   - `DF-49` NEVER fires (`consecutive == 0`, `alert == false`)!
    let srv_id = sample_id(0x20);
    let srv_policy = compile_policy(
        srv_id.clone(),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::ThirdParty)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..Default::default()
        },
    );
    let mut srv_backend = SimulatedDefenderBackend::default_win11();
    srv_backend.snapshot.security_center_available = Some(false);
    srv_backend.snapshot.registered_antivirus.clear();
    if let Some(st) = srv_backend.status_mut() {
        st.am_service_enabled = Some(false);
        st.am_running_mode = Some("Not running".to_owned());
    }
    let (srv_os, srv_caps) = server_2019_os_and_caps();
    let mut srv_driver = SimulatedDriver::new(2302).with_defender_backend(srv_backend);
    srv_driver.os_info = srv_os;
    srv_driver.capabilities = srv_caps;
    let mut srv_agent =
        seed_enrolled_agent_with_policy(&srv_driver, &srv_id, &srv_policy.policy_set, DEFAULT_STARTUP_GRACE_MS);

    for cycle in 1..=3u64 {
        srv_agent.tick_policy_offline(&mut srv_driver);
        assert_eq!(srv_agent.store().policy_store().queued_len(), usize::try_from(cycle).unwrap_or(0));
        assert_eq!(srv_agent.policy_engine().df49_consecutive_unprotected_cycles(), 0);
        assert!(
            !srv_agent.policy_engine().df49_no_antivirus_alert(),
            "DF-60: DF-49 must NEVER fire on Windows Server when server_primary_antivirus = third_party (cycle {cycle})"
        );
        assert_eq!(
            srv_agent.policy_engine().last_antivirus_ownership(),
            Some(AntivirusOwnership::OtherAntivirusDeclared)
        );
        let next = srv_agent.policy_engine().next_cycle_mono_ms().expect("next server deadline");
        let cur = srv_driver.clock.now_ms();
        srv_driver.clock.advance_both_ms(next.saturating_sub(cur).saturating_add(1));
    }
    assert!(srv_driver.defender_backend.as_ref().expect("backend").recorded_writes.is_empty());
    let srv_profile = DeviceProfile::from_hello(&srv_driver.os_info, &srv_driver.capabilities);
    for rep in srv_agent.store().policy_store().queued_reports() {
        assert_all_applicable_defender_settings_state(
            rep,
            ComplianceState::ManagedElsewhere,
            Some(PolicyOwner::OtherAntivirus),
            None,
        );
        assert!(!report_counts_as_df49_unprotected(rep, &srv_profile, &srv_policy.settings));
        assert_wire_roundtrip(rep);
    }

    // Part C: Windows Server with `server_primary_antivirus = defender` (and `undeclared`) when Defender is OFF:
    //   - `DF-49` DOES fire on cycle 2 running (policy does not declare `third_party`, `DF-49`, `DF-60`)!
    let srv_def_id = sample_id(0x21);
    let srv_def_policy = compile_policy(
        srv_def_id.clone(),
        DefenderPolicyDocument {
            server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..Default::default()
        },
    );
    let mut srv_def_backend = SimulatedDefenderBackend::default_win11();
    srv_def_backend.snapshot.security_center_available = Some(false);
    srv_def_backend.snapshot.registered_antivirus.clear();
    if let Some(st) = srv_def_backend.status_mut() {
        st.am_service_enabled = Some(false);
        st.am_running_mode = Some("Not running".to_owned());
    }
    let (srv_os2, srv_caps2) = server_2019_os_and_caps();
    let mut srv_def_driver = SimulatedDriver::new(2303).with_defender_backend(srv_def_backend);
    srv_def_driver.os_info = srv_os2;
    srv_def_driver.capabilities = srv_caps2;
    let mut srv_def_agent = seed_enrolled_agent_with_policy(
        &srv_def_driver,
        &srv_def_id,
        &srv_def_policy.policy_set,
        DEFAULT_STARTUP_GRACE_MS,
    );

    // Wait out 5-minute startup grace.
    srv_def_agent.tick_policy_offline(&mut srv_def_driver);
    assert_eq!(srv_def_agent.store().policy_store().queued_len(), 0);
    srv_def_driver.clock.advance_both_ms(DEFAULT_STARTUP_GRACE_MS);

    // Cycle 1: consecutive == 1, no alert yet.
    srv_def_agent.tick_policy_offline(&mut srv_def_driver);
    assert_eq!(srv_def_agent.policy_engine().df49_consecutive_unprotected_cycles(), 1);
    assert!(!srv_def_agent.policy_engine().df49_no_antivirus_alert());

    // Cycle 2: consecutive == 2, DF-49 fires!
    let next = srv_def_agent.policy_engine().next_cycle_mono_ms().expect("next deadline");
    let cur = srv_def_driver.clock.now_ms();
    srv_def_driver.clock.advance_both_ms(next.saturating_sub(cur).saturating_add(1));
    srv_def_agent.tick_policy_offline(&mut srv_def_driver);
    assert_eq!(srv_def_agent.policy_engine().df49_consecutive_unprotected_cycles(), 2);
    assert!(srv_def_agent.policy_engine().df49_no_antivirus_alert());
    assert!(srv_def_driver.defender_backend.as_ref().expect("backend").recorded_writes.is_empty());
}

#[test]
fn h03_04_df_46_df_48_df_49_df_60_df_64_partial_wsc_read_error_precedence_matrix() {
    use ownrmm_proto::policy::EnforcementMode;

    let now_ms = parse_cim_datetime_utc_ms("20261220120000.000000+000", None).expect("now");
    let enforce_policy = compile_policy(
        sample_id(0x34),
        DefenderPolicyDocument { cloud_extended_timeout_s: Some(ScalarOverride::unlocked(42)), ..Default::default() },
    );
    let observe_policy = compile_policy(
        sample_id(0x35),
        DefenderPolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
            ..Default::default()
        },
    );
    let client_profile = win11_profile(true);
    let server_profile = server_2019_profile();

    // 1. Client, Defender Off, WSC available, no readable non-Defender AV on, partial_read_error = true ->
    //    Unknown(SecurityCenterReadError), error("security_center_read_error"), 0 writes, NOT DF-49 unprotected!
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = true;
        backend.snapshot.registered_antivirus.clear();
        if let Some(st) = backend.status_mut() {
            st.am_service_enabled = Some(false);
            st.am_running_mode = Some("Not running".to_owned());
        }
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(1, now_ms),
            &mut state,
        )
        .expect("cell 1");
        assert_eq!(out.writes_attempted, 0);
        assert_eq!(
            out.evaluation.antivirus_ownership,
            AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterReadError)
        );
        assert_all_applicable_defender_settings_state(
            &out.evaluation.report,
            ComplianceState::Error,
            None,
            Some("security_center_read_error"),
        );
        assert!(!report_counts_as_df49_unprotected(&out.evaluation.report, &client_profile, &enforce_policy.settings));
        assert_wire_roundtrip(&out.evaluation.report);

        // Same under `DF-64` `observe` mode: still error("security_center_read_error") with 0 writes!
        let out_obs = crate::defender::enforce_defender_all(
            &mut backend,
            &observe_policy.settings,
            observe_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(2, now_ms + 60_000),
            &mut state,
        )
        .expect("cell 1 observe");
        assert_eq!(out_obs.writes_attempted, 0);
        assert_eq!(
            out_obs.evaluation.antivirus_ownership,
            AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterReadError)
        );
        assert_all_applicable_defender_settings_state(
            &out_obs.evaluation.report,
            ComplianceState::Error,
            None,
            Some("security_center_read_error"),
        );
    }

    // 2. Client, Defender Passive, stale signatures (72h > 48h), partial_read_error = true ->
    //    Unknown(SecurityCenterReadError), error("security_center_read_error"), AND passive DF-15 signature age still evaluated!
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = true;
        backend.snapshot.registered_antivirus.clear();
        if let Some(st) = backend.status_mut() {
            st.am_running_mode = Some("Passive Mode".to_owned());
            st.signature_last_updated_raw = Some("20261217120000.000000+000".to_owned()); // 72h old
        }
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(3, now_ms),
            &mut state,
        )
        .expect("cell 2 passive");
        assert_eq!(out.writes_attempted, 0);
        assert_eq!(
            out.evaluation.antivirus_ownership,
            AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterReadError)
        );
        assert!(out.evaluation.signature_age_alert, "DF-15 passive signature age must still be evaluated");
        assert_eq!(out.evaluation.report.defender.as_ref().expect("def").signature_age_hours, Some(72));
    }

    // 3. Precedence step 3: Defender inactive + readable non-Defender AV `on` + partial_read_error = true ->
    //    OtherAntivirusActive (`managed_elsewhere(other_antivirus)`), NOT Error!
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = true;
        backend.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "CrowdStrike Falcon Sensor".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        if let Some(st) = backend.status_mut() {
            st.am_service_enabled = Some(false);
            st.am_running_mode = Some("Not running".to_owned());
        }
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(4, now_ms),
            &mut state,
        )
        .expect("cell 3");
        assert_eq!(out.writes_attempted, 0);
        assert_eq!(out.evaluation.antivirus_ownership, AntivirusOwnership::OtherAntivirusActive);
        assert_all_applicable_defender_settings_state(
            &out.evaluation.report,
            ComplianceState::ManagedElsewhere,
            Some(PolicyOwner::OtherAntivirus),
            None,
        );
    }

    // 4. Precedence step 4: `snapshot.status.is_err()` + partial_read_error = true ->
    //    `status_read_error` takes precedence over `security_center_read_error`!
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = true;
        backend.snapshot.registered_antivirus.clear();
        backend.snapshot.status = Err("WMI timeout".to_owned());
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(5, now_ms),
            &mut state,
        )
        .expect("cell 4");
        assert_eq!(out.writes_attempted, 0);
        assert_eq!(
            out.evaluation.antivirus_ownership,
            AntivirusOwnership::Unknown(AntivirusUnknownReason::DefenderStatusUnreadable)
        );
        assert_all_applicable_defender_settings_state(
            &out.evaluation.report,
            ComplianceState::Error,
            None,
            Some("status_read_error"),
        );
    }

    // 5. Precedence step 5: Defender cleanly read as Active + partial_read_error = true ->
    //    DefenderActive, normal enforcement proceeds!
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = true;
        backend.prefs_mut().expect("prefs").cloud_extended_timeout_s = Some(10);
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(6, now_ms),
            &mut state,
        )
        .expect("cell 5");
        assert_eq!(out.evaluation.antivirus_ownership, AntivirusOwnership::DefenderActive);
        assert_eq!(out.writes_attempted, 1);
        assert_eq!(out.evaluation.report.settings["cloud_extended_timeout_s"].state, ComplianceState::Repaired);
    }

    // 6. Precedence step 2: Windows Server (and client with security_center_available == Some(false)) ignores
    //    `security_center_partial_read_error` and is governed strictly by `DF-60`!
    for (label, profile_case, sc_avail) in
        [("server", &server_profile, Some(false)), ("client_wsc_unavailable", &client_profile, Some(false))]
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = sc_avail;
        backend.snapshot.security_center_partial_read_error = true;
        backend.snapshot.registered_antivirus.clear();
        if let Some(st) = backend.status_mut() {
            st.am_service_enabled = Some(false);
            st.am_running_mode = Some("Not running".to_owned());
        }
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            profile_case,
            &default_ctx(7, now_ms),
            &mut state,
        )
        .expect("cell 6");
        assert_eq!(
            out.evaluation.antivirus_ownership,
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv),
            "{label}: DF-60 governs when requires_server_primary_av_declaration()"
        );
        assert_all_applicable_defender_settings_state(&out.evaluation.report, ComplianceState::DefenderOff, None, None);
    }

    // 7. Precedence step 1: `defender_modern_available == false` -> DefenderUnavailable regardless of partial_read_error.
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.defender_modern_available = false;
        backend.snapshot.security_center_partial_read_error = true;
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(8, now_ms),
            &mut state,
        )
        .expect("cell 7");
        assert_eq!(out.evaluation.antivirus_ownership, AntivirusOwnership::DefenderUnavailable);
    }

    // 8. Control: known inactive non-Defender product (`Off`) without partial_read_error -> still Unprotected / DefenderOff.
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = false;
        backend.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "CrowdStrike Falcon Sensor".to_owned(),
            state: AntivirusRegistrationState::Off,
            signatures_up_to_date: Some(true),
        }];
        if let Some(st) = backend.status_mut() {
            st.am_service_enabled = Some(false);
            st.am_running_mode = Some("Not running".to_owned());
        }
        let mut state = DefenderEnforcementState::default();
        let out = crate::defender::enforce_defender_all(
            &mut backend,
            &enforce_policy.settings,
            enforce_policy.sha256,
            DEFENDER_SCHEMA_V1_0,
            &client_profile,
            &default_ctx(9, now_ms),
            &mut state,
        )
        .expect("cell 8");
        assert_eq!(
            out.evaluation.antivirus_ownership,
            AntivirusOwnership::Unprotected(AntivirusUnprotectedReason::DefenderOffNoOtherAv)
        );
        assert!(report_counts_as_df49_unprotected(&out.evaluation.report, &client_profile, &enforce_policy.settings));
    }

    // 9. Startup grace (`policy_engine::is_ready`): partial_read_error while Defender Off does NOT exit grace early
    //    and once grace expires records Unknown(SecurityCenterReadError) with DF-49 consecutive == 0!
    {
        let dev_id = sample_id(0x39);
        let pol = compile_policy(
            dev_id.clone(),
            DefenderPolicyDocument { drift_interval_minutes: Some(ScalarOverride::unlocked(15)), ..Default::default() },
        );
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.security_center_partial_read_error = true;
        backend.snapshot.registered_antivirus.clear();
        if let Some(st) = backend.status_mut() {
            st.am_service_enabled = Some(false);
            st.am_running_mode = Some("Not running".to_owned());
        }
        let mut driver = SimulatedDriver::new(3049).with_defender_backend(backend);
        let mut agent = seed_enrolled_agent_with_policy(&driver, &dev_id, &pol.policy_set, DEFAULT_STARTUP_GRACE_MS);

        agent.tick_policy_offline(&mut driver);
        assert_eq!(agent.store().policy_store().queued_len(), 0, "still in startup grace");

        driver.clock.advance_both_ms(DEFAULT_STARTUP_GRACE_MS);
        agent.tick_policy_offline(&mut driver);
        assert_eq!(agent.store().policy_store().queued_len(), 1);
        assert_eq!(
            agent.policy_engine().last_antivirus_ownership(),
            Some(AntivirusOwnership::Unknown(AntivirusUnknownReason::SecurityCenterReadError))
        );
        assert_eq!(agent.policy_engine().df49_consecutive_unprotected_cycles(), 0);
        assert!(!agent.policy_engine().df49_no_antivirus_alert());
    }
}
