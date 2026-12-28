//! Cross-platform unit tests for Family 3 Microsoft Defender exclusions enforcement (`P2.2c`, `DF-28` to
//! `DF-37`, `DF-38` to `DF-41`, `DF-51` to `DF-56`, `DF-59`, `DF-60`, `DF-63`, `Q-28`, `Q-105`, §11 items 7–8).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ownrmm_policy::monitor::{
    AlertMutation, MonitorEval, MonitorEvalOutput, MonitorObservation, MonitorPolicyConfig, MonitorSnapshot,
    evaluate_defender_unauthorized_exclusions, evaluate_monitor,
};
use ownrmm_policy::{
    ASR_RULE_OFFICE_MACRO_WIN32, ASR_RULE_WEBSHELL_SERVER, ASR_RULE_WMI_PERSISTENCE, AgentAddedExclusion,
    ComplianceState, DefenderCompileInput, DefenderLayer, DeviceProfile, HIDDEN_EXCLUSIONS_SENTINEL, PolicyOwner,
    WMI_PARAM_ASR_RULE_EXCLUSIONS, WMI_PARAM_ASR_RULE_EXCLUSIONS_ID, compile_defender,
};
use ownrmm_proto::alert::{AlertSeverity, MonitorKind};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, OsInfo, decode_agent_frame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CompiledDefenderSettings, CompiledFamily, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY,
    DefenderPolicyDocument, EnforcementMode, ExclusionKind, ProtectionMode, ProvenanceSource, ScalarOverride,
    SchemaVersion, ServerPrimaryAntivirus, SetOverride, Toggle,
};
use ownrmm_proto::policy_report::{MAX_REPORT_UNLISTED_ENTRY_BYTES, MAX_REPORT_UNLISTED_PER_KIND, PolicyReport};

use crate::clock::MonotonicClock;
use crate::defender::{
    DefenderAsrRuleWrite, DefenderEnforcementScope, DefenderEnforcementState, DefenderExclusionWrite,
    DefenderObservationContext, DefenderObservationEvaluation, DefenderObservationSnapshot, DefenderScalarWrite,
    DefenderWriteError, RawDefenderPreferences, RawDefenderStatus, UNKNOWN_RETRY_INTERVAL_MS, enforce_defender_all,
    enforce_defender_cycle_with_deadline, enforce_defender_family3, evaluate_defender_observation,
};
use crate::os::DefenderBackend;
use crate::sim::{SimulatedDefenderBackend, SimulatedWriteAction};

const NOW_MS: i64 = 1_766_200_000_000;
const DAY_MS: i64 = UNKNOWN_RETRY_INTERVAL_MS;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn rule_id(one_based_num: usize) -> Id {
    Id::parse(ASR_RULES[one_based_num - 1].guid).expect("catalog ASR rule GUID")
}

fn win11_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows 11 Pro".to_owned(),
        version: "10.0".to_owned(),
        build: "26300.10253".to_owned(),
        arch: Arch::X86_64,
        edition: "Pro".to_owned(),
    };
    let caps = BTreeMap::from([
        ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
        ("security_center2".to_owned(), Capability { available: true, value: None, detail: None }),
    ]);
    DeviceProfile::from_hello(&os, &caps)
}

fn server_2019_profile() -> DeviceProfile {
    let os = OsInfo {
        family: OsFamily::Windows,
        name: "Windows Server 2019 Standard".to_owned(),
        version: "10.0".to_owned(),
        build: "17763.9625".to_owned(),
        arch: Arch::X86_64,
        edition: "ServerStandard".to_owned(),
    };
    let caps =
        BTreeMap::from([("defender_modern".to_owned(), Capability { available: true, value: None, detail: None })]);
    DeviceProfile::from_hello(&os, &caps)
}

fn full_wmi_parameters() -> BTreeSet<String> {
    [
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "EnableNetworkProtection",
        "AllowNetworkProtectionOnWinServer",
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
        WMI_PARAM_ASR_RULE_EXCLUSIONS_ID,
        WMI_PARAM_ASR_RULE_EXCLUSIONS,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn legacy_wmi_parameters_without_per_rule() -> BTreeSet<String> {
    let mut set = full_wmi_parameters();
    set.remove(WMI_PARAM_ASR_RULE_EXCLUSIONS_ID);
    set.remove(WMI_PARAM_ASR_RULE_EXCLUSIONS);
    set
}

fn compile_tenant_doc(doc: DefenderPolicyDocument) -> (CompiledDefenderSettings, Sha256Hex, SchemaVersion) {
    let compiled = compile_defender(&DefenderCompileInput {
        device_id: id(0x01),
        builtin_version: DEFENDER_BUILTIN_VERSION,
        layers: vec![DefenderLayer { source: ProvenanceSource::tenant(&id(0x10), id(0x20), 1), document: doc }],
    })
    .expect("compile Defender policy");
    let CompiledFamily::Defender { schema_version, settings } =
        compiled.document.families.get(DEFENDER_FAMILY).expect("defender family")
    else {
        panic!("the defender family")
    };
    ((**settings).clone(), compiled.sha256, *schema_version)
}

fn ctx_at(seq: u64, now_utc_ms: i64) -> DefenderObservationContext {
    DefenderObservationContext::read_only(
        id(u8::try_from(seq & 0xff).unwrap_or(1)),
        seq,
        now_utc_ms,
        InventoryTimeSource::ServerEstimate,
        6 * 3_600_000,
    )
}

#[test]
fn p2_2c_df_32_df_33_df_54_df_63_all_five_global_exclusion_sets_ownrmm_only_removal_and_restart() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    // Seed independently added local exclusions across all 5 global sets.
    {
        let p = backend.prefs_mut().expect("prefs");
        p.exclusion_paths = Some(vec![r"C:\Independent\Keep\".to_owned()]);
        p.exclusion_extensions = Some(vec![".indep".to_owned()]);
        p.exclusion_processes = Some(vec![r"C:\Independent\keep.exe".to_owned()]);
        p.exclusion_ip_addresses = Some(vec!["10.99.0.1".to_owned()]);
        p.asr_exclusions = Some(vec![r"C:\Independent\asr.exe".to_owned()]);
    }

    let (desired_v1, sha_v1, sv_v1) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\OwnRMM\App\"])),
        exclusion_extensions: Some(SetOverride::unlocked([".ownlog"])),
        exclusion_processes: Some(SetOverride::unlocked([r"C:\OwnRMM\worker.exe"])),
        exclusion_ip_addresses: Some(SetOverride::unlocked(["2001:0DB8::/64"])),
        asr_exclusions: Some(SetOverride::unlocked([r"C:\OwnRMM\asr_tool.exe"])),
        ..Default::default()
    });

    let mut state = DefenderEnforcementState::default();
    let out1 = enforce_defender_family3(
        &mut backend,
        &desired_v1,
        sha_v1,
        sv_v1,
        &win11_profile(),
        &ctx_at(1, NOW_MS),
        &mut state,
    )
    .expect("cycle 1");

    assert_eq!(out1.writes_attempted, 5, "one AddGlobal call per global exclusion set");
    assert_eq!(out1.settings_repaired.len(), 5);
    assert!(out1.write_errors.is_empty());
    assert!(out1.settings_failed_readback.is_empty());

    // All 5 sets report `repaired`, and all 5 independent entries remain untouched and flagged as unlisted!
    for key in
        ["exclusion_paths", "exclusion_extensions", "exclusion_processes", "exclusion_ip_addresses", "asr_exclusions"]
    {
        assert_eq!(out1.evaluation.report.settings[key].state, ComplianceState::Repaired, "{key}");
    }
    let unlisted = &out1.evaluation.report.defender.as_ref().expect("defender obs").unlisted_exclusions;
    assert_eq!(unlisted.len(), 5, "every independent entry reported unlisted with remove_unlisted=off");
    assert_eq!(unlisted[&ExclusionKind::Path].entries[0].value, r"C:\Independent\Keep\");
    assert_eq!(unlisted[&ExclusionKind::Path].entries[0].owner, None);

    // Cycle 2 with identical policy -> `DF-54` zero-write idempotence!
    let out2 = enforce_defender_family3(
        &mut backend,
        &desired_v1,
        sha_v1,
        sv_v1,
        &win11_profile(),
        &ctx_at(2, NOW_MS + 60_000),
        &mut state,
    )
    .expect("cycle 2");
    assert_eq!(out2.writes_attempted, 0, "DF-54: compliant exclusion sets must perform zero writes");
    assert_eq!(out2.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Compliant);

    // Simulate agent restart via `DF-55` canonical state round-trip.
    let saved_bytes = state.to_canonical_bytes().expect("encode state");
    let mut restored_state = DefenderEnforcementState::from_bytes(&saved_bytes).expect("decode state");
    assert_eq!(restored_state, state);

    // Cycle 3: Policy removes ALL 5 OwnRMM exclusions (`remove_unlisted_exclusions` stays `off`).
    // `DF-63`: OwnRMM removes ONLY its own tracked entries using exact `readback_text`, leaving every
    // independent exclusion untouched!
    let (desired_v2, sha_v2, sv_v2) = compile_tenant_doc(DefenderPolicyDocument::default());
    backend.recorded_exclusion_writes.clear();
    let out3 = enforce_defender_family3(
        &mut backend,
        &desired_v2,
        sha_v2,
        sv_v2,
        &win11_profile(),
        &ctx_at(3, NOW_MS + 120_000),
        &mut restored_state,
    )
    .expect("cycle 3");

    assert_eq!(out3.writes_attempted, 5, "DF-63: removes all 5 OwnRMM-tracked entries");
    assert_eq!(out3.settings_repaired.len(), 5);
    assert!(restored_state.agent_added_exclusions.paths.is_empty());
    assert!(restored_state.agent_added_exclusions.extensions.is_empty());
    assert!(restored_state.agent_added_exclusions.processes.is_empty());
    assert!(restored_state.agent_added_exclusions.ip_addresses.is_empty());
    assert!(restored_state.agent_added_exclusions.asr_paths.is_empty());

    // Exact `readback_text` (including trailing backslash and exact IPv6 text) was sent to `RemoveGlobal`.
    assert!(backend.recorded_exclusion_writes.contains(&DefenderExclusionWrite::RemoveGlobal {
        kind: ExclusionKind::Path,
        entries: vec![r"C:\OwnRMM\App\".to_owned()],
    }));
    assert!(backend.recorded_exclusion_writes.contains(&DefenderExclusionWrite::RemoveGlobal {
        kind: ExclusionKind::IpAddress,
        entries: vec!["2001:0DB8::/64".to_owned()],
    }));

    // Verify all 5 independent exclusions survived untouched!
    let prefs_after = backend.snapshot.preferences.as_ref().expect("prefs");
    assert_eq!(prefs_after.exclusion_paths.as_deref(), Some(&[r"C:\Independent\Keep\".to_owned()][..]));
    assert_eq!(prefs_after.exclusion_extensions.as_deref(), Some(&[".indep".to_owned()][..]));
    assert_eq!(prefs_after.exclusion_processes.as_deref(), Some(&[r"C:\Independent\keep.exe".to_owned()][..]));
    assert_eq!(prefs_after.exclusion_ip_addresses.as_deref(), Some(&["10.99.0.1".to_owned()][..]));
    assert_eq!(prefs_after.asr_exclusions.as_deref(), Some(&[r"C:\Independent\asr.exe".to_owned()][..]));

    // Cycle 4: zero writes.
    let out4 = enforce_defender_family3(
        &mut backend,
        &desired_v2,
        sha_v2,
        sv_v2,
        &win11_profile(),
        &ctx_at(4, NOW_MS + 180_000),
        &mut restored_state,
    )
    .expect("cycle 4");
    assert_eq!(out4.writes_attempted, 0);
}

#[test]
fn p2_2c_df_63_item7_extension_leading_dot_remove_preserves_independent_and_desired_siblings() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());

    // Case A: An independent admin added `labext` (no dot). OwnRMM adds `.labext` (with dot), then policy drops
    // `.labext` (`remove_unlisted = off`). On Windows Defender (`P2.2a` Item 7), `Remove(".labext")` deletes
    // BOTH `.labext` and `labext`. The engine MUST detect the collateral loss and immediately restore `labext`
    // verbatim WITHOUT tracking `labext` in `agent_added_exclusions`!
    backend.prefs_mut().expect("prefs").exclusion_extensions = Some(vec!["labext".to_owned()]);
    let (desired_add, sha_add, sv_add) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_extensions: Some(SetOverride::unlocked([".labext"])),
        ..Default::default()
    });
    let mut state = DefenderEnforcementState::default();
    let out_add = enforce_defender_family3(
        &mut backend,
        &desired_add,
        sha_add,
        sv_add,
        &win11_profile(),
        &ctx_at(1, NOW_MS),
        &mut state,
    )
    .expect("add .labext");
    assert_eq!(out_add.writes_attempted, 1);
    assert_eq!(
        backend.snapshot.preferences.as_ref().expect("prefs").exclusion_extensions.as_deref(),
        Some(&["labext".to_owned(), ".labext".to_owned()][..])
    );

    let (desired_empty, sha_empty, sv_empty) = compile_tenant_doc(DefenderPolicyDocument::default());
    let out_rem = enforce_defender_family3(
        &mut backend,
        &desired_empty,
        sha_empty,
        sv_empty,
        &win11_profile(),
        &ctx_at(2, NOW_MS + 60_000),
        &mut state,
    )
    .expect("remove .labext preserving independent labext");
    assert_eq!(out_rem.writes_attempted, 2, "Remove(.labext) + collateral restore Add(labext)");
    assert!(out_rem.write_errors.is_empty());
    assert_eq!(
        backend.snapshot.preferences.as_ref().expect("prefs").exclusion_extensions.as_deref(),
        Some(&["labext".to_owned()][..]),
        "OwnRMM's .labext is gone while independent labext survived verbatim"
    );
    assert!(
        state.agent_added_exclusions.extensions.is_empty(),
        "independent labext must NOT be tracked as OwnRMM-added"
    );
    let unlisted_ext =
        &out_rem.evaluation.report.defender.as_ref().expect("def").unlisted_exclusions[&ExclusionKind::Extension];
    assert_eq!(unlisted_ext.total_count, 1);
    assert_eq!(unlisted_ext.entries[0].value, "labext");

    // Case B: `remove_unlisted_exclusions = on` with policy requiring `.keep` while unlisted `keep` exists.
    // Removing `keep` collaterally deletes `.keep`; the engine MUST restore policy-required `.keep`!
    backend.prefs_mut().expect("prefs").exclusion_extensions = Some(vec![".keep".to_owned(), "keep".to_owned()]);
    let (desired_keep, sha_keep, sv_keep) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_extensions: Some(SetOverride::unlocked([".keep"])),
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        ..Default::default()
    });
    let out_keep = enforce_defender_family3(
        &mut backend,
        &desired_keep,
        sha_keep,
        sv_keep,
        &win11_profile(),
        &ctx_at(3, NOW_MS + 120_000),
        &mut state,
    )
    .expect("remove unlisted keep preserving desired .keep");
    assert!(out_keep.write_errors.is_empty());
    assert_eq!(
        backend.snapshot.preferences.as_ref().expect("prefs").exclusion_extensions.as_deref(),
        Some(&[".keep".to_owned()][..])
    );
    // Follow-up cycle is compliant with zero writes.
    let out_idem = enforce_defender_family3(
        &mut backend,
        &desired_keep,
        sha_keep,
        sv_keep,
        &win11_profile(),
        &ctx_at(4, NOW_MS + 180_000),
        &mut state,
    )
    .expect("idempotent");
    assert_eq!(out_idem.writes_attempted, 0);
}

#[test]
fn p2_2c_df_34_df_59_gpo_exclusions_never_loop_and_stuck_unlisted_removal_suppresses_24h() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    {
        let p = backend.prefs_mut().expect("prefs");
        p.exclusion_paths = Some(vec![r"C:\Gpo\Held\".to_owned(), r"C:\Local\Rogue".to_owned()]);
        p.asr_exclusions = Some(vec![r"C:\Gpo\AsrHeld.exe".to_owned()]);
    }
    backend.snapshot.registry.gpo_exclusion_paths_toggle = Some(1);
    backend.snapshot.registry.gpo_exclusion_paths = vec![r"C:\Gpo\Held\".to_owned()];
    backend.snapshot.registry.gpo_asr_exclusions_toggle = Some(1);
    backend.snapshot.registry.gpo_asr_exclusions = vec![r"C:\Gpo\AsrHeld.exe".to_owned()];

    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        ..Default::default()
    });
    let mut state = DefenderEnforcementState::default();

    // Cycle 1: Removes `C:\Local\Rogue` via `RemoveGlobal`, NEVER attempts to remove `C:\Gpo\Held\` or
    // `C:\Gpo\AsrHeld.exe` (`DF-59`).
    let out1 =
        enforce_defender_family3(&mut backend, &desired, sha, sv, &win11_profile(), &ctx_at(1, NOW_MS), &mut state)
            .expect("cycle 1");
    assert_eq!(out1.writes_attempted, 1, "only the non-GPO rogue entry is removed");
    assert_eq!(
        backend.recorded_exclusion_writes,
        vec![DefenderExclusionWrite::RemoveGlobal {
            kind: ExclusionKind::Path,
            entries: vec![r"C:\Local\Rogue".to_owned()],
        }]
    );
    let unlisted = &out1.evaluation.report.defender.as_ref().expect("def").unlisted_exclusions;
    assert_eq!(unlisted[&ExclusionKind::Path].entries.len(), 1);
    assert_eq!(unlisted[&ExclusionKind::Path].entries[0].value, r"C:\Gpo\Held\");
    assert_eq!(unlisted[&ExclusionKind::Path].entries[0].owner, Some(PolicyOwner::GroupPolicy));
    assert_eq!(unlisted[&ExclusionKind::AsrPath].entries[0].owner, Some(PolicyOwner::GroupPolicy));

    // Cycle 2: Zero writes (never loops against Group Policy!).
    let out2 = enforce_defender_family3(
        &mut backend,
        &desired,
        sha,
        sv,
        &win11_profile(),
        &ctx_at(2, NOW_MS + 60_000),
        &mut state,
    )
    .expect("cycle 2");
    assert_eq!(out2.writes_attempted, 0);

    // Now test `DF-59` failed removal read-back (unknown owner): `Remove` returns `S_OK` but entry stays!
    backend.prefs_mut().expect("prefs").exclusion_processes = Some(vec![r"C:\Sticky\unknown.exe".to_owned()]);
    backend.silent_ignore_settings.insert("exclusion_processes".to_owned());

    let out3 = enforce_defender_family3(
        &mut backend,
        &desired,
        sha,
        sv,
        &win11_profile(),
        &ctx_at(3, NOW_MS + 120_000),
        &mut state,
    )
    .expect("cycle 3");
    assert_eq!(out3.writes_attempted, 1);
    assert_eq!(out3.settings_failed_readback, vec![("exclusion_processes".to_owned(), PolicyOwner::Unknown)]);
    assert_eq!(out3.evaluation.report.settings["exclusion_processes"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(out3.evaluation.report.settings["exclusion_processes"].owner, Some(PolicyOwner::Unknown));
    let proc_unlisted =
        &out3.evaluation.report.defender.as_ref().expect("def").unlisted_exclusions[&ExclusionKind::Process];
    assert_eq!(proc_unlisted.entries[0].value, r"C:\Sticky\unknown.exe");
    assert_eq!(proc_unlisted.entries[0].owner, Some(PolicyOwner::Unknown));

    // Persist across restart and run Cycle 4 within 24h -> ZERO writes, still suppressed with owner `unknown`!
    let encoded = state.to_canonical_bytes().expect("encode");
    let mut state_after_restart = DefenderEnforcementState::from_bytes(&encoded).expect("decode");
    let out4 = enforce_defender_family3(
        &mut backend,
        &desired,
        sha,
        sv,
        &win11_profile(),
        &ctx_at(4, NOW_MS + 120_000 + DAY_MS - 1_000),
        &mut state_after_restart,
    )
    .expect("cycle 4");
    assert_eq!(out4.writes_attempted, 0, "DF-59/DF-41: zero retries within 24h");
    assert!(out4.settings_suppressed_no_write.contains(&"exclusion_processes".to_owned()));
    assert_eq!(out4.evaluation.report.settings["exclusion_processes"].state, ComplianceState::ManagedElsewhere);
    assert_eq!(
        out4.evaluation.report.defender.as_ref().expect("def").unlisted_exclusions[&ExclusionKind::Process].entries[0]
            .owner,
        Some(PolicyOwner::Unknown)
    );

    // After 24h, unblock silent ignore and verify retry succeeds and clears suppression!
    backend.silent_ignore_settings.remove("exclusion_processes");
    let out5 = enforce_defender_family3(
        &mut backend,
        &desired,
        sha,
        sv,
        &win11_profile(),
        &ctx_at(5, NOW_MS + 120_000 + DAY_MS + 1_000),
        &mut state_after_restart,
    )
    .expect("cycle 5");
    assert_eq!(out5.writes_attempted, 1);
    assert_eq!(out5.settings_repaired, vec!["exclusion_processes".to_owned()]);
    assert!(state_after_restart.suppressed_removals.is_empty());
}

#[test]
fn p2_2c_df_36_hidden_exclusions_zero_writes_and_not_auditable() {
    let r13 = rule_id(13);
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Policy\App"])),
        asr_exclusions: Some(SetOverride::unlocked([r"C:\Policy\asr.exe"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\Policy\per_rule.exe"]))]),
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        ..Default::default()
    });

    // 1. GPO `HideExclusionsFromLocalAdmins = 1` + sentinel returned by WMI.
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    backend.snapshot.registry.hide_exclusions_from_local_admins_gpo = Some(1);
    {
        let p = backend.prefs_mut().expect("prefs");
        let sentinel = vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()];
        p.exclusion_paths = Some(sentinel.clone());
        p.exclusion_extensions = Some(sentinel.clone());
        p.exclusion_processes = Some(sentinel.clone());
        p.exclusion_ip_addresses = Some(sentinel.clone());
        p.asr_exclusions = Some(sentinel.clone());
        p.asr_rule_exclusion_ids = Some(sentinel.clone());
        p.asr_rule_exclusions = Some(sentinel);
    }

    let mut state = DefenderEnforcementState::default();
    let out =
        enforce_defender_family3(&mut backend, &desired, sha, sv, &win11_profile(), &ctx_at(1, NOW_MS), &mut state)
            .expect("hidden cycle");
    assert_eq!(out.writes_attempted, 0, "DF-36: zero writes when exclusions are hidden");
    assert!(backend.recorded_exclusion_writes.is_empty());
    for key in [
        "exclusion_paths",
        "exclusion_extensions",
        "exclusion_processes",
        "exclusion_ip_addresses",
        "asr_exclusions",
        &format!("asr_rule_exclusions.{r13}"),
    ] {
        let rep = &out.evaluation.report.settings[key];
        assert_eq!(rep.state, ComplianceState::NotAuditable, "{key}");
        assert_eq!(rep.reason.as_deref(), Some("hidden"), "{key}");
        assert_eq!(rep.actual, None, "{key}: actual must be omitted when hidden");
    }
    assert!(
        out.evaluation.report.defender.as_ref().expect("def").unlisted_exclusions.is_empty(),
        "sentinel must never leak as an unlisted exclusion"
    );

    // 2. Sentinel alone (even without registry flag) also yields zero writes + `not_auditable(hidden)`.
    backend.snapshot.registry.hide_exclusions_from_local_admins_gpo = None;
    let out_sentinel = enforce_defender_family3(
        &mut backend,
        &desired,
        sha,
        sv,
        &win11_profile(),
        &ctx_at(2, NOW_MS + 60_000),
        &mut state,
    )
    .expect("sentinel-only cycle");
    assert_eq!(out_sentinel.writes_attempted, 0);
    assert_eq!(out_sentinel.evaluation.report.settings["exclusion_paths"].state, ComplianceState::NotAuditable);
    assert_eq!(
        out_sentinel.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::NotAuditable
    );
}

#[test]
fn p2_2c_df_37_disable_local_admin_merge_zero_writes_managed_elsewhere() {
    let r13 = rule_id(13);
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    backend.snapshot.registry.disable_local_admin_merge_gpo = Some(1);
    backend.prefs_mut().expect("prefs").exclusion_paths = Some(vec![r"C:\Local\Unlisted".to_owned()]);

    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Policy\Wanted"])),
        asr_exclusions: Some(SetOverride::unlocked([r"C:\Policy\asr.exe"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\Policy\r13.exe"]))]),
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        ..Default::default()
    });
    let mut state = DefenderEnforcementState::default();
    let out =
        enforce_defender_family3(&mut backend, &desired, sha, sv, &win11_profile(), &ctx_at(1, NOW_MS), &mut state)
            .expect("disable local admin merge cycle");

    assert_eq!(out.writes_attempted, 0, "DF-37: zero writes when DisableLocalAdminMerge = 1");
    for key in ["exclusion_paths", "asr_exclusions", &format!("asr_rule_exclusions.{r13}")] {
        let rep = &out.evaluation.report.settings[key];
        assert_eq!(rep.state, ComplianceState::ManagedElsewhere, "{key}");
        assert_eq!(rep.owner, Some(PolicyOwner::GroupPolicy), "{key}");
    }
    // Unlisted exclusions are still reported even when local admin merge is disabled.
    assert_eq!(
        out.evaluation.report.defender.as_ref().expect("def").unlisted_exclusions[&ExclusionKind::Path].total_count,
        1
    );
}

fn asr_cycles(
    doc: DefenderPolicyDocument,
) -> impl FnMut(&mut SimulatedDefenderBackend, u64, i64) -> DefenderObservationEvaluation {
    let (desired, sha, sv) = compile_tenant_doc(doc);
    let mut state = DefenderEnforcementState::default();
    move |backend: &mut SimulatedDefenderBackend, seq, now| {
        let result = enforce_defender_all(backend, &desired, sha, sv, &win11_profile(), &ctx_at(seq, now), &mut state)
            .expect("Defender cycle");
        assert!(backend.recorded_exclusion_writes.is_empty());
        result.evaluation
    }
}

fn asr_incident(report: PolicyReport, previous: &MonitorSnapshot) -> (MonitorEval, MonitorEvalOutput) {
    let frame = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(report)) };
    let wire = frame.encode(&EffectiveLimits::BUILT_IN).expect("encode PR-173");
    let decoded = decode_agent_frame(&wire, &EffectiveLimits::BUILT_IN).expect("decode PR-173");
    assert_eq!(decoded, frame);
    let AgentFrame::PolicyReport(report) = decoded.frame else { panic!("policy.report") };
    let (_, key, verdict) = evaluate_defender_unauthorized_exclusions(&id(1), &report)
        .into_iter()
        .find(|(kind, _, _)| *kind == ExclusionKind::AsrPath)
        .expect("ASR monitor");
    let observation = MonitorObservation {
        observed_at_ms: report.collected_at_ms,
        observation_key: Some(format!("policy_report:{}", report.report_id)),
        verdict,
    };
    let config = MonitorPolicyConfig::for_kind(MonitorKind::DefenderUnauthorizedExclusion);
    let result = evaluate_monitor(&id(0x10), &key, &config, previous, &observation, report.collected_at_ms)
        .expect("evaluate ASR incident");
    (observation.verdict, result)
}

#[test]
fn tm_21_df_34_al_14_2_unlisted_per_rule_asr_exclusion_opens_a_high_incident() {
    let rule = rule_id(13);
    let approved = r"C:\Policy\allowed.exe";
    let independent = r"C:\Indep\r13_keep.exe";
    let mut cycle = asr_cycles(DefenderPolicyDocument {
        asr_rule_exclusions: BTreeMap::from([(rule.clone(), SetOverride::unlocked([approved]))]),
        ..Default::default()
    });
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    let prefs = backend.prefs_mut().expect("prefs");
    prefs.asr_rule_exclusion_ids = Some(vec![rule.to_string()]);
    prefs.asr_rule_exclusions = Some(vec![approved.to_owned()]);
    prefs.asr_exclusions = Some(vec![independent.to_owned()]);

    // A global entry opens an incident. Leaving only the rule's approved entry resolves it.
    let global = cycle(&mut backend, 1, NOW_MS);
    let (_, opened) = asr_incident(global.report, &MonitorSnapshot::new());
    assert!(matches!(opened.alert_mutation, AlertMutation::Open { severity: AlertSeverity::High, .. }));
    backend.prefs_mut().expect("prefs").asr_exclusions = Some(Vec::new());
    let allowed = cycle(&mut backend, 2, NOW_MS + 60_000);
    let (verdict, resolved) = asr_incident(allowed.report, &opened.next);
    assert_eq!(verdict, MonitorEval::Healthy);
    assert!(matches!(resolved.alert_mutation, AlertMutation::Resolve { .. }));

    // On a clean monitor the same independent entry under Rule 13 alone must also open an incident.
    backend.prefs_mut().expect("prefs").asr_rule_exclusions = Some(vec![format!("{approved}|{independent}")]);
    let local = cycle(&mut backend, 3, NOW_MS + 120_000);
    let diff = local.diff.expect("compiled policy");
    assert!(diff.asr_exclusions.unlisted.is_empty());
    let unlisted = &diff.asr_rule_exclusions[&rule].unlisted;
    assert_eq!(unlisted.len(), 1);
    assert_eq!(unlisted[0].value, independent);
    assert_eq!(local.report.settings["asr_exclusions"].state, ComplianceState::Compliant);
    let (verdict, result) = asr_incident(local.report, &MonitorSnapshot::new());
    let AlertMutation::Open { severity: AlertSeverity::High, detail, .. } = &result.alert_mutation else {
        panic!("ASR verdict {verdict:?}, incident change {:?}", result.alert_mutation);
    };
    assert_eq!(detail["total_count"], Value::Int(1));
    let expected =
        Value::Object(BTreeMap::from([("value".to_owned(), Value::Str(format!("[rule {rule}] {independent}")))]));
    assert_eq!(detail["entries"], Value::Array(vec![expected]));

    let repeated = cycle(&mut backend, 4, NOW_MS + 180_000);
    let (_, update) = asr_incident(repeated.report, &result.next);
    assert!(matches!(update.alert_mutation, AlertMutation::UpdateActive { schedule_notify_at_ms: None, .. }));
    assert_eq!(update.next.alert_id, result.next.alert_id);
    assert!(update.events.is_empty());

    backend.prefs_mut().expect("prefs").asr_rule_exclusions = Some(vec![approved.to_owned()]);
    let clean = cycle(&mut backend, 5, NOW_MS + 240_000);
    let (_, cleared) = asr_incident(clean.report, &update.next);
    assert!(matches!(cleared.alert_mutation, AlertMutation::Resolve { .. }));
    backend.prefs_mut().expect("prefs").asr_rule_exclusions = Some(vec![format!("{approved}|{independent}")]);
    let back = cycle(&mut backend, 6, NOW_MS + 300_000);
    let (_, reopened) = asr_incident(back.report, &cleared.next);
    assert!(matches!(reopened.alert_mutation, AlertMutation::Reopen { severity: AlertSeverity::High, .. }));
    assert_eq!(reopened.next.alert_id, result.next.alert_id);
}

#[test]
fn df_36_partial_rule_list_read_must_not_clear_asr_incident() {
    let rule = rule_id(13);
    let mut cycle = asr_cycles(DefenderPolicyDocument::default());
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    let prefs = backend.prefs_mut().expect("prefs");
    prefs.asr_rule_exclusion_ids = Some(vec![rule.to_string()]);
    prefs.asr_rule_exclusions = Some(vec![r"C:\Indep\rule.exe".to_owned()]);
    let positive = cycle(&mut backend, 1, NOW_MS);
    let (_, opened) = asr_incident(positive.report, &MonitorSnapshot::new());
    assert!(matches!(opened.alert_mutation, AlertMutation::Open { severity: AlertSeverity::High, .. }));
    for (paths, expected, reason) in [
        (vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()], ComplianceState::NotAuditable, "hidden"),
        (vec![], ComplianceState::Error, "read_error"),
    ] {
        let prefs = backend.prefs_mut().expect("prefs");
        prefs.asr_rule_exclusions = Some(paths);
        prefs.asr_exclusions = Some(Vec::new());
        let local = cycle(&mut backend, 2, NOW_MS + 60_000);
        assert_eq!(local.report.settings["asr_exclusions"].state, ComplianceState::Compliant);
        let row = &local.report.settings[&format!("asr_rule_exclusions.{rule}")];
        assert_eq!(row.state, expected);
        assert_eq!(row.reason.as_deref(), Some(reason));
        assert_eq!(row.actual, None);
        let (verdict, result) = asr_incident(local.report, &opened.next);
        assert_eq!(verdict, MonitorEval::NoOpinion);
        assert_eq!(result.alert_mutation, AlertMutation::None);
        assert_eq!(result.next, opened.next);

        // A visible global finding still counts while the rule list cannot be read.
        backend.prefs_mut().expect("prefs").asr_exclusions = Some(vec![r"C:\Indep\global.exe".to_owned()]);
        let positive = cycle(&mut backend, 3, NOW_MS + 120_000);
        let (verdict, _) = asr_incident(positive.report, &result.next);
        assert!(matches!(verdict, MonitorEval::Failing { severity: AlertSeverity::High, .. }));
    }
    let prefs = backend.prefs_mut().expect("prefs");
    prefs.asr_exclusions = Some(vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()]);
    prefs.asr_rule_exclusions = Some(vec![r"C:\Indep\rule.exe".to_owned()]);
    let hidden_global = cycle(&mut backend, 4, NOW_MS + 180_000);
    assert_eq!(asr_incident(hidden_global.report, &opened.next).0, MonitorEval::NoOpinion);

    let prefs = backend.prefs_mut().expect("prefs");
    prefs.asr_exclusions = Some(Vec::new());
    prefs.asr_rule_exclusion_ids = Some(Vec::new());
    prefs.asr_rule_exclusions = Some(Vec::new());
    let clean = cycle(&mut backend, 5, NOW_MS + 240_000);
    let (verdict, result) = asr_incident(clean.report, &opened.next);
    assert_eq!(verdict, MonitorEval::Healthy);
    assert!(matches!(result.alert_mutation, AlertMutation::Resolve { .. }));
}

#[test]
fn df_36_final_unreadable_rule_list_takes_precedence_over_write_results() {
    let rule = rule_id(13);
    let key = format!("asr_rule_exclusions.{rule}");
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        asr_rule_exclusions: BTreeMap::from([(rule.clone(), SetOverride::unlocked([r"C:\Policy\approved"]))]),
        ..Default::default()
    });
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    let mut results = Vec::new();
    for paths in [vec![HIDDEN_EXCLUSIONS_SENTINEL.to_owned()], Vec::new()] {
        let prefs = backend.prefs_mut().expect("prefs");
        prefs.asr_rule_exclusion_ids = Some(vec![rule.to_string()]);
        prefs.asr_rule_exclusions = Some(paths);
        for repaired in [true, false] {
            let mut ctx = ctx_at(1, NOW_MS);
            if repaired {
                ctx.repaired_overrides.insert(key.clone(), Value::Array(Vec::new()));
            } else {
                ctx.managed_elsewhere_overrides.insert(key.clone(), PolicyOwner::Unknown);
            }
            let eval =
                evaluate_defender_observation(&backend.snapshot, Some(&desired), Some(sha), sv, &win11_profile(), &ctx)
                    .expect("final observation");
            assert!(!eval.diff.expect("diff").asr_rule_exclusions[&rule].needs_write());
            let row = &eval.report.settings[&key];
            results.push((row.state, row.owner, row.actual.clone()));
        }
    }
    let hidden = (ComplianceState::NotAuditable, None, None);
    let error = (ComplianceState::Error, None, None);
    assert_eq!(results, [hidden.clone(), hidden, error.clone(), error]);
}

#[test]
fn df_10_df_36_df_56_final_read_governs_each_global_exclusion_list() {
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument::default());
    for (hidden, failed) in [(false, false), (true, false), (false, true)] {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
        if hidden {
            backend.snapshot.registry.hide_exclusions_from_local_admins_gpo = Some(1);
        } else if failed {
            backend.snapshot.preferences = Err("preferences unavailable".to_owned());
        }
        for repaired in [true, false] {
            let mut ctx = ctx_at(1, NOW_MS);
            for kind in ExclusionKind::ALL {
                let key = kind.as_str().to_owned();
                if repaired {
                    ctx.repaired_overrides.insert(key, Value::Array(Vec::new()));
                } else {
                    ctx.managed_elsewhere_overrides.insert(key, PolicyOwner::Unknown);
                }
            }
            let eval =
                evaluate_defender_observation(&backend.snapshot, Some(&desired), Some(sha), sv, &win11_profile(), &ctx)
                    .expect("global observation");
            let expected = if hidden {
                ComplianceState::NotAuditable
            } else if failed {
                ComplianceState::Error
            } else if repaired {
                ComplianceState::Repaired
            } else {
                ComplianceState::ManagedElsewhere
            };
            let diff = eval.diff.expect("diff");
            for set in [
                diff.exclusion_paths,
                diff.exclusion_processes,
                diff.exclusion_extensions,
                diff.exclusion_ip_addresses,
                diff.asr_exclusions,
            ] {
                assert!(!set.needs_write());
            }
            let rows = ExclusionKind::ALL.map(|kind| eval.report.settings[kind.as_str()].state);
            assert_eq!(rows, [expected; 5]);
            for (kind, _, verdict) in evaluate_defender_unauthorized_exclusions(&id(1), &eval.report) {
                let row = &eval.report.settings[kind.as_str()];
                if hidden || failed {
                    assert_eq!(row.actual, None);
                    assert_eq!(row.owner, None);
                    assert_eq!(verdict, MonitorEval::NoOpinion);
                } else {
                    assert_eq!(row.actual, Some(Value::Array(Vec::new())));
                    assert_eq!(row.owner, (!repaired).then_some(PolicyOwner::Unknown));
                    assert_eq!(verdict, MonitorEval::Healthy);
                }
            }
        }
    }
}

#[test]
fn df_59_df_63_df_64_asr_count_and_owner_follow_the_scope_without_writing() {
    let path = r"C:\Indep\shared.exe";
    let [r4, r13, r16, tracked] = [4, 13, 16, 3].map(rule_id);
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        asr_rule_exclusions: BTreeMap::from([(r4.clone(), SetOverride::unlocked([path]))]),
        ..Default::default()
    });
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    backend.snapshot.registry.gpo_asr_rule_exclusions_toggle = Some(1);
    backend.snapshot.registry.gpo_asr_rule_exclusions.insert(r16.to_string(), path.to_owned());
    let prefs = backend.prefs_mut().expect("prefs");
    prefs.asr_exclusions = Some(vec![path.to_owned()]);
    prefs.asr_rule_exclusion_ids = Some(vec![r16.to_string(), tracked.to_string(), r4.to_string(), r13.to_string()]);
    prefs.asr_rule_exclusions = Some(vec![path.to_owned(); 4]);
    let mut state = DefenderEnforcementState::default();
    state
        .agent_added_asr_rule_exclusions
        .insert(tracked, vec![AgentAddedExclusion { policy_text: path.to_owned(), readback_text: path.to_owned() }]);
    let out = enforce_defender_all(&mut backend, &desired, sha, sv, &win11_profile(), &ctx_at(1, NOW_MS), &mut state)
        .expect("observation-only cycle");
    assert_eq!(out.writes_attempted, 0);
    let report = out.evaluation.report;
    let bucket = &report.defender.as_ref().expect("defender").unlisted_exclusions[&ExclusionKind::AsrPath];
    assert_eq!(bucket.total_count, 3);
    assert_eq!(bucket.entries.len(), 3);
    assert_eq!(bucket.entries[0].value, path);
    assert_eq!(bucket.entries[0].owner, None);
    let mut rules = [(&r13, None), (&r16, Some(PolicyOwner::GroupPolicy))];
    rules.sort_by_key(|(rule, _)| *rule);
    for ((rule, owner), entry) in rules.into_iter().zip(&bucket.entries[1..]) {
        assert_eq!(entry.value, format!("[rule {rule}] {path}"));
        assert_eq!(entry.owner, owner);
    }
    let (_, result) = asr_incident(report, &MonitorSnapshot::new());
    let AlertMutation::Open { detail, severity: AlertSeverity::High, .. } = result.alert_mutation else {
        panic!("expected an ASR incident");
    };
    assert_eq!(detail["total_count"], Value::Int(3));
    let Value::Array(samples) = &detail["entries"] else { panic!("expected samples") };
    assert!(samples.iter().any(|sample| matches!(sample, Value::Object(fields)
        if fields.get("owner") == Some(&Value::Str("group_policy".to_owned()))
        && fields["value"] == Value::Str(format!("[rule {r16}] {path}")))));
}

#[test]
fn df_59_failed_per_rule_removal_keeps_its_owner_on_repeat() {
    let rule = rule_id(13);
    let path = r"C:\Indep\keep.exe";
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
        ..Default::default()
    });
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    backend.silent_ignore_settings.insert(format!("asr_rule_exclusions.{rule}"));
    let prefs = backend.prefs_mut().expect("prefs");
    prefs.asr_rule_exclusion_ids = Some(vec![rule.to_string()]);
    prefs.asr_rule_exclusions = Some(vec![path.to_owned()]);
    let mut state = DefenderEnforcementState::default();
    for (seq, now, writes) in [(1, NOW_MS, 1), (2, NOW_MS + 60_000, 0)] {
        let out =
            enforce_defender_family3(&mut backend, &desired, sha, sv, &win11_profile(), &ctx_at(seq, now), &mut state)
                .expect("rule removal cycle");
        assert_eq!(out.writes_attempted, writes);
        let buckets = out.evaluation.report.defender.expect("defender").unlisted_exclusions;
        let entry = &buckets[&ExclusionKind::AsrPath].entries[0];
        assert_eq!(entry.value, format!("[rule {rule}] {path}"));
        assert_eq!(entry.owner, Some(PolicyOwner::Unknown));
    }
    assert_eq!(
        backend.recorded_exclusion_writes,
        [DefenderExclusionWrite::RemoveAsrRule { rule_id: rule, entry: path.to_owned() }]
    );
}

#[test]
fn df_62_pr_173_asr_global_and_rule_lists_share_one_sample_and_frame_budget() {
    let rule = rule_id(13);
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument::default());
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    let long_path = "界".repeat(400);
    assert!(long_path.len() > MAX_REPORT_UNLISTED_ENTRY_BYTES);
    for (count, budget) in [(64, 262_144), (65, 262_144), (65, 32_768)] {
        let prefs = backend.prefs_mut().expect("prefs");
        prefs.asr_exclusions = Some(vec![r"C:\Global".to_owned()]);
        prefs.asr_rule_exclusion_ids = Some(vec![rule.to_string()]);
        prefs.asr_rule_exclusions =
            Some(vec![(1..count).map(|i| format!(r"C:\test\{i}{long_path}")).collect::<Vec<_>>().join("|")]);
        let mut ctx = ctx_at(1, NOW_MS);
        ctx.max_frame_bytes = budget;
        let eval =
            evaluate_defender_observation(&backend.snapshot, Some(&desired), Some(sha), sv, &win11_profile(), &ctx)
                .expect("bounded report");
        let bucket = &eval.report.defender.as_ref().expect("defender").unlisted_exclusions[&ExclusionKind::AsrPath];
        assert_eq!(bucket.total_count, count);
        if budget == 32_768 {
            assert!(bucket.entries.is_empty());
        } else {
            assert_eq!(bucket.entries.len(), MAX_REPORT_UNLISTED_PER_KIND);
            assert_eq!(bucket.entries[0].value, r"C:\Global");
            let value = &bucket.entries[1].value;
            assert!(value.starts_with(&format!(r"[rule {rule}] C:\test\1")));
            assert!((1022..=1024).contains(&value.len()));
        }
        let framed = Framed { seq: 1, re: None, frame: AgentFrame::PolicyReport(Box::new(eval.report.clone())) };
        assert!(framed.encode(&EffectiveLimits::BUILT_IN).expect("bounded frame").len() <= budget);
        assert!(matches!(
            asr_incident(eval.report, &MonitorSnapshot::new()).0,
            MonitorEval::Failing { severity: AlertSeverity::High, .. }
        ));
    }
}

#[test]
fn p2_2c_q_28_q_105_per_rule_asr_exclusions_present_vs_absent_gpo_and_no_global_broadening() {
    let r13 = rule_id(13);
    let r16 = rule_id(16);
    let r4 = rule_id(4);
    let r17 = Id::parse(ASR_RULE_WEBSHELL_SERVER).expect("rule 17");

    let (desired_v1, sha_v1, sv_v1) = compile_tenant_doc(DefenderPolicyDocument {
        asr_rule_exclusions: BTreeMap::from([
            (r13.clone(), SetOverride::unlocked([r"C:\Tools\r13_a.exe", r"C:\Tools\r13_b.exe"])),
            (r16.clone(), SetOverride::unlocked([r"C:\Tools\r16_only.exe"])),
            (r4.clone(), SetOverride::unlocked([r"C:\Tools\r4_policy.exe"])),
            (r17.clone(), SetOverride::unlocked([r"C:\Inetpub\webshell.aspx"])),
        ]),
        ..Default::default()
    });

    // 1. Platform WITHOUT per-rule WMI parameters -> `not_applicable(no_local_interface)`, zero writes (`Q-105`).
    let mut legacy_backend = SimulatedDefenderBackend::default_win11();
    legacy_backend.snapshot.available_wmi_parameters = Some(legacy_wmi_parameters_without_per_rule());
    let mut legacy_state = DefenderEnforcementState::default();
    let out_legacy = enforce_defender_family3(
        &mut legacy_backend,
        &desired_v1,
        sha_v1,
        sv_v1,
        &win11_profile(),
        &ctx_at(1, NOW_MS),
        &mut legacy_state,
    )
    .expect("legacy fallback");
    assert_eq!(out_legacy.writes_attempted, 0);
    assert!(legacy_backend.recorded_exclusion_writes.is_empty());
    assert_eq!(
        out_legacy.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out_legacy.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].reason.as_deref(),
        Some("no_local_interface")
    );
    // Global `asr_exclusions` stays completely empty (NEVER broadened from per-rule!).
    assert_eq!(legacy_backend.snapshot.preferences.as_ref().expect("prefs").asr_exclusions.as_deref(), Some(&[][..]));

    // 2. Platform WITH per-rule WMI parameters (`4.18.26110.10`):
    //    - Rule 13 already has an independent exclusion `C:\Indep\r13_keep.exe`
    //    - Rule 4 is overridden by GPO `ASR\ASROnlyPerRuleExclusions` (`DF-40`)
    //    - Rule 17 is `server_only` on Windows 11 (`DF-24`)
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    {
        let p = backend.prefs_mut().expect("prefs");
        p.asr_rule_exclusion_ids = Some(vec![r13.as_str().to_owned(), r4.as_str().to_owned()]);
        p.asr_rule_exclusions = Some(vec![r"C:\Indep\r13_keep.exe".to_owned(), r"C:\Gpo\r4_gpo.exe".to_owned()]);
    }
    backend.snapshot.registry.gpo_asr_rule_exclusions_toggle = Some(1);
    backend.snapshot.registry.gpo_asr_rule_exclusions.insert(r4.as_str().to_owned(), r"C:\Gpo\r4_gpo.exe".to_owned());

    let mut state = DefenderEnforcementState::default();
    let out1 = enforce_defender_family3(
        &mut backend,
        &desired_v1,
        sha_v1,
        sv_v1,
        &win11_profile(),
        &ctx_at(2, NOW_MS),
        &mut state,
    )
    .expect("modern per-rule cycle 1");

    // 2 adds on R13 + 1 add on R16 = 3 writes; ZERO writes to R4 (GPO), ZERO writes to R17 (server_only),
    // ZERO writes to global `asr_exclusions`!
    assert_eq!(out1.writes_attempted, 3);
    assert!(
        backend.recorded_exclusion_writes.iter().all(|w| matches!(w, DefenderExclusionWrite::AddAsrRule { .. })),
        "only AddAsrRule writes permitted; never broaden to AddGlobal"
    );
    assert_eq!(backend.snapshot.preferences.as_ref().expect("prefs").asr_exclusions.as_deref(), Some(&[][..]));
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r16}")].state, ComplianceState::Repaired);
    assert_eq!(
        out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r4}")].state,
        ComplianceState::ManagedElsewhere
    );
    assert_eq!(
        out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r4}")].owner,
        Some(PolicyOwner::GroupPolicy)
    );
    assert_eq!(
        out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r17}")].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r17}")].reason.as_deref(),
        Some("server_only")
    );

    // Cycle 2: `DF-54` zero-write idempotence!
    let out2 = enforce_defender_family3(
        &mut backend,
        &desired_v1,
        sha_v1,
        sv_v1,
        &win11_profile(),
        &ctx_at(3, NOW_MS + 60_000),
        &mut state,
    )
    .expect("cycle 2 idempotent");
    assert_eq!(out2.writes_attempted, 0);

    // Cycle 3: Policy removes `r13_a.exe` from Rule 13 (keeping `r13_b.exe`) AND removes Rule 16 entirely!
    // `DF-63`: scalar `RemoveAsrRule` removes `r13_a.exe` (keeping `r13_b.exe` AND independent `r13_keep.exe`!)
    // and removes `r16_only.exe` even though Rule 16 is omitted from compiled `desired.asr_rule_exclusions`!
    let (desired_v2, sha_v2, sv_v2) = compile_tenant_doc(DefenderPolicyDocument {
        asr_rule_exclusions: BTreeMap::from([
            (r13.clone(), SetOverride::unlocked([r"C:\Tools\r13_b.exe"])),
            (r4.clone(), SetOverride::unlocked([r"C:\Tools\r4_policy.exe"])),
        ]),
        ..Default::default()
    });
    backend.recorded_exclusion_writes.clear();
    let out3 = enforce_defender_family3(
        &mut backend,
        &desired_v2,
        sha_v2,
        sv_v2,
        &win11_profile(),
        &ctx_at(4, NOW_MS + 120_000),
        &mut state,
    )
    .expect("cycle 3 partial removal");

    assert_eq!(out3.writes_attempted, 2);
    assert!(backend.recorded_exclusion_writes.contains(&DefenderExclusionWrite::RemoveAsrRule {
        rule_id: r13.clone(),
        entry: r"C:\Tools\r13_a.exe".to_owned(),
    }));
    assert!(backend.recorded_exclusion_writes.contains(&DefenderExclusionWrite::RemoveAsrRule {
        rule_id: r16.clone(),
        entry: r"C:\Tools\r16_only.exe".to_owned(),
    }));
    // Rule 13 still has BOTH `C:\Indep\r13_keep.exe` and `C:\Tools\r13_b.exe`, while `r13_a.exe` and R16 are gone!
    let prefs_after = backend.snapshot.preferences.as_ref().expect("prefs");
    let ids = prefs_after.asr_rule_exclusion_ids.as_deref().expect("ids");
    let vals = prefs_after.asr_rule_exclusions.as_deref().expect("vals");
    assert!(!ids.iter().any(|g| g.eq_ignore_ascii_case(r16.as_str())), "Rule 16 removed cleanly");
    let r13_idx = ids.iter().position(|g| g.eq_ignore_ascii_case(r13.as_str())).expect("Rule 13 remains");
    let r13_paths: Vec<&str> = vals[r13_idx].split('|').collect();
    assert_eq!(r13_paths, vec![r"C:\Indep\r13_keep.exe", r"C:\Tools\r13_b.exe"]);
    assert!(!state.agent_added_asr_rule_exclusions.contains_key(&r16));
    assert_eq!(state.agent_added_asr_rule_exclusions[&r13].len(), 1);
    assert_eq!(state.agent_added_asr_rule_exclusions[&r13][0].policy_text, r"C:\Tools\r13_b.exe");
}

#[test]
fn p2_2c_df_46_df_51_df_60_server_undeclared_zero_writes_and_mid_cycle_abort() {
    let r3 = Id::parse(ASR_RULE_WMI_PERSISTENCE).expect("rule 3");
    let r18 = Id::parse(ASR_RULE_OFFICE_MACRO_WIN32).expect("rule 18");
    let r13 = rule_id(13);

    // 1. Windows Server 2019 (`17763`) with built-in `server_primary_antivirus = undeclared` -> ZERO writes!
    let mut srv_backend = SimulatedDefenderBackend::default_win11();
    srv_backend.snapshot.security_center_available = Some(false);
    srv_backend.snapshot.registered_antivirus.clear();
    srv_backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());

    let (desired_undecl, sha_u, sv_u) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Server\App"])),
        asr_rule_exclusions: BTreeMap::from([
            (r3.clone(), SetOverride::unlocked([r"C:\Server\r3.exe"])),
            (r18.clone(), SetOverride::unlocked([r"C:\Server\r18.exe"])),
            (r13.clone(), SetOverride::unlocked([r"C:\Server\r13.exe"])),
        ]),
        ..Default::default()
    });
    let mut srv_state = DefenderEnforcementState::default();
    let out_u = enforce_defender_family3(
        &mut srv_backend,
        &desired_undecl,
        sha_u,
        sv_u,
        &server_2019_profile(),
        &ctx_at(1, NOW_MS),
        &mut srv_state,
    )
    .expect("server undeclared");
    assert_eq!(out_u.writes_attempted, 0, "DF-60: zero writes on Server undeclared");
    assert_eq!(out_u.evaluation.report.settings["exclusion_paths"].state, ComplianceState::NotEnforced);
    assert_eq!(
        out_u.evaluation.report.settings["exclusion_paths"].reason.as_deref(),
        Some("server_antivirus_undeclared")
    );
    assert_eq!(
        out_u.evaluation.report.settings[&format!("asr_rule_exclusions.{r3}")].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out_u.evaluation.report.settings[&format!("asr_rule_exclusions.{r18}")].state,
        ComplianceState::NotApplicable
    );
    assert_eq!(
        out_u.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::NotEnforced
    );

    // 2. Declare `server_primary_antivirus = defender`: `exclusion_paths` and Rule 13 enforce, while Rule 3
    //    (`17763 < 18362`) and Rule 18 (`client_only`) stay `not_applicable` with zero writes!
    let (desired_def, sha_d, sv_d) = compile_tenant_doc(DefenderPolicyDocument {
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Server\App"])),
        asr_rule_exclusions: BTreeMap::from([
            (r3.clone(), SetOverride::unlocked([r"C:\Server\r3.exe"])),
            (r18.clone(), SetOverride::unlocked([r"C:\Server\r18.exe"])),
            (r13.clone(), SetOverride::unlocked([r"C:\Server\r13.exe"])),
        ]),
        ..Default::default()
    });
    let out_d = enforce_defender_family3(
        &mut srv_backend,
        &desired_def,
        sha_d,
        sv_d,
        &server_2019_profile(),
        &ctx_at(2, NOW_MS + 60_000),
        &mut srv_state,
    )
    .expect("server declared defender");
    assert_eq!(out_d.writes_attempted, 2, "only exclusion_paths + Rule 13 written on Server 2019");
    assert_eq!(out_d.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired);
    assert_eq!(
        out_d.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::Repaired
    );
    assert_eq!(
        out_d.evaluation.report.settings[&format!("asr_rule_exclusions.{r3}")].reason.as_deref(),
        Some("unsupported_os_version")
    );
    assert_eq!(
        out_d.evaluation.report.settings[&format!("asr_rule_exclusions.{r18}")].reason.as_deref(),
        Some("client_only")
    );

    // 3. `DF-51` mid-cycle 2-failure abort when Defender stops mid-cycle.
    let mut stop_backend = SimulatedDefenderBackend::default_win11();
    stop_backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    stop_backend.exclusion_write_actions.push_back(SimulatedWriteAction::Fail(DefenderWriteError::TimedOut));
    stop_backend
        .exclusion_write_actions
        .push_back(SimulatedWriteAction::FailAndStopDefender(DefenderWriteError::Failed("0x800106ba".to_owned())));
    let (desired_multi, sha_m, sv_m) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\A"])),
        exclusion_extensions: Some(SetOverride::unlocked([".a"])),
        exclusion_processes: Some(SetOverride::unlocked([r"C:\a.exe"])),
        ..Default::default()
    });
    let mut stop_state = DefenderEnforcementState::default();
    let out_abort = enforce_defender_family3(
        &mut stop_backend,
        &desired_multi,
        sha_m,
        sv_m,
        &win11_profile(),
        &ctx_at(3, NOW_MS),
        &mut stop_state,
    )
    .expect("abort cycle");
    assert!(out_abort.aborted_defender_inactive, "DF-51: must abort after 2 consecutive failures when Defender stops");
    assert_eq!(out_abort.writes_attempted, 2, "must not attempt the 3rd exclusion set after abort");
    assert_eq!(out_abort.evaluation.report.settings["exclusion_paths"].state, ComplianceState::DefenderOff);
}

#[test]
fn p2_2c_df_51_unified_all_families_cycle_enforces_families_1_2_3_and_converges_to_zero_writes() {
    let mut backend = SimulatedDefenderBackend::default_win11();
    backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    // Drift one setting in each family: Family 1 (`pua_protection`), Family 2 (Rule 13), Family 3 (path + per-rule).
    let r13 = rule_id(13);
    {
        let p = backend.prefs_mut().expect("prefs");
        p.pua_protection = Some(0);
    }
    let (desired, sha, sv) = compile_tenant_doc(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        asr_rules: BTreeMap::from([(r13.clone(), ScalarOverride::unlocked(AsrRuleMode::Block))]),
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Unified\App"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\Unified\r13.exe"]))]),
        ..Default::default()
    });
    let mut state = DefenderEnforcementState::default();
    let out1 = enforce_defender_all(&mut backend, &desired, sha, sv, &win11_profile(), &ctx_at(1, NOW_MS), &mut state)
        .expect("all families cycle 1");

    assert_eq!(out1.writes_attempted, 4, "1 scalar + 1 ASR batch + 1 global path + 1 per-rule path");
    assert!(out1.write_errors.is_empty());
    assert_eq!(out1.evaluation.report.settings["pua_protection"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Repaired);
    assert_eq!(out1.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state, ComplianceState::Repaired);

    // Follow-up unified cycle: ZERO writes across all three families (`DF-54`)!
    let out2 = enforce_defender_all(
        &mut backend,
        &desired,
        sha,
        sv,
        &win11_profile(),
        &ctx_at(2, NOW_MS + 60_000),
        &mut state,
    )
    .expect("all families cycle 2");
    assert_eq!(out2.writes_attempted, 0);
    assert_eq!(out2.evaluation.report.settings["pua_protection"].state, ComplianceState::Compliant);
    assert_eq!(out2.evaluation.report.settings[&format!("asr_rules.{r13}")].state, ComplianceState::Compliant);
    assert_eq!(out2.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Compliant);
    assert_eq!(
        out2.evaluation.report.settings[&format!("asr_rule_exclusions.{r13}")].state,
        ComplianceState::Compliant
    );
}

/// A Defender that counts what is written to it. The count is the time, too.
#[derive(Debug)]
struct Counting {
    inner: SimulatedDefenderBackend,
    writes: Arc<Writes>,
}

#[derive(Debug, Default)]
struct Writes(AtomicU64);

impl MonotonicClock for Writes {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn counts_sleep(&self) -> bool {
        true
    }
}

impl DefenderBackend for Counting {
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        self.inner.observe_defender()
    }

    fn read_defender_status(&self) -> Result<RawDefenderStatus, String> {
        self.inner.read_defender_status()
    }

    fn read_defender_preferences(&self) -> Result<RawDefenderPreferences, String> {
        self.inner.read_defender_preferences()
    }

    fn write_defender_scalar(&mut self, _write: &DefenderScalarWrite) -> Result<(), DefenderWriteError> {
        unreachable!("only exclusions differ")
    }

    fn write_defender_asr_rules(&mut self, _rules: &[DefenderAsrRuleWrite]) -> Result<(), DefenderWriteError> {
        unreachable!("only exclusions differ")
    }

    fn write_defender_exclusion(&mut self, write: &DefenderExclusionWrite) -> Result<(), DefenderWriteError> {
        self.writes.0.fetch_add(1, Ordering::SeqCst);
        self.inner.write_defender_exclusion(write)
    }
}

/// `DF-50`, `RT-51`: the time for writes can end, or the cycle be told to stand down, between any two writes. Then no other
/// one begins, also inside a set. The one exception puts back what the write before it has taken away.
#[test]
fn rt_51_a_cycle_can_be_cut_off_between_any_two_writes() {
    let (r13, r16) = (rule_id(13), rule_id(16));
    let policy = |paths: &[&str], rule: &[&str]| {
        compile_tenant_doc(DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride::unlocked(paths.iter().copied())),
            exclusion_extensions: Some(SetOverride::unlocked([".keep"])),
            asr_rule_exclusions: BTreeMap::from([
                (r13.clone(), SetOverride::unlocked(rule.iter().copied())),
                (r16.clone(), SetOverride::unlocked([r"C:\Tools\r16.exe"])),
            ]),
            remove_unlisted_exclusions: Some(ScalarOverride::unlocked(Toggle::On)),
            ..Default::default()
        })
    };
    let run =
        |backend: &mut Counting, policy: &(CompiledDefenderSettings, Sha256Hex, SchemaVersion), state: &mut _, end| {
            let writes = Arc::clone(&backend.writes);
            let (settings, sha256, version) = policy;
            let (profile, ctx) = (win11_profile(), ctx_at(1, NOW_MS));
            let scope = DefenderEnforcementScope::Family3Exclusions;
            let deadline = Some((&*writes as &dyn MonotonicClock, end));
            enforce_defender_cycle_with_deadline(
                backend, settings, *sha256, *version, &profile, &ctx, state, scope, deadline,
            )
            .expect("a cycle")
        };
    // The first policy leaves entries that the agent has added. Then somebody else adds some, and the second policy comes.
    let mut defender = SimulatedDefenderBackend::default_win11();
    defender.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
    let mut backend = Counting { inner: defender, writes: Arc::default() };
    let mut state = DefenderEnforcementState::default();
    run(&mut backend, &policy(&[r"C:\Old"], &[r"C:\Tools\old1.exe", r"C:\Tools\old2.exe"]), &mut state, u64::MAX);
    {
        let prefs = backend.inner.prefs_mut().expect("preferences");
        prefs.exclusion_paths.as_mut().expect("paths").push(r"C:\Clinic".to_owned());
        prefs.exclusion_extensions.as_mut().expect("extensions").push("keep".to_owned());
        // Defender keeps the paths of one rule in one text.
        let rule = prefs.asr_rule_exclusions.as_mut().expect("paths").iter_mut().find(|paths| paths.contains("old1"));
        rule.expect("the rule").push_str(r"|C:\Clinic\1.exe|C:\Clinic\2.exe");
    }
    let next = policy(&[r"C:\New"], &[r"C:\Tools\new1.exe", r"C:\Tools\new2.exe"]);
    let begin = |state: &DefenderEnforcementState| {
        (Counting { inner: backend.inner.clone(), writes: Arc::default() }, state.clone())
    };
    let left = |backend: &Counting| {
        let prefs = backend.inner.read_defender_preferences().expect("preferences");
        let sorted = |list: Option<Vec<String>>| list.unwrap_or_default().into_iter().collect::<BTreeSet<_>>();
        [prefs.exclusion_paths, prefs.exclusion_extensions, prefs.asr_rule_exclusions].map(sorted)
    };

    let (mut whole, mut whole_state) = begin(&state);
    let outcome = run(&mut whole, &next, &mut whole_state, u64::MAX);
    let all = whole.writes.now_ms();
    assert!(!outcome.stopped_on_cycle_deadline && outcome.write_errors.is_empty());
    // Three for the paths, two for the extensions, and two each to add, to remove and to clear in the rule.
    assert_eq!(all, 3 + 2 + 6, "{:?}", whole.inner.recorded_exclusion_writes);

    for end in 0..all {
        let (mut cut, mut cut_state) = begin(&state);
        let outcome = run(&mut cut, &next, &mut cut_state, end);
        let is_restored = end == 4;
        assert_eq!(cut.writes.now_ms(), end + u64::from(is_restored), "cut off after {end}");
        assert_eq!(outcome.stopped_on_cycle_deadline, end < all, "cut off after {end}");
        assert!(left(&cut)[1].contains(".keep"), "what the policy wants is never left out, cut off after {end}");
        let reasons = outcome.evaluation.report.settings.values().filter_map(|setting| setting.reason.as_deref());
        assert!(reasons.into_iter().any(|reason| reason == "cycle_timeout"), "cut off after {end}");
        // A set that was begun and not finished is not reported as repaired.
        let rule = format!("asr_rule_exclusions.{r13}");
        for (key, unfinished) in [("exclusion_paths", 0..3), (rule.as_str(), 5..all)] {
            let setting = &outcome.evaluation.report.settings[key];
            if unfinished.contains(&end) {
                let expected = (ComplianceState::Drift, Some("cycle_timeout"));
                assert_eq!((setting.state, setting.reason.as_deref()), expected, "{key}, cut off after {end}");
            }
        }
        // What was added is known, so the next cycle can go on, and a later policy can take it away again.
        run(&mut cut, &next, &mut cut_state, u64::MAX);
        assert_eq!(left(&cut), left(&whole), "cut off after {end}");
        assert_eq!(cut_state.agent_added_exclusions, whole_state.agent_added_exclusions, "cut off after {end}");
        assert_eq!(cut_state.agent_added_asr_rule_exclusions, whole_state.agent_added_asr_rule_exclusions);
    }
}

#[test]
fn h02_05_df_10_df_38_df_56_df_62_exclusion_post_write_readback_failure_reports_error_not_drift() {
    let r13 = rule_id(13);
    let (settings, sha256, version) = compile_tenant_doc(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Policy\App"])),
        asr_rule_exclusions: BTreeMap::from([(r13.clone(), SetOverride::unlocked([r"C:\Policy\Tool.exe"]))]),
        ..Default::default()
    });
    let profile = win11_profile();

    // Part A: Global exclusion Add succeeds, post-write read-back fails -> Error("readback_failed"), not Drift!
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.available_wmi_parameters = Some(full_wmi_parameters());
        // Read-back 1 (global exclusion_paths Add): fails; Read-back 2 (per-rule Add): fails too.
        backend.push_pref_read_override(Err("transient global exclusion read-back error".to_owned()));
        backend.push_pref_read_override(Err("transient per-rule exclusion read-back error".to_owned()));

        let mut state = DefenderEnforcementState::default();
        let out1 = enforce_defender_family3(
            &mut backend,
            &settings,
            sha256,
            version,
            &profile,
            &ctx_at(1, NOW_MS),
            &mut state,
        )
        .expect("family 3 cycle 1");
        out1.evaluation.report.validate().expect("valid wire report");

        let paths = &out1.evaluation.report.settings["exclusion_paths"];
        assert_eq!(paths.state, ComplianceState::Error, "H02-05: global exclusion read-back failure must be Error");
        assert_eq!(paths.reason.as_deref(), Some("readback_failed"));
        assert_eq!(paths.owner, None);
        assert_eq!(paths.actual, None);

        let per_rule_key = format!("asr_rule_exclusions.{r13}");
        let per_rule = &out1.evaluation.report.settings[&per_rule_key];
        assert_eq!(
            per_rule.state,
            ComplianceState::Error,
            "H02-05: per-rule exclusion read-back failure must be Error"
        );
        assert_eq!(per_rule.reason.as_deref(), Some("readback_failed"));
        assert_eq!(per_rule.owner, None);
        assert_eq!(per_rule.actual, None);

        // Next cycle with healthy read-back recovers to Compliant!
        let out2 = enforce_defender_family3(
            &mut backend,
            &settings,
            sha256,
            version,
            &profile,
            &ctx_at(2, NOW_MS + 60_000),
            &mut state,
        )
        .expect("family 3 cycle 2");
        assert_eq!(out2.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Compliant);
        assert_eq!(out2.evaluation.report.settings[&per_rule_key].state, ComplianceState::Compliant);
    }

    // Part B: Genuine exclusion write failure stays Drift (not Error).
    {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend
            .exclusion_write_actions
            .push_back(SimulatedWriteAction::Fail(DefenderWriteError::Failed("wmi add failed".to_owned())));
        let mut state = DefenderEnforcementState::default();
        let out = enforce_defender_family3(
            &mut backend,
            &settings,
            sha256,
            version,
            &profile,
            &ctx_at(1, NOW_MS),
            &mut state,
        )
        .expect("genuine write fail");
        assert_eq!(out.evaluation.report.settings["exclusion_paths"].state, ComplianceState::Drift);
    }
}
