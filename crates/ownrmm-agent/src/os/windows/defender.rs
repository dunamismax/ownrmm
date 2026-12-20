//! Native Windows Microsoft Defender observation and Family 1 enforcement (`P2.2b`, `P2.2c`, `DF-1` to
//! `DF-63`, `PR-67`, `PR-96`, §11 items 1–13).
//!
//! Combines:
//! 1. Bounded-thread WMI reads of `MSFT_MpComputerStatus`, `MSFT_MpPreference`, and `MSFT_MpPreference`
//!    schema introspection (`GetObject` + `GetNames` + `GetMethod`) under `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`.
//! 2. Bounded-thread COM `IWbemServices::ExecMethod` writes to `MSFT_MpPreference.Set` for Family 1 scalar
//!    settings (`DF-5`, `DF-10`, `DF-19`, `DF-38`, §11 items 1–2) — never writing Tamper Protection (`DF-4`).
//! 3. Documented Windows Security Center COM enumeration (`IWSCProductList`) via `ole32.dll`
//!    `CoCreateInstance` (never statically importing `wscapi.dll`, §11 item 12).
//! 4. Read-only `HKLM` registry inspection of every `WindowsDefender.admx` (`DF-40`) GPO key/value,
//!    `Policy Manager` MDM governance & setting values (`DF-36`, `DF-37`, `DF-39` check 5),
//!    `ManagedDefenderProductType`, `DisableAntiSpyware`, and `ForceDefenderPassiveMode`.

use std::fs;
use std::path::Path;

use ownrmm_agent_core::clock::{MonotonicClock, SystemWallClock, WallClock};
use ownrmm_agent_core::defender::{
    DefenderAsrRuleWrite, DefenderBackend, DefenderEnforcementScope, DefenderEnforcementState, DefenderExclusionWrite,
    DefenderObservationContext, DefenderObservationSnapshot, DefenderScalarWrite, DefenderWriteError,
    GpoRegistrySnapshot, MAX_ENFORCEMENT_STATE_BYTES, RawDefenderPreferences, RawDefenderStatus,
    compile_local_defender_policy, encode_report_canonical_json, enforce_defender_cycle, parse_policy_manager_asr_keys,
};
use ownrmm_proto::channel::Capability;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::policy::{CloudBlockLevel, ExclusionKind, ProtectionMode, SampleSubmission, Toggle};

use super::acl::is_current_process_local_system;
use super::inspect::{current_pid, process_session_id};
use super::registry::{
    enum_hklm_string_values, enum_hklm_value_names, hklm_value_exists, key_value_exists, open_hklm_readonly,
    read_hklm_u32, read_key_string, read_key_u32,
};
use super::wmi::{
    DEFAULT_WMI_TIMEOUT, DEFENDER_WMI_TIMEOUT, WmiError, WmiScalarInput,
    exec_defender_preference_add_asr_rule_exclusion, exec_defender_preference_add_asr_rules,
    exec_defender_preference_global_exclusion, exec_defender_preference_remove_asr_rule_exclusion,
    exec_defender_preference_set, probe_defender_modern_schema, query_defender_preferences_only,
    query_defender_status_only, query_defender_wmi_readonly, query_wsc_antivirus_products,
};

/// Maximum GPO list entries enumerated per registry exclusion/ASR subkey (`DF-40`, `DF-59`).
const MAX_GPO_LIST_ENTRIES: usize = 8_192;

const DEFENDER_LOCAL_KEY: &str = r"SOFTWARE\Microsoft\Windows Defender";
const ATP_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection";
const DEFENDER_POLICY_ROOT: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const DEFENDER_POLICY_MANAGER_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager";
const DEFENDER_POLICY_RTP_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const DEFENDER_POLICY_NP_KEY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection";
const DEFENDER_POLICY_SPYNET_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet";
const DEFENDER_POLICY_MPENGINE_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine";
const DEFENDER_POLICY_ASR_KEY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR";
const DEFENDER_POLICY_ASR_RULES_KEY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules";
const DEFENDER_POLICY_ASR_EXCL_KEY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyExclusions";
const DEFENDER_POLICY_ASR_PER_RULE_EXCL_KEY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyPerRuleExclusions";
const DEFENDER_POLICY_EXCL_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions";
const DEFENDER_POLICY_EXCL_PATHS_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths";
const DEFENDER_POLICY_EXCL_EXT_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions";
const DEFENDER_POLICY_EXCL_PROC_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes";
const DEFENDER_POLICY_EXCL_IP_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\IpAddresses";

/// Probes the `defender_modern` D-9 / PR-67 capability using WMI namespace + class-definition `GetObject`
/// lookups (`MSFT_MpComputerStatus` and `MSFT_MpPreference`), never failing when `WinDefend` is stopped
/// (`DF-11`, §11 item 5).
#[must_use]
pub fn probe_defender_modern_capability() -> Capability {
    match probe_defender_modern_schema(DEFAULT_WMI_TIMEOUT) {
        Ok(true) => Capability { available: true, value: None, detail: None },
        Ok(false) => {
            Capability { available: false, value: None, detail: Some("Defender WMI classes missing".to_owned()) }
        }
        Err(err) => Capability { available: false, value: None, detail: Some(err.detail("Defender WMI")) },
    }
}

/// Probes the `security_center2` D-9 / PR-67 capability through Windows Security Center's documented COM
/// interface (`IWSCProductList`), with zero static import of `wscapi.dll` (`DF-48`, §11 item 12).
#[must_use]
pub fn probe_security_center2_capability() -> Capability {
    match query_wsc_antivirus_products(DEFAULT_WMI_TIMEOUT) {
        Ok(_) => Capability { available: true, value: None, detail: None },
        Err(WmiError::NotApplicable) => Capability {
            available: false,
            value: None,
            detail: Some("Windows Security Center COM not available on this OS".to_owned()),
        },
        Err(err) => Capability { available: false, value: None, detail: Some(err.detail("Windows Security Center")) },
    }
}

/// Reads all Defender governance and ADMX Group Policy registry values from `HKLM` read-only (`DF-12`,
/// `DF-36`, `DF-37`, `DF-40`, `DF-46`, `DF-59`, §11 items 3, 4, 6, 7).
///
/// Checks named values and enumerated list entries only (never bare key existence) so empty clean-Windows
/// policy keys never report false GPO ownership.
#[must_use]
pub fn collect_defender_registry() -> GpoRegistrySnapshot {
    let mut snap = GpoRegistrySnapshot {
        managed_defender_product_type: read_hklm_u32(DEFENDER_LOCAL_KEY, "ManagedDefenderProductType").ok().flatten(),
        force_defender_passive_mode: read_hklm_u32(ATP_POLICY_KEY, "ForceDefenderPassiveMode").ok().flatten(),
        ..GpoRegistrySnapshot::default()
    };

    match open_hklm_readonly(DEFENDER_POLICY_ROOT) {
        Ok(Some(root)) => {
            snap.disable_antispyware_gpo = read_key_u32(&root, "DisableAntiSpyware").ok();
            snap.disable_local_admin_merge_gpo = read_key_u32(&root, "DisableLocalAdminMerge").ok().flatten();
            snap.hide_exclusions_from_local_admins_gpo =
                read_key_u32(&root, "HideExclusionsFromLocalAdmins").ok().flatten();
            snap.gpo_pua_protection = super::registry::key_value_exists(&root, "PUAProtection").unwrap_or(false);
        }
        Ok(None) => {
            // Key absent -> DisableAntiSpyware is cleanly absent.
            snap.disable_antispyware_gpo = Some(None);
        }
        Err(_) => {}
    }

    if let Ok(Some(pm)) = open_hklm_readonly(DEFENDER_POLICY_MANAGER_KEY) {
        snap.disable_local_admin_merge_mdm = read_key_u32(&pm, "DisableLocalAdminMerge").ok().flatten();
        snap.hide_exclusions_from_local_admins_mdm = read_key_u32(&pm, "HideExclusionsFromLocalAdmins").ok().flatten();
        // `DF-39` check 5 / `DF-40`: inspect explicit named values under `Policy Manager` (never bare key
        // existence, since clean Windows 10/11 ship an empty `Policy Manager` key).
        let mdm_checks: [(&str, &[&str]); 16] = [
            ("realtime_protection", &["AllowRealtimeMonitoring", "DisableRealtimeMonitoring"]),
            ("behavior_monitoring", &["AllowBehaviorMonitoring", "DisableBehaviorMonitoring"]),
            ("ioav_protection", &["AllowIOAVProtection", "DisableIOAVProtection"]),
            ("script_scanning", &["AllowScriptScanning", "DisableScriptScanning"]),
            ("network_protection", &["EnableNetworkProtection", "AllowNetworkProtectionOnWinServer"]),
            ("pua_protection", &["PUAProtection"]),
            ("cloud_protection", &["AllowCloudProtection", "MAPSReporting", "SpynetReporting"]),
            ("block_at_first_sight", &["DisableBlockAtFirstSeen"]),
            ("sample_submission", &["SubmitSamplesConsent"]),
            ("cloud_block_level", &["CloudBlockLevel", "MpCloudBlockLevel"]),
            ("cloud_extended_timeout_s", &["CloudExtendedTimeout", "MpBafsExtendedTimeout"]),
            ("exclusion_paths", &["ExcludedPaths", "ExclusionPath"]),
            ("exclusion_extensions", &["ExcludedExtensions", "ExclusionExtension"]),
            ("exclusion_processes", &["ExcludedProcesses", "ExclusionProcess"]),
            ("exclusion_ip_addresses", &["ExclusionIpAddress"]),
            ("asr_exclusions", &["AttackSurfaceReductionOnlyExclusions", "ASROnlyExclusions"]),
        ];
        for (setting_key, value_names) in mdm_checks {
            if value_names.iter().any(|&v| key_value_exists(&pm, v).unwrap_or(false)) {
                snap.mdm_policy_manager_settings.insert(setting_key.to_owned());
            }
        }
        for asr_val_name in ["ASRRules", "AttackSurfaceReductionRules"] {
            if let Ok(Some(raw_asr)) = read_key_string(&pm, asr_val_name) {
                for key in parse_policy_manager_asr_keys(&raw_asr) {
                    snap.mdm_policy_manager_settings.insert(key);
                }
            }
        }
    }

    if let Ok(Some(rtp)) = open_hklm_readonly(DEFENDER_POLICY_RTP_KEY) {
        snap.gpo_realtime_protection =
            super::registry::key_value_exists(&rtp, "DisableRealtimeMonitoring").unwrap_or(false);
        snap.gpo_behavior_monitoring =
            super::registry::key_value_exists(&rtp, "DisableBehaviorMonitoring").unwrap_or(false);
        snap.gpo_ioav_protection = super::registry::key_value_exists(&rtp, "DisableIOAVProtection").unwrap_or(false);
        snap.gpo_script_scanning = super::registry::key_value_exists(&rtp, "DisableScriptScanning").unwrap_or(false);
    }

    snap.gpo_network_protection = hklm_value_exists(DEFENDER_POLICY_NP_KEY, "EnableNetworkProtection").unwrap_or(false);
    snap.gpo_allow_network_protection_on_win_server =
        hklm_value_exists(DEFENDER_POLICY_NP_KEY, "AllowNetworkProtectionOnWinServer").unwrap_or(false);

    if let Ok(Some(spynet)) = open_hklm_readonly(DEFENDER_POLICY_SPYNET_KEY) {
        snap.gpo_cloud_protection = super::registry::key_value_exists(&spynet, "SpynetReporting").unwrap_or(false);
        snap.gpo_block_at_first_sight =
            super::registry::key_value_exists(&spynet, "DisableBlockAtFirstSeen").unwrap_or(false);
        snap.gpo_sample_submission =
            super::registry::key_value_exists(&spynet, "SubmitSamplesConsent").unwrap_or(false);
    }

    if let Ok(Some(mp)) = open_hklm_readonly(DEFENDER_POLICY_MPENGINE_KEY) {
        snap.gpo_cloud_block_level = super::registry::key_value_exists(&mp, "MpCloudBlockLevel").unwrap_or(false);
        snap.gpo_cloud_extended_timeout_s =
            super::registry::key_value_exists(&mp, "MpBafsExtendedTimeout").unwrap_or(false);
    }

    if let Ok(Some(asr)) = open_hklm_readonly(DEFENDER_POLICY_ASR_KEY) {
        snap.gpo_asr_rules_toggle = read_key_u32(&asr, "ExploitGuard_ASR_Rules").ok().flatten();
        snap.gpo_asr_exclusions_toggle = read_key_u32(&asr, "ExploitGuard_ASR_ASROnlyExclusions").ok().flatten();
        snap.gpo_asr_rule_exclusions_toggle =
            read_key_u32(&asr, "ExploitGuard_ASR_ASROnlyPerRuleExclusions").ok().flatten();
    }
    snap.gpo_asr_rule_guids =
        enum_hklm_value_names(DEFENDER_POLICY_ASR_RULES_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();
    snap.gpo_asr_exclusions =
        enum_hklm_value_names(DEFENDER_POLICY_ASR_EXCL_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();
    if let Ok(Some(per_rule_pairs)) =
        enum_hklm_string_values(DEFENDER_POLICY_ASR_PER_RULE_EXCL_KEY, MAX_GPO_LIST_ENTRIES)
    {
        for (guid, paths) in per_rule_pairs {
            snap.gpo_asr_rule_exclusions.insert(guid, paths);
        }
    }

    if let Ok(Some(excl)) = open_hklm_readonly(DEFENDER_POLICY_EXCL_KEY) {
        snap.gpo_exclusion_paths_toggle = read_key_u32(&excl, "Exclusions_Paths").ok().flatten();
        snap.gpo_exclusion_extensions_toggle = read_key_u32(&excl, "Exclusions_Extensions").ok().flatten();
        snap.gpo_exclusion_processes_toggle = read_key_u32(&excl, "Exclusions_Processes").ok().flatten();
        snap.gpo_exclusion_ip_addresses_toggle = read_key_u32(&excl, "Exclusions_IpAddresses").ok().flatten();
    }
    snap.gpo_exclusion_paths =
        enum_hklm_value_names(DEFENDER_POLICY_EXCL_PATHS_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();
    snap.gpo_exclusion_extensions =
        enum_hklm_value_names(DEFENDER_POLICY_EXCL_EXT_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();
    snap.gpo_exclusion_processes =
        enum_hklm_value_names(DEFENDER_POLICY_EXCL_PROC_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();
    snap.gpo_exclusion_ip_addresses =
        enum_hklm_value_names(DEFENDER_POLICY_EXCL_IP_KEY, MAX_GPO_LIST_ENTRIES).ok().flatten().unwrap_or_default();

    snap
}

/// Performs a complete, strictly read-only native Windows Defender observation (`P2.2b`).
///
/// Never mutates Tamper Protection, Defender settings, or any registry value (`DF-4`, `DF-13`).
#[must_use]
pub fn observe_windows_defender() -> DefenderObservationSnapshot {
    let wmi_bundle = query_defender_wmi_readonly(DEFENDER_WMI_TIMEOUT);
    let (security_center_available, registered_antivirus) = match query_wsc_antivirus_products(DEFAULT_WMI_TIMEOUT) {
        Ok(products) => (Some(true), products),
        Err(_) => (Some(false), Vec::new()),
    };
    let registry = collect_defender_registry();

    DefenderObservationSnapshot {
        defender_modern_available: wmi_bundle.defender_modern_available,
        defender_modern_detail: wmi_bundle.defender_modern_detail,
        security_center_available,
        registered_antivirus,
        available_wmi_parameters: wmi_bundle.available_wmi_parameters,
        status: wmi_bundle.status,
        preferences: wmi_bundle.preferences,
        registry,
    }
}

/// Native Windows [`DefenderBackend`] backed by COM WMI `MSFT_MpPreference.Set` (`P2.2c`, `DF-5`, `DF-10`,
/// `DF-38`, §11 items 1–2).
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsDefenderBackend;

impl DefenderBackend for WindowsDefenderBackend {
    fn observe_defender(&self) -> DefenderObservationSnapshot {
        observe_windows_defender()
    }

    fn read_defender_status(&self) -> Result<RawDefenderStatus, String> {
        query_defender_status_only(DEFENDER_WMI_TIMEOUT)
    }

    fn read_defender_preferences(&self) -> Result<RawDefenderPreferences, String> {
        query_defender_preferences_only(DEFENDER_WMI_TIMEOUT)
    }

    fn write_defender_scalar(&mut self, write: &DefenderScalarWrite) -> Result<(), DefenderWriteError> {
        let mut params: Vec<(&'static str, WmiScalarInput)> = Vec::with_capacity(2);
        match *write {
            DefenderScalarWrite::RealtimeProtection(t) => {
                params.push(("DisableRealtimeMonitoring", WmiScalarInput::Bool(t == Toggle::Off)));
            }
            DefenderScalarWrite::BehaviorMonitoring(t) => {
                params.push(("DisableBehaviorMonitoring", WmiScalarInput::Bool(t == Toggle::Off)));
            }
            DefenderScalarWrite::IoavProtection(t) => {
                params.push(("DisableIOAVProtection", WmiScalarInput::Bool(t == Toggle::Off)));
            }
            DefenderScalarWrite::ScriptScanning(t) => {
                params.push(("DisableScriptScanning", WmiScalarInput::Bool(t == Toggle::Off)));
            }
            DefenderScalarWrite::NetworkProtection { mode, allow_on_win_server } => {
                if let Some(allow) = allow_on_win_server {
                    params.push(("AllowNetworkProtectionOnWinServer", WmiScalarInput::Bool(allow)));
                }
                if let Some(m) = mode {
                    let code = match m {
                        ProtectionMode::Off => 0,
                        ProtectionMode::Block => 1,
                        ProtectionMode::Audit => 2,
                    };
                    params.push(("EnableNetworkProtection", WmiScalarInput::U32(code)));
                }
            }
            DefenderScalarWrite::PuaProtection(m) => {
                let code = match m {
                    ProtectionMode::Off => 0,
                    ProtectionMode::Block => 1,
                    ProtectionMode::Audit => 2,
                };
                params.push(("PUAProtection", WmiScalarInput::U32(code)));
            }
            DefenderScalarWrite::CloudProtection(t) => {
                let code = match t {
                    Toggle::Off => 0,
                    Toggle::On => 2,
                };
                params.push(("MAPSReporting", WmiScalarInput::U32(code)));
            }
            DefenderScalarWrite::BlockAtFirstSight(t) => {
                params.push(("DisableBlockAtFirstSeen", WmiScalarInput::Bool(t == Toggle::Off)));
            }
            DefenderScalarWrite::SampleSubmission(s) => {
                let code = match s {
                    SampleSubmission::Prompt => 0,
                    SampleSubmission::Safe => 1,
                    SampleSubmission::Never => 2,
                    SampleSubmission::All => 3,
                };
                params.push(("SubmitSamplesConsent", WmiScalarInput::U32(code)));
            }
            DefenderScalarWrite::CloudBlockLevel(c) => {
                let code = match c {
                    CloudBlockLevel::Default => 0,
                    CloudBlockLevel::High => 2,
                    CloudBlockLevel::HighPlus => 4,
                    CloudBlockLevel::ZeroTolerance => 6,
                };
                params.push(("CloudBlockLevel", WmiScalarInput::U32(code)));
            }
            DefenderScalarWrite::CloudExtendedTimeoutS(secs) => {
                let clamped = u32::try_from(secs).unwrap_or(50);
                params.push(("CloudExtendedTimeout", WmiScalarInput::U32(clamped)));
            }
        }

        exec_defender_preference_set(&params, DEFENDER_WMI_TIMEOUT).map_err(|err| match err {
            WmiError::TimedOut => DefenderWriteError::TimedOut,
            WmiError::AccessDenied => DefenderWriteError::AccessDenied,
            other => DefenderWriteError::Failed(other.detail("MSFT_MpPreference.Set")),
        })
    }

    fn write_defender_asr_rules(&mut self, rules: &[DefenderAsrRuleWrite]) -> Result<(), DefenderWriteError> {
        if rules.is_empty() {
            return Ok(());
        }
        let pairs: Vec<(&str, u8)> = rules.iter().map(|r| (r.rule_id.as_str(), r.mode.as_wmi_code())).collect();
        exec_defender_preference_add_asr_rules(&pairs, DEFENDER_WMI_TIMEOUT).map_err(|err| match err {
            WmiError::TimedOut => DefenderWriteError::TimedOut,
            WmiError::AccessDenied => DefenderWriteError::AccessDenied,
            other => DefenderWriteError::Failed(other.detail("MSFT_MpPreference.Add")),
        })
    }

    fn write_defender_exclusion(&mut self, write: &DefenderExclusionWrite) -> Result<(), DefenderWriteError> {
        let param_for_kind = |kind: ExclusionKind| -> &'static str {
            match kind {
                ExclusionKind::Path => "ExclusionPath",
                ExclusionKind::Extension => "ExclusionExtension",
                ExclusionKind::Process => "ExclusionProcess",
                ExclusionKind::IpAddress => "ExclusionIpAddress",
                ExclusionKind::AsrPath => "AttackSurfaceReductionOnlyExclusions",
            }
        };
        let map_err = |op: &'static str| {
            move |err: WmiError| match err {
                WmiError::TimedOut => DefenderWriteError::TimedOut,
                WmiError::AccessDenied => DefenderWriteError::AccessDenied,
                other => DefenderWriteError::Failed(other.detail(op)),
            }
        };
        match write {
            DefenderExclusionWrite::AddGlobal { kind, entries } => {
                exec_defender_preference_global_exclusion("Add", param_for_kind(*kind), entries, DEFENDER_WMI_TIMEOUT)
                    .map_err(map_err("MSFT_MpPreference.Add"))
            }
            DefenderExclusionWrite::RemoveGlobal { kind, entries } => exec_defender_preference_global_exclusion(
                "Remove",
                param_for_kind(*kind),
                entries,
                DEFENDER_WMI_TIMEOUT,
            )
            .map_err(map_err("MSFT_MpPreference.Remove")),
            DefenderExclusionWrite::AddAsrRule { rule_id, entry } => {
                exec_defender_preference_add_asr_rule_exclusion(rule_id.as_str(), entry, DEFENDER_WMI_TIMEOUT)
                    .map_err(map_err("MSFT_MpPreference.Add"))
            }
            DefenderExclusionWrite::RemoveAsrRule { rule_id, entry } => {
                exec_defender_preference_remove_asr_rule_exclusion(rule_id.as_str(), entry, DEFENDER_WMI_TIMEOUT)
                    .map_err(map_err("MSFT_MpPreference.Remove"))
            }
        }
    }
}

/// Output of one lab-only Defender enforcement verification run (`verify-defender-family1` / `family2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderFamily1VerifyOutput {
    /// Whether the process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Number of `MSFT_MpPreference.Set` / `Add` calls attempted.
    pub writes_attempted: u32,
    /// Settings repaired and verified by read-back (`DF-38`, `DF-53`).
    pub settings_repaired: Vec<String>,
    /// Settings skipped with zero writes under `DF-41` / `DF-53` suppression.
    pub settings_suppressed_no_write: Vec<String>,
    /// Settings whose write returned `S_OK` but did not hold, with classified owner (`DF-38`, `DF-39`).
    pub settings_failed_readback: Vec<(String, String)>,
    /// Settings whose write or read-back returned a WMI error (`DF-10`, `DF-51`).
    pub write_errors: Vec<(String, String)>,
    /// Whether the cycle aborted under section 8 after 2 consecutive failures (`DF-51`).
    pub aborted_defender_inactive: bool,
    /// Raw parallel `(AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions)` pairs read back
    /// from `MSFT_MpPreference` at the end of the cycle (empty when no ASR rules are configured or unreadable).
    pub raw_asr_pairs: Vec<(String, u64)>,
    /// Canonical JSON of the validated `PR-173` `policy.report` frame.
    pub report_json: String,
}

/// Runs one Family 1 Defender enforcement cycle on a disposable lab VM (`P2.2c`).
///
/// Requires `OWNRMM_LAB_DEFENDER_WRITE=1` in the environment (in addition to the CLI's
/// `--i-am-a-disposable-lab-vm` flag) so no developer machine or CI runner can ever mutate Defender state
/// accidentally.
pub fn verify_defender_family1_lab(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    verify_defender_family_lab(policy_json_path, state_file_path, DefenderEnforcementScope::Family1Scalars)
}

/// Runs one Family 2 Defender Attack Surface Reduction (ASR) enforcement cycle on a disposable lab VM (`P2.2c`).
///
/// Requires `OWNRMM_LAB_DEFENDER_WRITE=1` in the environment (in addition to the CLI's
/// `--i-am-a-disposable-lab-vm` flag) so no developer machine or CI runner can ever mutate Defender state
/// accidentally.
pub fn verify_defender_family2_lab(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    verify_defender_family_lab(policy_json_path, state_file_path, DefenderEnforcementScope::Family2AsrRules)
}

/// Runs one Family 3 Defender exclusions (global + per-rule ASR exclusions) enforcement cycle on a disposable
/// lab VM (`P2.2c`, `DF-28` to `DF-37`, `DF-59`, `DF-63`, `Q-28`, `Q-105`).
///
/// Requires `OWNRMM_LAB_DEFENDER_WRITE=1` in the environment (in addition to the CLI's
/// `--i-am-a-disposable-lab-vm` flag) so no developer machine or CI runner can ever mutate Defender state
/// accidentally.
pub fn verify_defender_family3_lab(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    verify_defender_family_lab(policy_json_path, state_file_path, DefenderEnforcementScope::Family3Exclusions)
}

/// Runs one unified Defender integration enforcement cycle across all three families
/// ([`DefenderEnforcementScope::All`]: scalars + ASR rules + global & per-rule exclusions) on a disposable
/// Windows lab VM (`P2.2`, `DF-1` to `DF-63`, `Q-28`, `Q-105`).
///
/// Persists [`DefenderEnforcementState`] to `state_file_path` across separate OS process invocations (real
/// agent restarts) and requires `OWNRMM_LAB_DEFENDER_WRITE=1` in the environment (in addition to the CLI's
/// `--i-am-a-disposable-lab-vm` flag) so no developer machine or CI runner can ever mutate Defender state
/// accidentally.
pub fn verify_defender_integration_lab(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    verify_defender_family_lab(policy_json_path, state_file_path, DefenderEnforcementScope::All)
}

fn verify_defender_family_lab(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
    scope: DefenderEnforcementScope,
) -> Result<DefenderFamily1VerifyOutput, String> {
    if std::env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        return Err(
            "refusing to write Defender preferences without OWNRMM_LAB_DEFENDER_WRITE=1 on a disposable lab VM"
                .to_owned(),
        );
    }

    let policy_bytes = match policy_json_path {
        Some(p) => Some(fs::read(p).map_err(|e| format!("failed to read --policy-json file: {e}"))?),
        None => None,
    };
    let compiled = compile_local_defender_policy(policy_bytes.as_deref())?;

    let mut state = match state_file_path {
        Some(p) if p.exists() => {
            let raw = fs::read(p).map_err(|e| format!("failed to read --state-file: {e}"))?;
            if raw.len() > MAX_ENFORCEMENT_STATE_BYTES {
                return Err("state file exceeds 64 KiB cap".to_owned());
            }
            DefenderEnforcementState::from_bytes(&raw)?
        }
        _ => DefenderEnforcementState::default(),
    };

    let os_info = super::inventory::read_windows_hello_os_info();
    let capabilities = super::inventory::probe_windows_capabilities(None, None);
    let profile = ownrmm_agent_core::defender::DeviceProfile::from_hello(&os_info, &capabilities);
    let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
    let uptime_ms = super::driver::WindowsMonotonicClock.now_ms();
    let report_id = Id::parse("00000000-0000-0000-0000-000000000022").map_err(|e| format!("report id: {e}"))?;
    let ctx = DefenderObservationContext::read_only(
        report_id,
        1,
        now_utc_ms,
        InventoryTimeSource::DeviceWallClock,
        uptime_ms,
    );

    let mut backend = WindowsDefenderBackend;
    let outcome = enforce_defender_cycle(
        &mut backend,
        &compiled.settings,
        compiled.sha256,
        compiled.schema_version,
        &profile,
        &ctx,
        &mut state,
        scope,
    )?;

    if let Some(p) = state_file_path {
        let encoded = state.to_canonical_bytes()?;
        fs::write(p, encoded).map_err(|e| format!("failed to persist --state-file: {e}"))?;
    }

    let raw_asr_pairs = match backend.read_defender_preferences() {
        Ok(RawDefenderPreferences { asr_rule_ids: Some(ids), asr_rule_actions: Some(actions), .. })
            if ids.len() == actions.len() =>
        {
            ids.into_iter().zip(actions).collect()
        }
        _ => Vec::new(),
    };

    let report_json = encode_report_canonical_json(&outcome.evaluation.report)?;
    Ok(DefenderFamily1VerifyOutput {
        running_as_system: is_current_process_local_system().unwrap_or(false),
        session_id: process_session_id(current_pid()).unwrap_or(u32::MAX),
        writes_attempted: outcome.writes_attempted,
        settings_repaired: outcome.settings_repaired,
        settings_suppressed_no_write: outcome.settings_suppressed_no_write,
        settings_failed_readback: outcome
            .settings_failed_readback
            .into_iter()
            .map(|(k, owner)| (k, owner.as_str().to_owned()))
            .collect(),
        write_errors: outcome.write_errors,
        aborted_defender_inactive: outcome.aborted_defender_inactive,
        raw_asr_pairs,
        report_json,
    })
}
